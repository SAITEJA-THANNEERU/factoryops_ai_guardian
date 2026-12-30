import crypto from 'node:crypto';
import type { Request, Response, NextFunction } from 'express';
import { getEnvConfig, isAuthRequired } from './config.ts';
import {
  clearRagTokenCacheForUser,
  type RagFactoryScope,
  type RagRole,
} from './ragJwt.ts';

import {
  mapAppRoleToGuardianRole,
  resolveRoleCapabilities,
  type GuardianRole,
  type RoleCapabilities,
} from '../../src/utils/rbac.ts';

export type { GuardianRole, RoleCapabilities };
export type AuthSource = 'factoryops_bridge' | 'passcode' | 'claimed_passcode';

export interface ServerRagScope {
  ragRole: RagRole;
  factoryId: string | null;
  factoryScope: RagFactoryScope;
}

export interface SessionRecord {
  tokenHash: string;
  role: GuardianRole;
  operatorName: string;
  userId: string | null;
  ragRole: RagRole;
  factoryId: string | null;
  factoryScope: RagFactoryScope;
  authSource: AuthSource;
  externalSessionId: string | null;
  createdAt: number;
  expiresAt: number;
}

interface LoginAttemptRecord {
  failures: number;
  windowStart: number;
  lockedUntil: number;
}

export interface ClaimedCredentialRecord {
  salt: string;
  hash: string;
  operatorName: string;
  claimedAt: string;
}

const SESSION_TTL_MS = 1000 * 60 * 60 * 8; // 8 hours
const RATE_WINDOW_MS = 1000 * 60 * 15; // 15 minutes
const MAX_FAILED_ATTEMPTS = 5;
const LOCKOUT_MS = 1000 * 60 * 5; // 5 minutes

const activeSessions = new Map<string, SessionRecord>();
const loginAttempts = new Map<string, LoginAttemptRecord>();

let claimedManagerGetter: (() => ClaimedCredentialRecord | null) | null = null;
let claimedManagerSetter: ((cred: ClaimedCredentialRecord) => void) | null = null;
let claimedTechGetter: (() => ClaimedCredentialRecord | null) | null = null;
let claimedTechSetter: ((cred: ClaimedCredentialRecord) => void) | null = null;

export function bindCredentialStorage(
  getter: () => ClaimedCredentialRecord | null,
  setter: (cred: ClaimedCredentialRecord) => void
): void {
  claimedManagerGetter = getter;
  claimedManagerSetter = setter;
}

export function bindTechnicianCredentialStorage(
  getter: () => ClaimedCredentialRecord | null,
  setter: (cred: ClaimedCredentialRecord) => void
): void {
  claimedTechGetter = getter;
  claimedTechSetter = setter;
}

function hashPasscode(passcode: string, salt: string): string {
  return crypto.scryptSync(passcode, salt, 64).toString('hex');
}

function constantTimeEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function hashToken(token: string): string {
  return crypto.createHash('sha256').update(token).digest('hex');
}

function pruneExpiredSessions(): void {
  const now = Date.now();
  for (const [key, session] of activeSessions.entries()) {
    if (now > session.expiresAt) {
      activeSessions.delete(key);
    }
  }
}

export function getClientRateKey(req: Request, bucket?: string): string {
  // Rely on Express req.ip (configured with trust proxy = 1) rather than raw x-forwarded-for headers
  const raw = req.ip || req.socket?.remoteAddress || 'unknown';
  const ip = (raw ?? 'unknown').trim() || 'unknown';
  return bucket ? `${bucket}:${ip}` : ip;
}

export function isLoginRateLimited(clientKey: string): { limited: boolean; retryAfterSeconds: number } {
  const rec = loginAttempts.get(clientKey);
  if (!rec) return { limited: false, retryAfterSeconds: 0 };
  const now = Date.now();
  if (rec.lockedUntil > now) {
    return {
      limited: true,
      retryAfterSeconds: Math.max(1, Math.ceil((rec.lockedUntil - now) / 1000)),
    };
  }
  if (now - rec.windowStart > RATE_WINDOW_MS) {
    loginAttempts.delete(clientKey);
  }
  return { limited: false, retryAfterSeconds: 0 };
}

export function recordFailedLoginAttempt(clientKey: string): void {
  const now = Date.now();
  const existing = loginAttempts.get(clientKey);
  if (!existing || now - existing.windowStart > RATE_WINDOW_MS) {
    loginAttempts.set(clientKey, { failures: 1, windowStart: now, lockedUntil: 0 });
    return;
  }
  existing.failures += 1;
  if (existing.failures >= MAX_FAILED_ATTEMPTS) {
    existing.lockedUntil = now + LOCKOUT_MS;
  }
  loginAttempts.set(clientKey, existing);
}

export function clearFailedLoginAttempts(clientKey: string): void {
  loginAttempts.delete(clientKey);
}

export function getApprovalAuthMode(): 'env_passcode' | 'claimed_passcode' | 'needs_setup' {
  const { approvalPasscode } = getEnvConfig();
  if (approvalPasscode) return 'env_passcode';
  if (claimedManagerGetter && claimedManagerGetter()) return 'claimed_passcode';
  return 'needs_setup';
}

export function getTechnicianAuthMode(): 'env_passcode' | 'claimed_passcode' | 'needs_setup' {
  const { technicianPasscode } = getEnvConfig();
  if (technicianPasscode) return 'env_passcode';
  if (claimedTechGetter && claimedTechGetter()) return 'claimed_passcode';
  return 'needs_setup';
}

export interface CreatedSession {
  token: string;
  operatorName: string;
  role: GuardianRole;
  userId: string | null;
  ragRole: RagRole;
  factoryId: string | null;
  factoryScope: RagFactoryScope;
  authSource: AuthSource;
}

export function claimFirstRunPasscode(
  passcode: string,
  operatorName: string,
  userId?: string | null,
  ragScope?: ServerRagScope
): CreatedSession {
  const mode = getApprovalAuthMode();
  if (mode !== 'needs_setup') {
    throw new Error('Manager authorization passcode is already configured.');
  }
  if (!claimedManagerSetter) {
    throw new Error('Credential storage is not initialized.');
  }
  if (ragScope && (ragScope.ragRole === 'SUPER_ADMIN' || ragScope.factoryScope === 'GLOBAL')) {
    throw new Error('SUPER_ADMIN global scope cannot be claimed via passcode setup. Use FactoryOps SSO bridge.');
  }
  const cleanName = operatorName.trim() || 'Plant Operations Manager';
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = hashPasscode(passcode, salt);
  claimedManagerSetter({
    salt,
    hash,
    operatorName: cleanName,
    claimedAt: new Date().toISOString(),
  });
  return createSession('manager', cleanName, userId?.trim() || null, ragScope, 'claimed_passcode');
}

export function claimFirstRunTechnicianPasscode(
  passcode: string,
  operatorName: string,
  userId?: string | null,
  ragScope?: ServerRagScope
): CreatedSession {
  const mode = getTechnicianAuthMode();
  if (mode !== 'needs_setup') {
    throw new Error('Technician authorization passcode is already configured.');
  }
  if (!claimedTechSetter) {
    throw new Error('Technician credential storage is not initialized.');
  }
  if (ragScope && (ragScope.ragRole === 'SUPER_ADMIN' || ragScope.factoryScope === 'GLOBAL')) {
    throw new Error('SUPER_ADMIN global scope cannot be claimed via technician passcode setup.');
  }
  const cleanName = operatorName.trim() || 'Maintenance Technician';
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = hashPasscode(passcode, salt);
  claimedTechSetter({
    salt,
    hash,
    operatorName: cleanName,
    claimedAt: new Date().toISOString(),
  });
  return createSession('technician', cleanName, userId?.trim() || null, ragScope, 'claimed_passcode');
}

export function checkManagerPasscodeValid(passcode: string): boolean {
  const { approvalPasscode } = getEnvConfig();
  if (approvalPasscode) {
    const salt = 'factoryops-guardian-env-check';
    return constantTimeEqual(hashPasscode(passcode, salt), hashPasscode(approvalPasscode, salt));
  }
  const claimed = claimedManagerGetter ? claimedManagerGetter() : null;
  if (!claimed) return false;
  return constantTimeEqual(hashPasscode(passcode, claimed.salt), claimed.hash);
}

export function checkTechnicianPasscodeValid(passcode: string): boolean {
  const { technicianPasscode } = getEnvConfig();
  if (technicianPasscode) {
    const salt = 'factoryops-guardian-tech-env-check';
    return constantTimeEqual(hashPasscode(passcode, salt), hashPasscode(technicianPasscode, salt));
  }
  const claimed = claimedTechGetter ? claimedTechGetter() : null;
  if (!claimed) return false;
  return constantTimeEqual(hashPasscode(passcode, claimed.salt), claimed.hash);
}

export function createVerifiedPasscodeSession(
  role: GuardianRole,
  operatorName: string,
  userId?: string | null,
  ragScope?: ServerRagScope
): CreatedSession {
  const isEnv =
    role === 'manager'
      ? Boolean(getEnvConfig().approvalPasscode)
      : Boolean(getEnvConfig().technicianPasscode);
  const claimedName =
    role === 'manager'
      ? claimedManagerGetter?.()?.operatorName
      : claimedTechGetter?.()?.operatorName;
  const cleanName =
    operatorName.trim() ||
    claimedName ||
    (role === 'manager' ? 'Operations Manager' : 'Maintenance Technician');
  const safeScope: ServerRagScope | undefined = ragScope
    ? {
        ragRole:
          ragScope.ragRole === 'SUPER_ADMIN'
            ? role === 'manager'
              ? 'MANAGER_SUPERVISOR'
              : 'TECHNICIAN'
            : ragScope.ragRole,
        factoryId: ragScope.factoryId,
        factoryScope: 'SINGLE_FACTORY',
      }
    : undefined;
  return createSession(
    role,
    cleanName,
    userId?.trim() || null,
    safeScope,
    isEnv ? 'passcode' : 'claimed_passcode'
  );
}

export function verifyManagerPasscode(
  passcode: string,
  operatorName: string,
  userId?: string | null,
  ragScope?: ServerRagScope
): CreatedSession | null {
  if (!checkManagerPasscodeValid(passcode)) return null;
  return createVerifiedPasscodeSession('manager', operatorName, userId, ragScope);
}

export function verifyTechnicianPasscode(
  passcode: string,
  operatorName: string,
  userId?: string | null,
  ragScope?: ServerRagScope
): CreatedSession | null {
  if (!checkTechnicianPasscodeValid(passcode)) return null;
  return createVerifiedPasscodeSession('technician', operatorName, userId, ragScope);
}

export interface BridgeJwtVerification {
  valid: boolean;
  userId?: string;
  externalSessionId?: string | null;
  reason?: string;
}

/**
 * Verifies an HS256 SSO bridge JWT issued by the main FactoryOps backend.
 * Deliberately ignores any role or factory_id claims inside the token — callers
 * must always re-resolve authoritative role and factory assignment from Supabase.
 */
export function verifyFactoryOpsBridgeJwt(
  token: string,
  options?: { secret?: string; issuer?: string; audience?: string; nowSeconds?: number }
): BridgeJwtVerification {
  const cfg = getEnvConfig();
  const secret = options?.secret ?? cfg.factoryOpsBridgeJwtSecret;
  if (!secret) {
    return { valid: false, reason: 'FACTORYOPS_BRIDGE_JWT_SECRET is not configured on Guardian server.' };
  }
  const parts = token.trim().split('.');
  if (parts.length !== 3) {
    return { valid: false, reason: 'Malformed bridge JWT structure.' };
  }
  const [headerB64, payloadB64, sigB64] = parts;
  if (!headerB64 || !payloadB64 || !sigB64) {
    return { valid: false, reason: 'Incomplete bridge JWT segments.' };
  }

  let header: Record<string, unknown>;
  let payload: Record<string, unknown>;
  try {
    header = JSON.parse(Buffer.from(headerB64, 'base64url').toString('utf-8')) as Record<string, unknown>;
    payload = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf-8')) as Record<string, unknown>;
  } catch {
    return { valid: false, reason: 'Bridge JWT header or payload is not valid JSON.' };
  }

  if (header.alg !== 'HS256') {
    return { valid: false, reason: 'Unsupported bridge JWT signing algorithm (only HS256 is permitted).' };
  }

  const signingInput = `${headerB64}.${payloadB64}`;
  const expectedSig = crypto
    .createHmac('sha256', secret)
    .update(signingInput)
    .digest('base64url');

  if (!constantTimeEqual(sigB64, expectedSig)) {
    return { valid: false, reason: 'Invalid bridge JWT signature.' };
  }

  const nowSec = options?.nowSeconds ?? Math.floor(Date.now() / 1000);
  const expectedIss = options?.issuer ?? cfg.factoryOpsBridgeIssuer;
  const expectedAud = options?.audience ?? cfg.factoryOpsBridgeAudience;

  if (typeof payload.iss !== 'string' || payload.iss !== expectedIss) {
    return { valid: false, reason: 'Invalid bridge JWT issuer.' };
  }
  const audMatches =
    typeof payload.aud === 'string'
      ? payload.aud === expectedAud
      : Array.isArray(payload.aud) && payload.aud.includes(expectedAud);
  if (!audMatches) {
    return { valid: false, reason: 'Invalid bridge JWT audience.' };
  }
  if (typeof payload.exp !== 'number' || !Number.isFinite(payload.exp) || payload.exp <= nowSec) {
    return { valid: false, reason: 'Bridge JWT has expired.' };
  }
  if (typeof payload.nbf === 'number' && payload.nbf > nowSec + 30) {
    return { valid: false, reason: 'Bridge JWT is not yet valid.' };
  }
  if (typeof payload.sub !== 'string' || !payload.sub.trim()) {
    return { valid: false, reason: 'Bridge JWT is missing required sub (FactoryOps user ID).' };
  }

  const externalSessionId =
    typeof payload.sid === 'string' && payload.sid.trim()
      ? payload.sid.trim()
      : typeof payload.jti === 'string' && payload.jti.trim()
        ? payload.jti.trim()
        : null;

  return {
    valid: true,
    userId: payload.sub.trim(),
    externalSessionId,
  };
}

export function createBridgeSession(
  userId: string,
  operatorName: string,
  ragScope: ServerRagScope,
  externalSessionId?: string | null
): CreatedSession {
  const guardianRole: GuardianRole = mapAppRoleToGuardianRole(ragScope.ragRole);
  return createSession(
    guardianRole,
    operatorName,
    userId,
    ragScope,
    'factoryops_bridge',
    externalSessionId ?? null
  );
}

export function revokeSessionsByExternalId(externalSessionId: string): number {
  const clean = externalSessionId.trim();
  if (!clean) return 0;
  let count = 0;
  for (const [key, session] of activeSessions.entries()) {
    if (session.externalSessionId === clean) {
      activeSessions.delete(key);
      if (session.userId) {
        clearRagTokenCacheForUser(session.userId);
      }
      count += 1;
    }
  }
  return count;
}

function createSession(
  role: GuardianRole,
  operatorName: string,
  userId: string | null,
  ragScope?: ServerRagScope,
  authSource: AuthSource = 'passcode',
  externalSessionId: string | null = null
): CreatedSession {
  pruneExpiredSessions();
  const token = crypto.randomBytes(32).toString('hex');
  const tokenHash = hashToken(token);
  const now = Date.now();
  const resolvedScope: ServerRagScope = ragScope ?? {
    ragRole:
      role === 'manager'
        ? 'MANAGER_SUPERVISOR'
        : role === 'planner'
          ? 'PRODUCTION_PLANNER'
          : 'TECHNICIAN',
    factoryId: null,
    factoryScope: 'SINGLE_FACTORY',
  };

  activeSessions.set(tokenHash, {
    tokenHash,
    role,
    operatorName,
    userId,
    ragRole: resolvedScope.ragRole,
    factoryId: resolvedScope.factoryId,
    factoryScope: resolvedScope.factoryScope,
    authSource,
    externalSessionId,
    createdAt: now,
    expiresAt: now + SESSION_TTL_MS,
  });
  return {
    token,
    operatorName,
    role,
    userId,
    ragRole: resolvedScope.ragRole,
    factoryId: resolvedScope.factoryId,
    factoryScope: resolvedScope.factoryScope,
    authSource,
  };
}

export function getSessionFromRequest(req: Request): SessionRecord | null {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return null;
  }
  const token = authHeader.slice(7).trim();
  if (!token) return null;
  const record = activeSessions.get(hashToken(token));
  if (!record) return null;
  if (Date.now() > record.expiresAt) {
    activeSessions.delete(record.tokenHash);
    return null;
  }
  return record;
}

export function revokeSession(req: Request): SessionRecord | null {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) return null;
  const token = authHeader.slice(7).trim();
  if (!token) return null;
  const key = hashToken(token);
  const existing = activeSessions.get(key) ?? null;
  activeSessions.delete(key);
  if (existing?.userId) {
    clearRagTokenCacheForUser(existing.userId);
  }
  return existing;
}

export interface AuthenticatedRequest extends Request {
  managerSession?: SessionRecord;
  authSession?: SessionRecord;
}

/**
 * Sentinel returned by getFactoryFilter() when a caller must receive deny-all access
 * (e.g. a non-SUPER_ADMIN session without a verified factoryId, or no session when auth is required).
 * Never equals any real factory_id and short-circuits both in-memory and Supabase queries.
 */
export const DENY_ALL_FACTORY_SCOPE = '__DENY_ALL_FACTORY_SCOPE__';

export function hasVerifiedGlobalScope(session: SessionRecord | null | undefined): boolean {
  if (!session) return false;
  return (
    session.authSource === 'factoryops_bridge' &&
    session.factoryScope === 'GLOBAL' &&
    session.ragRole === 'SUPER_ADMIN'
  );
}

export function getFactoryFilter(session: SessionRecord | null | undefined): string | null {
  if (!session) {
    return isAuthRequired() ? DENY_ALL_FACTORY_SCOPE : null;
  }
  if (hasVerifiedGlobalScope(session)) {
    return null;
  }
  const cleanFactoryId = typeof session.factoryId === 'string' ? session.factoryId.trim() : '';
  return cleanFactoryId || DENY_ALL_FACTORY_SCOPE;
}

export function requireSessionFactoryAccess(
  session: SessionRecord | null | undefined,
  resourceFactoryId: string | null | undefined
): boolean {
  if (!session) return false;
  if (hasVerifiedGlobalScope(session)) return true;
  const sessionFactory = typeof session.factoryId === 'string' ? session.factoryId.trim() : '';
  if (!sessionFactory) {
    // Non-SUPER_ADMIN sessions without a verified factoryId have deny-all access
    return false;
  }
  if (!resourceFactoryId) return false;
  return sessionFactory === resourceFactoryId;
}

export function getSessionCapabilities(session: SessionRecord | null | undefined): RoleCapabilities {
  if (!session) {
    return resolveRoleCapabilities(null, null, null);
  }
  return resolveRoleCapabilities(session.ragRole, session.authSource, session.factoryScope);
}

export function canApproveOperations(session: SessionRecord | null | undefined): boolean {
  if (!session) return false;
  return getSessionCapabilities(session).canApproveDrafts;
}

export function canAccessIntegrations(session: SessionRecord | null | undefined): boolean {
  if (!session) return false;
  return getSessionCapabilities(session).canViewSchemaIntegrations;
}

export function requireAuthenticatedIfConfigured(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): void {
  const session = getSessionFromRequest(req);
  if (session) {
    req.authSession = session;
    if (canApproveOperations(session)) {
      req.managerSession = session;
    }
    next();
    return;
  }
  if (getEnvConfig().requireAuth) {
    res.status(401).json({
      error: 'Authentication required. Sign in via FactoryOps SSO bridge or Guardian role credentials.',
      bridgeConfigured: Boolean(getEnvConfig().factoryOpsBridgeJwtSecret),
      authMode: getApprovalAuthMode(),
    });
    return;
  }
  next();
}

export function requireManagerAuth(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): void {
  const session = getSessionFromRequest(req);
  if (!session) {
    res.status(401).json({
      error: 'Manager authorization required before executing operational approvals or status mutations.',
      authMode: getApprovalAuthMode(),
    });
    return;
  }
  if (!canApproveOperations(session)) {
    res.status(403).json({
      error:
        session.role === 'technician'
          ? 'Forbidden: Technician sessions cannot approve, reject, or execute manager-only actions.'
          : `Forbidden: Role '${session.ragRole}' is not authorized to execute operational approvals.`,
    });
    return;
  }
  req.managerSession = session;
  req.authSession = session;
  next();
}

export function requireTechnicianAuth(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): void {
  const session = getSessionFromRequest(req);
  if (!session) {
    res.status(401).json({
      error: 'Technician authentication required to execute work-order actions.',
      technicianAuthMode: getTechnicianAuthMode(),
    });
    return;
  }
  if (session.ragRole !== 'TECHNICIAN') {
    res.status(403).json({
      error: `Forbidden: Only assigned TECHNICIAN accounts can execute technician work-order actions. Role '${session.ragRole}' has read-only oversight.`,
    });
    return;
  }
  req.authSession = session;
  next();
}

export function requireTechnicianOrManagerAuth(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): void {
  const session = getSessionFromRequest(req);
  if (!session) {
    res.status(401).json({
      error: 'Authenticated FactoryOps session required to access this Guardian action.',
      technicianAuthMode: getTechnicianAuthMode(),
      managerAuthMode: getApprovalAuthMode(),
    });
    return;
  }
  req.authSession = session;
  if (canApproveOperations(session)) {
    req.managerSession = session;
  }
  next();
}
