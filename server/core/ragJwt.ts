import crypto from 'node:crypto';
import { getEnvConfig } from './config.ts';

export const RAG_ALLOWED_ROLES = [
  'SUPER_ADMIN',
  'ADMIN',
  'MANAGER_SUPERVISOR',
  'PRODUCTION_PLANNER',
  'TECHNICIAN',
] as const;

export type RagRole = (typeof RAG_ALLOWED_ROLES)[number];

export const RAG_ALLOWED_FACTORY_SCOPES = ['GLOBAL', 'SINGLE_FACTORY'] as const;
export type RagFactoryScope = (typeof RAG_ALLOWED_FACTORY_SCOPES)[number];

export const RAG_ALLOWED_QUERY_SCOPES = ['GENERAL', 'PERSONAL'] as const;
export type RagQueryScope = (typeof RAG_ALLOWED_QUERY_SCOPES)[number];

export interface RagJwtClaims {
  sub: string;
  iat: number;
  exp: number;
  iss: string;
  aud: string;
  role: RagRole;
  factory_id: string | null;
  factory_scope: RagFactoryScope;
  query_scope: RagQueryScope;
}

export interface RagIdentityContext {
  userId: string;
  role: RagRole;
  factoryId: string | null;
  factoryScope: RagFactoryScope;
  queryScope: RagQueryScope;
}

export interface MintedRagToken {
  token: string;
  claims: RagJwtClaims;
  expiresAtMs: number;
  fromCache: boolean;
}

interface CachedTokenEntry {
  token: string;
  claims: RagJwtClaims;
  expiresAtMs: number;
  userId: string;
}

const FACTORY_ID_PATTERN = /^[A-Za-z0-9_-]{1,64}$/;
const tokenCache = new Map<string, CachedTokenEntry>();

function base64UrlEncode(input: Buffer | string): string {
  const buf = typeof input === 'string' ? Buffer.from(input, 'utf-8') : input;
  return buf.toString('base64').replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
}

function base64UrlDecodeToString(input: string): string {
  if (!/^[A-Za-z0-9_-]+$/.test(input)) {
    throw new Error('Invalid base64url segment.');
  }
  const padLen = (4 - (input.length % 4)) % 4;
  const padded = input.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat(padLen);
  return Buffer.from(padded, 'base64').toString('utf-8');
}

function signHs256(signingInput: string, secret: string): string {
  return base64UrlEncode(crypto.createHmac('sha256', secret).update(signingInput, 'utf-8').digest());
}

export function isValidRagRole(value: unknown): value is RagRole {
  return typeof value === 'string' && (RAG_ALLOWED_ROLES as readonly string[]).includes(value);
}

export function isValidFactoryScope(value: unknown): value is RagFactoryScope {
  return (
    typeof value === 'string' && (RAG_ALLOWED_FACTORY_SCOPES as readonly string[]).includes(value)
  );
}

export function isValidQueryScope(value: unknown): value is RagQueryScope {
  return (
    typeof value === 'string' && (RAG_ALLOWED_QUERY_SCOPES as readonly string[]).includes(value)
  );
}

/**
 * Validates identity, role, factory_scope, query_scope, and factory_id rules required
 * by the Advanced RAG service. Never accepts unvalidated or elevated scopes.
 */
export function validateRagIdentity(
  identity: RagIdentityContext
): { valid: true } | { valid: false; reason: string } {
  const sub = typeof identity.userId === 'string' ? identity.userId.trim() : '';
  if (!sub || sub.length > 128) {
    return { valid: false, reason: 'Invalid or missing subject (sub) user identifier.' };
  }

  if (!isValidRagRole(identity.role)) {
    return { valid: false, reason: `Unsupported role for Advanced RAG: ${String(identity.role)}.` };
  }

  if (!isValidFactoryScope(identity.factoryScope)) {
    return { valid: false, reason: `Invalid factory_scope: ${String(identity.factoryScope)}.` };
  }

  if (!isValidQueryScope(identity.queryScope)) {
    return { valid: false, reason: `Invalid query_scope: ${String(identity.queryScope)}.` };
  }

  const normalizedFactoryId =
    typeof identity.factoryId === 'string' ? identity.factoryId.trim() : null;

  if (identity.factoryScope === 'GLOBAL') {
    if (identity.role !== 'SUPER_ADMIN') {
      return {
        valid: false,
        reason: `Role '${identity.role}' is not permitted to use GLOBAL factory_scope.`,
      };
    }
    if (normalizedFactoryId !== null && normalizedFactoryId !== '') {
      return {
        valid: false,
        reason: 'GLOBAL factory_scope requires factory_id to be null.',
      };
    }
  } else {
    // SINGLE_FACTORY
    if (!normalizedFactoryId || !FACTORY_ID_PATTERN.test(normalizedFactoryId)) {
      return {
        valid: false,
        reason:
          'SINGLE_FACTORY scope requires a valid non-empty factory_id matching the authenticated user record.',
      };
    }
  }

  // Non-SUPER_ADMIN roles can never omit factory_id
  if (identity.role !== 'SUPER_ADMIN' && !normalizedFactoryId) {
    return {
      valid: false,
      reason: `Role '${identity.role}' requires a valid factory_id.`,
    };
  }

  return { valid: true };
}

/**
 * Resolves a validated server-side RagIdentityContext strictly from an authenticated
 * Guardian server session. Never reads identity, role, or factory_id from request bodies.
 */
export function buildRagIdentityFromSession(
  session: {
    userId: string | null;
    ragRole: RagRole;
    factoryId: string | null;
    factoryScope: RagFactoryScope;
  } | null,
  queryScope: RagQueryScope = 'GENERAL'
): { ok: true; identity: RagIdentityContext } | { ok: false; reason: string } {
  if (!session) {
    return {
      ok: false,
      reason:
        'External Advanced RAG requires an authenticated Guardian session. Falling back to read-only Supabase SOPs.',
    };
  }
  if (!session.userId) {
    return {
      ok: false,
      reason:
        'Authenticated session is not linked to a FactoryOps user profile (missing sub/userId). Falling back to read-only Supabase SOPs.',
    };
  }

  const identity: RagIdentityContext = {
    userId: session.userId.trim(),
    role: session.ragRole,
    factoryId: session.factoryScope === 'GLOBAL' ? null : session.factoryId?.trim() || null,
    factoryScope: session.factoryScope,
    queryScope,
  };

  const check = validateRagIdentity(identity);
  if (!check.valid) {
    return { ok: false, reason: `${check.reason} Falling back to read-only Supabase SOPs.` };
  }

  return { ok: true, identity };
}

/**
 * Derives server-side role & factory scope from an existing FactoryOps `users` row.
 */
export function resolveRagScopeFromDbUser(dbRole: string, dbFactoryId: string | null): {
  ragRole: RagRole;
  factoryId: string | null;
  factoryScope: RagFactoryScope;
} | null {
  const normalizedRole = dbRole.trim().toUpperCase();
  if (!isValidRagRole(normalizedRole)) {
    return null;
  }
  const cleanFactoryId = dbFactoryId && dbFactoryId.trim() ? dbFactoryId.trim() : null;
  if (normalizedRole === 'SUPER_ADMIN' && !cleanFactoryId) {
    return { ragRole: 'SUPER_ADMIN', factoryId: null, factoryScope: 'GLOBAL' };
  }
  if (!cleanFactoryId) {
    return null;
  }
  return {
    ragRole: normalizedRole,
    factoryId: cleanFactoryId,
    factoryScope: 'SINGLE_FACTORY',
  };
}

/**
 * Signs an HS256 JWT containing the exact required Advanced RAG claims.
 * Never logs the secret or token.
 */
export function mintRagJwt(
  identity: RagIdentityContext,
  options?: {
    secret?: string;
    issuer?: string;
    audience?: string;
    ttlSeconds?: number;
    nowSeconds?: number;
  }
): MintedRagToken {
  const cfg = getEnvConfig();
  const secret = options?.secret ?? cfg.ragInternalJwtSecret;
  if (!secret || !secret.trim()) {
    throw new Error('RAG_INTERNAL_JWT_SECRET is not configured on the server.');
  }

  const check = validateRagIdentity(identity);
  if (!check.valid) {
    throw new Error(check.reason);
  }

  const issuer = options?.issuer ?? cfg.ragJwtIssuer;
  const audience = options?.audience ?? cfg.ragJwtAudience;
  const ttlRaw = options?.ttlSeconds ?? cfg.ragJwtTtlSeconds;
  const ttlSeconds = Number.isFinite(ttlRaw) ? Math.min(Math.max(Math.floor(ttlRaw), 1), 3600) : 300;
  const iat = options?.nowSeconds ?? Math.floor(Date.now() / 1000);
  const exp = iat + ttlSeconds;

  const claims: RagJwtClaims = {
    sub: identity.userId.trim(),
    iat,
    exp,
    iss: issuer,
    aud: audience,
    role: identity.role,
    factory_id: identity.factoryScope === 'GLOBAL' ? null : identity.factoryId!.trim(),
    factory_scope: identity.factoryScope,
    query_scope: identity.queryScope,
  };

  const headerEncoded = base64UrlEncode(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const payloadEncoded = base64UrlEncode(JSON.stringify(claims));
  const signingInput = `${headerEncoded}.${payloadEncoded}`;
  const signature = signHs256(signingInput, secret);
  const token = `${signingInput}.${signature}`;

  return {
    token,
    claims,
    expiresAtMs: exp * 1000,
    fromCache: false,
  };
}

/**
 * Verifies an HS256 RAG JWT using constant-time signature comparison and strict
 * claim validation (algorithm, issuer, audience, expiry, role, factory_scope, factory_id, query_scope).
 */
export function verifyRagJwt(
  token: string,
  secret: string,
  expected?: {
    issuer?: string;
    audience?: string;
    nowSeconds?: number;
  }
): { valid: true; claims: RagJwtClaims } | { valid: false; reason: string } {
  if (!secret || !secret.trim()) {
    return { valid: false, reason: 'Verification secret is missing.' };
  }
  const parts = typeof token === 'string' ? token.split('.') : [];
  if (parts.length !== 3) {
    return { valid: false, reason: 'JWT must have exactly three dot-separated segments.' };
  }

  const [headerSeg, payloadSeg, sigSeg] = parts;
  let header: { alg?: unknown; typ?: unknown };
  let payload: Record<string, unknown>;
  try {
    header = JSON.parse(base64UrlDecodeToString(headerSeg)) as { alg?: unknown; typ?: unknown };
    payload = JSON.parse(base64UrlDecodeToString(payloadSeg)) as Record<string, unknown>;
  } catch {
    return { valid: false, reason: 'Malformed JWT header or payload encoding.' };
  }

  if (header.alg !== 'HS256') {
    return { valid: false, reason: `Disallowed JWT algorithm '${String(header.alg)}'. Only HS256 is accepted.` };
  }

  const expectedSig = signHs256(`${headerSeg}.${payloadSeg}`, secret);
  const bufA = Buffer.from(sigSeg, 'utf-8');
  const bufB = Buffer.from(expectedSig, 'utf-8');
  if (bufA.length !== bufB.length || !crypto.timingSafeEqual(bufA, bufB)) {
    return { valid: false, reason: 'Invalid JWT signature.' };
  }

  const requiredFields = ['sub', 'iat', 'exp', 'iss', 'aud', 'role', 'factory_id', 'factory_scope', 'query_scope'];
  for (const field of requiredFields) {
    if (!(field in payload)) {
      return { valid: false, reason: `Missing required JWT claim '${field}'.` };
    }
  }

  const nowSec = expected?.nowSeconds ?? Math.floor(Date.now() / 1000);
  const iat = Number(payload.iat);
  const exp = Number(payload.exp);
  if (!Number.isFinite(iat) || !Number.isFinite(exp)) {
    return { valid: false, reason: 'JWT iat/exp claims must be numeric timestamps.' };
  }
  if (nowSec >= exp) {
    return { valid: false, reason: 'JWT has expired.' };
  }
  if (exp <= iat) {
    return { valid: false, reason: 'JWT exp must be later than iat.' };
  }

  const expectedIss = expected?.issuer ?? getEnvConfig().ragJwtIssuer;
  const expectedAud = expected?.audience ?? getEnvConfig().ragJwtAudience;
  if (payload.iss !== expectedIss) {
    return { valid: false, reason: `JWT issuer mismatch (expected '${expectedIss}').` };
  }
  if (payload.aud !== expectedAud) {
    return { valid: false, reason: `JWT audience mismatch (expected '${expectedAud}').` };
  }

  const identityCheck = validateRagIdentity({
    userId: String(payload.sub ?? ''),
    role: payload.role as RagRole,
    factoryId: payload.factory_id === null ? null : String(payload.factory_id),
    factoryScope: payload.factory_scope as RagFactoryScope,
    queryScope: payload.query_scope as RagQueryScope,
  });
  if (!identityCheck.valid) {
    return { valid: false, reason: identityCheck.reason };
  }

  return {
    valid: true,
    claims: {
      sub: String(payload.sub),
      iat,
      exp,
      iss: String(payload.iss),
      aud: String(payload.aud),
      role: payload.role as RagRole,
      factory_id: payload.factory_id === null ? null : String(payload.factory_id),
      factory_scope: payload.factory_scope as RagFactoryScope,
      query_scope: payload.query_scope as RagQueryScope,
    },
  };
}

function buildCacheKey(identity: RagIdentityContext, iss: string, aud: string): string {
  return [
    identity.userId.trim(),
    identity.role,
    identity.factoryScope,
    identity.factoryScope === 'GLOBAL' ? 'NULL' : (identity.factoryId ?? '').trim(),
    identity.queryScope,
    iss,
    aud,
  ].join('|');
}

/**
 * Returns a cached short-lived HS256 JWT if sufficient lifetime remains,
 * otherwise mints and caches a fresh token. Pass `forceRefresh: true` after HTTP 401.
 */
export function getOrMintRagToken(
  identity: RagIdentityContext,
  options?: {
    forceRefresh?: boolean;
    secret?: string;
    issuer?: string;
    audience?: string;
    ttlSeconds?: number;
  }
): MintedRagToken {
  const cfg = getEnvConfig();
  const iss = options?.issuer ?? cfg.ragJwtIssuer;
  const aud = options?.audience ?? cfg.ragJwtAudience;
  const ttlSeconds = options?.ttlSeconds ?? cfg.ragJwtTtlSeconds;
  const cacheKey = buildCacheKey(identity, iss, aud);

  if (!options?.forceRefresh) {
    const cached = tokenCache.get(cacheKey);
    const refreshBufferMs = Math.min(30_000, ttlSeconds * 200);
    if (cached && cached.expiresAtMs - Date.now() > refreshBufferMs) {
      return {
        token: cached.token,
        claims: cached.claims,
        expiresAtMs: cached.expiresAtMs,
        fromCache: true,
      };
    }
  } else {
    tokenCache.delete(cacheKey);
  }

  const minted = mintRagJwt(identity, {
    secret: options?.secret,
    issuer: iss,
    audience: aud,
    ttlSeconds,
  });

  tokenCache.set(cacheKey, {
    token: minted.token,
    claims: minted.claims,
    expiresAtMs: minted.expiresAtMs,
    userId: minted.claims.sub,
  });

  // Cap cache size to prevent unbounded growth in long-running servers
  if (tokenCache.size > 500) {
    const firstKey = tokenCache.keys().next().value;
    if (firstKey) tokenCache.delete(firstKey);
  }

  return minted;
}

export function clearRagTokenCacheForUser(userId: string | null | undefined): void {
  if (!userId) return;
  const clean = userId.trim();
  for (const [key, entry] of tokenCache.entries()) {
    if (entry.userId === clean) {
      tokenCache.delete(key);
    }
  }
}

export function clearRagTokenCache(): void {
  tokenCache.clear();
}
