import express from 'express';
import { z } from 'zod';
import {
  DENY_ALL_FACTORY_SCOPE,
  canAccessIntegrations,
  checkManagerPasscodeValid,
  checkTechnicianPasscodeValid,
  claimFirstRunPasscode,
  claimFirstRunTechnicianPasscode,
  clearFailedLoginAttempts,
  createBridgeSession,
  createVerifiedPasscodeSession,
  getApprovalAuthMode,
  getClientRateKey,
  getFactoryFilter,
  getSessionCapabilities,
  getSessionFromRequest,
  getTechnicianAuthMode,
  hasVerifiedGlobalScope,
  isLoginRateLimited,
  recordFailedLoginAttempt,
  requireAuthenticatedIfConfigured,
  requireManagerAuth,
  requireSessionFactoryAccess,
  requireTechnicianAuth,
  requireTechnicianOrManagerAuth,
  revokeSession,
  revokeSessionsByExternalId,
  verifyFactoryOpsBridgeJwt,
  type AuthenticatedRequest,
} from '../core/auth.ts';
import { getEnvConfig, isPasscodeAuthAllowed, isProductionEnv } from '../core/config.ts';
import {
  buildRagIdentityFromSession,
  resolveRagScopeFromDbUser,
} from '../core/ragJwt.ts';
import { isGeminiConfigured } from '../core/geminiClient.ts';
import { discoverFactoryOpsSchema } from '../integrations/supabase/schemaDiscovery.ts';
import {
  fetchFactoryTechnicians,
  fetchFactoryUserForAuth,
  resolveFactoryContextForMachine,
} from '../integrations/supabase/factoryDataService.ts';
import {
  checkRagIntegrationStatus,
  clearRagSessionHistory,
  queryExistingRagService,
} from '../integrations/rag/ragService.ts';
import { checkMlIntegrationStatus } from '../integrations/ml/mlService.ts';
import { runGuardianOrchestration } from '../workflows/guardianGraph.ts';
import { buildFactoryOverview } from '../services/overviewService.ts';
import {
  ForbiddenError,
  assignTechnicianToResolution,
  processApprovalDecision,
  returnWorkOrderForRework,
  updateApprovalDraft,
  updateResolutionProgress,
  updateTechnicianWorkOrder,
  verifyAndFinalizeResolution,
} from '../services/workflowService.ts';
import {
  getNotificationChannels,
  retryNotification,
} from '../services/notificationService.ts';
import {
  applyMonitoringTimers,
  getMonitoringHealth,
  runPeriodicMonitoringCheck,
  runScheduledFollowUpJobs,
} from '../services/monitoringService.ts';
import {
  appendActivity,
  appendMessageToConversation,
  createConversation,
  deleteConversation,
  getActivities,
  getApprovalItems,
  getConversationById,
  getConversationSummaries,
  getInvestigationById,
  getInvestigations,
  getMonitoringAlertById,
  getMonitoringAlerts,
  getMonitoringConfig,
  getNotificationById,
  getNotifications,
  getPersistenceStatus,
  getRecommendations,
  getResolutionById,
  getResolutionRecords,
  getScheduledJobs,
  makeId,
  markNotificationRead,
  resolveAlertById,
  saveApprovalItem,
  updateConversationContext,
  updateMonitoringConfig,
} from '../services/guardianStore.ts';
import type { ApprovalItem, GuardianChatMessage } from '../../src/types/guardian.ts';

export const guardianRouter = express.Router();

const chatInputSchema = z.object({
  message: z.string().trim().min(2, 'Query must be at least 2 characters').max(2000),
  conversationId: z.string().trim().max(80).optional().nullable(),
});

const createConversationSchema = z.object({
  title: z.string().trim().max(80).optional(),
  activeMachine: z.string().trim().max(80).nullable().optional(),
});

const authCredentialsSchema = z.object({
  passcode: z.string().min(6, 'Passcode must be at least 6 characters').max(128),
  operatorName: z.string().trim().min(2).max(80).optional(),
  userId: z.string().trim().max(120).optional().nullable(),
});

const approvalDecisionSchema = z.object({
  decision: z.enum(['approve', 'reject', 'revise']),
  notes: z.string().trim().max(1000).optional(),
  assignedTechnician: z.string().trim().max(120).optional(),
  assignedTechnicianId: z.string().trim().max(120).optional(),
  expectedCompletionDate: z.string().trim().max(32).optional(),
  simulateNotificationFailureForTest: z.boolean().optional(),
});

const manualDraftSchema = z.object({
  actionType: z.enum([
    'work_order',
    'incident_report',
    'maintenance_schedule',
    'technician_assignment',
    'notification',
  ]),
  title: z.string().trim().min(3).max(200),
  targetMachine: z.string().trim().max(80).nullable().optional(),
  priority: z.enum(['P1', 'P2', 'P3', 'P4']),
  riskLevel: z.enum(['low', 'medium', 'high', 'critical']),
  suggestedAssignee: z.string().trim().max(120).nullable().optional(),
  summary: z.string().trim().min(5).max(1500),
  reason: z.string().trim().min(5).max(1000),
  steps: z.array(z.string().trim().min(1).max(300)).min(1).max(12),
});

const resolutionUpdateSchema = z.object({
  taskStatus: z.enum(['approved', 'in_progress', 'completed', 'delayed', 'failed']).optional(),
  assignedTechnician: z.string().trim().max(120).optional(),
  assignedTechnicianId: z.string().trim().max(120).optional(),
  expectedCompletionDate: z.string().trim().max(32).optional(),
  runRecoveryVerification: z.boolean().optional(),
});

const assignTechSchema = z.object({
  technicianId: z.string().trim().max(120).optional(),
  technicianName: z.string().trim().max(120).optional(),
  expectedCompletionDate: z.string().trim().max(32).optional(),
});

const technicianUpdateSchema = z.object({
  workflowStatus: z.enum(['accepted', 'in_progress', 'on_hold', 'completed_awaiting_verification']),
  findings: z.string().trim().max(2000).optional(),
  completionNotes: z.string().trim().max(2000).optional(),
  simulateMissingTelemetry: z.boolean().optional(),
  simulatePersistentAnomaly: z.boolean().optional(),
});

const verifySchema = z.object({
  simulateMissingTelemetry: z.boolean().optional(),
  simulatePersistentAnomaly: z.boolean().optional(),
});

const reworkSchema = z.object({
  reason: z
    .string()
    .trim()
    .min(3, 'Please provide a rework reason (at least 3 characters).')
    .max(1000),
});

const monitoringConfigSchema = z.object({
  enabled: z.boolean().optional(),
  monitoringIntervalMinutes: z.number().int().min(1).max(1440).optional(),
  schedulerIntervalMinutes: z.number().int().min(1).max(1440).optional(),
});

const approvalDraftUpdateSchema = z.object({
  title: z.string().trim().min(3).max(180).optional(),
  summary: z.string().trim().min(5).max(2000).optional(),
  reason: z.string().trim().min(5).max(1200).optional(),
  steps: z.array(z.string().trim().min(1).max(300)).min(1).max(20).optional(),
  priority: z.enum(['P1', 'P2', 'P3', 'P4']).optional(),
  riskLevel: z.enum(['low', 'medium', 'high', 'critical']).optional(),
  targetMachine: z.string().trim().max(80).nullable().optional(),
  suggestedAssignee: z.string().trim().max(120).nullable().optional(),
});

guardianRouter.get('/docs', (_req, res) => {
  res.json({
    service: 'FactoryOps Guardian API',
    architecture: 'Master AI Agent + LangGraph Conditional Orchestration',
    endpoints: [
      { method: 'GET', path: '/api/health', description: 'Service liveness & readiness summary (no secrets)' },
      { method: 'GET', path: '/api/guardian/auth/status', description: 'Active session role and auth mode status' },
      { method: 'POST', path: '/api/guardian/auth/bridge', description: 'FactoryOps SSO bridge JWT exchange' },
      { method: 'POST', path: '/api/guardian/auth/bridge/revoke', description: 'Revoke Guardian session linked to FactoryOps SSO' },
      { method: 'POST', path: '/api/guardian/auth/claim', description: 'Claim first-run manager passcode (non-global scope)' },
      { method: 'POST', path: '/api/guardian/auth/login', description: 'Manager approval sign-in' },
      { method: 'POST', path: '/api/guardian/auth/technician/claim', description: 'Claim first-run technician passcode' },
      { method: 'POST', path: '/api/guardian/auth/technician/login', description: 'Technician workspace sign-in' },
      { method: 'POST', path: '/api/guardian/auth/logout', description: 'Revoke active Bearer session token' },
      { method: 'GET', path: '/api/guardian/technicians', description: 'Factory-scoped safe technician lookup from FactoryOps users table' },
      { method: 'GET', path: '/api/guardian/overview', description: 'Factory overview, metrics, and integration status' },
      { method: 'GET', path: '/api/guardian/schema', description: 'Live PostgREST Supabase schema discovery' },
      { method: 'GET', path: '/api/guardian/agents/status', description: 'Specialized agent readiness & RAG/ML status' },
      { method: 'POST', path: '/api/guardian/rag/probe', description: 'Authenticated RAG /chat diagnostic probe (Linked Manager auth)' },
      { method: 'GET', path: '/api/guardian/conversations', description: 'List factory-scoped multi-turn conversation threads' },
      { method: 'POST', path: '/api/guardian/conversations', description: 'Create conversation thread (Auth required)' },
      { method: 'GET', path: '/api/guardian/conversations/:id', description: 'Read conversation thread (Factory-scoped)' },
      { method: 'DELETE', path: '/api/guardian/conversations/:id', description: 'Delete conversation thread & clear RAG history (Auth required)' },
      { method: 'GET', path: '/api/guardian/chat/history', description: 'Fetch active conversation history (Auth required)' },
      { method: 'DELETE', path: '/api/guardian/chat/history', description: 'Clear active conversation history (Auth required)' },
      { method: 'POST', path: '/api/guardian/chat', description: 'Execute LangGraph Master Guardian workflow (Auth required)' },
      { method: 'GET', path: '/api/guardian/investigations', description: 'List factory-scoped operational investigations' },
      { method: 'GET', path: '/api/guardian/investigations/:id', description: 'Get investigation details (Factory-scoped)' },
      { method: 'GET', path: '/api/guardian/recommendations', description: 'List factory-scoped decision-engine recommendations' },
      { method: 'GET', path: '/api/guardian/approvals', description: 'List factory-scoped human approval drafts & review history' },
      { method: 'PATCH', path: '/api/guardian/approvals/:id', description: 'Edit & resubmit pending/revision_requested draft (Manager auth)' },
      { method: 'POST', path: '/api/guardian/approvals/:id/decision', description: 'Approve, reject, or revise a draft (Manager auth)' },
      { method: 'POST', path: '/api/guardian/work-order-drafts', description: 'Create a human-reviewable operational draft (Auth required)' },
      { method: 'GET', path: '/api/guardian/resolutions', description: 'List factory-scoped resolution tracking & recovery verification' },
      { method: 'GET', path: '/api/guardian/resolutions/:id/report', description: 'Fetch 13-field final resolution report (Factory-scoped)' },
      { method: 'POST', path: '/api/guardian/resolutions/:id/assign', description: 'Assign same-factory technician to work order (Manager auth)' },
      { method: 'POST', path: '/api/guardian/resolutions/:id/verify', description: 'Verify recovery via live telemetry (Manager auth)' },
      { method: 'PATCH', path: '/api/guardian/resolutions/:id', description: 'Update task progress or run telemetry verification (Manager auth)' },
      { method: 'GET', path: '/api/guardian/technician/work-orders', description: 'List assigned work orders for Technician Workspace' },
      { method: 'POST', path: '/api/guardian/technician/work-orders/:id/update', description: 'Accept, hold, start, or complete work order (Technician/Manager auth)' },
      { method: 'GET', path: '/api/guardian/notifications', description: 'List factory-scoped in-app notifications & channel status' },
      { method: 'PATCH', path: '/api/guardian/notifications/:id/read', description: 'Mark notification as read (Auth required)' },
      { method: 'POST', path: '/api/guardian/notifications/:id/retry', description: 'Retry failed notification dispatch (Manager auth)' },
      { method: 'GET', path: '/api/guardian/monitoring/status', description: 'Periodic monitoring config, factory-scoped alerts & scheduled jobs' },
      { method: 'PATCH', path: '/api/guardian/monitoring/config', description: 'Configure periodic DB polling intervals (Manager auth)' },
      { method: 'POST', path: '/api/guardian/monitoring/run-now', description: 'Trigger manual periodic monitoring sweep (Manager auth)' },
      { method: 'POST', path: '/api/guardian/monitoring/alerts/:id/resolve', description: 'Mark monitoring alert resolved (Manager auth)' },
      { method: 'GET', path: '/api/guardian/activity', description: 'Factory-scoped chronological Guardian activity audit log' },
    ],
  });
});

const bridgeAuthSchema = z.object({
  bridgeToken: z.string().trim().min(20, 'Valid bridge token required').max(4096),
});

const bridgeRevokeSchema = z.object({
  externalSessionId: z.string().trim().min(1).max(200).optional(),
});

const ragProbeSchema = z.object({
  question: z.string().trim().min(2).max(500).optional(),
});

// Manager & Technician Auth Routes (Strict Role Separation + FactoryOps SSO Bridge)
guardianRouter.get('/auth/status', (req, res) => {
  const cfg = getEnvConfig();
  const session = getSessionFromRequest(req);
  const passcodeAllowed = isPasscodeAuthAllowed();
  res.json({
    authenticated: Boolean(session),
    role: session?.role ?? null,
    operatorName: session?.operatorName ?? null,
    userId: session?.userId ?? null,
    ragRole: session?.ragRole ?? null,
    factoryId: session?.factoryId ?? null,
    factoryScope: session?.factoryScope ?? null,
    authSource: session?.authSource ?? null,
    permissions: getSessionCapabilities(session),
    bridgeConfigured: Boolean(cfg.factoryOpsBridgeJwtSecret),
    requireAuth: cfg.requireAuth,
    isProduction: isProductionEnv(),
    passcodeAuthAllowed: passcodeAllowed,
    mode: getApprovalAuthMode(),
    technicianMode: getTechnicianAuthMode(),
  });
});

// Trusted SSO bridge from main FactoryOps backend (HS256 JWT; role & factory ALWAYS fetched from DB)
guardianRouter.post('/auth/bridge', async (req, res) => {
  const clientKey = getClientRateKey(req, 'bridge');
  const limit = isLoginRateLimited(clientKey);
  if (limit.limited) {
    res.setHeader('Retry-After', String(limit.retryAfterSeconds));
    res.status(429).json({
      error: `Too many failed bridge authentication attempts. Wait ${limit.retryAfterSeconds}s before retrying.`,
    });
    return;
  }

  const cfg = getEnvConfig();
  const parsed = bridgeAuthSchema.safeParse(req.body);
  if (!parsed.success) {
    recordFailedLoginAttempt(clientKey);
    res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid bridge token payload' });
    return;
  }

  const check = verifyFactoryOpsBridgeJwt(parsed.data.bridgeToken);
  if (!check.valid || !check.userId) {
    recordFailedLoginAttempt(clientKey);
    res.status(401).json({ error: check.reason || 'Bridge authentication rejected.' });
    return;
  }
  clearFailedLoginAttempts(clientKey);

  const dbUser = await fetchFactoryUserForAuth(check.userId);
  if (!dbUser) {
    res.status(403).json({ error: 'Authenticated FactoryOps user profile was not found or is inactive.' });
    return;
  }

  const derived = resolveRagScopeFromDbUser(dbUser.role, dbUser.factoryId);
  if (!derived) {
    res.status(403).json({ error: 'User profile lacks a valid role or required factory_id assignment.' });
    return;
  }

  const session = createBridgeSession(dbUser.id, dbUser.name, derived, check.externalSessionId);
  appendActivity({
    category: session.role === 'technician' ? 'technician_update' : 'approval_decision',
    actor: session.operatorName,
    title: 'FactoryOps SSO bridge session started',
    details: `Verified bridge token and resolved role '${session.ragRole}' (${session.factoryScope}) from Supabase users table.`,
    relatedId: null,
    factoryId: session.factoryId,
    ownerUserId: session.userId,
    severity: 'info',
  });

  res.json({
    authenticated: true,
    role: session.role,
    token: session.token,
    operatorName: session.operatorName,
    userId: session.userId,
    ragRole: session.ragRole,
    factoryId: session.factoryId,
    factoryScope: session.factoryScope,
    authSource: session.authSource,
    permissions: getSessionCapabilities({
      tokenHash: '',
      role: session.role,
      operatorName: session.operatorName,
      userId: session.userId,
      ragRole: session.ragRole,
      factoryId: session.factoryId,
      factoryScope: session.factoryScope,
      authSource: session.authSource,
      externalSessionId: check.externalSessionId ?? null,
      createdAt: Date.now(),
      expiresAt: Date.now() + 60_000,
    }),
    bridgeConfigured: Boolean(cfg.factoryOpsBridgeJwtSecret),
    requireAuth: cfg.requireAuth,
    isProduction: isProductionEnv(),
    passcodeAuthAllowed: isPasscodeAuthAllowed(),
    mode: getApprovalAuthMode(),
    technicianMode: getTechnicianAuthMode(),
  });
});

// Revokes Guardian sessions when the user logs out of the main FactoryOps app
guardianRouter.post('/auth/bridge/revoke', (req, res) => {
  const bearerRevoked = revokeSession(req);
  let externalRevokedCount = 0;

  const parsed = bridgeRevokeSchema.safeParse(req.body ?? {});
  if (parsed.success && parsed.data.externalSessionId) {
    const authHeader = req.headers.authorization;
    const rawToken = authHeader && authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
    const verified = rawToken ? verifyFactoryOpsBridgeJwt(rawToken) : { valid: false };
    if (verified.valid) {
      externalRevokedCount = revokeSessionsByExternalId(parsed.data.externalSessionId);
    } else if (bearerRevoked && bearerRevoked.externalSessionId === parsed.data.externalSessionId) {
      // Allow a session to revoke its own externalSessionId only
      externalRevokedCount = revokeSessionsByExternalId(parsed.data.externalSessionId);
    } else if (bearerRevoked) {
      res.status(403).json({ error: 'Forbidden: Cannot revoke an external session belonging to another user.' });
      return;
    } else {
      res.status(401).json({ error: 'Valid Guardian session or signed bridge token required to revoke external session.' });
      return;
    }
  }

  res.json({
    revoked: Boolean(bearerRevoked) || externalRevokedCount > 0,
    revokedSessions: (bearerRevoked ? 1 : 0) + externalRevokedCount,
  });
});

function rejectIfPasscodeAuthDisabled(res: express.Response): boolean {
  if (!isPasscodeAuthAllowed()) {
    res.status(403).json({
      error:
        'Shared passcode authentication is disabled in production. Sign in through the FactoryOps SSO bridge.',
    });
    return true;
  }
  return false;
}

function rejectIfProfileBindingAttempted(
  requestedUserId: string | null | undefined,
  res: express.Response
): boolean {
  if (typeof requestedUserId === 'string' && requestedUserId.trim().length > 0) {
    res.status(403).json({
      error:
        'Profile selection via shared passcode is disabled. Use FactoryOps SSO bridge to authenticate as an individual user.',
    });
    return true;
  }
  return false;
}

guardianRouter.post('/auth/claim', (req, res) => {
  if (rejectIfPasscodeAuthDisabled(res)) return;

  const clientKey = getClientRateKey(req, 'claim');
  const limit = isLoginRateLimited(clientKey);
  if (limit.limited) {
    res.setHeader('Retry-After', String(limit.retryAfterSeconds));
    res.status(429).json({
      error: `Too many passcode setup attempts. Wait ${limit.retryAfterSeconds}s before retrying.`,
    });
    return;
  }

  const parsed = authCredentialsSchema.safeParse(req.body);
  if (!parsed.success) {
    recordFailedLoginAttempt(clientKey);
    res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid credentials payload' });
    return;
  }
  if (rejectIfProfileBindingAttempted(parsed.data.userId, res)) {
    recordFailedLoginAttempt(clientKey);
    return;
  }

  try {
    const result = claimFirstRunPasscode(
      parsed.data.passcode,
      parsed.data.operatorName || 'Plant Operations Manager',
      null,
      undefined
    );
    appendActivity({
      category: 'approval_decision',
      actor: result.operatorName,
      title: 'Initialized manager approval authorization',
      details: 'First-run manager passcode claimed on server (development only).',
      relatedId: null,
      severity: 'info',
    });
    res.status(201).json({
      authenticated: true,
      role: 'manager',
      token: result.token,
      operatorName: result.operatorName,
      userId: result.userId,
      ragRole: result.ragRole,
      factoryId: result.factoryId,
      factoryScope: result.factoryScope,
      authSource: result.authSource,
      permissions: getSessionCapabilities({
        tokenHash: '',
        role: result.role,
        operatorName: result.operatorName,
        userId: result.userId,
        ragRole: result.ragRole,
        factoryId: result.factoryId,
        factoryScope: result.factoryScope,
        authSource: result.authSource,
        externalSessionId: null,
        createdAt: Date.now(),
        expiresAt: Date.now() + 60_000,
      }),
      isProduction: isProductionEnv(),
      passcodeAuthAllowed: isPasscodeAuthAllowed(),
      mode: getApprovalAuthMode(),
      technicianMode: getTechnicianAuthMode(),
    });
  } catch (err: unknown) {
    res.status(409).json({
      error: err instanceof Error ? err.message : 'Unable to claim manager passcode',
    });
  }
});

guardianRouter.post('/auth/login', (req, res) => {
  if (rejectIfPasscodeAuthDisabled(res)) return;

  const clientKey = getClientRateKey(req, 'manager-login');
  const limit = isLoginRateLimited(clientKey);
  if (limit.limited) {
    res.setHeader('Retry-After', String(limit.retryAfterSeconds));
    res.status(429).json({
      error: `Too many failed sign-in attempts. Wait ${limit.retryAfterSeconds}s before retrying.`,
    });
    return;
  }

  const parsed = authCredentialsSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid login payload' });
    return;
  }
  if (rejectIfProfileBindingAttempted(parsed.data.userId, res)) {
    recordFailedLoginAttempt(clientKey);
    return;
  }
  if (!checkManagerPasscodeValid(parsed.data.passcode)) {
    recordFailedLoginAttempt(clientKey);
    appendActivity({
      category: 'approval_decision',
      actor: parsed.data.operatorName || 'Unauthenticated Client',
      title: 'Rejected manager sign-in attempt',
      details: 'Invalid manager passcode provided.',
      relatedId: null,
      severity: 'warning',
    });
    res.status(401).json({ error: 'Invalid manager passcode.' });
    return;
  }

  const verified = createVerifiedPasscodeSession(
    'manager',
    parsed.data.operatorName || 'Operations Manager',
    null,
    undefined
  );
  const cfg = getEnvConfig();

  clearFailedLoginAttempts(clientKey);
  appendActivity({
    category: 'approval_decision',
    actor: verified.operatorName,
    title: 'Manager approval session started',
    details: `Authenticated via ${getApprovalAuthMode() === 'env_passcode' ? 'GUARDIAN_APPROVAL_PASSCODE' : 'claimed server passcode'} (development only).`,
    relatedId: null,
    severity: 'info',
  });
  res.json({
    authenticated: true,
    role: 'manager',
    token: verified.token,
    operatorName: verified.operatorName,
    userId: verified.userId,
    ragRole: verified.ragRole,
    factoryId: verified.factoryId,
    factoryScope: verified.factoryScope,
    authSource: verified.authSource,
    permissions: getSessionCapabilities({
      tokenHash: '',
      role: verified.role,
      operatorName: verified.operatorName,
      userId: verified.userId,
      ragRole: verified.ragRole,
      factoryId: verified.factoryId,
      factoryScope: verified.factoryScope,
      authSource: verified.authSource,
      externalSessionId: null,
      createdAt: Date.now(),
      expiresAt: Date.now() + 60_000,
    }),
    bridgeConfigured: Boolean(cfg.factoryOpsBridgeJwtSecret),
    requireAuth: cfg.requireAuth,
    isProduction: isProductionEnv(),
    passcodeAuthAllowed: isPasscodeAuthAllowed(),
    mode: getApprovalAuthMode(),
    technicianMode: getTechnicianAuthMode(),
  });
});

guardianRouter.post('/auth/technician/claim', (req, res) => {
  if (rejectIfPasscodeAuthDisabled(res)) return;

  const clientKey = getClientRateKey(req, 'tech-claim');
  const limit = isLoginRateLimited(clientKey);
  if (limit.limited) {
    res.setHeader('Retry-After', String(limit.retryAfterSeconds));
    res.status(429).json({
      error: `Too many technician setup attempts. Wait ${limit.retryAfterSeconds}s before retrying.`,
    });
    return;
  }

  const parsed = authCredentialsSchema.safeParse(req.body);
  if (!parsed.success) {
    recordFailedLoginAttempt(clientKey);
    res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid credentials payload' });
    return;
  }
  if (rejectIfProfileBindingAttempted(parsed.data.userId, res)) {
    recordFailedLoginAttempt(clientKey);
    return;
  }

  try {
    const result = claimFirstRunTechnicianPasscode(
      parsed.data.passcode,
      parsed.data.operatorName || 'Maintenance Technician',
      null,
      undefined
    );
    appendActivity({
      category: 'technician_update',
      actor: result.operatorName,
      title: 'Initialized technician workspace passcode',
      details: 'First-run technician passcode claimed on server (development only).',
      relatedId: null,
      severity: 'info',
    });
    res.status(201).json({
      authenticated: true,
      role: 'technician',
      token: result.token,
      operatorName: result.operatorName,
      userId: result.userId,
      ragRole: result.ragRole,
      factoryId: result.factoryId,
      factoryScope: result.factoryScope,
      authSource: result.authSource,
      permissions: getSessionCapabilities({
        tokenHash: '',
        role: result.role,
        operatorName: result.operatorName,
        userId: result.userId,
        ragRole: result.ragRole,
        factoryId: result.factoryId,
        factoryScope: result.factoryScope,
        authSource: result.authSource,
        externalSessionId: null,
        createdAt: Date.now(),
        expiresAt: Date.now() + 60_000,
      }),
      isProduction: isProductionEnv(),
      passcodeAuthAllowed: isPasscodeAuthAllowed(),
      technicianMode: getTechnicianAuthMode(),
    });
  } catch (err: unknown) {
    res.status(409).json({
      error: err instanceof Error ? err.message : 'Unable to claim technician passcode',
    });
  }
});

guardianRouter.post('/auth/technician/login', (req, res) => {
  if (rejectIfPasscodeAuthDisabled(res)) return;

  const clientKey = getClientRateKey(req, 'tech-login');
  const limit = isLoginRateLimited(clientKey);
  if (limit.limited) {
    res.setHeader('Retry-After', String(limit.retryAfterSeconds));
    res.status(429).json({
      error: `Too many failed sign-in attempts. Wait ${limit.retryAfterSeconds}s before retrying.`,
    });
    return;
  }

  const parsed = authCredentialsSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid login payload' });
    return;
  }
  if (rejectIfProfileBindingAttempted(parsed.data.userId, res)) {
    recordFailedLoginAttempt(clientKey);
    return;
  }
  if (!checkTechnicianPasscodeValid(parsed.data.passcode)) {
    recordFailedLoginAttempt(clientKey);
    appendActivity({
      category: 'technician_update',
      actor: parsed.data.operatorName || 'Unauthenticated Client',
      title: 'Rejected technician sign-in attempt',
      details: 'Invalid technician passcode provided.',
      relatedId: null,
      severity: 'warning',
    });
    res.status(401).json({ error: 'Invalid technician passcode.' });
    return;
  }

  const verified = createVerifiedPasscodeSession(
    'technician',
    parsed.data.operatorName || 'Maintenance Technician',
    null,
    undefined
  );
  const cfg = getEnvConfig();

  clearFailedLoginAttempts(clientKey);
  appendActivity({
    category: 'technician_update',
    actor: verified.operatorName,
    title: 'Technician session started',
    details: 'Authenticated for Technician Workspace execution updates (development only).',
    relatedId: null,
    severity: 'info',
  });
  res.json({
    authenticated: true,
    role: 'technician',
    token: verified.token,
    operatorName: verified.operatorName,
    userId: verified.userId,
    ragRole: verified.ragRole,
    factoryId: verified.factoryId,
    factoryScope: verified.factoryScope,
    authSource: verified.authSource,
    permissions: getSessionCapabilities({
      tokenHash: '',
      role: verified.role,
      operatorName: verified.operatorName,
      userId: verified.userId,
      ragRole: verified.ragRole,
      factoryId: verified.factoryId,
      factoryScope: verified.factoryScope,
      authSource: verified.authSource,
      externalSessionId: null,
      createdAt: Date.now(),
      expiresAt: Date.now() + 60_000,
    }),
    bridgeConfigured: Boolean(cfg.factoryOpsBridgeJwtSecret),
    requireAuth: cfg.requireAuth,
    isProduction: isProductionEnv(),
    passcodeAuthAllowed: isPasscodeAuthAllowed(),
    technicianMode: getTechnicianAuthMode(),
  });
});

guardianRouter.post('/auth/logout', (req, res) => {
  const revoked = revokeSession(req);
  if (revoked) {
    appendActivity({
      category: revoked.role === 'technician' ? 'technician_update' : 'approval_decision',
      actor: revoked.operatorName,
      title: `${revoked.role === 'technician' ? 'Technician' : 'Manager'} session ended`,
      details: 'Operator signed out and invalidated session token.',
      relatedId: null,
      severity: 'info',
    });
  }
  res.json({ authenticated: false, role: null });
});

// Safe FactoryOps Technicians Lookup (excludes password_hash, salt, email; factory-scoped when authenticated)
guardianRouter.get('/technicians', requireAuthenticatedIfConfigured, async (req: AuthenticatedRequest, res) => {
  try {
    const factoryFilter = getFactoryFilter(req.authSession);
    const technicians = await fetchFactoryTechnicians(factoryFilter);
    res.json({ technicians });
  } catch (err: unknown) {
    res.status(500).json({
      error: err instanceof Error ? err.message : 'Failed to fetch technicians',
    });
  }
});

// Factory Overview & Schema Discovery
guardianRouter.get('/overview', requireAuthenticatedIfConfigured, async (req: AuthenticatedRequest, res) => {
  try {
    const forceRefresh = req.query.refresh === 'true';
    const factoryFilter = getFactoryFilter(req.authSession);
    const data = await buildFactoryOverview(forceRefresh, factoryFilter);
    res.json(data);
  } catch (err: unknown) {
    res.status(500).json({
      error: err instanceof Error ? err.message : 'Failed to build factory overview',
    });
  }
});

guardianRouter.get('/schema', requireAuthenticatedIfConfigured, async (req, res) => {
  try {
    const forceRefresh = req.query.refresh === 'true';
    const schema = await discoverFactoryOpsSchema(forceRefresh);
    if (forceRefresh) {
      appendActivity({
        category: 'schema_discovery',
        actor: 'FactoryOps Guardian',
        title: `Ran live Supabase schema discovery (${schema.status})`,
        details:
          schema.status === 'connected'
            ? `Discovered ${schema.tables.length} table(s) at ${schema.supabaseHost}.`
            : schema.missingRequirements[0] || schema.errorMessage || 'Not configured.',
        relatedId: null,
        severity: schema.status === 'connected' ? 'success' : 'warning',
      });
    }
    res.json(schema);
  } catch (err: unknown) {
    res.status(500).json({
      error: err instanceof Error ? err.message : 'Schema discovery failed',
    });
  }
});

guardianRouter.get('/agents/status', requireAuthenticatedIfConfigured, async (_req, res) => {
  try {
    const cfg = getEnvConfig();
    const schema = await discoverFactoryOpsSchema(false);
    const [rag, ml] = await Promise.all([
      checkRagIntegrationStatus(),
      checkMlIntegrationStatus(schema),
    ]);
    const persistence = getPersistenceStatus();
    const geminiReady = isGeminiConfigured();

    res.json({
      orchestrator: 'LangGraph StateGraph (Conditional Multi-Agent Routing)',
      supabaseStatus: schema.status,
      rag,
      ml,
      services: {
        llm: {
          healthStage: geminiReady ? 'configured' : 'unavailable',
          configured: geminiReady,
        },
        supabase: {
          healthStage: schema.status === 'connected' ? 'healthy' : schema.status === 'error' ? 'degraded' : 'unavailable',
          accessMode: schema.accessMode,
          tableCount: schema.tables.length,
        },
        rag: {
          healthStage: rag.healthStage ?? (rag.state === 'connected' ? 'healthy' : 'unavailable'),
          authenticatedVerified: Boolean(rag.authenticatedVerified),
          lastHttpStatus: rag.lastHttpStatus ?? null,
        },
        auth: {
          healthStage: cfg.factoryOpsBridgeJwtSecret ? 'configured' : getApprovalAuthMode() === 'env_passcode' ? 'configured' : 'available',
          bridgeConfigured: Boolean(cfg.factoryOpsBridgeJwtSecret),
          requireAuth: cfg.requireAuth,
          approvalMode: getApprovalAuthMode(),
          technicianMode: getTechnicianAuthMode(),
        },
        storage: {
          healthStage: persistence.supabaseTablesReady
            ? 'healthy'
            : persistence.ephemeralWarning
              ? 'degraded'
              : 'available',
          backend: persistence.backend,
          supabaseTablesReady: persistence.supabaseTablesReady,
          fallbackReason: persistence.fallbackReason,
          ephemeralWarning: persistence.ephemeralWarning,
          migrationFile: persistence.supabaseMigrationFile,
          lastSyncAt: persistence.lastSyncAt,
          lastSyncError: persistence.lastSyncError,
        },
      },
      agents: [
        {
          id: 'master',
          name: 'Master Guardian Orchestrator',
          tables: [],
          ready: geminiReady && schema.status === 'connected',
          healthStage: geminiReady && schema.status === 'connected' ? 'healthy' : geminiReady ? 'degraded' : 'unavailable',
        },
        {
          id: 'maintenance',
          name: 'Maintenance Agent',
          tables: [
            schema.domainMapping.machines,
            schema.domainMapping.maintenance,
            schema.domainMapping.work_orders,
            schema.domainMapping.spare_parts,
          ].filter(Boolean),
          ready: schema.status === 'connected',
          healthStage: schema.status === 'connected' ? 'healthy' : 'unavailable',
        },
        {
          id: 'incident',
          name: 'Incident Agent',
          tables: [schema.domainMapping.incidents, schema.domainMapping.quality_defects].filter(
            Boolean
          ),
          ready: schema.status === 'connected',
          healthStage: schema.status === 'connected' ? 'healthy' : 'unavailable',
        },
        {
          id: 'production',
          name: 'Production Agent',
          tables: [schema.domainMapping.production].filter(Boolean),
          ready: schema.status === 'connected',
          healthStage: schema.status === 'connected' ? 'healthy' : 'unavailable',
        },
        {
          id: 'knowledge',
          name: 'Knowledge Agent (Advanced RAG / SOPs)',
          tables: [schema.domainMapping.sops].filter(Boolean),
          ready: rag.state === 'connected' || Boolean(schema.domainMapping.sops),
          healthStage: rag.healthStage ?? (schema.domainMapping.sops ? 'degraded' : 'unavailable'),
          note:
            rag.state === 'connected'
              ? rag.message
              : schema.domainMapping.sops
                ? `Reading confirmed SOPs from '${schema.domainMapping.sops}'. ${rag.message}`
                : rag.message,
        },
      ],
    });
  } catch (err: unknown) {
    res.status(500).json({
      error: err instanceof Error ? err.message : 'Failed to fetch agent status',
    });
  }
});

// Manager-only diagnostic probe to verify authenticated Advanced RAG /chat round-trip without exposing tokens/secrets
guardianRouter.post('/rag/probe', requireManagerAuth, async (req: AuthenticatedRequest, res) => {
  if (!canAccessIntegrations(req.managerSession)) {
    res.status(403).json({
      error: `Forbidden: Role '${req.managerSession?.ragRole}' cannot run integration diagnostic probes.`,
    });
    return;
  }
  const parsed = ragProbeSchema.safeParse(req.body ?? {});
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid probe input' });
    return;
  }
  const ragIdentityResult = buildRagIdentityFromSession(req.managerSession ?? null, 'GENERAL');
  if (!ragIdentityResult.ok) {
    res.status(400).json({
      connected: false,
      healthStage: 'configured',
      message: ragIdentityResult.reason,
    });
    return;
  }
  const result = await queryExistingRagService(
    parsed.data.question || 'List spindle maintenance SOP check items.',
    {
      sessionId: `probe-${req.managerSession?.userId ?? 'mgr'}`,
      ragIdentity: ragIdentityResult.identity,
    }
  );
  res.json({
    connected: result.connected,
    status: result.status,
    healthStage: result.connected ? 'authenticated' : result.httpStatus ? 'degraded' : 'unavailable',
    httpStatus: result.httpStatus ?? null,
    answerReceived: Boolean(result.answerSummary),
    referenceCount: result.references.length,
    retriedAfter401: Boolean(result.retriedAfter401),
    message: result.message,
  });
});

// Conversations (Persistent Multi-Turn Memory)
guardianRouter.get('/conversations', requireAuthenticatedIfConfigured, (req: AuthenticatedRequest, res) => {
  res.json({ conversations: getConversationSummaries(getFactoryFilter(req.authSession)) });
});

guardianRouter.post('/conversations', requireTechnicianOrManagerAuth, (req: AuthenticatedRequest, res) => {
  const parsed = createConversationSchema.safeParse(req.body ?? {});
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid conversation payload' });
    return;
  }
  const factoryFilter = getFactoryFilter(req.authSession);
  if (factoryFilter === DENY_ALL_FACTORY_SCOPE) {
    res.status(403).json({
      error: 'Forbidden: Verified factory assignment required to create conversations.',
    });
    return;
  }
  const conv = createConversation(parsed.data.title, parsed.data.activeMachine ?? null, {
    factoryId: factoryFilter,
    ownerUserId: req.authSession?.userId ?? null,
  });
  res.status(201).json(conv);
});

guardianRouter.get('/conversations/:id', requireAuthenticatedIfConfigured, (req: AuthenticatedRequest, res) => {
  const conv = getConversationById(String(req.params.id));
  if (!conv) {
    res.status(404).json({ error: `Conversation '${req.params.id}' not found.` });
    return;
  }
  if (req.authSession && !requireSessionFactoryAccess(req.authSession, conv.factoryId)) {
    res.status(403).json({ error: 'Forbidden: Conversation belongs to another factory scope.' });
    return;
  }
  res.json(conv);
});

guardianRouter.delete('/conversations/:id', requireTechnicianOrManagerAuth, async (req: AuthenticatedRequest, res) => {
  const convId = String(req.params.id);
  const existing = getConversationById(convId);
  if (!existing) {
    res.status(404).json({ error: `Conversation '${convId}' not found.` });
    return;
  }
  if (!requireSessionFactoryAccess(req.authSession, existing.factoryId)) {
    res.status(403).json({ error: 'Forbidden: Conversation belongs to another factory scope.' });
    return;
  }
  deleteConversation(convId);
  const ragId = buildRagIdentityFromSession(req.authSession ?? null, 'GENERAL');
  const ragClear = ragId.ok ? await clearRagSessionHistory(convId, ragId.identity) : null;
  res.json({ deleted: true, ragHistoryCleared: Boolean(ragClear?.cleared) });
});

// Guardian Chat & LangGraph Orchestration (Strictly authenticated)
guardianRouter.get('/chat/history', requireTechnicianOrManagerAuth, (req: AuthenticatedRequest, res) => {
  const factoryFilter = getFactoryFilter(req.authSession);
  const latest = getConversationSummaries(factoryFilter)[0];
  const conv = latest ? getConversationById(latest.id) : undefined;
  res.json({ messages: conv?.messages ?? [] });
});

guardianRouter.delete('/chat/history', requireTechnicianOrManagerAuth, async (req: AuthenticatedRequest, res) => {
  const factoryFilter = getFactoryFilter(req.authSession);
  const activeConv = getConversationSummaries(factoryFilter)[0];
  if (!activeConv) {
    res.json({ cleared: true, ragHistoryCleared: false });
    return;
  }
  const convRecord = getConversationById(activeConv.id);
  if (convRecord && !requireSessionFactoryAccess(req.authSession, convRecord.factoryId)) {
    res.status(403).json({ error: 'Forbidden: Conversation belongs to another factory scope.' });
    return;
  }
  if (convRecord) {
    convRecord.messages = [];
    convRecord.messageCount = 0;
    updateConversationContext(convRecord.id, {
      activeMachine: null,
      lastInvestigationId: null,
      summary: '',
    });
  }
  const ragId = buildRagIdentityFromSession(req.authSession ?? null, 'GENERAL');
  const ragClear = ragId.ok ? await clearRagSessionHistory(activeConv.id, ragId.identity) : null;
  res.json({ cleared: true, ragHistoryCleared: Boolean(ragClear?.cleared) });
});

guardianRouter.post('/chat', requireTechnicianOrManagerAuth, async (req: AuthenticatedRequest, res) => {
  const parsed = chatInputSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid chat input' });
    return;
  }

  // Derive factory scope, owner, and RAG JWT identity strictly from the verified Guardian server session.
  // NEVER read role, factory_id, factory_scope, query_scope, or userId from req.body.
  const session = req.authSession!;
  const factoryFilter = getFactoryFilter(session);
  if (factoryFilter === DENY_ALL_FACTORY_SCOPE) {
    res.status(403).json({
      error: 'Forbidden: Verified factory assignment required to run Guardian investigations.',
    });
    return;
  }
  const ragIdentityResult = buildRagIdentityFromSession(session, 'GENERAL');

  let conv = parsed.data.conversationId
    ? getConversationById(parsed.data.conversationId)
    : undefined;
  if (parsed.data.conversationId && conv && !requireSessionFactoryAccess(session, conv.factoryId)) {
    res.status(403).json({ error: 'Forbidden: Cannot post to a conversation belonging to another factory scope.' });
    return;
  }
  if (!conv) {
    const existingSummaries = getConversationSummaries(factoryFilter);
    const existing = existingSummaries[0] ? getConversationById(existingSummaries[0].id) : undefined;
    conv =
      existing && !parsed.data.conversationId
        ? existing
        : createConversation('Operations Thread', null, {
            factoryId: factoryFilter,
            ownerUserId: session.userId ?? null,
          });
  }

  const lastInvestigation = conv.lastInvestigationId
    ? getInvestigationById(conv.lastInvestigationId) ?? null
    : null;
  const scopedLastInvestigation =
    lastInvestigation && requireSessionFactoryAccess(session, lastInvestigation.factoryId)
      ? lastInvestigation
      : null;
  const recentTurns = conv.messages.slice(-6).map((m) => ({
    role: m.role,
    content: m.content,
  }));

  const userMsg: GuardianChatMessage = {
    id: makeId('MSG'),
    role: 'user',
    content: parsed.data.message,
    timestamp: new Date().toISOString(),
    conversationId: conv.id,
  };
  appendMessageToConversation(conv.id, userMsg);

  try {
    const result = await runGuardianOrchestration(parsed.data.message, {
      conversationId: conv.id,
      activeMachine: conv.activeMachine,
      conversationSummary: conv.summary,
      recentTurns,
      lastInvestigation: scopedLastInvestigation,
      factoryFilter,
      ownerUserId: session.userId ?? null,
      actorName: session.operatorName,
      ragIdentity: ragIdentityResult.ok ? ragIdentityResult.identity : null,
    });

    const guardianMsg: GuardianChatMessage = {
      id: makeId('MSG'),
      role: 'guardian',
      content: result.guardianResponse,
      timestamp: new Date().toISOString(),
      conversationId: conv.id,
      investigationId: result.investigation?.id,
      agentsActivated: result.agentsActivated,
      executionTrace: result.executionTrace,
      confirmedFacts: result.investigation?.confirmedFacts ?? [],
      modelPredictions: result.investigation?.modelPredictions ?? [],
      aiHypotheses: result.investigation?.aiHypotheses ?? [],
      sopReferences: result.investigation?.sopReferences ?? [],
      recommendations: result.recommendations,
      dataLimitations: result.limitations,
      resolvedMachine: result.resolvedMachine,
      reusedContextFromId: result.reusedContextFromId,
      needsClarification: result.needsClarification,
      followUpSuggestions: result.followUpSuggestions,
      contradictions: result.contradictions,
      missingData: result.missingData,
    };
    appendMessageToConversation(conv.id, guardianMsg);

    const updatedConv = updateConversationContext(conv.id, {
      activeMachine: result.resolvedMachine ?? conv.activeMachine,
      lastInvestigationId: result.investigation?.id ?? conv.lastInvestigationId,
      summary: result.conversationSummary || conv.summary,
    });

    res.json({
      conversation: updatedConv ?? conv,
      userMessage: userMsg,
      guardianMessage: guardianMsg,
      investigation: result.investigation,
      recommendations: result.recommendations,
      stagedApprovals: result.stagedApprovals,
    });
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : 'Guardian orchestration failed';
    res.status(502).json({
      error: message,
      userMessage: userMsg,
    });
  }
});

// Investigations
guardianRouter.get('/investigations', requireAuthenticatedIfConfigured, (req: AuthenticatedRequest, res) => {
  res.json({ investigations: getInvestigations(getFactoryFilter(req.authSession)) });
});

guardianRouter.get('/investigations/:id', requireAuthenticatedIfConfigured, (req: AuthenticatedRequest, res) => {
  const inv = getInvestigationById(String(req.params.id));
  if (!inv) {
    res.status(404).json({ error: `Investigation '${req.params.id}' not found.` });
    return;
  }
  if (req.authSession && !requireSessionFactoryAccess(req.authSession, inv.factoryId)) {
    res.status(403).json({ error: 'Forbidden: Investigation belongs to another factory scope.' });
    return;
  }
  res.json(inv);
});

// Recommendations
guardianRouter.get('/recommendations', requireAuthenticatedIfConfigured, (req: AuthenticatedRequest, res) => {
  res.json({ recommendations: getRecommendations(getFactoryFilter(req.authSession)) });
});

// Approvals & Manual Operational Drafts
guardianRouter.get('/approvals', requireAuthenticatedIfConfigured, (req: AuthenticatedRequest, res) => {
  if (
    req.authSession &&
    (req.authSession.ragRole === 'TECHNICIAN' || req.authSession.ragRole === 'PRODUCTION_PLANNER')
  ) {
    res.status(403).json({
      error: `Forbidden: Role '${req.authSession.ragRole}' is not authorized to access the Approval Center.`,
    });
    return;
  }
  res.json({ approvals: getApprovalItems(getFactoryFilter(req.authSession)) });
});

guardianRouter.post('/work-order-drafts', requireManagerAuth, async (req: AuthenticatedRequest, res) => {
  const parsed = manualDraftSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid draft payload' });
    return;
  }

  const session = req.authSession!;
  const factoryFilter = getFactoryFilter(session);
  if (factoryFilter === DENY_ALL_FACTORY_SCOPE) {
    res.status(403).json({
      error: 'Forbidden: Verified factory assignment required to create operational drafts.',
    });
    return;
  }
  const schema = await discoverFactoryOpsSchema();
  const factoryCtx = await resolveFactoryContextForMachine(
    parsed.data.targetMachine || null,
    schema,
    factoryFilter
  );
  const targetTable =
    parsed.data.actionType === 'work_order'
      ? schema.domainMapping.work_orders
      : parsed.data.actionType === 'incident_report'
        ? schema.domainMapping.incidents
        : parsed.data.actionType === 'maintenance_schedule'
          ? schema.domainMapping.maintenance
          : null;

  const now = new Date().toISOString();
  const todayDate = now.slice(0, 10);
  const priorityLabel =
    parsed.data.priority === 'P1'
      ? 'Critical'
      : parsed.data.priority === 'P2'
        ? 'High'
        : parsed.data.priority === 'P3'
          ? 'Medium'
          : 'Low';
  const genId = makeId(
    parsed.data.actionType === 'work_order'
      ? 'WO-MAN'
      : parsed.data.actionType === 'incident_report'
        ? 'INC-MAN'
        : 'MNT-MAN'
  );

  const proposedFields: Record<string, string | number | boolean | null> =
    parsed.data.actionType === 'work_order'
      ? {
          id: genId,
          work_order_id: genId,
          factory_id: factoryCtx.factoryId,
          machine_id: parsed.data.targetMachine || 'PLANT',
          machine_name: factoryCtx.machineName,
          line_id: factoryCtx.lineId,
          line_name: factoryCtx.lineName,
          title: parsed.data.title,
          problem_description: parsed.data.summary,
          priority: priorityLabel,
          status: 'Open',
          work_order_type: 'Corrective',
          assigned_to: parsed.data.suggestedAssignee || null,
          technician_name: parsed.data.suggestedAssignee || null,
          creation_timestamp: now,
        }
      : parsed.data.actionType === 'incident_report'
        ? {
            id: genId,
            incident_id: genId,
            factory_id: factoryCtx.factoryId,
            machine_id: parsed.data.targetMachine || null,
            machine_name: factoryCtx.machineName,
            line_id: factoryCtx.lineId,
            line_name: factoryCtx.lineName,
            title: parsed.data.title,
            description: parsed.data.summary,
            problem_description: parsed.data.summary,
            severity: priorityLabel,
            status: 'Open',
            date: todayDate,
            reported_by: 'FactoryOps Guardian (Manual Draft)',
            reported_at: now,
          }
        : parsed.data.actionType === 'maintenance_schedule'
          ? {
              id: genId,
              maintenance_id: genId,
              factory_id: factoryCtx.factoryId,
              machine_id: parsed.data.targetMachine || null,
              machine_name: factoryCtx.machineName,
              line_id: factoryCtx.lineId,
              maintenance_type: 'Preventive',
              type: 'Preventive',
              priority: priorityLabel,
              status: 'Scheduled',
              scheduled_date: todayDate,
              description: parsed.data.summary,
              problem_description: parsed.data.summary,
              technician_name: parsed.data.suggestedAssignee || null,
              technician: parsed.data.suggestedAssignee || null,
            }
          : {
              title: parsed.data.title,
              description: parsed.data.summary,
              priority: parsed.data.priority,
              status: 'open',
              machine_id: parsed.data.targetMachine || null,
              assigned_to: parsed.data.suggestedAssignee || null,
            };

  const draft: ApprovalItem = {
    id: makeId('APR'),
    recommendationId: 'MANUAL',
    investigationId: 'MANUAL',
    actionType: parsed.data.actionType,
    title: parsed.data.title,
    targetMachine: parsed.data.targetMachine || null,
    priority: parsed.data.priority,
    riskLevel: parsed.data.riskLevel,
    suggestedAssignee: parsed.data.suggestedAssignee || null,
    summary: parsed.data.summary,
    reason: parsed.data.reason,
    steps: parsed.data.steps,
    targetTable,
    proposedFields,
    status: 'pending',
    reviewedBy: null,
    reviewNotes: null,
    reviewedAt: null,
    factoryId: factoryCtx.factoryId ?? factoryFilter ?? null,
    ownerUserId: session.userId ?? null,
    executionResult: null,
    createdAt: now,
  };

  saveApprovalItem(draft);
  appendActivity({
    category: 'approval_decision',
    actor: session.operatorName,
    title: `Drafted ${parsed.data.actionType.replace('_', ' ')}: ${draft.title}`,
    details: 'Submitted to Approval Center for manager review.',
    relatedId: draft.id,
    factoryId: draft.factoryId ?? null,
    ownerUserId: session.userId ?? null,
    severity: 'info',
  });

  res.status(201).json(draft);
});

guardianRouter.patch(
  '/approvals/:id',
  requireManagerAuth,
  async (req: AuthenticatedRequest, res) => {
    const parsed = approvalDraftUpdateSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid draft update payload' });
      return;
    }
    try {
      const updated = await updateApprovalDraft({
        approvalId: String(req.params.id),
        editorName: req.managerSession?.operatorName || 'Operations Manager',
        callerFactoryFilter: hasVerifiedGlobalScope(req.managerSession)
          ? null
          : getFactoryFilter(req.managerSession),
        ...parsed.data,
      });
      res.json(updated);
    } catch (err: unknown) {
      if (err instanceof ForbiddenError) {
        res.status(403).json({ error: err.message });
        return;
      }
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Unable to update approval draft',
      });
    }
  }
);

guardianRouter.post(
  '/approvals/:id/decision',
  requireManagerAuth,
  async (req: AuthenticatedRequest, res) => {
    const parsed = approvalDecisionSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid decision payload' });
      return;
    }

    try {
      const result = await processApprovalDecision({
        approvalId: String(req.params.id),
        decision: parsed.data.decision,
        reviewerName: req.managerSession?.operatorName || 'Operations Manager',
        notes: parsed.data.notes,
        assignedTechnician: parsed.data.assignedTechnician,
        assignedTechnicianId: parsed.data.assignedTechnicianId,
        expectedCompletionDate: parsed.data.expectedCompletionDate,
        callerFactoryFilter: hasVerifiedGlobalScope(req.managerSession)
          ? null
          : getFactoryFilter(req.managerSession),
        simulateNotificationFailureForTest:
          process.env.NODE_ENV !== 'production'
            ? parsed.data.simulateNotificationFailureForTest
            : undefined,
      });
      res.json(result);
    } catch (err: unknown) {
      if (err instanceof ForbiddenError) {
        res.status(403).json({ error: err.message });
        return;
      }
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Approval decision failed',
      });
    }
  }
);

// Resolution Tracking & Post-Approval Lifecycle
guardianRouter.get('/resolutions', requireAuthenticatedIfConfigured, (req: AuthenticatedRequest, res) => {
  const all = getResolutionRecords(getFactoryFilter(req.authSession));
  if (req.authSession?.ragRole === 'TECHNICIAN') {
    const uid = req.authSession.userId;
    res.json({
      resolutions: uid ? all.filter((r) => r.assignedTechnicianId === uid) : [],
    });
    return;
  }
  res.json({ resolutions: all });
});

guardianRouter.get('/resolutions/:id/report', requireAuthenticatedIfConfigured, (req: AuthenticatedRequest, res) => {
  const rec = getResolutionById(String(req.params.id));
  if (!rec) {
    res.status(404).json({ error: `Resolution '${req.params.id}' not found.` });
    return;
  }
  if (req.authSession && !requireSessionFactoryAccess(req.authSession, rec.factoryId)) {
    res.status(403).json({ error: 'Forbidden: Resolution report belongs to another factory scope.' });
    return;
  }
  if (
    req.authSession?.ragRole === 'TECHNICIAN' &&
    (!req.authSession.userId || rec.assignedTechnicianId !== req.authSession.userId)
  ) {
    res.status(403).json({ error: 'Forbidden: Technicians can only access reports for their own assigned work orders.' });
    return;
  }
  res.json({ report: rec.finalReport ?? null });
});

guardianRouter.post(
  '/resolutions/:id/assign',
  requireManagerAuth,
  async (req: AuthenticatedRequest, res) => {
    const parsed = assignTechSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid assignment payload' });
      return;
    }
    try {
      const updated = await assignTechnicianToResolution({
        resolutionId: String(req.params.id),
        technicianId: parsed.data.technicianId,
        technicianName: parsed.data.technicianName,
        expectedCompletionDate: parsed.data.expectedCompletionDate,
        callerFactoryFilter: hasVerifiedGlobalScope(req.managerSession)
          ? null
          : getFactoryFilter(req.managerSession),
        actorName: req.managerSession?.operatorName || 'Operations Manager',
      });
      res.json(updated);
    } catch (err: unknown) {
      if (err instanceof ForbiddenError) {
        res.status(403).json({ error: err.message });
        return;
      }
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Technician assignment failed',
      });
    }
  }
);

guardianRouter.post(
  '/resolutions/:id/verify',
  requireManagerAuth,
  async (req: AuthenticatedRequest, res) => {
    const parsed = verifySchema.safeParse(req.body ?? {});
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid verification payload' });
      return;
    }
    try {
      const updated = await verifyAndFinalizeResolution({
        resolutionId: String(req.params.id),
        actorName: req.managerSession?.operatorName || 'Operations Manager',
        callerFactoryFilter: hasVerifiedGlobalScope(req.managerSession)
          ? null
          : getFactoryFilter(req.managerSession),
        simulateMissingTelemetry:
          process.env.NODE_ENV !== 'production'
            ? parsed.data.simulateMissingTelemetry
            : undefined,
        simulatePersistentAnomaly:
          process.env.NODE_ENV !== 'production'
            ? parsed.data.simulatePersistentAnomaly
            : undefined,
      });
      res.json(updated);
    } catch (err: unknown) {
      if (err instanceof ForbiddenError) {
        res.status(403).json({ error: err.message });
        return;
      }
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Resolution verification failed',
      });
    }
  }
);

guardianRouter.post(
  '/resolutions/:id/rework',
  requireManagerAuth,
  async (req: AuthenticatedRequest, res) => {
    const parsed = reworkSchema.safeParse(req.body ?? {});
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid rework payload' });
      return;
    }
    try {
      const updated = await returnWorkOrderForRework({
        resolutionId: String(req.params.id),
        reason: parsed.data.reason,
        actorName: req.managerSession?.operatorName || 'Operations Manager',
        callerFactoryFilter: hasVerifiedGlobalScope(req.managerSession)
          ? null
          : getFactoryFilter(req.managerSession),
      });
      res.json(updated);
    } catch (err: unknown) {
      if (err instanceof ForbiddenError) {
        res.status(403).json({ error: err.message });
        return;
      }
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Unable to return work order for rework',
      });
    }
  }
);

guardianRouter.patch(
  '/resolutions/:id',
  requireManagerAuth,
  async (req: AuthenticatedRequest, res) => {
    const parsed = resolutionUpdateSchema.safeParse(req.body);
    if (!parsed.success) {
      res
        .status(400)
        .json({ error: parsed.error.issues[0]?.message || 'Invalid resolution update payload' });
      return;
    }

    try {
      const updated = await updateResolutionProgress({
        resolutionId: String(req.params.id),
        taskStatus: parsed.data.taskStatus,
        assignedTechnician: parsed.data.assignedTechnician,
        assignedTechnicianId: parsed.data.assignedTechnicianId,
        expectedCompletionDate: parsed.data.expectedCompletionDate,
        runRecoveryVerification: parsed.data.runRecoveryVerification,
        callerFactoryFilter: hasVerifiedGlobalScope(req.managerSession)
          ? null
          : getFactoryFilter(req.managerSession),
        actorName: req.managerSession?.operatorName || 'Operations Manager',
      });
      res.json(updated);
    } catch (err: unknown) {
      if (err instanceof ForbiddenError) {
        res.status(403).json({ error: err.message });
        return;
      }
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Resolution update failed',
      });
    }
  }
);

// Technician Workspace (strict ownership: technicians only see & update their own assigned work orders)
guardianRouter.get('/technician/work-orders', requireAuthenticatedIfConfigured, (req: AuthenticatedRequest, res) => {
  const session = req.authSession;
  if (session?.ragRole === 'PRODUCTION_PLANNER') {
    res.status(403).json({
      error: "Forbidden: Role 'PRODUCTION_PLANNER' does not have access to Technician Workspace.",
    });
    return;
  }
  const all = getResolutionRecords(getFactoryFilter(session));
  if (session?.ragRole === 'TECHNICIAN') {
    if (!session.userId) {
      res.json({ workOrders: [] });
      return;
    }
    const own = all.filter((r) => r.assignedTechnicianId === session.userId);
    res.json({ workOrders: own });
    return;
  }
  res.json({ workOrders: all });
});

guardianRouter.post(
  '/technician/work-orders/:id/update',
  requireTechnicianAuth,
  async (req: AuthenticatedRequest, res) => {
    const parsed = technicianUpdateSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid technician update payload' });
      return;
    }
    try {
      const session = req.authSession!;
      const updated = await updateTechnicianWorkOrder({
        resolutionId: String(req.params.id),
        workflowStatus: parsed.data.workflowStatus,
        findings: parsed.data.findings,
        completionNotes: parsed.data.completionNotes,
        actorName: session.operatorName || 'Technician',
        actorRole: session.role,
        actorRagRole: session.ragRole,
        actorUserId: session.userId ?? null,
        callerFactoryFilter: hasVerifiedGlobalScope(session) ? null : getFactoryFilter(session),
        simulateMissingTelemetry:
          process.env.NODE_ENV !== 'production'
            ? parsed.data.simulateMissingTelemetry
            : undefined,
        simulatePersistentAnomaly:
          process.env.NODE_ENV !== 'production'
            ? parsed.data.simulatePersistentAnomaly
            : undefined,
      });
      res.json(updated);
    } catch (err: unknown) {
      if (err instanceof ForbiddenError) {
        res.status(403).json({ error: err.message });
        return;
      }
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Work-order update failed',
      });
    }
  }
);

// Notification Center
guardianRouter.get('/notifications', requireAuthenticatedIfConfigured, (req: AuthenticatedRequest, res) => {
  const roleParam =
    req.query.role === 'technician' || req.query.role === 'manager'
      ? req.query.role
      : undefined;
  const unreadOnly = req.query.unreadOnly === 'true';
  res.json({
    notifications: getNotifications({
      recipientRole: roleParam,
      unreadOnly,
      factoryId: getFactoryFilter(req.authSession),
    }),
    channels: getNotificationChannels(),
  });
});

guardianRouter.patch('/notifications/:id/read', requireTechnicianOrManagerAuth, (req: AuthenticatedRequest, res) => {
  const existing = getNotificationById(String(req.params.id));
  if (!existing) {
    res.status(404).json({ error: `Notification '${req.params.id}' not found.` });
    return;
  }
  if (!requireSessionFactoryAccess(req.authSession, existing.factoryId)) {
    res.status(403).json({ error: 'Forbidden: Notification belongs to another factory scope.' });
    return;
  }
  const updated = markNotificationRead(existing.id);
  res.json(updated);
});

guardianRouter.post(
  '/notifications/:id/retry',
  requireManagerAuth,
  async (req: AuthenticatedRequest, res) => {
    const existing = getNotificationById(String(req.params.id));
    if (!existing) {
      res.status(404).json({ error: `Notification '${req.params.id}' not found.` });
      return;
    }
    if (!requireSessionFactoryAccess(req.managerSession, existing.factoryId)) {
      res.status(403).json({ error: 'Forbidden: Notification belongs to another factory scope.' });
      return;
    }
    try {
      const retried = await retryNotification(existing.id);
      res.json(retried);
    } catch (err: unknown) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Notification retry failed',
      });
    }
  }
);

// Periodic Monitoring & Scheduler
guardianRouter.get('/monitoring/status', requireAuthenticatedIfConfigured, (req: AuthenticatedRequest, res) => {
  const factoryFilter = getFactoryFilter(req.authSession);
  res.json({
    config: getMonitoringConfig(),
    health: getMonitoringHealth(),
    alerts: getMonitoringAlerts(factoryFilter),
    scheduledJobs: getScheduledJobs(40),
  });
});

guardianRouter.patch(
  '/monitoring/config',
  requireManagerAuth,
  (req: AuthenticatedRequest, res) => {
    const parsed = monitoringConfigSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid monitoring config' });
      return;
    }
    if (getFactoryFilter(req.managerSession) === DENY_ALL_FACTORY_SCOPE) {
      res.status(403).json({
        error: 'Forbidden: Verified factory assignment or SUPER_ADMIN scope required to update monitoring settings.',
      });
      return;
    }
    try {
      const updated = updateMonitoringConfig({
        ...(parsed.data.enabled !== undefined ? { enabled: parsed.data.enabled } : {}),
        ...(parsed.data.monitoringIntervalMinutes !== undefined
          ? { monitoringIntervalMinutes: parsed.data.monitoringIntervalMinutes }
          : {}),
        ...(parsed.data.schedulerIntervalMinutes !== undefined
          ? { schedulerIntervalMinutes: parsed.data.schedulerIntervalMinutes }
          : {}),
      });
      applyMonitoringTimers(updated);
      appendActivity({
        category: 'monitoring_alert',
        actor: req.managerSession?.operatorName || 'Operations Manager',
        title: `Updated periodic monitoring (${updated.enabled ? 'enabled' : 'disabled'})`,
        details: `Poll interval: ${updated.monitoringIntervalMinutes}m · Scheduler interval: ${updated.schedulerIntervalMinutes}m (periodic DB polling).`,
        relatedId: null,
        factoryId: getFactoryFilter(req.managerSession),
        severity: 'info',
      });
      res.json(updated);
    } catch (err: unknown) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'Failed to update monitoring configuration',
      });
    }
  }
);

guardianRouter.post(
  '/monitoring/run-now',
  requireManagerAuth,
  async (req: AuthenticatedRequest, res) => {
    if (getFactoryFilter(req.managerSession) === DENY_ALL_FACTORY_SCOPE) {
      res.status(403).json({
        error: 'Forbidden: Verified factory assignment or SUPER_ADMIN scope required to trigger monitoring sweeps.',
      });
      return;
    }
    try {
      const actor = req.managerSession?.operatorName || 'Operations Manager';
      const [monitoring, scheduledJobs] = await Promise.all([
        runPeriodicMonitoringCheck(actor),
        runScheduledFollowUpJobs(actor),
      ]);
      res.json({ monitoring, scheduledJobs });
    } catch (err: unknown) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'Monitoring check failed',
      });
    }
  }
);

guardianRouter.post(
  '/monitoring/alerts/:id/resolve',
  requireManagerAuth,
  (req: AuthenticatedRequest, res) => {
    const existing = getMonitoringAlertById(String(req.params.id));
    if (!existing) {
      res.status(404).json({ error: `Alert '${req.params.id}' not found.` });
      return;
    }
    if (!requireSessionFactoryAccess(req.managerSession, existing.factoryId)) {
      res.status(403).json({ error: 'Forbidden: Alert belongs to another factory scope.' });
      return;
    }
    const resolved = resolveAlertById(existing.id);
    if (!resolved) {
      res.status(404).json({ error: `Alert '${req.params.id}' not found.` });
      return;
    }
    appendActivity({
      category: 'monitoring_alert',
      actor: req.managerSession?.operatorName || 'Operations Manager',
      title: `Resolved monitoring alert: ${resolved.title}`,
      details: `Dedup key ${resolved.dedupKey} marked resolved.`,
      relatedId: resolved.id,
      factoryId: resolved.factoryId ?? null,
      severity: 'info',
    });
    res.json(resolved);
  }
);

// Activity History (scoped strictly for TECHNICIAN to own activities & assigned work orders)
guardianRouter.get('/activity', requireAuthenticatedIfConfigured, (req: AuthenticatedRequest, res) => {
  const category = typeof req.query.category === 'string' ? req.query.category : undefined;
  const limitRaw = Number(req.query.limit ?? 100);
  const limit = Number.isNaN(limitRaw) ? 100 : Math.min(Math.max(limitRaw, 1), 300);
  const factoryFilter = getFactoryFilter(req.authSession);
  const activities = getActivities(category, limit, factoryFilter);
  if (req.authSession?.ragRole === 'TECHNICIAN') {
    const uid = req.authSession.userId;
    if (!uid) {
      res.json({ activities: [] });
      return;
    }
    const ownResIds = new Set(
      getResolutionRecords(factoryFilter)
        .filter((r) => r.assignedTechnicianId === uid)
        .map((r) => r.id)
    );
    const scoped = activities.filter(
      (a) =>
        a.ownerUserId === uid ||
        (a.relatedId !== null && ownResIds.has(a.relatedId)) ||
        a.actor === req.authSession?.operatorName
    );
    res.json({ activities: scoped });
    return;
  }
  res.json({ activities });
});
