import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import http from 'node:http';
import test from 'node:test';
import express from 'express';
import {
  DENY_ALL_FACTORY_SCOPE,
  claimFirstRunPasscode,
  createBridgeSession,
  createVerifiedPasscodeSession,
  getClientRateKey,
  getFactoryFilter,
  hasVerifiedGlobalScope,
  requireSessionFactoryAccess,
  revokeSession,
  revokeSessionsByExternalId,
  verifyFactoryOpsBridgeJwt,
} from '../server/core/auth.ts';
import {
  getAuthEnforcementMode,
  getEnvConfig,
  getFrameAncestorsCsp,
  isAuthRequired,
  parseBooleanEnv,
} from '../server/core/config.ts';
import {
  DEFAULT_TRUSTED_PARENT_ORIGIN,
  GUARDIAN_LOGOUT_EVENT,
  GUARDIAN_READY_EVENT,
  GUARDIAN_SSO_TOKEN_EVENT,
  createSsoBridgeController,
  resolveTrustedParentOrigins,
} from '../src/utils/ssoBridge.ts';
import {
  getAllowedNavTabs,
  isValidTechTransition,
  resolveRoleCapabilities,
} from '../src/utils/rbac.ts';
import { generateGuardianContent, isGeminiConfigured } from '../server/core/geminiClient.ts';
import { guardianRouter } from '../server/api/guardianRoutes.ts';
import {
  joinServiceUrl,
  resolveRagBaseUrl,
} from '../server/integrations/rag/ragService.ts';
import {
  discoverFactoryOpsSchema,
  inferDomainRole,
  isInternalGuardianTable,
  parseManualSchemaMap,
} from '../server/integrations/supabase/schemaDiscovery.ts';
import {
  enqueueSupabaseWrite,
  flushSupabaseWriteQueue,
} from '../server/services/guardianRepository.ts';
import {
  queryDomainTable,
  queryRagDocumentsFromSupabase,
  querySopsFromSupabase,
  fetchFactoryTechnicians,
} from '../server/integrations/supabase/factoryDataService.ts';
import {
  getPersistenceStatus,
  matchesFactoryScope,
  saveApprovalItem,
  saveInvestigation,
  saveMonitoringAlert,
  saveNotification,
  saveResolutionRecord,
  getMonitoringAlerts,
  getApprovalItemById,
  getNotifications,
  appendActivity,
  getResolutionRecords,
  getInvestigations,
  getConversationSummaries,
  createConversation,
} from '../server/services/guardianStore.ts';
import { retryNotification } from '../server/services/notificationService.ts';
import { ForbiddenError, updateApprovalDraft } from '../server/services/workflowService.ts';
import { runScheduledFollowUpJobs } from '../server/services/monitoringService.ts';
import type { ApprovalItem, NotificationRecord, ResolutionRecord } from '../src/types/guardian.ts';

function startTestServer(): Promise<{ server: http.Server; baseUrl: string }> {
  const app = express();
  app.set('trust proxy', 1);
  app.use(express.json());
  app.use('/api/guardian', guardianRouter);
  return new Promise((resolve) => {
    const server = app.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      resolve({ server, baseUrl: `http://127.0.0.1:${port}` });
    });
  });
}

test('matchesFactoryScope enforces strict single-factory isolation and hides unscoped items', () => {
  assert.equal(matchesFactoryScope('F001', 'F001'), true);
  assert.equal(matchesFactoryScope('F002', 'F001'), false);
  assert.equal(matchesFactoryScope(null, 'F001'), false);
  assert.equal(matchesFactoryScope(undefined, 'F001'), false);
  assert.equal(matchesFactoryScope('F001', null), true);
  assert.equal(matchesFactoryScope(null, undefined), true);
});

test('passcode setup & login block SUPER_ADMIN/GLOBAL scope and only bridge grants global access', () => {
  assert.throws(
    () =>
      claimFirstRunPasscode('test-passcode-123', 'Escalated Admin', 'u-1', {
        ragRole: 'SUPER_ADMIN',
        factoryId: null,
        factoryScope: 'GLOBAL',
      }),
    /SUPER_ADMIN|GLOBAL/i
  );

  const downgraded = createVerifiedPasscodeSession('manager', 'Escalated Manager', 'u-2', {
    ragRole: 'SUPER_ADMIN',
    factoryId: 'F001',
    factoryScope: 'GLOBAL',
  });
  assert.equal(downgraded.ragRole, 'MANAGER_SUPERVISOR');
  assert.equal(downgraded.factoryScope, 'SINGLE_FACTORY');
  assert.equal(downgraded.factoryId, 'F001');

  const bridgeGlobal = createBridgeSession(
    'Bridge Super Admin',
    'u-bridge-admin',
    {
      ragRole: 'SUPER_ADMIN',
      factoryId: null,
      factoryScope: 'GLOBAL',
    },
    'ext-sess-1'
  );

  const scopedSession = {
    tokenHash: 'hash-1',
    role: 'manager' as const,
    operatorName: 'Factory 1 Manager',
    userId: 'u-f1',
    ragRole: 'MANAGER_SUPERVISOR' as const,
    factoryId: 'F001',
    factoryScope: 'SINGLE_FACTORY' as const,
    authSource: 'passcode' as const,
    externalSessionId: null,
    createdAt: Date.now(),
    expiresAt: Date.now() + 60_000,
  };

  assert.equal(hasVerifiedGlobalScope(scopedSession), false);
  assert.equal(requireSessionFactoryAccess(scopedSession, 'F001'), true);
  assert.equal(requireSessionFactoryAccess(scopedSession, 'F002'), false);
  assert.equal(requireSessionFactoryAccess(scopedSession, null), false);

  const bridgeSessionObj = {
    ...scopedSession,
    ragRole: 'SUPER_ADMIN' as const,
    factoryId: null,
    factoryScope: 'GLOBAL' as const,
    authSource: 'factoryops_bridge' as const,
  };
  assert.equal(hasVerifiedGlobalScope(bridgeSessionObj), true);
  assert.equal(requireSessionFactoryAccess(bridgeSessionObj, 'F002'), true);

  const revokeReq = {
    headers: { authorization: `Bearer ${bridgeGlobal.token}` },
  } as unknown as express.Request;
  const revoked = revokeSession(revokeReq);
  assert.ok(revoked);
  const downgradedRevokeReq = {
    headers: { authorization: `Bearer ${downgraded.token}` },
  } as unknown as express.Request;
  assert.ok(revokeSession(downgradedRevokeReq));
  assert.equal(revokeSession(revokeReq), null);
});

test('getClientRateKey ignores spoofed raw x-forwarded-for headers and uses req.ip', () => {
  const req = {
    ip: '10.0.0.25',
    socket: { remoteAddress: '127.0.0.1' },
    headers: { 'x-forwarded-for': '203.0.113.99, 198.51.100.1' },
  } as unknown as express.Request;

  assert.equal(getClientRateKey(req, 'login'), 'login:10.0.0.25');
  assert.equal(getClientRateKey(req), '10.0.0.25');
});

test('protected Guardian endpoints enforce HTTP 401 when unauthenticated', async () => {
  const { server, baseUrl } = await startTestServer();
  try {
    const checks: Array<{ method: string; path: string; body?: Record<string, unknown> }> = [
      { method: 'POST', path: '/api/guardian/chat', body: { message: 'status check' } },
      { method: 'GET', path: '/api/guardian/chat/history' },
      { method: 'DELETE', path: '/api/guardian/chat/history' },
      { method: 'POST', path: '/api/guardian/conversations', body: { title: 'Test' } },
      {
        method: 'POST',
        path: '/api/guardian/work-order-drafts',
        body: {
          actionType: 'work_order',
          title: 'Unauth draft',
          priority: 'P2',
          riskLevel: 'medium',
          summary: 'Attempted unauthenticated draft creation',
          reason: 'Security test',
          steps: ['Check auth'],
        },
      },
      { method: 'PATCH', path: '/api/guardian/notifications/NTF-NONE/read' },
      {
        method: 'POST',
        path: '/api/guardian/approvals/APR-NONE/decision',
        body: { decision: 'approve' },
      },
    ];

    for (const check of checks) {
      const resp = await fetch(`${baseUrl}${check.path}`, {
        method: check.method,
        headers: { 'Content-Type': 'application/json' },
        body: check.body ? JSON.stringify(check.body) : undefined,
      });
      assert.equal(resp.status, 401, `${check.method} ${check.path} should return 401`);
    }
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test('updateApprovalDraft resubmits revision_requested drafts and blocks cross-factory edits', async () => {
  const draftId = `APR-SEC-TEST-${Date.now()}`;
  const draft: ApprovalItem = {
    id: draftId,
    recommendationId: 'MANUAL',
    investigationId: 'MANUAL',
    actionType: 'work_order',
    title: 'Initial draft title',
    targetMachine: 'M001',
    priority: 'P2',
    riskLevel: 'medium',
    suggestedAssignee: null,
    summary: 'Initial summary for spindle check.',
    reason: 'Vibration spike observed.',
    steps: ['Lock out equipment', 'Inspect spindle'],
    targetTable: 'work_orders',
    proposedFields: { title: 'Initial draft title', machine_id: 'M001' },
    status: 'revision_requested',
    reviewedBy: 'Manager A',
    reviewNotes: 'Clarify steps',
    reviewedAt: new Date().toISOString(),
    factoryId: 'F001',
    ownerUserId: 'u-f1',
    executionResult: null,
    createdAt: new Date().toISOString(),
  };
  saveApprovalItem(draft);

  await assert.rejects(
    () =>
      updateApprovalDraft({
        approvalId: draftId,
        editorName: 'Factory 2 Manager',
        title: 'Cross-factory tamper',
        callerFactoryFilter: 'F002',
      }),
    ForbiddenError
  );

  const updated = await updateApprovalDraft({
    approvalId: draftId,
    editorName: 'Factory 1 Manager',
    title: 'Revised spindle bearing inspection',
    steps: ['LOTO power', 'Check bearing temp', 'Record vibration'],
    callerFactoryFilter: 'F001',
  });

  assert.equal(updated.status, 'pending');
  assert.equal(updated.title, 'Revised spindle bearing inspection');
  assert.equal(updated.steps.length, 3);
  assert.match(updated.reviewNotes ?? '', /resubmitted/i);
  assert.equal(getApprovalItemById(draftId)?.status, 'pending');
});

test('retryNotification never marks failed notification delivered when Supabase sync fails', async () => {
  const notifId = `NTF-SEC-TEST-${Date.now()}`;
  const notif: NotificationRecord = {
    id: notifId,
    recipientUserId: null,
    recipientName: 'Test Tech',
    recipientRole: 'technician',
    factoryId: 'F001',
    channel: 'in_app',
    title: 'Retry honesty check',
    message: 'Testing failed sync stays failed.',
    priority: 'P2',
    relatedResolutionId: null,
    relatedWorkOrderId: null,
    status: 'failed',
    supabaseSynced: false,
    failureReason: 'Initial failure',
    isRead: false,
    readAt: null,
    createdAt: new Date().toISOString(),
  };
  saveNotification(notif);

  // Without a valid Supabase notifications table/row for fake recipient, sync returns synced: false
  const retried = await retryNotification(notifId);
  if (!retried.supabaseSynced) {
    assert.equal(retried.status, 'failed');
    assert.ok(retried.failureReason);
  } else {
    assert.equal(retried.status, 'delivered');
  }
});

test('RAG URL helpers preserve base path prefixes across /health, /chat, and /clear-history', () => {
  const base = resolveRagBaseUrl(new URL('https://example.com/rag/v1/chat'));
  assert.equal(base.toString(), 'https://example.com/rag/v1');
  assert.equal(joinServiceUrl(base, '/health'), 'https://example.com/rag/v1/health');
  assert.equal(joinServiceUrl(base, '/chat'), 'https://example.com/rag/v1/chat');
  assert.equal(
    joinServiceUrl(base, '/clear-history/CONV-123'),
    'https://example.com/rag/v1/clear-history/CONV-123'
  );
  assert.equal(
    resolveRagBaseUrl(new URL('https://rag-advanced.onrender.com/')).origin,
    'https://rag-advanced.onrender.com'
  );
});

test('runScheduledFollowUpJobs generates deduplicated alerts for pending technician updates and verification reminders', async () => {
  const oldDate = new Date(Date.now() - 1000 * 60 * 60 * 30).toISOString(); // 30h ago
  const resId = `RES-SCHED-TEST-${Date.now()}`;
  const rec: ResolutionRecord = {
    id: resId,
    approvalItemId: 'APR-SCHED',
    investigationId: 'INV-SCHED',
    actionType: 'work_order',
    title: 'Scheduled Alert Test WO',
    targetMachine: 'M-SCHED-1',
    assignedTechnician: 'Tech Alpha',
    assignedTechnicianId: 'tech-alpha',
    factoryId: 'F001',
    assignedAt: oldDate,
    workOrderRef: `WO-SCHED-${Date.now()}`,
    taskStatus: 'approved',
    workflowStatus: 'assigned',
    verificationStatus: 'verification_pending',
    verificationDetails: 'Awaiting update.',
    lastVerifiedAt: null,
    followUpRecommendation: null,
    updatedAt: oldDate,
    createdAt: oldDate,
  };
  saveResolutionRecord(rec);

  const firstRun = await runScheduledFollowUpJobs();
  assert.ok(firstRun.some((j) => j.jobType === 'pending_technician_updates'));
  assert.ok(firstRun.some((j) => j.jobType === 'verification_reminders'));
  assert.ok(firstRun.some((j) => j.jobType === 'maintenance_followups'));

  const alertsAfterFirst = getMonitoringAlerts('F001').filter((a) => a.dedupKey.includes(resId));
  assert.ok(alertsAfterFirst.length >= 1, 'Expected alert created for stale assigned work order');

  // Re-running should deduplicate rather than duplicate alerts
  await runScheduledFollowUpJobs();
  const alertsAfterSecond = getMonitoringAlerts('F001').filter((a) => a.dedupKey.includes(resId));
  assert.equal(alertsAfterSecond.length, alertsAfterFirst.length);
  assert.ok(alertsAfterSecond[0].occurrences >= 2);
});

test('Gemini client refuses to fabricate responses when GEMINI_API_KEY is missing', async () => {
  const prevKey = process.env.GEMINI_API_KEY;
  delete process.env.GEMINI_API_KEY;
  try {
    assert.equal(isGeminiConfigured(), false);
    await assert.rejects(
      () =>
        generateGuardianContent({
          contents: 'Ping',
        }),
      /GEMINI_API_KEY|Settings > Secrets/i
    );
  } finally {
    if (prevKey !== undefined) {
      process.env.GEMINI_API_KEY = prevKey;
    }
  }
});

test('getPersistenceStatus reports honest backend and fallback state', () => {
  const status = getPersistenceStatus();
  assert.ok(status.backend === 'supabase' || status.backend === 'local_json_file');
  assert.equal(typeof status.supabaseTablesReady, 'boolean');
  assert.equal(typeof status.supabaseMigrationFile, 'string');
  if (!status.supabaseTablesReady) {
    assert.equal(status.backend, 'local_json_file');
  }
});

test('parseBooleanEnv and isAuthRequired trim whitespace, strip matching quotes, and read dynamically', async () => {
  assert.equal(parseBooleanEnv('true'), true);
  assert.equal(parseBooleanEnv('  TRUE  '), true);
  assert.equal(parseBooleanEnv(' "true" '), true);
  assert.equal(parseBooleanEnv(" 'True' "), true);
  assert.equal(parseBooleanEnv('false'), false);
  assert.equal(parseBooleanEnv('  false  '), false);
  assert.equal(parseBooleanEnv(''), false);
  assert.equal(parseBooleanEnv('   '), false);
  assert.equal(parseBooleanEnv(undefined), false);
  assert.equal(parseBooleanEnv('yes'), false);
  assert.equal(parseBooleanEnv('1'), false);
  assert.equal(parseBooleanEnv('"true'), false);

  const prev = process.env.GUARDIAN_REQUIRE_AUTH;
  const { server, baseUrl } = await startTestServer();
  try {
    process.env.GUARDIAN_REQUIRE_AUTH = '  "TRUE"  ';
    assert.equal(isAuthRequired(), true);
    const unauthOverview = await fetch(`${baseUrl}/api/guardian/overview`);
    assert.equal(unauthOverview.status, 401);

    process.env.GUARDIAN_REQUIRE_AUTH = ' false ';
    assert.equal(isAuthRequired(), false);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    if (prev === undefined) {
      delete process.env.GUARDIAN_REQUIRE_AUTH;
    } else {
      process.env.GUARDIAN_REQUIRE_AUTH = prev;
    }
  }
});

test('schema discovery excludes guardian_* tables across helper, role inference, manual override, and OpenAPI discovery', async () => {
  assert.equal(isInternalGuardianTable('guardian_monitoring_alerts'), true);
  assert.equal(isInternalGuardianTable('GUARDIAN_ACTIVITIES'), true);
  assert.equal(isInternalGuardianTable('incidents'), false);
  assert.equal(isInternalGuardianTable('machines'), false);

  // inferDomainRole never assigns operational roles to guardian_* tables
  assert.equal(inferDomainRole('guardian_monitoring_alerts'), null);
  assert.equal(inferDomainRole('guardian_approvals'), null);
  assert.equal(inferDomainRole('guardian_conversations'), null);
  assert.equal(inferDomainRole('incidents'), 'incidents');
  assert.equal(inferDomainRole('machines'), 'machines');
  assert.equal(inferDomainRole('production_records'), 'production');
  assert.equal(inferDomainRole('maintenance_records'), 'maintenance');
  assert.equal(inferDomainRole('work_orders'), 'work_orders');

  // parseManualSchemaMap rejects guardian_* overrides while keeping valid operational tables
  const parsedMap = parseManualSchemaMap(
    JSON.stringify({
      incidents: 'guardian_monitoring_alerts',
      maintenance: 'GUARDIAN_RESOLUTIONS',
      machines: 'machines',
      production: 'production_records',
    })
  );
  assert.equal(parsedMap.incidents, undefined);
  assert.equal(parsedMap.maintenance, undefined);
  assert.equal(parsedMap.machines, 'machines');
  assert.equal(parsedMap.production, 'production_records');

  // discoverFactoryOpsSchema excludes guardian_* even when returned before 'incidents' alphabetically
  const prevUrl = process.env.SUPABASE_URL;
  const prevKey = process.env.SUPABASE_SERVICE_ROLE_KEY;
  const prevMap = process.env.FACTORYOPS_SCHEMA_MAP;
  const prevFetch = globalThis.fetch;

  process.env.SUPABASE_URL = 'https://example-project.supabase.co';
  process.env.SUPABASE_SERVICE_ROLE_KEY = 'test-service-role-key';
  process.env.FACTORYOPS_SCHEMA_MAP = JSON.stringify({
    incidents: 'guardian_monitoring_alerts',
  });

  globalThis.fetch = (async (input: string | URL | Request) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    if (url.endsWith('/rest/v1/')) {
      return new Response(
        JSON.stringify({
          definitions: {
            guardian_activities: { properties: { id: { type: 'string' } } },
            guardian_monitoring_alerts: { properties: { id: { type: 'string' } } },
            guardian_resolutions: { properties: { id: { type: 'string' } } },
            incidents: { properties: { id: { type: 'string' } } },
            machines: { properties: { id: { type: 'string' } } },
            maintenance_records: { properties: { id: { type: 'string' } } },
            production_records: { properties: { id: { type: 'string' } } },
            work_orders: { properties: { id: { type: 'string' } } },
          },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }
    return new Response(JSON.stringify([]), {
      status: 200,
      headers: { 'Content-Type': 'application/json', 'Content-Range': '0-0/0' },
    });
  }) as typeof fetch;

  try {
    const schema = await discoverFactoryOpsSchema(true);
    assert.equal(schema.status, 'connected');
    assert.equal(
      schema.tables.some((t) => t.name.toLowerCase().startsWith('guardian_')),
      false
    );
    assert.equal(schema.domainMapping.incidents, 'incidents');
    assert.equal(schema.domainMapping.machines, 'machines');
    assert.equal(schema.domainMapping.production, 'production_records');
    assert.equal(schema.domainMapping.maintenance, 'maintenance_records');
    assert.equal(schema.domainMapping.work_orders, 'work_orders');
  } finally {
    globalThis.fetch = prevFetch;
    if (prevUrl === undefined) delete process.env.SUPABASE_URL;
    else process.env.SUPABASE_URL = prevUrl;
    if (prevKey === undefined) delete process.env.SUPABASE_SERVICE_ROLE_KEY;
    else process.env.SUPABASE_SERVICE_ROLE_KEY = prevKey;
    if (prevMap === undefined) delete process.env.FACTORYOPS_SCHEMA_MAP;
    else process.env.FACTORYOPS_SCHEMA_MAP = prevMap;
  }
});

test('production unconditionally enforces auth while development respects GUARDIAN_REQUIRE_AUTH', async () => {
  const prevNodeEnv = process.env.NODE_ENV;
  const prevRequireAuth = process.env.GUARDIAN_REQUIRE_AUTH;
  const { server, baseUrl } = await startTestServer();
  try {
    // Production with explicit true
    process.env.NODE_ENV = 'production';
    process.env.GUARDIAN_REQUIRE_AUTH = 'true';
    assert.equal(isAuthRequired(), true);
    assert.equal(getEnvConfig().requireAuth, true);
    assert.equal(getAuthEnforcementMode(), 'production_enforced');

    // Production with explicit false -> STILL enforced
    process.env.GUARDIAN_REQUIRE_AUTH = 'false';
    assert.equal(isAuthRequired(), true);
    assert.equal(getEnvConfig().requireAuth, true);
    assert.equal(getAuthEnforcementMode(), 'production_enforced');

    // Production with variable missing -> STILL enforced
    delete process.env.GUARDIAN_REQUIRE_AUTH;
    assert.equal(isAuthRequired(), true);
    assert.equal(getEnvConfig().requireAuth, true);

    // Production with empty or invalid value -> STILL enforced
    process.env.GUARDIAN_REQUIRE_AUTH = '   ';
    assert.equal(isAuthRequired(), true);
    process.env.GUARDIAN_REQUIRE_AUTH = 'invalid_flag';
    assert.equal(isAuthRequired(), true);

    // Case-insensitive NODE_ENV=PRODUCTION with whitespace
    process.env.NODE_ENV = '  PRODUCTION  ';
    process.env.GUARDIAN_REQUIRE_AUTH = 'false';
    assert.equal(isAuthRequired(), true);

    // Unauthenticated requests to protected read & mutation endpoints return HTTP 401 in production even when GUARDIAN_REQUIRE_AUTH=false
    process.env.NODE_ENV = 'production';
    process.env.GUARDIAN_REQUIRE_AUTH = 'false';
    const protectedEndpoints: Array<{ method: string; path: string; body?: Record<string, unknown> }> = [
      { method: 'GET', path: '/api/guardian/overview' },
      { method: 'GET', path: '/api/guardian/conversations' },
      { method: 'GET', path: '/api/guardian/investigations' },
      { method: 'GET', path: '/api/guardian/recommendations' },
      { method: 'GET', path: '/api/guardian/approvals' },
      { method: 'GET', path: '/api/guardian/resolutions' },
      { method: 'POST', path: '/api/guardian/chat', body: { message: 'status' } },
      { method: 'POST', path: '/api/guardian/conversations', body: { title: 'Unauth' } },
      { method: 'POST', path: '/api/guardian/approvals/APR-NONE/decision', body: { decision: 'approve' } },
    ];
    for (const ep of protectedEndpoints) {
      const resp = await fetch(`${baseUrl}${ep.path}`, {
        method: ep.method,
        headers: { 'Content-Type': 'application/json' },
        body: ep.body ? JSON.stringify(ep.body) : undefined,
      });
      assert.equal(
        resp.status,
        401,
        `Production ${ep.method} ${ep.path} must return 401 even when GUARDIAN_REQUIRE_AUTH=false`
      );
    }

    // Development with false -> disabled as configured
    process.env.NODE_ENV = 'development';
    process.env.GUARDIAN_REQUIRE_AUTH = 'false';
    assert.equal(isAuthRequired(), false);
    assert.equal(getEnvConfig().requireAuth, false);
    assert.equal(getAuthEnforcementMode(), 'env_disabled');

    // Development with true -> enabled as configured
    process.env.GUARDIAN_REQUIRE_AUTH = 'true';
    assert.equal(isAuthRequired(), true);
    assert.equal(getEnvConfig().requireAuth, true);
    assert.equal(getAuthEnforcementMode(), 'env_enabled');
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    if (prevNodeEnv === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = prevNodeEnv;
    if (prevRequireAuth === undefined) delete process.env.GUARDIAN_REQUIRE_AUTH;
    else process.env.GUARDIAN_REQUIRE_AUTH = prevRequireAuth;
  }
});

test('enqueueSupabaseWrite executes writes strictly sequentially in FIFO order and recovers from errors', async () => {
  const events: string[] = [];

  const first = enqueueSupabaseWrite(
    'guardian_investigations',
    async () => {
      events.push('parent:start');
      await new Promise((r) => setTimeout(r, 35));
      events.push('parent:end');
      return { error: null };
    },
    { force: true }
  );

  const failing = enqueueSupabaseWrite(
    'guardian_activities',
    async () => {
      events.push('failing:start');
      events.push('failing:end');
      return { error: { code: 'XX000', message: 'simulated transient error' } };
    },
    { force: true }
  );

  const child = enqueueSupabaseWrite(
    'guardian_recommendations',
    async () => {
      events.push('child:start');
      events.push('child:end');
      return { error: null };
    },
    { force: true }
  );

  const results = await Promise.all([first, failing, child]);
  await flushSupabaseWriteQueue();

  assert.deepEqual(results, [true, false, true]);
  assert.deepEqual(events, [
    'parent:start',
    'parent:end',
    'failing:start',
    'failing:end',
    'child:start',
    'child:end',
  ]);
});

function signTestBridgeJwt(
  payload: Record<string, unknown>,
  secret: string,
  alg = 'HS256'
): string {
  const header = Buffer.from(JSON.stringify({ alg, typ: 'JWT' })).toString('base64url');
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto
    .createHmac('sha256', secret)
    .update(`${header}.${body}`)
    .digest('base64url');
  return `${header}.${body}.${sig}`;
}

test('unlinked Manager session receives deny-all access to factory records and mutations', async () => {
  const prevNodeEnv = process.env.NODE_ENV;
  const prevRequireAuth = process.env.GUARDIAN_REQUIRE_AUTH;
  process.env.NODE_ENV = 'development';
  process.env.GUARDIAN_REQUIRE_AUTH = 'true';

  const stamp = Date.now();
  const fac1InvId = `INV-UNLINK-MGR-${stamp}`;
  const fac1AprId = `APR-UNLINK-MGR-${stamp}`;
  const fac1ResId = `RES-UNLINK-MGR-${stamp}`;

  saveInvestigation({
    id: fac1InvId,
    query: 'Spindle issue',
    problemDescription: 'FAC-001 spindle vibration',
    affectedMachine: 'M001',
    machineStatus: 'Warning',
    productionImpact: 'Moderate',
    maintenanceHistorySummary: 'Overdue PM',
    incidentHistorySummary: '1 alert',
    predictiveMaintenanceSummary: 'N/A',
    priority: 'P2',
    riskLevel: 'medium',
    agentsInvolved: ['maintenance'],
    status: 'open',
    confirmedFacts: [],
    modelPredictions: [],
    aiHypotheses: [],
    sopReferences: [],
    recommendedNextSteps: [],
    executionTrace: [],
    factoryId: 'FAC-001',
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
  });
  saveApprovalItem({
    id: fac1AprId,
    recommendationId: 'REC-1',
    investigationId: fac1InvId,
    actionType: 'work_order',
    title: 'FAC-001 draft',
    targetMachine: 'M001',
    priority: 'P2',
    riskLevel: 'medium',
    suggestedAssignee: null,
    summary: 'Inspect spindle',
    reason: 'Vibration spike',
    steps: ['Inspect'],
    targetTable: 'work_orders',
    proposedFields: { factory_id: 'FAC-001' },
    status: 'pending',
    reviewedBy: null,
    reviewNotes: null,
    reviewedAt: null,
    factoryId: 'FAC-001',
    executionResult: null,
    createdAt: new Date().toISOString(),
  });
  saveResolutionRecord({
    id: fac1ResId,
    approvalItemId: fac1AprId,
    investigationId: fac1InvId,
    actionType: 'work_order',
    title: 'FAC-001 WO',
    targetMachine: 'M001',
    assignedTechnician: null,
    factoryId: 'FAC-001',
    workOrderRef: `WO-${stamp}`,
    taskStatus: 'approved',
    workflowStatus: 'assigned',
    verificationStatus: 'verification_pending',
    verificationDetails: 'Pending',
    lastVerifiedAt: null,
    followUpRecommendation: null,
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
  });

  const unlinkedMgr = createVerifiedPasscodeSession('manager', 'Unlinked Manager', null, undefined);
  const { server, baseUrl } = await startTestServer();
  const authHeaders = {
    'Content-Type': 'application/json',
    Authorization: `Bearer ${unlinkedMgr.token}`,
  };

  try {
    // Store & Supabase query helpers deny-all
    assert.equal(matchesFactoryScope('FAC-001', DENY_ALL_FACTORY_SCOPE), false);
    assert.equal(matchesFactoryScope(null, DENY_ALL_FACTORY_SCOPE), false);
    assert.equal(getInvestigations(DENY_ALL_FACTORY_SCOPE).length, 0);
    assert.equal(getResolutionRecords(DENY_ALL_FACTORY_SCOPE).length, 0);
    assert.equal(getConversationSummaries(DENY_ALL_FACTORY_SCOPE).length, 0);
    const domainBlocked = await queryDomainTable('machines', { factoryFilter: DENY_ALL_FACTORY_SCOPE });
    assert.equal(domainBlocked.rows.length, 0);
    assert.equal(domainBlocked.totalCount, 0);
    const sopBlocked = await querySopsFromSupabase('spindle', undefined, DENY_ALL_FACTORY_SCOPE);
    assert.equal(sopBlocked.references.length, 0);
    const docBlocked = await queryRagDocumentsFromSupabase('spindle', undefined, 4, DENY_ALL_FACTORY_SCOPE);
    assert.equal(docBlocked.references.length, 0);
    const techsBlocked = await fetchFactoryTechnicians(DENY_ALL_FACTORY_SCOPE);
    assert.equal(techsBlocked.length, 0);

    // HTTP list endpoints return empty sets for unlinked Manager
    const invList = await (await fetch(`${baseUrl}/api/guardian/investigations`, { headers: authHeaders })).json() as { investigations: unknown[] };
    assert.equal(invList.investigations.length, 0);
    const aprList = await (await fetch(`${baseUrl}/api/guardian/approvals`, { headers: authHeaders })).json() as { approvals: unknown[] };
    assert.equal(aprList.approvals.length, 0);
    const resList = await (await fetch(`${baseUrl}/api/guardian/resolutions`, { headers: authHeaders })).json() as { resolutions: unknown[] };
    assert.equal(resList.resolutions.length, 0);
    const techList = await (await fetch(`${baseUrl}/api/guardian/technicians`, { headers: authHeaders })).json() as { technicians: unknown[] };
    assert.equal(techList.technicians.length, 0);

    // HTTP direct-ID read & mutation endpoints return 403
    assert.equal(
      (await fetch(`${baseUrl}/api/guardian/investigations/${fac1InvId}`, { headers: authHeaders })).status,
      403
    );
    assert.equal(
      (await fetch(`${baseUrl}/api/guardian/approvals/${fac1AprId}/decision`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({ decision: 'approve' }),
      })).status,
      403
    );
    assert.equal(
      (await fetch(`${baseUrl}/api/guardian/conversations`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({ title: 'Should block' }),
      })).status,
      403
    );
    assert.equal(
      (await fetch(`${baseUrl}/api/guardian/chat`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({ message: 'List machines' }),
      })).status,
      403
    );
    assert.equal(
      (await fetch(`${baseUrl}/api/guardian/monitoring/run-now`, {
        method: 'POST',
        headers: authHeaders,
      })).status,
      403
    );
  } finally {
    revokeSession({ headers: { authorization: `Bearer ${unlinkedMgr.token}` } } as unknown as express.Request);
    await new Promise<void>((resolve) => server.close(() => resolve()));
    if (prevNodeEnv === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = prevNodeEnv;
    if (prevRequireAuth === undefined) delete process.env.GUARDIAN_REQUIRE_AUTH;
    else process.env.GUARDIAN_REQUIRE_AUTH = prevRequireAuth;
  }
});

test('unlinked Technician session cannot list or modify work orders', async () => {
  const prevNodeEnv = process.env.NODE_ENV;
  const prevRequireAuth = process.env.GUARDIAN_REQUIRE_AUTH;
  process.env.NODE_ENV = 'development';
  process.env.GUARDIAN_REQUIRE_AUTH = 'true';

  const resId = `RES-UNLINK-TECH-${Date.now()}`;
  saveResolutionRecord({
    id: resId,
    approvalItemId: 'APR-TECH',
    investigationId: 'INV-TECH',
    actionType: 'work_order',
    title: 'Scoped work order',
    targetMachine: 'M002',
    assignedTechnician: null,
    assignedTechnicianId: null,
    factoryId: 'FAC-001',
    workOrderRef: `WO-TECH-${Date.now()}`,
    taskStatus: 'approved',
    workflowStatus: 'assigned',
    verificationStatus: 'verification_pending',
    verificationDetails: 'Pending',
    lastVerifiedAt: null,
    followUpRecommendation: null,
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
  });

  const unlinkedTech = createVerifiedPasscodeSession('technician', 'Unlinked Tech', null, undefined);
  const { server, baseUrl } = await startTestServer();
  const headers = {
    'Content-Type': 'application/json',
    Authorization: `Bearer ${unlinkedTech.token}`,
  };

  try {
    const listResp = await fetch(`${baseUrl}/api/guardian/technician/work-orders`, { headers });
    assert.equal(listResp.status, 200);
    const listBody = (await listResp.json()) as { workOrders: unknown[] };
    assert.equal(listBody.workOrders.length, 0);

    const updateResp = await fetch(`${baseUrl}/api/guardian/technician/work-orders/${resId}/update`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ workflowStatus: 'accepted' }),
    });
    assert.equal(updateResp.status, 403);
  } finally {
    revokeSession({ headers: { authorization: `Bearer ${unlinkedTech.token}` } } as unknown as express.Request);
    await new Promise<void>((resolve) => server.close(() => resolve()));
    if (prevNodeEnv === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = prevNodeEnv;
    if (prevRequireAuth === undefined) delete process.env.GUARDIAN_REQUIRE_AUTH;
    else process.env.GUARDIAN_REQUIRE_AUTH = prevRequireAuth;
  }
});

test('FAC-001 users cannot read or modify FAC-002 records across endpoints', async () => {
  const stamp = Date.now();
  const conv2 = createConversation('FAC-002 Thread', 'M200', { factoryId: 'FAC-002', ownerUserId: 'u-f2' });
  const inv2Id = `INV-F2-${stamp}`;
  const apr2Id = `APR-F2-${stamp}`;
  const res2Id = `RES-F2-${stamp}`;
  const ntf2Id = `NTF-F2-${stamp}`;
  const alt2Id = `ALT-F2-${stamp}`;

  saveInvestigation({
    id: inv2Id,
    query: 'FAC-002 query',
    problemDescription: 'FAC-002 fault',
    affectedMachine: 'M200',
    machineStatus: 'Critical',
    productionImpact: 'High',
    maintenanceHistorySummary: 'None',
    incidentHistorySummary: 'None',
    predictiveMaintenanceSummary: 'N/A',
    priority: 'P1',
    riskLevel: 'high',
    agentsInvolved: ['incident'],
    status: 'open',
    confirmedFacts: [],
    modelPredictions: [],
    aiHypotheses: [],
    sopReferences: [],
    recommendedNextSteps: [],
    executionTrace: [],
    factoryId: 'FAC-002',
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
  });
  saveApprovalItem({
    id: apr2Id,
    recommendationId: 'REC-F2',
    investigationId: inv2Id,
    actionType: 'work_order',
    title: 'FAC-002 secret approval',
    targetMachine: 'M200',
    priority: 'P1',
    riskLevel: 'high',
    suggestedAssignee: null,
    summary: 'FAC-002 repair',
    reason: 'Critical fault',
    steps: ['Lock out'],
    targetTable: 'work_orders',
    proposedFields: { factory_id: 'FAC-002' },
    status: 'pending',
    reviewedBy: null,
    reviewNotes: null,
    reviewedAt: null,
    factoryId: 'FAC-002',
    executionResult: null,
    createdAt: new Date().toISOString(),
  });
  saveResolutionRecord({
    id: res2Id,
    approvalItemId: apr2Id,
    investigationId: inv2Id,
    actionType: 'work_order',
    title: 'FAC-002 WO',
    targetMachine: 'M200',
    assignedTechnician: null,
    factoryId: 'FAC-002',
    workOrderRef: `WO-F2-${stamp}`,
    taskStatus: 'approved',
    workflowStatus: 'assigned',
    verificationStatus: 'verification_pending',
    verificationDetails: 'Pending',
    lastVerifiedAt: null,
    followUpRecommendation: null,
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
  });
  saveNotification({
    id: ntf2Id,
    recipientUserId: 'u-f2',
    recipientName: 'FAC-002 Tech',
    recipientRole: 'technician',
    factoryId: 'FAC-002',
    channel: 'in_app',
    title: 'FAC-002 Alert',
    message: 'Internal FAC-002 message',
    priority: 'P1',
    relatedResolutionId: res2Id,
    relatedWorkOrderId: null,
    status: 'delivered',
    supabaseSynced: false,
    failureReason: null,
    isRead: false,
    readAt: null,
    createdAt: new Date().toISOString(),
  });
  saveMonitoringAlert({
    id: alt2Id,
    dedupKey: `dedup-f2-${stamp}`,
    category: 'machine_health',
    severity: 'critical',
    machineId: 'M200',
    factoryId: 'FAC-002',
    title: 'FAC-002 Machine Alert',
    details: 'Confidential FAC-002 details',
    status: 'active',
    linkedInvestigationId: inv2Id,
    linkedApprovalId: apr2Id,
    detectedAt: new Date().toISOString(),
    lastSeenAt: new Date().toISOString(),
    occurrences: 1,
  });

  const f1Mgr = createBridgeSession('u-f1-mgr', 'FAC-001 Manager', {
    ragRole: 'MANAGER_SUPERVISOR',
    factoryId: 'FAC-001',
    factoryScope: 'SINGLE_FACTORY',
  });
  const { server, baseUrl } = await startTestServer();
  const headers = {
    'Content-Type': 'application/json',
    Authorization: `Bearer ${f1Mgr.token}`,
  };

  try {
    // List isolation
    const invs = (await (await fetch(`${baseUrl}/api/guardian/investigations`, { headers })).json()) as { investigations: Array<{ id: string }> };
    assert.equal(invs.investigations.some((i) => i.id === inv2Id), false);
    const aprs = (await (await fetch(`${baseUrl}/api/guardian/approvals`, { headers })).json()) as { approvals: Array<{ id: string }> };
    assert.equal(aprs.approvals.some((a) => a.id === apr2Id), false);
    const ress = (await (await fetch(`${baseUrl}/api/guardian/resolutions`, { headers })).json()) as { resolutions: Array<{ id: string }> };
    assert.equal(ress.resolutions.some((r) => r.id === res2Id), false);
    const ntfs = (await (await fetch(`${baseUrl}/api/guardian/notifications`, { headers })).json()) as { notifications: Array<{ id: string }> };
    assert.equal(ntfs.notifications.some((n) => n.id === ntf2Id), false);
    const mon = (await (await fetch(`${baseUrl}/api/guardian/monitoring/status`, { headers })).json()) as { alerts: Array<{ id: string }> };
    assert.equal(mon.alerts.some((a) => a.id === alt2Id), false);

    // Direct-ID cross-factory read & mutation blocks
    assert.equal((await fetch(`${baseUrl}/api/guardian/conversations/${conv2.id}`, { headers })).status, 403);
    assert.equal((await fetch(`${baseUrl}/api/guardian/conversations/${conv2.id}`, { method: 'DELETE', headers })).status, 403);
    assert.equal((await fetch(`${baseUrl}/api/guardian/investigations/${inv2Id}`, { headers })).status, 403);
    assert.equal((await fetch(`${baseUrl}/api/guardian/resolutions/${res2Id}/report`, { headers })).status, 403);
    assert.equal(
      (await fetch(`${baseUrl}/api/guardian/approvals/${apr2Id}/decision`, {
        method: 'POST',
        headers,
        body: JSON.stringify({ decision: 'approve' }),
      })).status,
      403
    );
    assert.equal(
      (await fetch(`${baseUrl}/api/guardian/approvals/${apr2Id}`, {
        method: 'PATCH',
        headers,
        body: JSON.stringify({ title: 'Cross-factory edit' }),
      })).status,
      403
    );
    assert.equal(
      (await fetch(`${baseUrl}/api/guardian/technician/work-orders/${res2Id}/update`, {
        method: 'POST',
        headers,
        body: JSON.stringify({ workflowStatus: 'accepted' }),
      })).status,
      403
    );
    assert.equal(
      (await fetch(`${baseUrl}/api/guardian/notifications/${ntf2Id}/read`, { method: 'PATCH', headers })).status,
      403
    );
    assert.equal(
      (await fetch(`${baseUrl}/api/guardian/monitoring/alerts/${alt2Id}/resolve`, { method: 'POST', headers })).status,
      403
    );
  } finally {
    revokeSession({ headers: { authorization: `Bearer ${f1Mgr.token}` } } as unknown as express.Request);
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test('only verified SUPER_ADMIN bridge session gets GLOBAL scope; unlinked or passcode sessions never do', () => {
  const prevNodeEnv = process.env.NODE_ENV;
  const prevRequireAuth = process.env.GUARDIAN_REQUIRE_AUTH;
  process.env.NODE_ENV = 'production';
  process.env.GUARDIAN_REQUIRE_AUTH = 'false';

  try {
    assert.equal(getFactoryFilter(null), DENY_ALL_FACTORY_SCOPE);
    assert.equal(getFactoryFilter(undefined), DENY_ALL_FACTORY_SCOPE);

    const fakeSuperPasscode = {
      tokenHash: 'h-fake',
      role: 'manager' as const,
      operatorName: 'Spoofed',
      userId: 'u-1',
      ragRole: 'SUPER_ADMIN' as const,
      factoryId: null,
      factoryScope: 'GLOBAL' as const,
      authSource: 'passcode' as const,
      externalSessionId: null,
      createdAt: Date.now(),
      expiresAt: Date.now() + 60_000,
    };
    assert.equal(hasVerifiedGlobalScope(fakeSuperPasscode), false);
    assert.equal(getFactoryFilter(fakeSuperPasscode), DENY_ALL_FACTORY_SCOPE);
    assert.equal(requireSessionFactoryAccess(fakeSuperPasscode, 'FAC-001'), false);

    const bridgeManagerNoFactory = {
      ...fakeSuperPasscode,
      ragRole: 'MANAGER_SUPERVISOR' as const,
      authSource: 'factoryops_bridge' as const,
    };
    assert.equal(hasVerifiedGlobalScope(bridgeManagerNoFactory), false);
    assert.equal(getFactoryFilter(bridgeManagerNoFactory), DENY_ALL_FACTORY_SCOPE);

    const verifiedSuperBridge = {
      ...fakeSuperPasscode,
      authSource: 'factoryops_bridge' as const,
    };
    assert.equal(hasVerifiedGlobalScope(verifiedSuperBridge), true);
    assert.equal(getFactoryFilter(verifiedSuperBridge), null);
    assert.equal(requireSessionFactoryAccess(verifiedSuperBridge, 'FAC-001'), true);
    assert.equal(requireSessionFactoryAccess(verifiedSuperBridge, 'FAC-002'), true);
  } finally {
    if (prevNodeEnv === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = prevNodeEnv;
    if (prevRequireAuth === undefined) delete process.env.GUARDIAN_REQUIRE_AUTH;
    else process.env.GUARDIAN_REQUIRE_AUTH = prevRequireAuth;
  }
});

test('shared approval and technician passcodes cannot authenticate or claim in production', async () => {
  const prevNodeEnv = process.env.NODE_ENV;
  const prevMgrPass = process.env.GUARDIAN_APPROVAL_PASSCODE;
  const prevTechPass = process.env.GUARDIAN_TECHNICIAN_PASSCODE;

  process.env.NODE_ENV = 'production';
  process.env.GUARDIAN_APPROVAL_PASSCODE = 'ValidMgrPass!123';
  process.env.GUARDIAN_TECHNICIAN_PASSCODE = 'ValidTechPass!123';

  const { server, baseUrl } = await startTestServer();
  try {
    const statusRes = await (await fetch(`${baseUrl}/api/guardian/auth/status`)).json() as {
      isProduction: boolean;
      passcodeAuthAllowed: boolean;
    };
    assert.equal(statusRes.isProduction, true);
    assert.equal(statusRes.passcodeAuthAllowed, false);

    const attempts = [
      { path: '/api/guardian/auth/login', body: { passcode: 'ValidMgrPass!123', operatorName: 'Manager' } },
      { path: '/api/guardian/auth/claim', body: { passcode: 'NewMgrPass!123', operatorName: 'Manager' } },
      { path: '/api/guardian/auth/technician/login', body: { passcode: 'ValidTechPass!123', operatorName: 'Tech' } },
      { path: '/api/guardian/auth/technician/claim', body: { passcode: 'NewTechPass!123', operatorName: 'Tech' } },
    ];
    for (const attempt of attempts) {
      const resp = await fetch(`${baseUrl}${attempt.path}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(attempt.body),
      });
      assert.equal(resp.status, 403, `${attempt.path} must return 403 in production`);
    }
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    if (prevNodeEnv === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = prevNodeEnv;
    if (prevMgrPass === undefined) delete process.env.GUARDIAN_APPROVAL_PASSCODE;
    else process.env.GUARDIAN_APPROVAL_PASSCODE = prevMgrPass;
    if (prevTechPass === undefined) delete process.env.GUARDIAN_TECHNICIAN_PASSCODE;
    else process.env.GUARDIAN_TECHNICIAN_PASSCODE = prevTechPass;
  }
});

test('shared passcode endpoints reject profile impersonation (userId) even in development', async () => {
  const prevNodeEnv = process.env.NODE_ENV;
  const prevMgrPass = process.env.GUARDIAN_APPROVAL_PASSCODE;
  const prevTechPass = process.env.GUARDIAN_TECHNICIAN_PASSCODE;

  process.env.NODE_ENV = 'development';
  process.env.GUARDIAN_APPROVAL_PASSCODE = 'DevMgrPass!123';
  process.env.GUARDIAN_TECHNICIAN_PASSCODE = 'DevTechPass!123';

  const { server, baseUrl } = await startTestServer();
  try {
    const attempts = [
      { path: '/api/guardian/auth/login', body: { passcode: 'DevMgrPass!123', userId: 'USR-007' } },
      { path: '/api/guardian/auth/claim', body: { passcode: 'DevMgrPass!123', userId: 'USR-001' } },
      { path: '/api/guardian/auth/technician/login', body: { passcode: 'DevTechPass!123', userId: 'USR-012' } },
      { path: '/api/guardian/auth/technician/claim', body: { passcode: 'DevTechPass!123', userId: 'USR-012' } },
    ];
    for (const attempt of attempts) {
      const resp = await fetch(`${baseUrl}${attempt.path}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(attempt.body),
      });
      assert.equal(resp.status, 403, `${attempt.path} must reject userId profile binding`);
    }
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    if (prevNodeEnv === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = prevNodeEnv;
    if (prevMgrPass === undefined) delete process.env.GUARDIAN_APPROVAL_PASSCODE;
    else process.env.GUARDIAN_APPROVAL_PASSCODE = prevMgrPass;
    if (prevTechPass === undefined) delete process.env.GUARDIAN_TECHNICIAN_PASSCODE;
    else process.env.GUARDIAN_TECHNICIAN_PASSCODE = prevTechPass;
  }
});

test('invalid, expired, wrong-audience/issuer, and revoked SSO bridge tokens are rejected', async () => {
  const secret = 'test-bridge-secret-value-at-least-32-chars';
  const nowSec = Math.floor(Date.now() / 1000);

  const expired = signTestBridgeJwt(
    { sub: 'USR-007', iss: 'factoryops-app', aud: 'factoryops-guardian', exp: nowSec - 10 },
    secret
  );
  assert.equal(
    verifyFactoryOpsBridgeJwt(expired, { secret, issuer: 'factoryops-app', audience: 'factoryops-guardian' }).valid,
    false
  );

  const wrongSig = signTestBridgeJwt(
    { sub: 'USR-007', iss: 'factoryops-app', aud: 'factoryops-guardian', exp: nowSec + 300 },
    'different-wrong-secret'
  );
  assert.equal(
    verifyFactoryOpsBridgeJwt(wrongSig, { secret, issuer: 'factoryops-app', audience: 'factoryops-guardian' }).valid,
    false
  );

  const wrongIss = signTestBridgeJwt(
    { sub: 'USR-007', iss: 'evil-issuer', aud: 'factoryops-guardian', exp: nowSec + 300 },
    secret
  );
  assert.equal(
    verifyFactoryOpsBridgeJwt(wrongIss, { secret, issuer: 'factoryops-app', audience: 'factoryops-guardian' }).valid,
    false
  );

  const wrongAud = signTestBridgeJwt(
    { sub: 'USR-007', iss: 'factoryops-app', aud: 'other-service', exp: nowSec + 300 },
    secret
  );
  assert.equal(
    verifyFactoryOpsBridgeJwt(wrongAud, { secret, issuer: 'factoryops-app', audience: 'factoryops-guardian' }).valid,
    false
  );

  const noneAlg = signTestBridgeJwt(
    { sub: 'USR-007', iss: 'factoryops-app', aud: 'factoryops-guardian', exp: nowSec + 300 },
    secret,
    'none'
  );
  assert.equal(
    verifyFactoryOpsBridgeJwt(noneAlg, { secret, issuer: 'factoryops-app', audience: 'factoryops-guardian' }).valid,
    false
  );

  const prevNodeEnv = process.env.NODE_ENV;
  const prevSecret = process.env.FACTORYOPS_BRIDGE_JWT_SECRET;
  process.env.NODE_ENV = 'production';
  process.env.FACTORYOPS_BRIDGE_JWT_SECRET = secret;

  const { server, baseUrl } = await startTestServer();
  try {
    const expiredResp = await fetch(`${baseUrl}/api/guardian/auth/bridge`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ bridgeToken: expired }),
    });
    assert.equal(expiredResp.status, 401);

    const extSession = createBridgeSession(
      'USR-007',
      'Revocable Manager',
      { ragRole: 'MANAGER_SUPERVISOR', factoryId: 'FAC-001', factoryScope: 'SINGLE_FACTORY' },
      'ext-revoke-sid-99'
    );
    assert.equal(
      (await fetch(`${baseUrl}/api/guardian/approvals`, {
        headers: { Authorization: `Bearer ${extSession.token}` },
      })).status,
      200
    );
    assert.equal(revokeSessionsByExternalId('ext-revoke-sid-99'), 1);
    assert.equal(
      (await fetch(`${baseUrl}/api/guardian/approvals`, {
        headers: { Authorization: `Bearer ${extSession.token}` },
      })).status,
      401
    );
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    if (prevNodeEnv === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = prevNodeEnv;
    if (prevSecret === undefined) delete process.env.FACTORYOPS_BRIDGE_JWT_SECRET;
    else process.env.FACTORYOPS_BRIDGE_JWT_SECRET = prevSecret;
  }
});

test('production SSO bridge resolves authoritative role and factory from DB users table and ignores forged JWT claims', async () => {
  const secret = 'test-bridge-sso-secret-32-characters-long';
  const prevNodeEnv = process.env.NODE_ENV;
  const prevSecret = process.env.FACTORYOPS_BRIDGE_JWT_SECRET;
  const prevUrl = process.env.SUPABASE_URL;
  const prevKey = process.env.SUPABASE_SERVICE_ROLE_KEY;
  const prevFetch = globalThis.fetch;

  process.env.NODE_ENV = 'production';
  process.env.FACTORYOPS_BRIDGE_JWT_SECRET = secret;
  process.env.SUPABASE_URL = 'https://mock-factoryops.supabase.co';
  process.env.SUPABASE_SERVICE_ROLE_KEY = 'mock-service-role-key';

  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    if (url.startsWith('https://mock-factoryops.supabase.co/rest/v1/users')) {
      return new Response(
        JSON.stringify([
          {
            id: 'USR-MGR-F1',
            name: 'Live DB Manager',
            role: 'MANAGER_SUPERVISOR',
            factory_id: 'FAC-001',
            factory_name: 'Plant One',
            status: 'Active',
          },
        ]),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }
    if (url === 'https://mock-factoryops.supabase.co/rest/v1/') {
      return new Response(
        JSON.stringify({
          definitions: {
            users: {
              properties: {
                id: { type: 'string' },
                name: { type: 'string' },
                role: { type: 'string' },
                factory_id: { type: 'string' },
                factory_name: { type: 'string' },
                status: { type: 'string' },
              },
            },
          },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }
    if (url.startsWith('https://mock-factoryops.supabase.co/rest/v1/')) {
      return new Response(JSON.stringify([]), {
        status: 200,
        headers: { 'Content-Type': 'application/json', 'Content-Range': '0-0/0' },
      });
    }
    return prevFetch(input, init);
  }) as typeof fetch;

  await discoverFactoryOpsSchema(true);
  const { server, baseUrl } = await startTestServer();
  try {
    const nowSec = Math.floor(Date.now() / 1000);
    // Attempt privilege escalation inside JWT payload — must be ignored!
    const forgedJwt = signTestBridgeJwt(
      {
        sub: 'USR-MGR-F1',
        iss: 'factoryops-app',
        aud: 'factoryops-guardian',
        exp: nowSec + 300,
        role: 'SUPER_ADMIN',
        factory_id: null,
        factory_scope: 'GLOBAL',
        sid: 'sso-live-mock-1',
      },
      secret
    );

    const resp = await fetch(`${baseUrl}/api/guardian/auth/bridge`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ bridgeToken: forgedJwt }),
    });
    assert.equal(resp.status, 200);
    const body = (await resp.json()) as {
      token: string;
      userId: string;
      operatorName: string;
      role: string;
      ragRole: string;
      factoryId: string | null;
      factoryScope: string;
      authSource: string;
    };
    assert.equal(body.userId, 'USR-MGR-F1');
    assert.equal(body.operatorName, 'Live DB Manager');
    assert.equal(body.role, 'manager');
    assert.equal(body.ragRole, 'MANAGER_SUPERVISOR');
    assert.equal(body.factoryId, 'FAC-001');
    assert.equal(body.factoryScope, 'SINGLE_FACTORY');
    assert.equal(body.authSource, 'factoryops_bridge');

    revokeSession({ headers: { authorization: `Bearer ${body.token}` } } as unknown as express.Request);
  } finally {
    globalThis.fetch = prevFetch;
    await new Promise<void>((resolve) => server.close(() => resolve()));
    if (prevNodeEnv === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = prevNodeEnv;
    if (prevSecret === undefined) delete process.env.FACTORYOPS_BRIDGE_JWT_SECRET;
    else process.env.FACTORYOPS_BRIDGE_JWT_SECRET = prevSecret;
    if (prevUrl === undefined) delete process.env.SUPABASE_URL;
    else process.env.SUPABASE_URL = prevUrl;
    if (prevKey === undefined) delete process.env.SUPABASE_SERVICE_ROLE_KEY;
    else process.env.SUPABASE_SERVICE_ROLE_KEY = prevKey;
  }
});

test('approval and technician RBAC ownership rules remain intact', async () => {
  const stamp = Date.now();
  const aprId = `APR-RBAC-${stamp}`;
  const resId = `RES-RBAC-${stamp}`;

  saveApprovalItem({
    id: aprId,
    recommendationId: 'REC-RBAC',
    investigationId: 'INV-RBAC',
    actionType: 'work_order',
    title: 'RBAC Draft',
    targetMachine: 'M001',
    priority: 'P2',
    riskLevel: 'medium',
    suggestedAssignee: null,
    summary: 'Inspect line',
    reason: 'Routine check',
    steps: ['Check belt'],
    targetTable: 'work_orders',
    proposedFields: { factory_id: 'FAC-001' },
    status: 'pending',
    reviewedBy: null,
    reviewNotes: null,
    reviewedAt: null,
    factoryId: 'FAC-001',
    executionResult: null,
    createdAt: new Date().toISOString(),
  });
  saveResolutionRecord({
    id: resId,
    approvalItemId: aprId,
    investigationId: 'INV-RBAC',
    actionType: 'work_order',
    title: 'Assigned to Tech A',
    targetMachine: 'M001',
    assignedTechnician: 'Tech A',
    assignedTechnicianId: 'USR-TECH-A',
    factoryId: 'FAC-001',
    workOrderRef: `WO-RBAC-${stamp}`,
    taskStatus: 'approved',
    workflowStatus: 'assigned',
    verificationStatus: 'verification_pending',
    verificationDetails: 'Pending',
    lastVerifiedAt: null,
    followUpRecommendation: null,
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
  });

  const techB = createBridgeSession('USR-TECH-B', 'Tech B', {
    ragRole: 'TECHNICIAN',
    factoryId: 'FAC-001',
    factoryScope: 'SINGLE_FACTORY',
  });
  const techA = createBridgeSession('USR-TECH-A', 'Tech A', {
    ragRole: 'TECHNICIAN',
    factoryId: 'FAC-001',
    factoryScope: 'SINGLE_FACTORY',
  });
  const mgr = createBridgeSession('USR-MGR-A', 'Manager A', {
    ragRole: 'MANAGER_SUPERVISOR',
    factoryId: 'FAC-001',
    factoryScope: 'SINGLE_FACTORY',
  });

  const { server, baseUrl } = await startTestServer();
  try {
    // Technician cannot approve drafts (403)
    const techApprove = await fetch(`${baseUrl}/api/guardian/approvals/${aprId}/decision`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${techA.token}` },
      body: JSON.stringify({ decision: 'approve' }),
    });
    assert.equal(techApprove.status, 403);

    // Technician B cannot update work order assigned to Technician A (403)
    const techBUpdate = await fetch(`${baseUrl}/api/guardian/technician/work-orders/${resId}/update`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${techB.token}` },
      body: JSON.stringify({ workflowStatus: 'accepted' }),
    });
    assert.equal(techBUpdate.status, 403);

    // Assigned Technician A can accept their own work order (200)
    const techAUpdate = await fetch(`${baseUrl}/api/guardian/technician/work-orders/${resId}/update`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${techA.token}` },
      body: JSON.stringify({ workflowStatus: 'accepted' }),
    });
    assert.equal(techAUpdate.status, 200);

    // Same-factory Manager can edit draft (200)
    const mgrEdit = await fetch(`${baseUrl}/api/guardian/approvals/${aprId}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${mgr.token}` },
      body: JSON.stringify({ title: 'Updated RBAC Draft' }),
    });
    assert.equal(mgrEdit.status, 200);
  } finally {
    revokeSession({ headers: { authorization: `Bearer ${techB.token}` } } as unknown as express.Request);
    revokeSession({ headers: { authorization: `Bearer ${techA.token}` } } as unknown as express.Request);
    revokeSession({ headers: { authorization: `Bearer ${mgr.token}` } } as unknown as express.Request);
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test('SSO bridge emits GUARDIAN_READY to exact parent origin (never *) and re-emits on reload', () => {
  const sent: Array<{ message: unknown; targetOrigin: string }> = [];
  const fakeParent = {
    postMessage: (message: unknown, targetOrigin: string) => {
      sent.push({ message, targetOrigin });
    },
  };
  const fakeSelf = { name: 'guardian-iframe' };

  const origins = resolveTrustedParentOrigins('https://factoryops.ai.studio, *, invalid-url');
  assert.deepEqual(origins, [DEFAULT_TRUSTED_PARENT_ORIGIN]);

  const firstMount = createSsoBridgeController({
    trustedOrigins: origins,
    parentWindow: fakeParent,
    selfWindow: fakeSelf,
    loginWithBridgeToken: async () => ({ token: 'sess-1' }),
    onAuthenticated: () => undefined,
    onLogout: () => undefined,
  });
  const firstTargets = firstMount.sendReady();
  assert.deepEqual(firstTargets, ['https://factoryops.ai.studio']);
  assert.deepEqual(sent, [
    { message: { type: GUARDIAN_READY_EVENT }, targetOrigin: 'https://factoryops.ai.studio' },
  ]);
  firstMount.dispose();

  // Simulated iframe reload creates a new controller and emits a fresh ready signal
  const secondMount = createSsoBridgeController({
    trustedOrigins: origins,
    parentWindow: fakeParent,
    selfWindow: fakeSelf,
    loginWithBridgeToken: async () => ({ token: 'sess-2' }),
    onAuthenticated: () => undefined,
    onLogout: () => undefined,
  });
  secondMount.sendReady();
  assert.equal(sent.length, 2);
  assert.equal(sent[1].targetOrigin, 'https://factoryops.ai.studio');
  secondMount.dispose();

  // Top-level standalone load (parent === self) does not emit postMessage
  const standalone = createSsoBridgeController({
    trustedOrigins: origins,
    parentWindow: fakeSelf as unknown as typeof fakeParent,
    selfWindow: fakeSelf,
    loginWithBridgeToken: async () => ({ token: 'sess-3' }),
    onAuthenticated: () => undefined,
    onLogout: () => undefined,
  });
  assert.deepEqual(standalone.sendReady(), []);
  assert.equal(sent.length, 2);
  standalone.dispose();
});

test('SSO bridge accepts GUARDIAN_SSO_TOKEN, passes data.token to loginWithBridgeToken, ignores legacy event, and blocks duplicates', async () => {
  const fakeParent = { postMessage: () => undefined };
  const fakeSelf = { name: 'guardian-iframe' };
  const receivedTokens: string[] = [];
  const authenticatedSessions: Array<{ token: string }> = [];

  const controller = createSsoBridgeController({
    trustedOrigins: ['https://factoryops.ai.studio'],
    parentWindow: fakeParent,
    selfWindow: fakeSelf,
    loginWithBridgeToken: async (token) => {
      receivedTokens.push(token);
      return { token: `guardian-session-${receivedTokens.length}` };
    },
    onAuthenticated: (session) => {
      authenticatedSessions.push(session);
    },
    onLogout: () => undefined,
  });

  // Legacy event name/field must be ignored
  const legacyHandled = await controller.handleMessage({
    origin: 'https://factoryops.ai.studio',
    source: fakeParent,
    data: { type: 'FACTORYOPS_AUTH_BRIDGE', bridgeToken: 'legacy-token-should-not-be-accepted' },
  });
  assert.equal(legacyHandled, false);
  assert.equal(receivedTokens.length, 0);

  // Exact GUARDIAN_SSO_TOKEN using data.token is accepted
  const jwt = 'header.payload.signature-token-value';
  const accepted = await controller.handleMessage({
    origin: 'https://factoryops.ai.studio',
    source: fakeParent,
    data: { type: GUARDIAN_SSO_TOKEN_EVENT, token: `  ${jwt}  `, expiresIn: 60 },
  });
  assert.equal(accepted, true);
  assert.deepEqual(receivedTokens, [jwt]);
  assert.equal(authenticatedSessions.length, 1);

  // Duplicate delivery of identical bridge JWT is suppressed
  const duplicate = await controller.handleMessage({
    origin: 'https://factoryops.ai.studio',
    source: fakeParent,
    data: { type: GUARDIAN_SSO_TOKEN_EVENT, token: jwt, expiresIn: 60 },
  });
  assert.equal(duplicate, false);
  assert.equal(receivedTokens.length, 1);

  controller.dispose();
});

test('SSO bridge rejects incorrect origins, incorrect event sources, and empty/non-string tokens', async () => {
  const fakeParent = { postMessage: () => undefined };
  const fakeOtherWindow = { postMessage: () => undefined };
  const fakeSelf = { name: 'guardian-iframe' };
  let loginCalls = 0;
  let logoutCalls = 0;

  const controller = createSsoBridgeController({
    trustedOrigins: ['https://factoryops.ai.studio'],
    parentWindow: fakeParent,
    selfWindow: fakeSelf,
    loginWithBridgeToken: async () => {
      loginCalls += 1;
      return { token: 'should-never-happen' };
    },
    onAuthenticated: () => undefined,
    onLogout: () => {
      logoutCalls += 1;
    },
  });

  const rejectedEvents = [
    { origin: 'https://evil.example', source: fakeParent, data: { type: GUARDIAN_SSO_TOKEN_EVENT, token: 'abc.def.ghi' } },
    { origin: 'https://factoryops.ai.studio.evil.com', source: fakeParent, data: { type: GUARDIAN_SSO_TOKEN_EVENT, token: 'abc.def.ghi' } },
    { origin: 'http://factoryops.ai.studio', source: fakeParent, data: { type: GUARDIAN_SSO_TOKEN_EVENT, token: 'abc.def.ghi' } },
    { origin: 'https://factoryops.ai.studio', source: fakeOtherWindow, data: { type: GUARDIAN_SSO_TOKEN_EVENT, token: 'abc.def.ghi' } },
    { origin: 'https://factoryops.ai.studio', source: fakeSelf, data: { type: GUARDIAN_SSO_TOKEN_EVENT, token: 'abc.def.ghi' } },
    { origin: 'https://factoryops.ai.studio', source: null, data: { type: GUARDIAN_SSO_TOKEN_EVENT, token: 'abc.def.ghi' } },
    { origin: 'https://factoryops.ai.studio', source: fakeParent, data: { type: GUARDIAN_SSO_TOKEN_EVENT, token: '   ' } },
    { origin: 'https://factoryops.ai.studio', source: fakeParent, data: { type: GUARDIAN_SSO_TOKEN_EVENT, token: 12345 } },
    { origin: 'https://factoryops.ai.studio', source: fakeParent, data: { type: GUARDIAN_SSO_TOKEN_EVENT, bridgeToken: 'wrong-field-name-value' } },
    { origin: 'https://evil.example', source: fakeParent, data: { type: GUARDIAN_LOGOUT_EVENT } },
    { origin: 'https://factoryops.ai.studio', source: fakeOtherWindow, data: { type: GUARDIAN_LOGOUT_EVENT } },
  ];

  for (const evt of rejectedEvents) {
    const handled = await controller.handleMessage(evt);
    assert.equal(handled, false);
  }
  assert.equal(loginCalls, 0);
  assert.equal(logoutCalls, 0);

  controller.dispose();
});

test('SSO bridge handles GUARDIAN_LOGOUT cleanly and rejects invalid/expired tokens on backend', async () => {
  const fakeParent = { postMessage: () => undefined };
  const fakeSelf = { name: 'guardian-iframe' };
  let activeToken: string | null = 'live-session-token';
  let logoutCount = 0;

  const controller = createSsoBridgeController({
    trustedOrigins: ['https://factoryops.ai.studio'],
    parentWindow: fakeParent,
    selfWindow: fakeSelf,
    loginWithBridgeToken: async (token) => {
      if (token === 'expired-jwt-value') {
        throw new Error('Bridge JWT has expired.');
      }
      return { token: 'new-session-token' };
    },
    onAuthenticated: (session) => {
      activeToken = session.token;
    },
    onLogout: () => {
      logoutCount += 1;
      activeToken = null;
    },
  });

  // Legacy logout event ignored
  const legacyLogout = await controller.handleMessage({
    origin: 'https://factoryops.ai.studio',
    source: fakeParent,
    data: { type: 'FACTORYOPS_LOGOUT' },
  });
  assert.equal(legacyLogout, false);
  assert.equal(activeToken, 'live-session-token');

  // Expired token rejected safely without mutating active session
  const expiredAttempt = await controller.handleMessage({
    origin: 'https://factoryops.ai.studio',
    source: fakeParent,
    data: { type: GUARDIAN_SSO_TOKEN_EVENT, token: 'expired-jwt-value', expiresIn: 60 },
  });
  assert.equal(expiredAttempt, false);
  assert.equal(activeToken, 'live-session-token');

  // Exact GUARDIAN_LOGOUT clears session
  const logoutHandled = await controller.handleMessage({
    origin: 'https://factoryops.ai.studio',
    source: fakeParent,
    data: { type: GUARDIAN_LOGOUT_EVENT },
  });
  assert.equal(logoutHandled, true);
  assert.equal(logoutCount, 1);
  assert.equal(activeToken, null);

  controller.dispose();

  // Verify strict CSP frame-ancestors header value matches FactoryOps origin only
  assert.equal(getFrameAncestorsCsp(), 'frame-ancestors https://factoryops.ai.studio');
});

test('RBAC Test A: navigation visibility and role capabilities matrix for all 5 roles', () => {
  assert.deepEqual(getAllowedNavTabs('SUPER_ADMIN'), [
    'overview',
    'chat',
    'investigations',
    'recommendations',
    'approvals',
    'technician',
    'resolutions',
    'activity',
    'schema',
  ]);
  assert.deepEqual(getAllowedNavTabs('ADMIN'), [
    'overview',
    'chat',
    'investigations',
    'recommendations',
    'approvals',
    'technician',
    'resolutions',
    'activity',
    'schema',
  ]);
  assert.deepEqual(getAllowedNavTabs('MANAGER_SUPERVISOR'), [
    'overview',
    'chat',
    'investigations',
    'recommendations',
    'approvals',
    'technician',
    'resolutions',
    'activity',
  ]);
  assert.deepEqual(getAllowedNavTabs('PRODUCTION_PLANNER'), [
    'overview',
    'chat',
    'investigations',
    'recommendations',
    'resolutions',
    'activity',
  ]);
  assert.deepEqual(getAllowedNavTabs('TECHNICIAN'), [
    'overview',
    'chat',
    'technician',
    'investigations',
    'activity',
  ]);

  const superCaps = resolveRoleCapabilities('SUPER_ADMIN', 'factoryops_bridge', 'GLOBAL');
  assert.equal(superCaps.canExecuteWorkOrders, false);
  assert.equal(superCaps.isTechnicianOversightReadOnly, true);
  assert.equal(superCaps.canCrossFactoryAccess, true);
  assert.equal(superCaps.canProbeRag, true);

  const adminCaps = resolveRoleCapabilities('ADMIN', 'factoryops_bridge', 'SINGLE_FACTORY');
  assert.equal(adminCaps.canExecuteWorkOrders, false);
  assert.equal(adminCaps.isTechnicianOversightReadOnly, true);
  assert.equal(adminCaps.canViewSchemaIntegrations, true);
  assert.equal(adminCaps.canCrossFactoryAccess, false);

  const mgrCaps = resolveRoleCapabilities('MANAGER_SUPERVISOR', 'factoryops_bridge', 'SINGLE_FACTORY');
  assert.equal(mgrCaps.canApproveDrafts, true);
  assert.equal(mgrCaps.canVerifyWorkOrders, true);
  assert.equal(mgrCaps.canReturnForRework, true);
  assert.equal(mgrCaps.canExecuteWorkOrders, false);
  assert.equal(mgrCaps.isTechnicianOversightReadOnly, true);
  assert.equal(mgrCaps.canViewSchemaIntegrations, false);
  assert.equal(mgrCaps.canProbeRag, false);

  const plannerCaps = resolveRoleCapabilities('PRODUCTION_PLANNER', 'factoryops_bridge', 'SINGLE_FACTORY');
  assert.equal(plannerCaps.canViewApprovals, false);
  assert.equal(plannerCaps.canApproveDrafts, false);
  assert.equal(plannerCaps.canAssignTechnicians, false);
  assert.equal(plannerCaps.canVerifyWorkOrders, false);
  assert.equal(plannerCaps.canReturnForRework, false);
  assert.equal(plannerCaps.canExecuteWorkOrders, false);
  assert.equal(plannerCaps.canViewTechnicianWorkspace, false);
  assert.equal(plannerCaps.canViewSchemaIntegrations, false);

  const techCaps = resolveRoleCapabilities('TECHNICIAN', 'factoryops_bridge', 'SINGLE_FACTORY');
  assert.equal(techCaps.canExecuteWorkOrders, true);
  assert.equal(techCaps.isTechnicianOversightReadOnly, false);
  assert.equal(techCaps.canApproveDrafts, false);
  assert.equal(techCaps.canViewApprovals, false);
  assert.equal(techCaps.canViewResolutions, false);
  assert.equal(techCaps.canViewRecommendations, false);
  assert.equal(techCaps.canViewSchemaIntegrations, false);

  assert.equal(isValidTechTransition('assigned', 'accepted'), true);
  assert.equal(isValidTechTransition('assigned', 'completed_awaiting_verification'), false);
  assert.equal(isValidTechTransition('completed_awaiting_verification', 'in_progress'), false);
  assert.equal(isValidTechTransition('reopened', 'accepted'), true);
  assert.equal(isValidTechTransition('verified', 'accepted'), false);
});

test('RBAC Test B & C: strict technician execution, non-auto-verify completion, manager rework & verification', async () => {
  const stamp = Date.now();
  const facId = `FAC-WF-${stamp}`;
  const resAssignedId = `RES-WF-OWN-${stamp}`;
  const resUnassignedId = `RES-WF-UN-${stamp}`;
  const now = new Date().toISOString();

  saveResolutionRecord({
    id: resAssignedId,
    approvalItemId: `APR-WF-${stamp}`,
    investigationId: `INV-WF-${stamp}`,
    actionType: 'work_order',
    title: 'Bearing inspection workflow WO',
    targetMachine: 'M-WF-1',
    assignedTechnician: 'Tech One',
    assignedTechnicianId: `TECH-1-${stamp}`,
    factoryId: facId,
    workOrderRef: `WO-WF-1-${stamp}`,
    taskStatus: 'approved',
    workflowStatus: 'assigned',
    verificationStatus: 'verification_pending',
    verificationDetails: 'Awaiting acceptance',
    lastVerifiedAt: null,
    followUpRecommendation: null,
    timeline: [],
    createdAt: now,
    updatedAt: now,
  });

  saveResolutionRecord({
    id: resUnassignedId,
    approvalItemId: `APR-WF-U-${stamp}`,
    investigationId: `INV-WF-U-${stamp}`,
    actionType: 'work_order',
    title: 'Unassigned WO',
    targetMachine: 'M-WF-2',
    assignedTechnician: null,
    assignedTechnicianId: null,
    factoryId: facId,
    workOrderRef: `WO-WF-U-${stamp}`,
    taskStatus: 'approved',
    workflowStatus: 'assigned',
    verificationStatus: 'verification_pending',
    verificationDetails: 'Awaiting assignment',
    lastVerifiedAt: null,
    followUpRecommendation: null,
    timeline: [],
    createdAt: now,
    updatedAt: now,
  });

  const tech1 = createBridgeSession(`TECH-1-${stamp}`, 'Tech One', {
    ragRole: 'TECHNICIAN',
    factoryId: facId,
    factoryScope: 'SINGLE_FACTORY',
  });
  const tech2 = createBridgeSession(`TECH-2-${stamp}`, 'Tech Two', {
    ragRole: 'TECHNICIAN',
    factoryId: facId,
    factoryScope: 'SINGLE_FACTORY',
  });
  const mgr = createBridgeSession(`MGR-${stamp}`, 'Plant Manager', {
    ragRole: 'MANAGER_SUPERVISOR',
    factoryId: facId,
    factoryScope: 'SINGLE_FACTORY',
  });
  const admin = createBridgeSession(`ADM-${stamp}`, 'Plant Admin', {
    ragRole: 'ADMIN',
    factoryId: facId,
    factoryScope: 'SINGLE_FACTORY',
  });
  const superAdmin = createBridgeSession(`SA-${stamp}`, 'Super Admin', {
    ragRole: 'SUPER_ADMIN',
    factoryId: null,
    factoryScope: 'GLOBAL',
  });

  const { server, baseUrl } = await startTestServer();
  const postUpdate = (id: string, token: string, body: Record<string, unknown>) =>
    fetch(`${baseUrl}/api/guardian/technician/work-orders/${id}/update`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify(body),
    });

  try {
    // Non-technicians (MANAGER, ADMIN, SUPER_ADMIN) MUST be blocked from executing tech actions (403)
    assert.equal((await postUpdate(resAssignedId, mgr.token, { workflowStatus: 'accepted' })).status, 403);
    assert.equal((await postUpdate(resAssignedId, admin.token, { workflowStatus: 'accepted' })).status, 403);
    assert.equal((await postUpdate(resAssignedId, superAdmin.token, { workflowStatus: 'accepted' })).status, 403);

    // Other technician and unassigned work orders MUST return 403
    assert.equal((await postUpdate(resAssignedId, tech2.token, { workflowStatus: 'accepted' })).status, 403);
    assert.equal((await postUpdate(resUnassignedId, tech1.token, { workflowStatus: 'accepted' })).status, 403);

    // Invalid jump straight from assigned -> completed_awaiting_verification rejected (400)
    assert.equal(
      (await postUpdate(resAssignedId, tech1.token, { workflowStatus: 'completed_awaiting_verification' })).status,
      400
    );

    // Valid technician lifecycle: assigned -> accepted -> in_progress -> on_hold -> in_progress -> completed_awaiting_verification
    assert.equal((await postUpdate(resAssignedId, tech1.token, { workflowStatus: 'accepted' })).status, 200);
    assert.equal((await postUpdate(resAssignedId, tech1.token, { workflowStatus: 'in_progress' })).status, 200);
    assert.equal((await postUpdate(resAssignedId, tech1.token, { workflowStatus: 'on_hold', findings: 'Waiting for bearing seal' })).status, 200);
    assert.equal((await postUpdate(resAssignedId, tech1.token, { workflowStatus: 'in_progress' })).status, 200);

    const completeResp = await postUpdate(resAssignedId, tech1.token, {
      workflowStatus: 'completed_awaiting_verification',
      findings: 'Replaced drive bearing',
      completionNotes: 'Guard reinstalled and LOTO cleared',
      simulateMissingTelemetry: true,
    });
    assert.equal(completeResp.status, 200);
    const completedBody = (await completeResp.json()) as {
      workflowStatus: string;
      verificationStatus: string;
      afterSnapshot?: { dataAvailable: boolean } | null;
      timeline?: Array<{ stage: string }>;
    };
    // MUST pause at completed_awaiting_verification (NEVER auto-verify!)
    assert.equal(completedBody.workflowStatus, 'completed_awaiting_verification');
    assert.equal(completedBody.verificationStatus, 'verification_pending');
    assert.ok(completedBody.afterSnapshot, 'Expected supporting telemetry snapshot captured');

    // Technician cannot self-verify or re-update while awaiting verification
    assert.equal(
      (await fetch(`${baseUrl}/api/guardian/resolutions/${resAssignedId}/verify`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${tech1.token}` },
        body: JSON.stringify({}),
      })).status,
      403
    );

    // Manager returns work order for rework -> reopened, notifies technician, preserves history
    const reworkResp = await fetch(`${baseUrl}/api/guardian/resolutions/${resAssignedId}/rework`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${mgr.token}` },
      body: JSON.stringify({ reason: 'Vibration test log is missing from completion notes.' }),
    });
    assert.equal(reworkResp.status, 200);
    const reworked = (await reworkResp.json()) as {
      workflowStatus: string;
      technicianFindings: string;
      timeline: Array<{ stage: string }>;
    };
    assert.equal(reworked.workflowStatus, 'reopened');
    assert.equal(reworked.technicianFindings, 'Replaced drive bearing');
    assert.ok(reworked.timeline.some((e) => e.stage === 'Returned for Rework'));

    const techNotifs = getNotifications({ recipientRole: 'technician', factoryId: facId });
    assert.ok(
      techNotifs.some((n) => n.relatedResolutionId === resAssignedId && n.title.includes('Rework')),
      'Expected rework notification sent to technician'
    );

    // Manager cannot call /rag/probe (ADMIN / SUPER_ADMIN only)
    const mgrProbe = await fetch(`${baseUrl}/api/guardian/rag/probe`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${mgr.token}` },
      body: JSON.stringify({}),
    });
    assert.equal(mgrProbe.status, 403);
  } finally {
    for (const s of [tech1, tech2, mgr, admin, superAdmin]) {
      revokeSession({ headers: { authorization: `Bearer ${s.token}` } } as unknown as express.Request);
    }
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test('RBAC Test D & E: PRODUCTION_PLANNER separation and TECHNICIAN strict data isolation', async () => {
  const stamp = Date.now();
  const facId = `FAC-ISO-${stamp}`;
  const aprId = `APR-ISO-${stamp}`;
  const resOwnId = `RES-ISO-OWN-${stamp}`;
  const resOtherId = `RES-ISO-OTH-${stamp}`;
  const now = new Date().toISOString();

  saveApprovalItem({
    id: aprId,
    recommendationId: 'REC-ISO',
    investigationId: 'INV-ISO',
    actionType: 'work_order',
    title: 'Planner restricted approval',
    targetMachine: 'M-ISO-1',
    priority: 'P2',
    riskLevel: 'medium',
    suggestedAssignee: null,
    summary: 'Inspect pump',
    reason: 'Routine check',
    steps: ['Check seal'],
    targetTable: 'work_orders',
    proposedFields: { factory_id: facId },
    status: 'pending',
    reviewedBy: null,
    reviewNotes: null,
    reviewedAt: null,
    factoryId: facId,
    executionResult: null,
    createdAt: now,
  });
  saveResolutionRecord({
    id: resOwnId,
    approvalItemId: aprId,
    investigationId: 'INV-ISO',
    actionType: 'work_order',
    title: 'Tech A WO',
    targetMachine: 'M-ISO-1',
    assignedTechnician: 'Tech Alpha',
    assignedTechnicianId: `TECH-A-${stamp}`,
    factoryId: facId,
    workOrderRef: `WO-ISO-A-${stamp}`,
    taskStatus: 'approved',
    workflowStatus: 'assigned',
    verificationStatus: 'verification_pending',
    verificationDetails: 'Pending',
    lastVerifiedAt: null,
    followUpRecommendation: null,
    createdAt: now,
    updatedAt: now,
  });
  saveResolutionRecord({
    id: resOtherId,
    approvalItemId: aprId,
    investigationId: 'INV-ISO',
    actionType: 'work_order',
    title: 'Tech B WO',
    targetMachine: 'M-ISO-2',
    assignedTechnician: 'Tech Beta',
    assignedTechnicianId: `TECH-B-${stamp}`,
    factoryId: facId,
    workOrderRef: `WO-ISO-B-${stamp}`,
    taskStatus: 'approved',
    workflowStatus: 'assigned',
    verificationStatus: 'verification_pending',
    verificationDetails: 'Pending',
    lastVerifiedAt: null,
    followUpRecommendation: null,
    createdAt: now,
    updatedAt: now,
  });
  appendActivity({
    category: 'approval_decision',
    actor: 'Other Operator',
    title: 'Unrelated manager activity',
    details: 'Should be hidden from Technician A',
    relatedId: resOtherId,
    factoryId: facId,
    ownerUserId: `MGR-ISO-${stamp}`,
    severity: 'info',
  });
  appendActivity({
    category: 'technician_update',
    actor: 'Tech Alpha',
    title: 'Own technician activity',
    details: 'Visible to Technician A',
    relatedId: resOwnId,
    factoryId: facId,
    ownerUserId: `TECH-A-${stamp}`,
    severity: 'info',
  });

  const planner = createBridgeSession(`PLN-${stamp}`, 'Planner User', {
    ragRole: 'PRODUCTION_PLANNER',
    factoryId: facId,
    factoryScope: 'SINGLE_FACTORY',
  });
  assert.equal(planner.role, 'planner', 'PRODUCTION_PLANNER must NOT collapse into manager role');

  const techA = createBridgeSession(`TECH-A-${stamp}`, 'Tech Alpha', {
    ragRole: 'TECHNICIAN',
    factoryId: facId,
    factoryScope: 'SINGLE_FACTORY',
  });

  const { server, baseUrl } = await startTestServer();
  const plannerHeaders = { 'Content-Type': 'application/json', Authorization: `Bearer ${planner.token}` };
  const techAHeaders = { 'Content-Type': 'application/json', Authorization: `Bearer ${techA.token}` };

  try {
    // PRODUCTION_PLANNER blocked from approvals, technician workspace, manager mutations & tech mutations
    assert.equal((await fetch(`${baseUrl}/api/guardian/approvals`, { headers: plannerHeaders })).status, 403);
    assert.equal((await fetch(`${baseUrl}/api/guardian/approvals/${aprId}/decision`, {
      method: 'POST', headers: plannerHeaders, body: JSON.stringify({ decision: 'approve' }),
    })).status, 403);
    assert.equal((await fetch(`${baseUrl}/api/guardian/approvals/${aprId}`, {
      method: 'PATCH', headers: plannerHeaders, body: JSON.stringify({ title: 'Planner edit' }),
    })).status, 403);
    assert.equal((await fetch(`${baseUrl}/api/guardian/work-order-drafts`, {
      method: 'POST', headers: plannerHeaders, body: JSON.stringify({
        actionType: 'work_order', title: 'Test', priority: 'P2', riskLevel: 'medium',
        summary: 'Summary text', reason: 'Reason text', steps: ['Step 1'],
      }),
    })).status, 403);
    assert.equal((await fetch(`${baseUrl}/api/guardian/resolutions/${resOwnId}/verify`, {
      method: 'POST', headers: plannerHeaders, body: JSON.stringify({}),
    })).status, 403);
    assert.equal((await fetch(`${baseUrl}/api/guardian/resolutions/${resOwnId}/rework`, {
      method: 'POST', headers: plannerHeaders, body: JSON.stringify({ reason: 'Not allowed' }),
    })).status, 403);
    assert.equal((await fetch(`${baseUrl}/api/guardian/resolutions/${resOwnId}/assign`, {
      method: 'POST', headers: plannerHeaders, body: JSON.stringify({ technicianName: 'Anyone' }),
    })).status, 403);
    assert.equal((await fetch(`${baseUrl}/api/guardian/technician/work-orders`, { headers: plannerHeaders })).status, 403);
    assert.equal((await fetch(`${baseUrl}/api/guardian/technician/work-orders/${resOwnId}/update`, {
      method: 'POST', headers: plannerHeaders, body: JSON.stringify({ workflowStatus: 'accepted' }),
    })).status, 403);
    assert.equal((await fetch(`${baseUrl}/api/guardian/monitoring/run-now`, {
      method: 'POST', headers: plannerHeaders,
    })).status, 403);
    // Planner CAN read recommendations & resolutions
    assert.equal((await fetch(`${baseUrl}/api/guardian/recommendations`, { headers: plannerHeaders })).status, 200);
    assert.equal((await fetch(`${baseUrl}/api/guardian/resolutions`, { headers: plannerHeaders })).status, 200);

    // TECHNICIAN strict data isolation across endpoints
    assert.equal((await fetch(`${baseUrl}/api/guardian/approvals`, { headers: techAHeaders })).status, 403);
    const woRes = (await (await fetch(`${baseUrl}/api/guardian/technician/work-orders`, { headers: techAHeaders })).json()) as {
      workOrders: Array<{ id: string }>;
    };
    assert.deepEqual(woRes.workOrders.map((w) => w.id), [resOwnId]);

    const resList = (await (await fetch(`${baseUrl}/api/guardian/resolutions`, { headers: techAHeaders })).json()) as {
      resolutions: Array<{ id: string }>;
    };
    assert.deepEqual(resList.resolutions.map((r) => r.id), [resOwnId]);

    assert.equal((await fetch(`${baseUrl}/api/guardian/resolutions/${resOtherId}/report`, { headers: techAHeaders })).status, 403);
    assert.equal((await fetch(`${baseUrl}/api/guardian/resolutions/${resOwnId}/report`, { headers: techAHeaders })).status, 200);

    const actList = (await (await fetch(`${baseUrl}/api/guardian/activity`, { headers: techAHeaders })).json()) as {
      activities: Array<{ relatedId: string | null }>;
    };
    assert.equal(actList.activities.some((a) => a.relatedId === resOtherId), false);
    assert.equal(actList.activities.some((a) => a.relatedId === resOwnId), true);
  } finally {
    revokeSession({ headers: { authorization: `Bearer ${planner.token}` } } as unknown as express.Request);
    revokeSession({ headers: { authorization: `Bearer ${techA.token}` } } as unknown as express.Request);
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});
