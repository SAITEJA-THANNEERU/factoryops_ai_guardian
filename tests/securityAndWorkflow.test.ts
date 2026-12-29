import assert from 'node:assert/strict';
import http from 'node:http';
import test from 'node:test';
import express from 'express';
import {
  claimFirstRunPasscode,
  createBridgeSession,
  createVerifiedPasscodeSession,
  getClientRateKey,
  hasVerifiedGlobalScope,
  requireSessionFactoryAccess,
  revokeSession,
} from '../server/core/auth.ts';
import {
  getAuthEnforcementMode,
  getEnvConfig,
  isAuthRequired,
  parseBooleanEnv,
} from '../server/core/config.ts';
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
  getPersistenceStatus,
  matchesFactoryScope,
  saveApprovalItem,
  saveNotification,
  saveResolutionRecord,
  getMonitoringAlerts,
  getApprovalItemById,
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
