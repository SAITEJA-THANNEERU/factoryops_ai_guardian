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
import { generateGuardianContent, isGeminiConfigured } from '../server/core/geminiClient.ts';
import { guardianRouter } from '../server/api/guardianRoutes.ts';
import {
  joinServiceUrl,
  resolveRagBaseUrl,
} from '../server/integrations/rag/ragService.ts';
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
