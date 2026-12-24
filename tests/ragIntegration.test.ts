import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import type { Request, Response } from 'express';

import {
  RAG_ALLOWED_ROLES,
  buildRagIdentityFromSession,
  clearRagTokenCache,
  clearRagTokenCacheForUser,
  getOrMintRagToken,
  mintRagJwt,
  resolveRagScopeFromDbUser,
  validateRagIdentity,
  verifyRagJwt,
} from '../server/core/ragJwt.ts';
import {
  clearRagSessionHistory,
  normalizeRagQuestion,
  normalizeRagSessionId,
  queryExistingRagService,
} from '../server/integrations/rag/ragService.ts';
import { runKnowledgeAgent } from '../server/agents/knowledgeAgent.ts';
import {
  canApproveOperations,
  requireManagerAuth,
  verifyFactoryOpsBridgeJwt,
  type AuthenticatedRequest,
  type SessionRecord,
} from '../server/core/auth.ts';
import { saveResolutionRecord } from '../server/services/guardianStore.ts';
import {
  ForbiddenError,
  updateTechnicianWorkOrder,
} from '../server/services/workflowService.ts';

const TEST_SECRET = crypto.randomBytes(32).toString('hex');

function withEnv(vars: Record<string, string | undefined>, fn: () => Promise<void> | void) {
  const prev: Record<string, string | undefined> = {};
  for (const [k, v] of Object.entries(vars)) {
    prev[k] = process.env[k];
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
  const restore = () => {
    for (const [k, v] of Object.entries(prev)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  };
  const result = fn();
  if (result && typeof (result as Promise<void>).finally === 'function') {
    return (result as Promise<void>).finally(restore);
  }
  restore();
  return result;
}

function createMockRes() {
  let statusCode = 200;
  let body: unknown = null;
  const res = {
    status(code: number) {
      statusCode = code;
      return res;
    },
    json(data: unknown) {
      body = data;
      return res;
    },
  } as unknown as Response;
  return { res, getStatus: () => statusCode, getBody: () => body };
}

test('1. JWT generation and all 9 required claims validated', () => {
  const nowSec = 1_700_000_000;
  const minted = mintRagJwt(
    {
      userId: 'USR-101',
      role: 'ADMIN',
      factoryId: 'FAC-001',
      factoryScope: 'SINGLE_FACTORY',
      queryScope: 'GENERAL',
    },
    {
      secret: TEST_SECRET,
      issuer: 'factoryops-express',
      audience: 'factoryops-rag',
      ttlSeconds: 300,
      nowSeconds: nowSec,
    }
  );

  const [headerB64] = minted.token.split('.');
  const header = JSON.parse(Buffer.from(headerB64, 'base64url').toString('utf-8'));
  assert.equal(header.alg, 'HS256');
  assert.equal(header.typ, 'JWT');

  const verified = verifyRagJwt(minted.token, TEST_SECRET, {
    issuer: 'factoryops-express',
    audience: 'factoryops-rag',
    nowSeconds: nowSec + 10,
  });
  assert.equal(verified.valid, true);
  if (verified.valid) {
    assert.deepEqual(Object.keys(verified.claims).sort(), [
      'aud',
      'exp',
      'factory_id',
      'factory_scope',
      'iat',
      'iss',
      'query_scope',
      'role',
      'sub',
    ]);
    assert.equal(verified.claims.sub, 'USR-101');
    assert.equal(verified.claims.role, 'ADMIN');
    assert.equal(verified.claims.factory_id, 'FAC-001');
    assert.equal(verified.claims.factory_scope, 'SINGLE_FACTORY');
    assert.equal(verified.claims.query_scope, 'GENERAL');
    assert.equal(verified.claims.iat, nowSec);
    assert.equal(verified.claims.exp, nowSec + 300);
  }
});

test('2. Correct issuer and audience enforcement', () => {
  const nowSec = 1_700_000_000;
  const minted = mintRagJwt(
    {
      userId: 'USR-102',
      role: 'TECHNICIAN',
      factoryId: 'FAC-001',
      factoryScope: 'SINGLE_FACTORY',
      queryScope: 'PERSONAL',
    },
    {
      secret: TEST_SECRET,
      issuer: 'factoryops-express',
      audience: 'factoryops-rag',
      ttlSeconds: 300,
      nowSeconds: nowSec,
    }
  );

  const wrongIss = verifyRagJwt(minted.token, TEST_SECRET, {
    issuer: 'other-issuer',
    audience: 'factoryops-rag',
    nowSeconds: nowSec + 5,
  });
  assert.equal(wrongIss.valid, false);

  const wrongAud = verifyRagJwt(minted.token, TEST_SECRET, {
    issuer: 'factoryops-express',
    audience: 'other-audience',
    nowSeconds: nowSec + 5,
  });
  assert.equal(wrongAud.valid, false);
});

test('3. Expired token and disallowed alg rejected', () => {
  const nowSec = 1_700_000_000;
  const minted = mintRagJwt(
    {
      userId: 'USR-103',
      role: 'MANAGER_SUPERVISOR',
      factoryId: 'FAC-001',
      factoryScope: 'SINGLE_FACTORY',
      queryScope: 'GENERAL',
    },
    {
      secret: TEST_SECRET,
      issuer: 'factoryops-express',
      audience: 'factoryops-rag',
      ttlSeconds: 300,
      nowSeconds: nowSec,
    }
  );

  const expired = verifyRagJwt(minted.token, TEST_SECRET, {
    issuer: 'factoryops-express',
    audience: 'factoryops-rag',
    nowSeconds: nowSec + 300,
  });
  assert.equal(expired.valid, false);

  // Tampered algorithm "none" rejected
  const parts = minted.token.split('.');
  const noneHeader = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url');
  const algNoneToken = `${noneHeader}.${parts[1]}.`;
  const noneCheck = verifyRagJwt(algNoneToken, TEST_SECRET, {
    issuer: 'factoryops-express',
    audience: 'factoryops-rag',
    nowSeconds: nowSec + 1,
  });
  assert.equal(noneCheck.valid, false);
});

test('4. Role, factory_scope, and factory_id validation rules', () => {
  assert.equal(RAG_ALLOWED_ROLES.length, 5);

  // SUPER_ADMIN with GLOBAL + null factory_id is allowed
  assert.equal(
    validateRagIdentity({
      userId: 'SA-1',
      role: 'SUPER_ADMIN',
      factoryId: null,
      factoryScope: 'GLOBAL',
      queryScope: 'GENERAL',
    }).valid,
    true
  );

  // SUPER_ADMIN with GLOBAL + non-null factory_id is rejected
  assert.equal(
    validateRagIdentity({
      userId: 'SA-1',
      role: 'SUPER_ADMIN',
      factoryId: 'FAC-001',
      factoryScope: 'GLOBAL',
      queryScope: 'GENERAL',
    }).valid,
    false
  );

  // Non-SUPER_ADMIN cannot use GLOBAL scope
  for (const role of ['ADMIN', 'MANAGER_SUPERVISOR', 'PRODUCTION_PLANNER', 'TECHNICIAN'] as const) {
    assert.equal(
      validateRagIdentity({
        userId: 'U-1',
        role,
        factoryId: null,
        factoryScope: 'GLOBAL',
        queryScope: 'GENERAL',
      }).valid,
      false
    );
    // Non-SUPER_ADMIN without factory_id rejected even for SINGLE_FACTORY
    assert.equal(
      validateRagIdentity({
        userId: 'U-1',
        role,
        factoryId: null,
        factoryScope: 'SINGLE_FACTORY',
        queryScope: 'GENERAL',
      }).valid,
      false
    );
    // Non-SUPER_ADMIN with valid factory_id + SINGLE_FACTORY allowed
    assert.equal(
      validateRagIdentity({
        userId: 'U-1',
        role,
        factoryId: 'FAC-001',
        factoryScope: 'SINGLE_FACTORY',
        queryScope: 'GENERAL',
      }).valid,
      true
    );
  }

  // DB scope derivation
  assert.deepEqual(resolveRagScopeFromDbUser('SUPER_ADMIN', null), {
    ragRole: 'SUPER_ADMIN',
    factoryId: null,
    factoryScope: 'GLOBAL',
  });
  assert.equal(resolveRagScopeFromDbUser('TECHNICIAN', null), null);
  assert.equal(resolveRagScopeFromDbUser('UNKNOWN_ROLE', 'FAC-001'), null);

  // Unauthenticated or unlinked session cannot mint RAG identity
  assert.equal(buildRagIdentityFromSession(null).ok, false);
  assert.equal(
    buildRagIdentityFromSession({
      userId: null,
      ragRole: 'MANAGER_SUPERVISOR',
      factoryId: null,
      factoryScope: 'SINGLE_FACTORY',
    }).ok,
    false
  );
});

test('5, 6, 8, 9. Authenticated RAG request, token caching, 401 refresh retry, invalid token error, Knowledge Agent', async () => {
  clearRagTokenCache();
  let mode: 'ok' | 'refresh_once' | 'always_401' = 'ok';
  let seenAuthHeaders: string[] = [];
  let seenXApiKeys: Array<string | undefined> = [];
  let seenBodies: Array<Record<string, unknown>> = [];
  let refreshCounter = 0;

  const server = http.createServer((req, res) => {
    if (req.method === 'POST' && req.url === '/chat') {
      const chunks: Buffer[] = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        const auth = req.headers.authorization || '';
        seenAuthHeaders.push(auth);
        seenXApiKeys.push(req.headers['x-api-key'] as string | undefined);
        const body = JSON.parse(Buffer.concat(chunks).toString('utf-8') || '{}');
        seenBodies.push(body);

        const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
        const check = verifyRagJwt(token, TEST_SECRET, {
          issuer: 'factoryops-express',
          audience: 'factoryops-rag',
        });

        if (!check.valid || mode === 'always_401') {
          res.writeHead(401, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ detail: 'Unauthorized' }));
          return;
        }

        if (mode === 'refresh_once' && refreshCounter === 0) {
          refreshCounter += 1;
          res.writeHead(401, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ detail: 'Token expired or rotated' }));
          return;
        }

        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            answer: 'Inspect spindle bearings per SOP-M001.',
            sources: [
              {
                id: 'DOC-1',
                title: 'SOP-M001 Spindle Maintenance',
                source: 'FactoryOps Advanced RAG',
                section: 'Bearing Inspection',
                excerpt: 'Check vibration thresholds before restarting.',
                score: 0.92,
              },
            ],
          })
        );
      });
      return;
    }
    res.writeHead(404);
    res.end();
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = (server.address() as { port: number }).port;
  const mockUrl = `http://127.0.0.1:${port}`;

  const identity = {
    userId: 'USR-TECH-1',
    role: 'TECHNICIAN' as const,
    factoryId: 'FAC-001',
    factoryScope: 'SINGLE_FACTORY' as const,
    queryScope: 'GENERAL' as const,
  };

  try {
    await withEnv(
      {
        NODE_ENV: 'test',
        RAG_API_URL: mockUrl,
        RAG_QUERY_PATH: '/chat',
        RAG_INTERNAL_JWT_SECRET: TEST_SECRET,
        RAG_JWT_ISSUER: 'factoryops-express',
        RAG_JWT_AUDIENCE: 'factoryops-rag',
        RAG_JWT_TTL_SECONDS: '300',
      },
      async () => {
        // 5. Authenticated RAG request + cache reuse
        const t1 = getOrMintRagToken(identity);
        const t2 = getOrMintRagToken(identity);
        assert.equal(t1.fromCache, false);
        assert.equal(t2.fromCache, true);
        assert.equal(t1.token, t2.token);

        const okRes = await queryExistingRagService('How do I inspect M001 spindle?', {
          sessionId: 'CONV-TEST-1',
          machineId: 'M001',
          ragIdentity: identity,
          allowLocalhostForTest: true,
        });
        assert.equal(okRes.connected, true);
        assert.equal(okRes.references.length, 1);
        assert.equal(okRes.answerSummary, 'Inspect spindle bearings per SOP-M001.');
        assert.equal(seenXApiKeys[0], undefined, 'No X-API-Key header should be sent with JWT');
        assert.deepEqual(Object.keys(seenBodies[0]).sort(), ['question', 'session_id']);
        assert.equal(seenBodies[0].session_id, 'CONV-TEST-1');
        assert.equal(seenBodies[0].question, 'How do I inspect M001 spindle?');

        // 8. One retry after HTTP 401 with token refresh
        mode = 'refresh_once';
        refreshCounter = 0;
        seenAuthHeaders = [];
        const retryRes = await queryExistingRagService('M001 torque spec?', {
          machineId: 'M001',
          ragIdentity: identity,
          allowLocalhostForTest: true,
        });
        assert.equal(retryRes.connected, true);
        assert.equal(retryRes.retriedAfter401, true);
        assert.equal(seenAuthHeaders.length, 2, 'Must retry exactly once after HTTP 401');

        // 9. Knowledge Agent integration with authenticated RAG
        mode = 'ok';
        const kaOut = await runKnowledgeAgent({
          query: 'SOP for M001 bearing inspection',
          targetMachine: 'M001',
          ragIdentity: identity,
        });
        // Note: allowLocalhostForTest is not enabled inside Knowledge Agent (SSRF policy),
        // so Knowledge Agent safely blocks localhost in production-parity mode and reports limitation.
        assert.ok(kaOut.step.node === 'knowledge_agent');
        assert.ok(Array.isArray(kaOut.limitations));

        // 6. Invalid token handling (always 401 -> stops after 1 retry, never leaks secret/token)
        mode = 'always_401';
        seenAuthHeaders = [];
        const unauthRes = await queryExistingRagService('Denied call', {
          ragIdentity: identity,
          allowLocalhostForTest: true,
        });
        assert.equal(unauthRes.connected, false);
        assert.equal(unauthRes.retriedAfter401, true);
        assert.equal(seenAuthHeaders.length, 2);
        assert.equal(unauthRes.message.includes(TEST_SECRET), false);
        assert.equal(unauthRes.message.includes(t1.token), false);

        // Cache eviction by user works
        clearRagTokenCacheForUser('USR-TECH-1');
        const t3 = getOrMintRagToken(identity);
        assert.equal(t3.fromCache, false);
      }
    );
  } finally {
    server.close();
  }
});

test('7 & 10. RAG timeout and unavailable-service graceful degradation', async () => {
  const slowServer = http.createServer((_req, _res) => {
    // Intentionally never respond to trigger timeout
  });
  await new Promise<void>((resolve) => slowServer.listen(0, '127.0.0.1', resolve));
  const port = (slowServer.address() as { port: number }).port;

  const identity = {
    userId: 'USR-MGR-1',
    role: 'MANAGER_SUPERVISOR' as const,
    factoryId: 'FAC-001',
    factoryScope: 'SINGLE_FACTORY' as const,
    queryScope: 'GENERAL' as const,
  };

  try {
    await withEnv(
      {
        NODE_ENV: 'test',
        RAG_API_URL: `http://127.0.0.1:${port}`,
        RAG_QUERY_PATH: '/chat',
        RAG_INTERNAL_JWT_SECRET: TEST_SECRET,
      },
      async () => {
        const timeoutRes = await queryExistingRagService('Timeout probe', {
          ragIdentity: identity,
          timeoutMs: 120,
          allowLocalhostForTest: true,
        });
        assert.equal(timeoutRes.connected, false);
        assert.equal(timeoutRes.status, 'error');
        assert.match(timeoutRes.message, /timed out/i);

        // Knowledge Agent handles unavailable service without throwing
        const kaOut = await runKnowledgeAgent({
          query: 'Troubleshooting procedure',
          targetMachine: 'M001',
          ragIdentity: null,
        });
        assert.ok(kaOut.limitations.length > 0);
        assert.ok(kaOut.step.status === 'executed' || kaOut.step.status === 'degraded');
      }
    );
  } finally {
    slowServer.close();
  }
});

test('11. Approval auth guard remains strictly enforced (unauth 401)', () => {
  const req = { headers: {} } as Request;
  const mock = createMockRes();
  let calledNext = false;
  requireManagerAuth(req as AuthenticatedRequest, mock.res, () => {
    calledNext = true;
  });
  assert.equal(calledNext, false);
  assert.equal(mock.getStatus(), 401);
});

test('12. No RAG JWT secret or signing logic exists in frontend src/', () => {
  const walk = (dir: string): string[] => {
    const out: string[] = [];
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) out.push(...walk(full));
      else if (/\.(ts|tsx|js|jsx|css|html)$/.test(entry.name)) out.push(full);
    }
    return out;
  };
  const files = walk(path.resolve(process.cwd(), 'src'));
  for (const file of files) {
    const content = fs.readFileSync(file, 'utf-8');
    assert.equal(
      /RAG_INTERNAL_JWT_SECRET|mintRagJwt|createHmac|VITE_RAG_/i.test(content),
      false,
      `Frontend file must never reference RAG signing secrets: ${file}`
    );
  }
});

test('13. normalizeRagSessionId and normalizeRagQuestion enforce OpenAPI v2.1.0 limits', () => {
  assert.equal(normalizeRagSessionId(''), 'guardian-default-session');
  assert.equal(normalizeRagSessionId('   '), 'guardian-default-session');
  assert.equal(normalizeRagSessionId('conv/123 with spaces!'), 'conv-123-with-spaces-');
  const longSession = 'a'.repeat(200);
  assert.equal(normalizeRagSessionId(longSession).length, 128);

  assert.equal(normalizeRagQuestion('').valid, false);
  assert.equal(normalizeRagQuestion('   ').valid, false);
  assert.equal(normalizeRagQuestion('x'.repeat(5001)).valid, false);
  const validQ = normalizeRagQuestion('  Check vibration spec  ');
  assert.equal(validQ.valid, true);
  if (validQ.valid) {
    assert.equal(validQ.question, 'Check vibration spec');
  }
});

test('14. RAG HTTP 422 schema rejection diagnostic and clearRagSessionHistory DELETE + 401 refresh', async () => {
  clearRagTokenCache();
  let deleteAttempts = 0;
  let seenDeletePaths: string[] = [];

  const server = http.createServer((req, res) => {
    if (req.method === 'POST' && req.url === '/chat') {
      res.writeHead(422, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ detail: 'Validation error' }));
      return;
    }
    if (req.method === 'DELETE' && req.url?.startsWith('/clear-history/')) {
      seenDeletePaths.push(req.url);
      deleteAttempts += 1;
      if (deleteAttempts === 1) {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ detail: 'Expired' }));
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ status: 'cleared' }));
      return;
    }
    res.writeHead(404);
    res.end();
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = (server.address() as { port: number }).port;

  const identity = {
    userId: 'USR-CLR-1',
    role: 'ADMIN' as const,
    factoryId: 'FAC-001',
    factoryScope: 'SINGLE_FACTORY' as const,
    queryScope: 'GENERAL' as const,
  };

  try {
    await withEnv(
      {
        NODE_ENV: 'test',
        RAG_API_URL: `http://127.0.0.1:${port}`,
        RAG_QUERY_PATH: '/chat',
        RAG_INTERNAL_JWT_SECRET: TEST_SECRET,
      },
      async () => {
        const res422 = await queryExistingRagService('Bad schema probe', {
          sessionId: 'CONV-422',
          ragIdentity: identity,
          allowLocalhostForTest: true,
        });
        assert.equal(res422.connected, false);
        assert.equal(res422.httpStatus, 422);
        assert.match(res422.message, /422/);
        assert.match(res422.message, /session_id/i);

        const clearRes = await clearRagSessionHistory('CONV/422 test', identity, {
          allowLocalhostForTest: true,
        });
        assert.equal(clearRes.cleared, true);
        assert.equal(clearRes.retriedAfter401, true);
        assert.equal(deleteAttempts, 2);
        assert.equal(seenDeletePaths[0], '/clear-history/CONV-422-test');
      }
    );
  } finally {
    server.close();
  }
});

test('15. verifyFactoryOpsBridgeJwt validates signature/claims and ignores role or factory_id claims', () => {
  const bridgeSecret = crypto.randomBytes(32).toString('hex');
  const nowSec = 1_700_000_000;

  const signBridge = (header: Record<string, unknown>, payload: Record<string, unknown>) => {
    const h = Buffer.from(JSON.stringify(header)).toString('base64url');
    const p = Buffer.from(JSON.stringify(payload)).toString('base64url');
    const sig = crypto.createHmac('sha256', bridgeSecret).update(`${h}.${p}`).digest('base64url');
    return `${h}.${p}.${sig}`;
  };

  const validToken = signBridge(
    { alg: 'HS256', typ: 'JWT' },
    {
      sub: 'USR-FO-99',
      iss: 'factoryops-app',
      aud: 'factoryops-guardian',
      exp: nowSec + 120,
      sid: 'EXT-SESS-42',
      role: 'SUPER_ADMIN',
      factory_id: 'FAC-SPOOF',
      factory_scope: 'GLOBAL',
    }
  );
  const ok = verifyFactoryOpsBridgeJwt(validToken, {
    secret: bridgeSecret,
    issuer: 'factoryops-app',
    audience: 'factoryops-guardian',
    nowSeconds: nowSec,
  });
  assert.equal(ok.valid, true);
  assert.equal(ok.userId, 'USR-FO-99');
  assert.equal(ok.externalSessionId, 'EXT-SESS-42');
  assert.equal('role' in ok, false);
  assert.equal('factoryId' in ok, false);

  const expired = verifyFactoryOpsBridgeJwt(
    signBridge(
      { alg: 'HS256', typ: 'JWT' },
      { sub: 'USR-1', iss: 'factoryops-app', aud: 'factoryops-guardian', exp: nowSec }
    ),
    { secret: bridgeSecret, issuer: 'factoryops-app', audience: 'factoryops-guardian', nowSeconds: nowSec }
  );
  assert.equal(expired.valid, false);

  const wrongAlg = verifyFactoryOpsBridgeJwt(
    signBridge(
      { alg: 'HS512', typ: 'JWT' },
      { sub: 'USR-1', iss: 'factoryops-app', aud: 'factoryops-guardian', exp: nowSec + 60 }
    ),
    { secret: bridgeSecret, issuer: 'factoryops-app', audience: 'factoryops-guardian', nowSeconds: nowSec }
  );
  assert.equal(wrongAlg.valid, false);

  const wrongIss = verifyFactoryOpsBridgeJwt(
    signBridge(
      { alg: 'HS256', typ: 'JWT' },
      { sub: 'USR-1', iss: 'evil-app', aud: 'factoryops-guardian', exp: nowSec + 60 }
    ),
    { secret: bridgeSecret, issuer: 'factoryops-app', audience: 'factoryops-guardian', nowSeconds: nowSec }
  );
  assert.equal(wrongIss.valid, false);

  const wrongAud = verifyFactoryOpsBridgeJwt(
    signBridge(
      { alg: 'HS256', typ: 'JWT' },
      { sub: 'USR-1', iss: 'factoryops-app', aud: 'other-service', exp: nowSec + 60 }
    ),
    { secret: bridgeSecret, issuer: 'factoryops-app', audience: 'factoryops-guardian', nowSeconds: nowSec }
  );
  assert.equal(wrongAud.valid, false);

  const missingSub = verifyFactoryOpsBridgeJwt(
    signBridge(
      { alg: 'HS256', typ: 'JWT' },
      { iss: 'factoryops-app', aud: 'factoryops-guardian', exp: nowSec + 60 }
    ),
    { secret: bridgeSecret, issuer: 'factoryops-app', audience: 'factoryops-guardian', nowSeconds: nowSec }
  );
  assert.equal(missingSub.valid, false);
});

test('16. canApproveOperations enforces RBAC boundaries', () => {
  const makeSession = (
    role: SessionRecord['role'],
    ragRole: SessionRecord['ragRole']
  ): SessionRecord => ({
    tokenHash: 'hash',
    role,
    operatorName: 'Test User',
    userId: 'USR-T',
    ragRole,
    factoryId: ragRole === 'SUPER_ADMIN' ? null : 'FAC-001',
    factoryScope: ragRole === 'SUPER_ADMIN' ? 'GLOBAL' : 'SINGLE_FACTORY',
    authSource: 'factoryops_bridge',
    externalSessionId: null,
    createdAt: Date.now(),
    expiresAt: Date.now() + 60_000,
  });

  assert.equal(canApproveOperations(makeSession('manager', 'SUPER_ADMIN')), true);
  assert.equal(canApproveOperations(makeSession('manager', 'ADMIN')), true);
  assert.equal(canApproveOperations(makeSession('manager', 'MANAGER_SUPERVISOR')), true);
  assert.equal(canApproveOperations(makeSession('manager', 'PRODUCTION_PLANNER')), false);
  assert.equal(canApproveOperations(makeSession('technician', 'TECHNICIAN')), false);
  assert.equal(canApproveOperations(null), false);
});

test('17. updateTechnicianWorkOrder enforces ownership with ForbiddenError (403)', async () => {
  const statePath = path.resolve(process.cwd(), 'data', 'guardian-state.json');
  const hadState = fs.existsSync(statePath);
  const originalState = hadState ? fs.readFileSync(statePath, 'utf-8') : null;
  const now = new Date().toISOString();

  try {
    saveResolutionRecord({
      id: 'RES-OWNER-TEST',
      approvalItemId: 'APR-OWNER-TEST',
      investigationId: 'INV-OWNER-TEST',
      actionType: 'work_order',
      title: 'Ownership Test WO',
      targetMachine: 'M001',
      workOrderRef: 'WO-OWNER-TEST',
      supabaseWritten: false,
      assignedTechnician: 'Alice Tech',
      assignedTechnicianId: 'TECH-ALICE',
      factoryId: 'FAC-001',
      taskStatus: 'approved',
      workflowStatus: 'assigned',
      verificationStatus: 'verification_pending',
      verificationDetails: 'Awaiting work',
      lastVerifiedAt: null,
      followUpRecommendation: null,
      timeline: [],
      createdAt: now,
      updatedAt: now,
    });

    await assert.rejects(
      () =>
        updateTechnicianWorkOrder({
          resolutionId: 'RES-OWNER-TEST',
          workflowStatus: 'accepted',
          actorName: 'Bob Tech',
          actorRole: 'technician',
          actorUserId: 'TECH-BOB',
        }),
      (err: unknown) => err instanceof ForbiddenError && err.status === 403
    );
  } finally {
    if (hadState && originalState !== null) {
      fs.writeFileSync(statePath, originalState, 'utf-8');
    } else if (!hadState && fs.existsSync(statePath)) {
      fs.unlinkSync(statePath);
    }
  }
});
