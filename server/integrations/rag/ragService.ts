import type { ExternalIntegrationStatus, SopReference } from '../../../src/types/guardian.ts';
import { getEnvConfig, validateExternalServiceUrl } from '../../core/config.ts';
import {
  getOrMintRagToken,
  validateRagIdentity,
  type RagIdentityContext,
} from '../../core/ragJwt.ts';

export interface RagQueryResult {
  connected: boolean;
  status: 'connected' | 'not_configured' | 'error';
  references: SopReference[];
  answerSummary: string | null;
  message: string;
  retriedAfter401?: boolean;
  httpStatus?: number | null;
  sessionId?: string | null;
}

export interface RagClearHistoryResult {
  cleared: boolean;
  httpStatus: number | null;
  message: string;
  retriedAfter401?: boolean;
}

interface RagRuntimeTelemetry {
  lastAttemptAt: string | null;
  lastAuthenticatedAt: string | null;
  lastHttpStatus: number | null;
  lastOutcome: 'authenticated' | 'degraded' | 'unavailable' | null;
  lastMessage: string | null;
}

const ragTelemetry: RagRuntimeTelemetry = {
  lastAttemptAt: null,
  lastAuthenticatedAt: null,
  lastHttpStatus: null,
  lastOutcome: null,
  lastMessage: null,
};

const RAG_HEALTH_TIMEOUT_MS = 6000;
const RAG_QUERY_TIMEOUT_MS = 25000; // Render cold-start safe default
const RAG_SESSION_ID_MAX = 128;
const RAG_QUESTION_MAX = 5000;

export function normalizeRagSessionId(rawSessionId?: string | null): string {
  const cleaned = (rawSessionId ?? '')
    .trim()
    .replace(/[^A-Za-z0-9_.:-]/g, '-');
  if (!cleaned) {
    return 'guardian-default-session';
  }
  return cleaned.slice(0, RAG_SESSION_ID_MAX);
}

export function normalizeRagQuestion(rawQuestion: string): { valid: true; question: string } | { valid: false; reason: string } {
  const trimmed = typeof rawQuestion === 'string' ? rawQuestion.trim() : '';
  if (!trimmed) {
    return { valid: false, reason: 'Question must be a non-empty string.' };
  }
  if (trimmed.length > RAG_QUESTION_MAX) {
    return { valid: false, reason: `Question exceeds maximum length of ${RAG_QUESTION_MAX} characters.` };
  }
  return { valid: true, question: trimmed };
}

function recordRagTelemetry(
  outcome: 'authenticated' | 'degraded' | 'unavailable',
  httpStatus: number | null,
  message: string
): void {
  const now = new Date().toISOString();
  ragTelemetry.lastAttemptAt = now;
  ragTelemetry.lastHttpStatus = httpStatus;
  ragTelemetry.lastOutcome = outcome;
  ragTelemetry.lastMessage = message;
  if (outcome === 'authenticated') {
    ragTelemetry.lastAuthenticatedAt = now;
  }
}

export function getRagRuntimeTelemetry(): Readonly<RagRuntimeTelemetry> {
  return { ...ragTelemetry };
}

function isRailwayEdgeFallback(resp: Response, bodyText: string): boolean {
  const railwayHeader = resp.headers.get('x-railway-fallback');
  if (railwayHeader === 'true') return true;
  return resp.status === 404 && bodyText.toLowerCase().includes('application not found');
}

function buildJwtHeaders(jwtToken: string, includeJson = true): Record<string, string> {
  const headers: Record<string, string> = {
    Authorization: `Bearer ${jwtToken}`,
  };
  if (includeJson) {
    headers['Content-Type'] = 'application/json';
  }
  return headers;
}

/**
 * Joins a relative path onto a configured service base URL while preserving any
 * deployment path prefix (e.g. https://host/rag + /chat -> https://host/rag/chat).
 */
export function joinServiceUrl(baseUrl: URL, relPath: string): string {
  const basePath = baseUrl.pathname.replace(/\/+$/, '');
  const cleanRel = relPath.startsWith('/') ? relPath : `/${relPath}`;
  if (!basePath || basePath === '/') {
    return new URL(cleanRel, baseUrl.origin).toString();
  }
  return new URL(`${basePath}${cleanRel}`, baseUrl.origin).toString();
}

function resolveCandidateQueryEndpoints(
  rawUrl: string,
  parsedUrl: URL,
  customPath: string | null
): string[] {
  const trimmed = rawUrl.replace(/\/+$/, '');
  if (/\/(chat|query|ask|search)$/i.test(parsedUrl.pathname) && !customPath) {
    return [trimmed];
  }
  const baseForJoin = /\/(chat|query|ask|search)$/i.test(parsedUrl.pathname)
    ? new URL(parsedUrl.pathname.replace(/\/(chat|query|ask|search)$/i, '') || '/', parsedUrl.origin)
    : parsedUrl;
  if (customPath) {
    return [joinServiceUrl(baseForJoin, customPath)];
  }
  return [joinServiceUrl(baseForJoin, '/chat')];
}

export function resolveRagBaseUrl(parsedUrl: URL): URL {
  const stripped = parsedUrl.pathname
    .replace(/\/+$/, '')
    .replace(/\/(chat|query|ask|search|health|api\/health|healthz|ping)$/i, '');
  return new URL(stripped || '/', parsedUrl.origin);
}

const RAG_REQUIRED_ENV_VARS = [
  'RAG_API_URL',
  'RAG_QUERY_PATH=/chat',
  'RAG_INTERNAL_JWT_SECRET',
  'RAG_JWT_ISSUER=factoryops-express',
  'RAG_JWT_AUDIENCE=factoryops-rag',
  'RAG_JWT_TTL_SECONDS=300',
];

/**
 * Clean integration status check for the separately deployed Advanced RAG service.
 * Explicitly distinguishes Configured / Available / Healthy / Authenticated / Degraded / Unavailable.
 * Never reports 'authenticated' based solely on GET /health, never forges user identity JWTs,
 * and never exposes secrets or bearer tokens.
 */
export async function checkRagIntegrationStatus(): Promise<ExternalIntegrationStatus> {
  const cfg = getEnvConfig();
  const checkedAt = new Date().toISOString();

  if (!cfg.ragApiUrl) {
    return {
      name: 'Existing Advanced RAG Application',
      state: 'not_configured',
      healthStage: 'unavailable',
      authenticatedVerified: false,
      lastQueryAt: ragTelemetry.lastAuthenticatedAt ?? ragTelemetry.lastAttemptAt,
      lastHttpStatus: ragTelemetry.lastHttpStatus,
      endpointHost: null,
      lastCheckedAt: checkedAt,
      message:
        'RAG_API_URL is not configured yet. Connect your deployed Advanced RAG service to enable live vector retrieval.',
      diagnosticHint:
        'Until RAG_API_URL and RAG_INTERNAL_JWT_SECRET are configured, the Knowledge Agent reads confirmed SOP rows (`sops`) and existing document chunks (`rag_documents`) directly from Supabase.',
      requiredEnvVars: RAG_REQUIRED_ENV_VARS,
    };
  }

  const check = validateExternalServiceUrl(cfg.ragApiUrl);
  if (!check.valid || !check.url) {
    return {
      name: 'Existing Advanced RAG Application',
      state: 'error',
      healthStage: 'unavailable',
      authenticatedVerified: false,
      lastQueryAt: ragTelemetry.lastAttemptAt,
      lastHttpStatus: null,
      endpointHost: null,
      lastCheckedAt: checkedAt,
      message: `Invalid RAG_API_URL: ${check.reason ?? 'blocked by URL policy'}`,
      requiredEnvVars: RAG_REQUIRED_ENV_VARS,
    };
  }

  const jwtConfigured = Boolean(cfg.ragInternalJwtSecret);
  const jwtNote = jwtConfigured
    ? 'HS256 JWT signing key configured.'
    : 'RAG_INTERNAL_JWT_SECRET is unset — authenticated /chat queries are disabled until configured.';

  const baseUrl = resolveRagBaseUrl(check.url);
  const apiKeyUnusedNote = cfg.ragApiKey
    ? ' Note: RAG_API_KEY is unused by the verified HS256 JWT contract (RAG_INTERNAL_JWT_SECRET is used).'
    : '';

  try {
    const candidatePaths = ['/health', '/api/health', '/healthz', '/ping'];
    let lastStatus = 0;

    for (const relPath of candidatePaths) {
      const healthUrl = joinServiceUrl(baseUrl, relPath);
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), RAG_HEALTH_TIMEOUT_MS);
      try {
        const resp = await fetch(healthUrl, {
          method: 'GET',
          signal: controller.signal,
        });
        lastStatus = resp.status;

        if (resp.ok) {
          const authVerified = Boolean(ragTelemetry.lastAuthenticatedAt);
          const lastOutcome = ragTelemetry.lastOutcome;
          const healthStage: ExternalIntegrationStatus['healthStage'] = !jwtConfigured
            ? 'configured'
            : lastOutcome === 'authenticated'
              ? 'authenticated'
              : lastOutcome === 'degraded' || lastOutcome === 'unavailable'
                ? 'degraded'
                : 'healthy';

          // Only report 'connected' when JWT secret is configured and the last /chat call did not fail
          const state: ExternalIntegrationStatus['state'] =
            !jwtConfigured || lastOutcome === 'degraded' || lastOutcome === 'unavailable'
              ? 'error'
              : 'connected';

          return {
            name: 'Existing Advanced RAG Application',
            state,
            healthStage,
            authenticatedVerified: authVerified,
            lastQueryAt: ragTelemetry.lastAuthenticatedAt ?? ragTelemetry.lastAttemptAt,
            lastHttpStatus: ragTelemetry.lastHttpStatus ?? resp.status,
            healthHttpStatus: resp.status,
            lastChatHttpStatus: ragTelemetry.lastHttpStatus,
            endpointHost: check.host,
            lastCheckedAt: checkedAt,
            message: !jwtConfigured
              ? `RAG health endpoint (${relPath}) is reachable, but ${jwtNote}${apiKeyUnusedNote}`
              : lastOutcome === 'authenticated'
                ? `Healthy & authenticated via POST /chat (verified ${ragTelemetry.lastAuthenticatedAt}). ${jwtNote}${apiKeyUnusedNote}`
                : lastOutcome === 'degraded' || lastOutcome === 'unavailable'
                  ? `Health endpoint (${relPath}) responds (HTTP ${resp.status}), but last authenticated /chat call reported: ${ragTelemetry.lastMessage ?? `HTTP ${ragTelemetry.lastHttpStatus}`}${apiKeyUnusedNote}`
                  : `Health endpoint (${relPath}) responds (HTTP ${resp.status}). ${jwtNote} Authenticated POST /chat is not yet verified — run a linked-user Knowledge Agent query to verify.${apiKeyUnusedNote}`,
            diagnosticHint: jwtConfigured
              ? `Targets POST ${joinServiceUrl(baseUrl, cfg.ragQueryPath || '/chat')} with { session_id, question } and short-lived HS256 JWT (iss=${cfg.ragJwtIssuer}, aud=${cfg.ragJwtAudience}).`
              : 'Set RAG_INTERNAL_JWT_SECRET in server environment variables (never in browser code).',
            requiredEnvVars: RAG_REQUIRED_ENV_VARS,
          };
        }

        if (resp.status === 401 || resp.status === 403) {
          return {
            name: 'Existing Advanced RAG Application',
            state: jwtConfigured ? 'connected' : 'error',
            healthStage: jwtConfigured ? 'available' : 'configured',
            authenticatedVerified: Boolean(ragTelemetry.lastAuthenticatedAt),
            lastQueryAt: ragTelemetry.lastAttemptAt,
            lastHttpStatus: resp.status,
            endpointHost: check.host,
            lastCheckedAt: checkedAt,
            message: `RAG endpoint responded HTTP ${resp.status} on ${relPath} (authentication required). ${jwtNote}`,
            diagnosticHint:
              'Unauthenticated health check reached the service; authenticated /chat requests sign an HS256 JWT per active Guardian server session.',
            requiredEnvVars: RAG_REQUIRED_ENV_VARS,
          };
        }

        const bodyText = await resp.text().catch(() => '');
        if (isRailwayEdgeFallback(resp, bodyText)) {
          return {
            name: 'Existing Advanced RAG Application',
            state: 'error',
            healthStage: 'unavailable',
            authenticatedVerified: false,
            lastQueryAt: ragTelemetry.lastAttemptAt,
            lastHttpStatus: resp.status,
            endpointHost: check.host,
            lastCheckedAt: checkedAt,
            message:
              'Railway returned HTTP 404 "Application not found" (x-railway-fallback: true) — no active RAG deployment is currently serving on this domain.',
            diagnosticHint:
              'Update RAG_API_URL to your active Render Advanced RAG deployment URL and set RAG_INTERNAL_JWT_SECRET. Until then, the Knowledge Agent reads directly from Supabase `sops` and `rag_documents` (read-only).',
            requiredEnvVars: RAG_REQUIRED_ENV_VARS,
          };
        }
      } finally {
        clearTimeout(timer);
      }
    }

    return {
      name: 'Existing Advanced RAG Application',
      state: 'error',
      healthStage: 'degraded',
      authenticatedVerified: Boolean(ragTelemetry.lastAuthenticatedAt),
      lastQueryAt: ragTelemetry.lastAttemptAt,
      lastHttpStatus: lastStatus || null,
      endpointHost: check.host,
      lastCheckedAt: checkedAt,
      message: `RAG endpoint responded with HTTP ${lastStatus} on /health, /api/health, /healthz, and /ping. ${jwtNote}`,
      diagnosticHint:
        'Verify the deployed Render RAG URL and ensure RAG_QUERY_PATH=/chat and RAG_INTERNAL_JWT_SECRET are set. Knowledge Agent currently reads Supabase `sops` and `rag_documents` directly.',
      requiredEnvVars: RAG_REQUIRED_ENV_VARS,
    };
  } catch (err: unknown) {
    return {
      name: 'Existing Advanced RAG Application',
      state: 'error',
      healthStage: 'unavailable',
      authenticatedVerified: false,
      lastQueryAt: ragTelemetry.lastAttemptAt,
      lastHttpStatus: null,
      endpointHost: check.host,
      lastCheckedAt: checkedAt,
      message: `Unable to reach RAG endpoint: ${err instanceof Error ? err.message : 'network error'}`,
      diagnosticHint:
        'Render services may be waking from cold start or unreachable. Fallback active: Knowledge Agent reads confirmed SOP rows (`sops`) and existing document chunks (`rag_documents`) directly from Supabase.',
      requiredEnvVars: RAG_REQUIRED_ENV_VARS,
    };
  }
}

function parseRagResponsePayload(payload: unknown): {
  references: SopReference[];
  answerSummary: string | null;
} {
  const obj = (payload && typeof payload === 'object' ? payload : {}) as {
    answer?: string;
    summary?: string;
    response?: string;
    reply?: string;
    message?: string;
    result?: string;
    sources?: Array<{
      id?: string;
      title?: string;
      source?: string;
      document?: string;
      filename?: string;
      section?: string;
      excerpt?: string;
      content?: string;
      text?: string;
      page_content?: string;
      metadata?: Record<string, unknown>;
      score?: number;
    }>;
    documents?: Array<{
      id?: string;
      title?: string;
      source?: string;
      section?: string;
      page_content?: string;
      content?: string;
      metadata?: Record<string, unknown>;
      score?: number;
    }>;
    citations?: Array<{
      id?: string;
      title?: string;
      source?: string;
      section?: string;
      excerpt?: string;
      content?: string;
      score?: number;
    }>;
  };

  const rawSources = Array.isArray(obj.sources)
    ? obj.sources
    : Array.isArray(obj.documents)
      ? obj.documents
      : Array.isArray(obj.citations)
        ? obj.citations
        : [];

  const references: SopReference[] = rawSources.map((item, idx) => {
    const meta =
      'metadata' in item && item.metadata && typeof item.metadata === 'object'
        ? item.metadata
        : {};
    const resolvedTitle: string =
      (typeof item.title === 'string' && item.title) ||
      (typeof meta.title === 'string' && meta.title) ||
      (typeof meta.filename === 'string' && meta.filename) ||
      ('filename' in item && typeof item.filename === 'string' && item.filename) ||
      (typeof item.source === 'string' && item.source) ||
      ('document' in item && typeof item.document === 'string' && item.document) ||
      `SOP Reference ${idx + 1}`;
    const resolvedSource =
      item.source ??
      (typeof meta.source === 'string' ? meta.source : undefined) ??
      'FactoryOps Advanced RAG';
    const excerpt =
      ('excerpt' in item && typeof item.excerpt === 'string' ? item.excerpt : '') ||
      ('content' in item && typeof item.content === 'string' ? item.content : '') ||
      ('text' in item && typeof item.text === 'string' ? item.text : '') ||
      ('page_content' in item && typeof item.page_content === 'string' ? item.page_content : '') ||
      '';
    return {
      id: item.id ?? `rag-${idx + 1}`,
      title: resolvedTitle,
      source: resolvedSource,
      section: item.section ?? (typeof meta.section === 'string' ? meta.section : undefined),
      excerpt,
      relevanceScore: typeof item.score === 'number' ? item.score : undefined,
    };
  });

  const answerCandidate =
    typeof obj.answer === 'string'
      ? obj.answer
      : typeof obj.response === 'string'
        ? obj.response
        : typeof obj.summary === 'string'
          ? obj.summary
          : typeof obj.reply === 'string'
            ? obj.reply
            : typeof obj.result === 'string'
              ? obj.result
              : typeof obj.message === 'string'
                ? obj.message
                : null;

  const answerSummary = answerCandidate && answerCandidate.trim() ? answerCandidate.trim() : null;

  return { references, answerSummary };
}

/**
 * Executes an authenticated HS256 JWT request against the deployed Render Advanced RAG service.
 * Verified OpenAPI v2.1.0 contract:
 *   POST /chat
 *   Headers: Authorization: Bearer <HS256 JWT>
 *   Body:    { "session_id": string (1..128), "question": string (1..5000) }
 *
 * - Identity, role, factory_id, factory_scope, and query_scope MUST come from the verified
 *   server session (`ragIdentity`).
 * - Caches short-lived tokens in memory and retries exactly ONCE with a refreshed token on HTTP 401.
 * - Uses cold-start-tolerant timeouts and never logs signing secrets or bearer tokens.
 */
export async function queryExistingRagService(
  query: string,
  context: {
    sessionId?: string | null;
    machineId?: string | null;
    topK?: number;
    ragIdentity?: RagIdentityContext | null;
    timeoutMs?: number;
    allowLocalhostForTest?: boolean;
  } = {}
): Promise<RagQueryResult> {
  const cfg = getEnvConfig();
  if (!cfg.ragApiUrl) {
    return {
      connected: false,
      status: 'not_configured',
      references: [],
      answerSummary: null,
      httpStatus: null,
      message:
        'Advanced RAG integration is pending connection (RAG_API_URL not set). Falling back to Supabase SOP/document tables.',
    };
  }

  if (!cfg.ragInternalJwtSecret) {
    return {
      connected: false,
      status: 'not_configured',
      references: [],
      answerSummary: null,
      httpStatus: null,
      message:
        'RAG_INTERNAL_JWT_SECRET is not configured on the server. Falling back to read-only Supabase SOP/document tables.',
    };
  }

  if (!context.ragIdentity) {
    return {
      connected: false,
      status: 'error',
      references: [],
      answerSummary: null,
      httpStatus: null,
      message:
        'Authenticated FactoryOps session with valid role and factory_id is required to query Advanced RAG. Falling back to read-only Supabase SOPs.',
    };
  }

  const idCheck = validateRagIdentity(context.ragIdentity);
  if (!idCheck.valid) {
    return {
      connected: false,
      status: 'error',
      references: [],
      answerSummary: null,
      httpStatus: null,
      message: `Invalid RAG session identity: ${idCheck.reason} Falling back to read-only Supabase SOPs.`,
    };
  }

  const qCheck = normalizeRagQuestion(query);
  if (!qCheck.valid) {
    return {
      connected: false,
      status: 'error',
      references: [],
      answerSummary: null,
      httpStatus: null,
      message: `Invalid RAG question: ${qCheck.reason}`,
    };
  }

  const check = validateExternalServiceUrl(cfg.ragApiUrl, {
    allowLocalhost: Boolean(context.allowLocalhostForTest && process.env.NODE_ENV !== 'production'),
  });
  if (!check.valid || !check.url) {
    return {
      connected: false,
      status: 'error',
      references: [],
      answerSummary: null,
      httpStatus: null,
      message: `RAG_API_URL rejected: ${check.reason ?? 'invalid URL'}`,
    };
  }

  const endpoints = resolveCandidateQueryEndpoints(cfg.ragApiUrl, check.url, cfg.ragQueryPath);
  const endpoint = endpoints[0];
  const endpointPath = new URL(endpoint).pathname;
  const timeoutMs =
    typeof context.timeoutMs === 'number' && context.timeoutMs > 0
      ? Math.min(context.timeoutMs, 60_000)
      : RAG_QUERY_TIMEOUT_MS;

  const sessionId = normalizeRagSessionId(
    context.sessionId ?? `${context.ragIdentity.userId}-guardian`
  );

  // Exact verified Render ChatRequest contract — no undocumented extra keys
  const bodyJson = JSON.stringify({
    session_id: sessionId,
    question: qCheck.question,
  });

  let retriedAfter401 = false;

  for (let attempt = 0; attempt < 2; attempt += 1) {
    const forceRefresh = attempt === 1;
    let minted;
    try {
      minted = getOrMintRagToken(context.ragIdentity, { forceRefresh });
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Failed to generate HS256 JWT for Advanced RAG.';
      recordRagTelemetry('degraded', null, msg);
      return {
        connected: false,
        status: 'error',
        references: [],
        answerSummary: null,
        httpStatus: null,
        sessionId,
        message: msg,
      };
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const resp = await fetch(endpoint, {
        method: 'POST',
        headers: buildJwtHeaders(minted.token, true),
        body: bodyJson,
        signal: controller.signal,
      });

      if (resp.status === 401 && attempt === 0) {
        retriedAfter401 = true;
        console.warn(
          `[FactoryOps Guardian] Advanced RAG (${endpointPath}) returned HTTP 401 — refreshing HS256 JWT and retrying once.`
        );
        continue;
      }

      if (!resp.ok) {
        const bodyText = await resp.text().catch(() => '');
        if (isRailwayEdgeFallback(resp, bodyText)) {
          const msg =
            'Railway returned HTTP 404 "Application not found" — no active RAG deployment is serving on the configured domain.';
          recordRagTelemetry('unavailable', resp.status, msg);
          return {
            connected: false,
            status: 'error',
            references: [],
            answerSummary: null,
            retriedAfter401,
            httpStatus: resp.status,
            sessionId,
            message: msg,
          };
        }
        if (resp.status === 401 || resp.status === 403) {
          const msg = `Advanced RAG rejected authentication (HTTP ${resp.status}) at ${endpointPath}${
            retriedAfter401 ? ' after token refresh retry' : ''
          }. Verify RAG_INTERNAL_JWT_SECRET, issuer, audience, and role/factory_scope configuration.`;
          recordRagTelemetry('degraded', resp.status, msg);
          return {
            connected: false,
            status: 'error',
            references: [],
            answerSummary: null,
            retriedAfter401,
            httpStatus: resp.status,
            sessionId,
            message: msg,
          };
        }
        if (resp.status === 422) {
          const msg = `Advanced RAG rejected request schema (HTTP 422) at ${endpointPath}. Ensure session_id (1-128 chars) and question (1-5000 chars) match the service contract.`;
          recordRagTelemetry('degraded', resp.status, msg);
          return {
            connected: false,
            status: 'error',
            references: [],
            answerSummary: null,
            retriedAfter401,
            httpStatus: resp.status,
            sessionId,
            message: msg,
          };
        }
        const isColdStartOrDown = resp.status === 502 || resp.status === 503 || resp.status === 504;
        const msg = isColdStartOrDown
          ? `Advanced RAG service returned HTTP ${resp.status} (possibly waking from Render cold start or temporarily unavailable).`
          : `Existing RAG service returned HTTP ${resp.status} from ${endpointPath}.`;
        recordRagTelemetry(isColdStartOrDown ? 'unavailable' : 'degraded', resp.status, msg);
        return {
          connected: false,
          status: 'error',
          references: [],
          answerSummary: null,
          retriedAfter401,
          httpStatus: resp.status,
          sessionId,
          message: msg,
        };
      }

      const payload = await resp.json().catch(() => null);
      if (!payload || typeof payload !== 'object') {
        const msg = `Advanced RAG returned a non-JSON response from ${endpointPath}.`;
        recordRagTelemetry('degraded', resp.status, msg);
        return {
          connected: false,
          status: 'error',
          references: [],
          answerSummary: null,
          retriedAfter401,
          httpStatus: resp.status,
          sessionId,
          message: msg,
        };
      }

      const parsed = parseRagResponsePayload(payload);
      const okMsg =
        parsed.references.length > 0
          ? `Retrieved ${parsed.references.length} SOP reference(s) from Advanced RAG (${endpointPath}).`
          : parsed.answerSummary
            ? `Received authenticated response from Advanced RAG (${endpointPath}).`
            : `Authenticated HTTP 200 from Advanced RAG (${endpointPath}), no matching SOP excerpts returned.`;
      recordRagTelemetry('authenticated', resp.status, okMsg);

      return {
        connected: true,
        status: 'connected',
        references: parsed.references,
        answerSummary: parsed.answerSummary,
        retriedAfter401,
        httpStatus: resp.status,
        sessionId,
        message: okMsg,
      };
    } catch (err: unknown) {
      const isAbort = err instanceof Error && err.name === 'AbortError';
      const msg = isAbort
        ? `External RAG service timed out after ${Math.round(timeoutMs / 1000)}s (Render cold start may still be warming up).`
        : `RAG service request failed: ${err instanceof Error ? err.message : 'network error'}`;
      recordRagTelemetry('unavailable', null, msg);
      return {
        connected: false,
        status: 'error',
        references: [],
        answerSummary: null,
        retriedAfter401,
        httpStatus: null,
        sessionId,
        message: msg,
      };
    } finally {
      clearTimeout(timer);
    }
  }

  const finalMsg = `Advanced RAG request failed authentication at ${endpointPath}.`;
  recordRagTelemetry('degraded', 401, finalMsg);
  return {
    connected: false,
    status: 'error',
    references: [],
    answerSummary: null,
    retriedAfter401,
    httpStatus: 401,
    sessionId,
    message: finalMsg,
  };
}

/**
 * Calls DELETE /clear-history/{session_id} on the deployed Render Advanced RAG service
 * using a short-lived HS256 JWT derived from the verified server session.
 * Never throws so local conversation deletion still succeeds if RAG is offline.
 */
export async function clearRagSessionHistory(
  sessionId: string,
  ragIdentity: RagIdentityContext | null | undefined,
  options: { timeoutMs?: number; allowLocalhostForTest?: boolean } = {}
): Promise<RagClearHistoryResult> {
  const cfg = getEnvConfig();
  if (!cfg.ragApiUrl || !cfg.ragInternalJwtSecret || !ragIdentity) {
    return {
      cleared: false,
      httpStatus: null,
      message: 'Skipped remote RAG history clear (RAG unconfigured or unauthenticated session).',
    };
  }
  const idCheck = validateRagIdentity(ragIdentity);
  if (!idCheck.valid) {
    return {
      cleared: false,
      httpStatus: null,
      message: `Skipped remote RAG history clear: ${idCheck.reason}`,
    };
  }
  const check = validateExternalServiceUrl(cfg.ragApiUrl, {
    allowLocalhost: Boolean(options.allowLocalhostForTest && process.env.NODE_ENV !== 'production'),
  });
  if (!check.valid || !check.url) {
    return {
      cleared: false,
      httpStatus: null,
      message: `Skipped remote RAG history clear: ${check.reason ?? 'invalid URL'}`,
    };
  }

  const cleanSessionId = normalizeRagSessionId(sessionId);
  const baseUrl = resolveRagBaseUrl(check.url);
  const endpoint = joinServiceUrl(
    baseUrl,
    `/clear-history/${encodeURIComponent(cleanSessionId)}`
  );
  const timeoutMs =
    typeof options.timeoutMs === 'number' && options.timeoutMs > 0
      ? Math.min(options.timeoutMs, 30_000)
      : 10_000;

  let retriedAfter401 = false;

  for (let attempt = 0; attempt < 2; attempt += 1) {
    let minted;
    try {
      minted = getOrMintRagToken(ragIdentity, { forceRefresh: attempt === 1 });
    } catch (err: unknown) {
      return {
        cleared: false,
        httpStatus: null,
        message: err instanceof Error ? err.message : 'Failed to mint JWT for clear-history.',
      };
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const resp = await fetch(endpoint, {
        method: 'DELETE',
        headers: buildJwtHeaders(minted.token, false),
        signal: controller.signal,
      });

      if (resp.status === 401 && attempt === 0) {
        retriedAfter401 = true;
        continue;
      }

      if (!resp.ok) {
        return {
          cleared: false,
          httpStatus: resp.status,
          retriedAfter401,
          message: `Remote RAG /clear-history returned HTTP ${resp.status}.`,
        };
      }

      return {
        cleared: true,
        httpStatus: resp.status,
        retriedAfter401,
        message: `Cleared remote RAG history for session '${cleanSessionId}'.`,
      };
    } catch (err: unknown) {
      return {
        cleared: false,
        httpStatus: null,
        retriedAfter401,
        message: `Remote RAG /clear-history failed: ${err instanceof Error ? err.message : 'network error'}`,
      };
    } finally {
      clearTimeout(timer);
    }
  }

  return {
    cleared: false,
    httpStatus: 401,
    retriedAfter401,
    message: 'Remote RAG /clear-history rejected authentication.',
  };
}

