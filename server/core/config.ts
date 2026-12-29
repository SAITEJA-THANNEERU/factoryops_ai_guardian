import dotenv from 'dotenv';

dotenv.config();

export interface GuardianEnvConfig {
  port: number;
  nodeEnv: string;
  geminiApiKey: string | null;
  supabaseUrl: string | null;
  supabaseAnonKey: string | null;
  supabaseServiceRoleKey: string | null;
  schemaMapRaw: string | null;
  ragApiUrl: string | null;
  ragApiKey: string | null;
  ragQueryPath: string | null;
  ragInternalJwtSecret: string | null;
  ragJwtIssuer: string;
  ragJwtAudience: string;
  ragJwtTtlSeconds: number;
  mlApiUrl: string | null;
  mlApiKey: string | null;
  approvalPasscode: string | null;
  technicianPasscode: string | null;
  factoryOpsBridgeJwtSecret: string | null;
  factoryOpsBridgeIssuer: string;
  factoryOpsBridgeAudience: string;
  requireAuth: boolean;
  renderDiskMounted: boolean;
  allowedOrigins: string[];
  monitoringEnabled: boolean;
  monitoringIntervalMinutes: number;
  schedulerIntervalMinutes: number;
}

function cleanEnv(value: string | undefined): string | null {
  if (!value) return null;
  const trimmed = value.trim();
  if (
    !trimmed ||
    trimmed === 'MY_GEMINI_API_KEY' ||
    trimmed === 'MY_APP_URL' ||
    trimmed === 'YOUR_SUPABASE_URL'
  ) {
    return null;
  }
  return trimmed;
}

function cleanPositiveInt(value: string | undefined, fallback: number, min = 1, max = 1440): number {
  const n = Number(value);
  if (!Number.isFinite(n) || n < min) return fallback;
  return Math.min(Math.floor(n), max);
}

/**
 * Safely parses a boolean environment flag.
 * Trims surrounding whitespace, strips matching surrounding quotes, and compares case-insensitively.
 * Only an explicit "true" enables the flag; empty, malformed, or other values evaluate to false.
 */
export function parseBooleanEnv(value: string | undefined): boolean {
  if (typeof value !== 'string') return false;
  const trimmed = value.trim();
  if (!trimmed) return false;
  const unquoted =
    trimmed.length >= 2 &&
    ((trimmed.startsWith('"') && trimmed.endsWith('"')) ||
      (trimmed.startsWith("'") && trimmed.endsWith("'")))
      ? trimmed.slice(1, -1).trim()
      : trimmed;
  return unquoted.toLowerCase() === 'true';
}

/**
 * Returns true when running in production (NODE_ENV === 'production', case-insensitive).
 */
export function isProductionEnv(): boolean {
  return (process.env.NODE_ENV?.trim().toLowerCase() || 'development') === 'production';
}

export const TRUSTED_FACTORYOPS_FRAME_ORIGIN = 'https://factoryops.ai.studio';

/**
 * Returns the strict CSP frame-ancestors directive permitting embedding only from
 * the official FactoryOps origin (never wildcard '*').
 */
export function getFrameAncestorsCsp(): string {
  return `frame-ancestors ${TRUSTED_FACTORYOPS_FRAME_ORIGIN}`;
}

/**
 * Returns true only outside production. Shared passcode login and profile claiming
 * are unconditionally disabled when NODE_ENV === 'production'.
 */
export function isPasscodeAuthAllowed(): boolean {
  return !isProductionEnv();
}

/**
 * Returns the effective authentication enforcement policy dynamically from process.env.
 * In production (NODE_ENV === 'production'), authentication is unconditionally required
 * and cannot be disabled by missing, empty, false, or invalid GUARDIAN_REQUIRE_AUTH values.
 */
export function getAuthEnforcementMode(): 'production_enforced' | 'env_enabled' | 'env_disabled' {
  if (isProductionEnv()) {
    return 'production_enforced';
  }
  return parseBooleanEnv(process.env.GUARDIAN_REQUIRE_AUTH) ? 'env_enabled' : 'env_disabled';
}

/**
 * Reads the effective GUARDIAN_REQUIRE_AUTH policy dynamically from process.env on every call.
 * Always returns true when NODE_ENV === 'production'.
 */
export function isAuthRequired(): boolean {
  return getAuthEnforcementMode() !== 'env_disabled';
}

function parseAllowedOrigins(raw: string | undefined): string[] {
  if (!raw) return [];
  const origins = new Set<string>();
  for (const part of raw.split(',')) {
    const trimmed = part.trim();
    if (!trimmed || trimmed === '*') continue;
    try {
      const parsed = new URL(trimmed);
      if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
        origins.add(parsed.origin);
      }
    } catch {
      // Ignore malformed origin entries silently without exposing raw env values
    }
  }
  return Array.from(origins);
}

export function getEnvConfig(): GuardianEnvConfig {
  return {
    port: cleanPositiveInt(process.env.PORT, 3000, 1, 65535),
    nodeEnv: process.env.NODE_ENV?.trim() || 'development',
    geminiApiKey: cleanEnv(process.env.GEMINI_API_KEY),
    supabaseUrl: cleanEnv(process.env.SUPABASE_URL),
    supabaseAnonKey: cleanEnv(process.env.SUPABASE_ANON_KEY),
    supabaseServiceRoleKey: cleanEnv(process.env.SUPABASE_SERVICE_ROLE_KEY),
    schemaMapRaw: cleanEnv(process.env.FACTORYOPS_SCHEMA_MAP),
    ragApiUrl: cleanEnv(process.env.RAG_API_URL),
    ragApiKey: cleanEnv(process.env.RAG_API_KEY),
    ragQueryPath: cleanEnv(process.env.RAG_QUERY_PATH),
    ragInternalJwtSecret: cleanEnv(process.env.RAG_INTERNAL_JWT_SECRET),
    ragJwtIssuer: cleanEnv(process.env.RAG_JWT_ISSUER) ?? 'factoryops-express',
    ragJwtAudience: cleanEnv(process.env.RAG_JWT_AUDIENCE) ?? 'factoryops-rag',
    ragJwtTtlSeconds: cleanPositiveInt(process.env.RAG_JWT_TTL_SECONDS, 300, 30, 3600),
    mlApiUrl: cleanEnv(process.env.ML_API_URL),
    mlApiKey: cleanEnv(process.env.ML_API_KEY),
    approvalPasscode: cleanEnv(process.env.GUARDIAN_APPROVAL_PASSCODE),
    technicianPasscode: cleanEnv(process.env.GUARDIAN_TECHNICIAN_PASSCODE),
    factoryOpsBridgeJwtSecret: cleanEnv(process.env.FACTORYOPS_BRIDGE_JWT_SECRET),
    factoryOpsBridgeIssuer: cleanEnv(process.env.FACTORYOPS_BRIDGE_ISSUER) ?? 'factoryops-app',
    factoryOpsBridgeAudience: cleanEnv(process.env.FACTORYOPS_BRIDGE_AUDIENCE) ?? 'factoryops-guardian',
    requireAuth: isAuthRequired(),
    renderDiskMounted: String(process.env.RENDER_DISK_MOUNTED || '').toLowerCase() === 'true',
    allowedOrigins: parseAllowedOrigins(process.env.ALLOWED_ORIGINS),
    monitoringEnabled: String(process.env.MONITORING_ENABLED || '').toLowerCase() === 'true',
    monitoringIntervalMinutes: cleanPositiveInt(process.env.MONITORING_INTERVAL_MINUTES, 15, 1, 1440),
    schedulerIntervalMinutes: cleanPositiveInt(process.env.SCHEDULER_INTERVAL_MINUTES, 30, 1, 1440),
  };
}

/**
 * Logs non-secret startup configuration booleans and modes for deployment diagnostics.
 * Never prints secret keys, tokens, URLs containing credentials, or passcodes.
 */
export function logStartupConfigSummary(cfg: GuardianEnvConfig): void {
  const supabaseReady = Boolean(cfg.supabaseUrl && (cfg.supabaseServiceRoleKey || cfg.supabaseAnonKey));
  console.log('[FactoryOps Guardian] Startup configuration summary:', {
    nodeEnv: cfg.nodeEnv,
    port: cfg.port,
    geminiConfigured: Boolean(cfg.geminiApiKey),
    supabaseConfigured: supabaseReady,
    supabaseKeyTier: cfg.supabaseServiceRoleKey
      ? 'service_role'
      : cfg.supabaseAnonKey
        ? 'anon'
        : 'missing',
    schemaMapOverride: Boolean(cfg.schemaMapRaw),
    ragEndpointConfigured: Boolean(cfg.ragApiUrl),
    ragQueryPath: cfg.ragQueryPath ?? '/chat',
    ragJwtSecretConfigured: Boolean(cfg.ragInternalJwtSecret),
    ragJwtIssuer: cfg.ragJwtIssuer,
    ragJwtAudience: cfg.ragJwtAudience,
    ragJwtTtlSeconds: cfg.ragJwtTtlSeconds,
    mlEndpointConfigured: Boolean(cfg.mlApiUrl),
    approvalPasscodeEnvSet: Boolean(cfg.approvalPasscode),
    technicianPasscodeEnvSet: Boolean(cfg.technicianPasscode),
    factoryOpsBridgeConfigured: Boolean(cfg.factoryOpsBridgeJwtSecret),
    factoryOpsBridgeIssuer: cfg.factoryOpsBridgeIssuer,
    factoryOpsBridgeAudience: cfg.factoryOpsBridgeAudience,
    requireAuth: cfg.requireAuth,
    renderDiskMounted: cfg.renderDiskMounted,
    allowedOriginsCount: cfg.allowedOrigins.length,
    monitoringEnabled: cfg.monitoringEnabled,
    monitoringIntervalMinutes: cfg.monitoringIntervalMinutes,
    schedulerIntervalMinutes: cfg.schedulerIntervalMinutes,
  });
}

const BLOCKED_HOSTS = new Set([
  '169.254.169.254',
  'metadata.google.internal',
  'metadata.goog',
  '0.0.0.0',
]);

function isPrivateIpv4(hostname: string): boolean {
  const parts = hostname.split('.').map(Number);
  if (parts.length !== 4 || parts.some((p) => Number.isNaN(p) || p < 0 || p > 255)) {
    return false;
  }
  const [a, b] = parts;
  if (a === 10) return true;
  if (a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  return false;
}

/**
 * Validates server-configured external URLs to prevent SSRF against cloud metadata
 * or unintended internal targets.
 */
export function validateExternalServiceUrl(
  rawUrl: string | null,
  options: { allowLocalhost?: boolean } = {}
): { valid: boolean; url: URL | null; host: string | null; reason?: string } {
  if (!rawUrl) {
    return { valid: false, url: null, host: null, reason: 'URL not configured' };
  }
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
      return { valid: false, url: null, host: null, reason: 'Only http and https schemes are permitted' };
    }
    const host = parsed.hostname.toLowerCase();
    if (BLOCKED_HOSTS.has(host) || host === '::1' || host.startsWith('fe80:')) {
      return { valid: false, url: null, host: null, reason: 'Blocked metadata or loopback host' };
    }
    if (!options.allowLocalhost && (host === 'localhost' || isPrivateIpv4(host))) {
      return {
        valid: false,
        url: null,
        host: null,
        reason: 'Private network or localhost URLs are blocked by SSRF policy',
      };
    }
    return { valid: true, url: parsed, host: parsed.host };
  } catch {
    return { valid: false, url: null, host: null, reason: 'Invalid URL format' };
  }
}
