export const DEFAULT_TRUSTED_PARENT_ORIGIN = 'https://factoryops.ai.studio';
export const GUARDIAN_READY_EVENT = 'GUARDIAN_READY';
export const GUARDIAN_SSO_TOKEN_EVENT = 'GUARDIAN_SSO_TOKEN';
export const GUARDIAN_LOGOUT_EVENT = 'GUARDIAN_LOGOUT';

export interface PostMessageTarget {
  postMessage: (message: unknown, targetOrigin: string) => void;
}

export interface IncomingMessageEvent {
  origin: string;
  source: unknown;
  data: unknown;
}

export type ParsedSsoBridgeMessage =
  | { action: 'token'; token: string; expiresIn?: number }
  | { action: 'logout' }
  | { action: 'ignore' };

/**
 * Parses a comma-separated list of exact trusted parent origins.
 * Rejects wildcards ('*'), malformed values, and non-http(s) protocols.
 * Falls back to the production FactoryOps origin when no valid origin is configured.
 */
export function resolveTrustedParentOrigins(raw?: string | null): string[] {
  const origins = new Set<string>();
  if (typeof raw === 'string' && raw.trim()) {
    for (const part of raw.split(',')) {
      const trimmed = part.trim();
      if (!trimmed || trimmed === '*') continue;
      try {
        const parsed = new URL(trimmed);
        if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
          origins.add(parsed.origin);
        }
      } catch {
        // ignore invalid origin entries
      }
    }
  }
  if (origins.size === 0) {
    origins.add(DEFAULT_TRUSTED_PARENT_ORIGIN);
  }
  return Array.from(origins);
}

/**
 * Strictly validates incoming postMessage events from the FactoryOps parent frame.
 * Enforces exact origin match, exact window.parent source match, exact event type,
 * and non-empty string token for GUARDIAN_SSO_TOKEN.
 */
export function parseSsoBridgeMessage(
  event: IncomingMessageEvent,
  trustedOrigins: ReadonlySet<string>,
  parentWindow: unknown,
  selfWindow?: unknown
): ParsedSsoBridgeMessage {
  if (!event || typeof event.origin !== 'string' || !trustedOrigins.has(event.origin)) {
    return { action: 'ignore' };
  }
  if (!parentWindow || (selfWindow !== undefined && parentWindow === selfWindow)) {
    return { action: 'ignore' };
  }
  if (event.source !== parentWindow) {
    return { action: 'ignore' };
  }
  if (!event.data || typeof event.data !== 'object') {
    return { action: 'ignore' };
  }

  const data = event.data as Record<string, unknown>;

  if (data.type === GUARDIAN_SSO_TOKEN_EVENT) {
    if (typeof data.token !== 'string') {
      return { action: 'ignore' };
    }
    const cleanToken = data.token.trim();
    if (!cleanToken) {
      return { action: 'ignore' };
    }
    const expiresIn =
      typeof data.expiresIn === 'number' && Number.isFinite(data.expiresIn)
        ? data.expiresIn
        : undefined;
    return { action: 'token', token: cleanToken, expiresIn };
  }

  if (data.type === GUARDIAN_LOGOUT_EVENT) {
    return { action: 'logout' };
  }

  return { action: 'ignore' };
}

/**
 * Sends GUARDIAN_READY to each exact configured trusted parent origin (never '*').
 * Only posts when actually embedded inside a parent frame (parentWindow !== selfWindow).
 */
export function emitGuardianReady(
  parentWindow: PostMessageTarget | null | undefined,
  selfWindow: unknown,
  trustedOrigins: readonly string[]
): string[] {
  if (!parentWindow || parentWindow === selfWindow) {
    return [];
  }
  const sentOrigins: string[] = [];
  for (const origin of trustedOrigins) {
    if (!origin || origin === '*') continue;
    parentWindow.postMessage({ type: GUARDIAN_READY_EVENT }, origin);
    sentOrigins.push(origin);
  }
  return sentOrigins;
}

export interface SsoBridgeControllerOptions<TSession> {
  trustedOrigins: readonly string[];
  parentWindow: PostMessageTarget | null | undefined;
  selfWindow: unknown;
  loginWithBridgeToken: (token: string) => Promise<TSession>;
  onAuthenticated: (session: TSession) => void;
  onLogout: () => Promise<void> | void;
  onAuthError?: (error: unknown) => void;
}

/**
 * Coordinates the iframe SSO lifecycle:
 * - Emits GUARDIAN_READY using exact parent origins.
 * - Accepts GUARDIAN_SSO_TOKEN and prevents duplicate concurrent/repeated exchanges of the same JWT.
 * - Never persists incoming bridge JWTs to localStorage or sessionStorage.
 * - Handles GUARDIAN_LOGOUT and resets token de-duplication state.
 */
export function createSsoBridgeController<TSession>(
  options: SsoBridgeControllerOptions<TSession>
) {
  const originSet = new Set(options.trustedOrigins.filter((o) => Boolean(o) && o !== '*'));
  let inFlightToken: string | null = null;
  let lastSucceededToken: string | null = null;
  let disposed = false;

  async function handleMessage(event: IncomingMessageEvent): Promise<boolean> {
    if (disposed) return false;
    const parsed = parseSsoBridgeMessage(event, originSet, options.parentWindow, options.selfWindow);
    if (parsed.action === 'ignore') {
      return false;
    }

    if (parsed.action === 'logout') {
      inFlightToken = null;
      lastSucceededToken = null;
      await options.onLogout();
      return true;
    }

    const token = parsed.token;
    if (token === inFlightToken || token === lastSucceededToken) {
      return false;
    }

    inFlightToken = token;
    try {
      const session = await options.loginWithBridgeToken(token);
      if (disposed) return false;
      lastSucceededToken = token;
      options.onAuthenticated(session);
      return true;
    } catch (err) {
      if (!disposed) {
        options.onAuthError?.(err);
      }
      return false;
    } finally {
      if (inFlightToken === token) {
        inFlightToken = null;
      }
    }
  }

  function sendReady(): string[] {
    if (disposed) return [];
    return emitGuardianReady(options.parentWindow, options.selfWindow, Array.from(originSet));
  }

  function dispose(): void {
    disposed = true;
    inFlightToken = null;
    lastSucceededToken = null;
  }

  return {
    trustedOrigins: Array.from(originSet),
    handleMessage,
    sendReady,
    dispose,
  };
}
