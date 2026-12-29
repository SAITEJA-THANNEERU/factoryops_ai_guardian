import express from 'express';
import fs from 'node:fs';
import path from 'node:path';
import {
  getAuthEnforcementMode,
  getEnvConfig,
  getFrameAncestorsCsp,
  isProductionEnv,
  logStartupConfigSummary,
} from './server/core/config.ts';
import { getApprovalAuthMode, getTechnicianAuthMode } from './server/core/auth.ts';
import { guardianRouter } from './server/api/guardianRoutes.ts';
import { applyMonitoringTimers, stopMonitoringTimers } from './server/services/monitoringService.ts';
import { getPersistenceStatus, hydrateStoreFromSupabase } from './server/services/guardianStore.ts';
import { verifySupabaseRoundTrip } from './server/services/guardianRepository.ts';

const STARTED_AT_MS = Date.now();

async function startServer() {
  const app = express();
  const cfg = getEnvConfig();
  const allowedOriginSet = new Set(cfg.allowedOrigins);

  app.disable('x-powered-by');
  app.set('trust proxy', 1);
  app.use(express.json({ limit: '1mb' }));

  // Baseline security headers (explicit CSP frame-ancestors in production; no conflicting X-Frame-Options)
  app.use((_req, res, next) => {
    res.removeHeader('X-Frame-Options');
    if (isProductionEnv()) {
      res.setHeader('Content-Security-Policy', getFrameAncestorsCsp());
    }
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(self), geolocation=()');
    next();
  });

  // Exact-origin CORS allowlist (never uses wildcard '*')
  app.use('/api', (req, res, next) => {
    const origin = req.headers.origin;
    if (origin && allowedOriginSet.has(origin)) {
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Vary', 'Origin');
      res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PATCH, PUT, DELETE, OPTIONS');
      res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
      res.setHeader('Access-Control-Max-Age', '600');
      if (req.method === 'OPTIONS') {
        res.status(204).end();
        return;
      }
    } else if (req.method === 'OPTIONS') {
      res.status(403).json({ error: 'Origin not allowed by CORS policy.' });
      return;
    }
    next();
  });

  // Liveness & publishing readiness health endpoint (booleans/modes only, never exposes secrets)
  app.get('/api/health', (_req, res) => {
    const liveCfg = getEnvConfig();
    const persistence = getPersistenceStatus();
    res.json({
      status: 'ok',
      service: 'factoryops-guardian',
      runtime: 'express-typescript-langgraph',
      nodeVersion: process.version,
      uptimeSeconds: Math.floor((Date.now() - STARTED_AT_MS) / 1000),
      readiness: {
        geminiConfigured: Boolean(liveCfg.geminiApiKey),
        supabaseConfigured: Boolean(
          liveCfg.supabaseUrl && (liveCfg.supabaseServiceRoleKey || liveCfg.supabaseAnonKey)
        ),
        schemaMapConfigured: Boolean(liveCfg.schemaMapRaw),
        ragEndpointConfigured: Boolean(liveCfg.ragApiUrl),
        ragQueryPathConfigured: Boolean(liveCfg.ragQueryPath),
        ragJwtSecretConfigured: Boolean(liveCfg.ragInternalJwtSecret),
        mlEndpointConfigured: Boolean(liveCfg.mlApiUrl),
        bridgeConfigured: Boolean(liveCfg.factoryOpsBridgeJwtSecret),
        nodeEnv: liveCfg.nodeEnv,
        requireAuth: liveCfg.requireAuth,
        authEnforcementMode: getAuthEnforcementMode(),
        renderDiskMounted: liveCfg.renderDiskMounted,
        approvalAuthMode: getApprovalAuthMode(),
        technicianAuthMode: getTechnicianAuthMode(),
        monitoringEnabled: liveCfg.monitoringEnabled,
        monitoringIntervalMinutes: liveCfg.monitoringIntervalMinutes,
        schedulerIntervalMinutes: liveCfg.schedulerIntervalMinutes,
        corsAllowlistCount: liveCfg.allowedOrigins.length,
        persistenceBackend: persistence.backend,
        supabaseTablesReady: persistence.supabaseTablesReady,
        guardianTablesConnected: persistence.tablesVerified.length,
        persistenceRoundTripVerified: persistence.roundTripVerified,
        localRecordsMigrated: persistence.localMigrationSummary.migratedCount,
      },
      timestamp: new Date().toISOString(),
    });
  });

  // Guardian API routes
  app.use('/api/guardian', guardianRouter);

  // Explicit JSON 404 for unknown /api/* routes (prevents SPA fallback returning HTML)
  app.use('/api', (_req, res) => {
    res.status(404).json({ error: 'API endpoint not found.' });
  });

  // Global JSON error handler for API routes (never exposes stack traces)
  app.use('/api', (err: unknown, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
    if (err instanceof SyntaxError && 'status' in err && (err as { status?: number }).status === 400) {
      res.status(400).json({ error: 'Malformed JSON request body.' });
      return;
    }
    const message = err instanceof Error ? err.message : 'Unexpected server error';
    console.error('[FactoryOps Guardian] API error:', message);
    res.status(500).json({ error: 'Internal server error handling API request.' });
  });

  const distDir = path.resolve(process.cwd(), 'dist');
  const isProd = process.env.NODE_ENV === 'production' && fs.existsSync(distDir);

  if (!isProd) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    app.use(express.static(distDir, { index: 'index.html', maxAge: '1h' }));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  logStartupConfigSummary(cfg);

  const server = app.listen(cfg.port, '0.0.0.0', () => {
    console.log(`[FactoryOps Guardian] Server listening on http://0.0.0.0:${cfg.port} (mode: ${isProd ? 'production' : 'development'})`);
    void hydrateStoreFromSupabase()
      .then(async () => {
        const p = getPersistenceStatus();
        console.log(
          `[FactoryOps Guardian] Persistence backend: ${p.backend}${
            p.supabaseTablesReady
              ? ` (${p.tablesVerified.length}/11 Guardian tables & columns verified)`
              : ` (${p.fallbackReason ?? 'local fallback'})`
          }`
        );
        if (!isProd && p.supabaseTablesReady) {
          const rt = await verifySupabaseRoundTrip();
          if (rt.ok) {
            console.log(
              `[FactoryOps Guardian] Supabase round-trip verified (${rt.passedTables.length} checks passed, sentinel rows cleaned up).`
            );
          } else {
            console.error(
              `[FactoryOps Guardian] Supabase round-trip FAILED: ${rt.error ?? 'unknown error'}`
            );
          }
        }
      })
      .catch((err) => {
        console.error('[FactoryOps Guardian] Persistence hydration error:', err instanceof Error ? err.message : err);
      });
    applyMonitoringTimers();
  });

  let shuttingDown = false;
  const shutdown = (signal: string) => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.log(`[FactoryOps Guardian] Received ${signal} — shutting down gracefully...`);
    stopMonitoringTimers();
    server.close(() => {
      console.log('[FactoryOps Guardian] HTTP server closed cleanly.');
      process.exit(0);
    });
    setTimeout(() => {
      console.error('[FactoryOps Guardian] Forced exit after shutdown timeout.');
      process.exit(1);
    }, 10_000).unref();
  };

  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('SIGINT', () => shutdown('SIGINT'));
}

startServer().catch((err) => {
  console.error('[FactoryOps Guardian] Fatal startup error:', err);
  process.exit(1);
});
