import type { ExternalIntegrationStatus, SchemaDiscoveryResult } from '../../../src/types/guardian.ts';
import { getEnvConfig, validateExternalServiceUrl } from '../../core/config.ts';
import { queryDomainTable } from '../supabase/factoryDataService.ts';

export interface StructuredMlPrediction {
  machineId: string | null;
  riskLevel: string | null;
  failureProbability: number | null;
  confidence: number | null;
  rulHours: number | null;
  summary: string;
  evidence: string | null;
  raw: Record<string, unknown>;
}

export interface StructuredMlAnomaly {
  machineId: string | null;
  metric: string | null;
  zScore: number | null;
  severity: string | null;
  confidence: number | null;
  summary: string;
  raw: Record<string, unknown>;
}

export interface MlPredictionResult {
  source: 'ml_api' | 'supabase_predictions' | 'unavailable';
  predictions: Record<string, unknown>[];
  anomalies: Record<string, unknown>[];
  parsedPredictions: StructuredMlPrediction[];
  parsedAnomalies: StructuredMlAnomaly[];
  message: string;
}

function toFiniteNumber(val: unknown): number | null {
  if (val === null || val === undefined || val === '') return null;
  const n = Number(val);
  return Number.isFinite(n) ? n : null;
}

function buildMlHeaders(apiKey: string | null, includeJson = false): Record<string, string> {
  const headers: Record<string, string> = {};
  if (includeJson) headers['Content-Type'] = 'application/json';
  if (apiKey) {
    headers.Authorization = `Bearer ${apiKey}`;
    headers['X-API-Key'] = apiKey;
  }
  return headers;
}

function parsePredictionRow(row: Record<string, unknown>): StructuredMlPrediction {
  const machineId =
    typeof row.machine_id === 'string'
      ? row.machine_id
      : typeof row.asset_id === 'string'
        ? row.asset_id
        : null;
  const failureProbability = toFiniteNumber(
    row.failure_probability ?? row.risk_score ?? row.probability
  );
  const confidence = toFiniteNumber(row.confidence ?? row.model_confidence);
  const rulHours = toFiniteNumber(row.rul_hours ?? row.remaining_useful_life_hours ?? row.rul);
  const riskLevel =
    typeof row.risk_level === 'string'
      ? row.risk_level
      : failureProbability !== null
        ? failureProbability >= 0.75
          ? 'critical'
          : failureProbability >= 0.5
            ? 'high'
            : failureProbability >= 0.25
              ? 'medium'
              : 'low'
        : null;
  const evidence =
    typeof row.evidence === 'string'
      ? row.evidence
      : Array.isArray(row.top_features)
        ? row.top_features.map(String).join(', ')
        : typeof row.reason === 'string'
          ? row.reason
          : null;

  const parts = [
    machineId ? `Machine ${machineId}` : 'Fleet prediction',
    riskLevel ? `risk ${riskLevel.toUpperCase()}` : null,
    failureProbability !== null
      ? `failure probability ${failureProbability <= 1 ? `${(failureProbability * 100).toFixed(1)}%` : `${failureProbability.toFixed(1)}%`}`
      : null,
    rulHours !== null ? `RUL ${rulHours.toFixed(1)}h` : null,
    confidence !== null
      ? `confidence ${confidence <= 1 ? `${(confidence * 100).toFixed(0)}%` : `${confidence.toFixed(0)}%`}`
      : null,
    evidence ? `evidence: ${evidence}` : null,
  ].filter(Boolean);

  return {
    machineId,
    riskLevel,
    failureProbability,
    confidence,
    rulHours,
    summary: parts.join(' · '),
    evidence,
    raw: row,
  };
}

function parseAnomalyRow(row: Record<string, unknown>): StructuredMlAnomaly {
  const machineId = typeof row.machine_id === 'string' ? row.machine_id : null;
  const metric =
    typeof row.metric === 'string'
      ? row.metric
      : typeof row.signal === 'string'
        ? row.signal
        : null;
  const zScore = toFiniteNumber(row.z_score ?? row.anomaly_score ?? row.score);
  const confidence = toFiniteNumber(row.confidence ?? row.model_confidence);
  const severity =
    typeof row.severity === 'string'
      ? row.severity
      : typeof row.risk_level === 'string'
        ? row.risk_level
        : null;

  const parts = [
    machineId ? `Machine ${machineId}` : 'Production anomaly',
    metric ? `metric ${metric}` : null,
    zScore !== null ? `score/z-score ${zScore.toFixed(2)}` : null,
    severity ? `severity ${severity.toUpperCase()}` : null,
    confidence !== null
      ? `confidence ${confidence <= 1 ? `${(confidence * 100).toFixed(0)}%` : `${confidence.toFixed(0)}%`}`
      : null,
  ].filter(Boolean);

  return {
    machineId,
    metric,
    zScore,
    severity,
    confidence,
    summary: parts.join(' · '),
    raw: row,
  };
}

/**
 * Connects to existing FactoryOps Predictive Maintenance & Production Anomaly ML endpoints
 * without duplicating ML models or fabricating predictions.
 */
export async function checkMlIntegrationStatus(
  schema?: SchemaDiscoveryResult
): Promise<ExternalIntegrationStatus> {
  const cfg = getEnvConfig();
  const checkedAt = new Date().toISOString();

  if (!cfg.mlApiUrl) {
    const hasDbPredictions = Boolean(schema?.domainMapping.predictions);
    if (hasDbPredictions) {
      return {
        name: 'Predictive Maintenance & Anomaly ML',
        state: 'connected',
        endpointHost: schema?.supabaseHost ?? null,
        lastCheckedAt: checkedAt,
        message: `Reading existing ML predictions directly from Supabase table '${schema?.domainMapping.predictions}'. Set ML_API_URL to also enable real-time inference endpoints.`,
        requiredEnvVars: ['ML_API_URL (optional)', 'ML_API_KEY (optional)'],
      };
    }

    return {
      name: 'Predictive Maintenance & Anomaly ML',
      state: 'not_configured',
      endpointHost: null,
      lastCheckedAt: checkedAt,
      message:
        'ML_API_URL is not configured and no Supabase predictions table is connected yet. Predictive risk scores will not be fabricated.',
      diagnosticHint:
        'To activate live predictive maintenance & anomaly detection, deploy your existing model API exposing GET /health and POST /predict/summary, then set ML_API_URL (and ML_API_KEY if authenticated) in Settings > Secrets.',
      requiredEnvVars: ['ML_API_URL', 'ML_API_KEY (optional)'],
    };
  }

  const check = validateExternalServiceUrl(cfg.mlApiUrl);
  if (!check.valid || !check.url) {
    return {
      name: 'Predictive Maintenance & Anomaly ML',
      state: 'error',
      endpointHost: null,
      lastCheckedAt: checkedAt,
      message: `Invalid ML_API_URL: ${check.reason ?? 'blocked by URL policy'}`,
      requiredEnvVars: ['ML_API_URL'],
    };
  }

  try {
    const candidatePaths = ['/health', '/api/health'];
    let lastStatus = 0;

    for (const relPath of candidatePaths) {
      const healthUrl = new URL(relPath, check.url.origin).toString();
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 4500);
      try {
        const resp = await fetch(healthUrl, {
          method: 'GET',
          headers: buildMlHeaders(cfg.mlApiKey, false),
          signal: controller.signal,
        });
        lastStatus = resp.status;
        if (resp.ok) {
          return {
            name: 'Predictive Maintenance & Anomaly ML',
            state: 'connected',
            endpointHost: check.host,
            lastCheckedAt: checkedAt,
            message: `Connected to existing FactoryOps ML inference service (${relPath}).`,
            requiredEnvVars: ['ML_API_URL', 'ML_API_KEY (optional)'],
          };
        }
      } finally {
        clearTimeout(timer);
      }
    }

    return {
      name: 'Predictive Maintenance & Anomaly ML',
      state: 'error',
      endpointHost: check.host,
      lastCheckedAt: checkedAt,
      message: `ML service returned HTTP ${lastStatus} on /health and /api/health.`,
      diagnosticHint:
        'Ensure the ML service exposes GET /health and POST /predict/summary returning predictions (failure_probability, rul_hours, confidence, risk_level, evidence) and anomalies.',
      requiredEnvVars: ['ML_API_URL', 'ML_API_KEY (optional)'],
    };
  } catch (err: unknown) {
    return {
      name: 'Predictive Maintenance & Anomaly ML',
      state: 'error',
      endpointHost: check.host,
      lastCheckedAt: checkedAt,
      message: `ML service unreachable: ${err instanceof Error ? err.message : 'network error'}`,
      requiredEnvVars: ['ML_API_URL', 'ML_API_KEY (optional)'],
    };
  }
}

export async function fetchExistingMlInsights(options: {
  machineId?: string | null;
  includeAnomalies?: boolean;
  schema?: SchemaDiscoveryResult;
}): Promise<MlPredictionResult> {
  const cfg = getEnvConfig();

  // 1. Prefer live ML API if configured and valid
  if (cfg.mlApiUrl) {
    const check = validateExternalServiceUrl(cfg.mlApiUrl);
    if (check.valid && check.url) {
      const base = cfg.mlApiUrl.replace(/\/+$/, '');
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 7000);
      try {
        const resp = await fetch(`${base}/predict/summary`, {
          method: 'POST',
          headers: buildMlHeaders(cfg.mlApiKey, true),
          body: JSON.stringify({
            machine_id: options.machineId ?? null,
            include_anomalies: Boolean(options.includeAnomalies),
          }),
          signal: controller.signal,
        });

        if (resp.ok) {
          const data = (await resp.json()) as {
            predictions?: Record<string, unknown>[];
            anomalies?: Record<string, unknown>[];
          };
          const predictions = Array.isArray(data.predictions) ? data.predictions : [];
          const anomalies = Array.isArray(data.anomalies) ? data.anomalies : [];
          return {
            source: 'ml_api',
            predictions,
            anomalies,
            parsedPredictions: predictions.map(parsePredictionRow),
            parsedAnomalies: anomalies.map(parseAnomalyRow),
            message: `Retrieved ${predictions.length} prediction(s) and ${anomalies.length} anomaly signal(s) from connected ML service.`,
          };
        }
      } catch {
        // Fall through to Supabase predictions table if available
      } finally {
        clearTimeout(timer);
      }
    }
  }

  // 2. Fallback to existing Supabase predictions table (discovered dynamically)
  const dbPreds = await queryDomainTable('predictions', {
    machineFilter: options.machineId ?? null,
    limit: 25,
    schema: options.schema,
  });

  if (dbPreds.available) {
    return {
      source: 'supabase_predictions',
      predictions: dbPreds.rows,
      anomalies: [],
      parsedPredictions: dbPreds.rows.map(parsePredictionRow),
      parsedAnomalies: [],
      message: dbPreds.note,
    };
  }

  return {
    source: 'unavailable',
    predictions: [],
    anomalies: [],
    parsedPredictions: [],
    parsedAnomalies: [],
    message:
      'Neither ML_API_URL nor a discovered Supabase predictions table is available yet. Model predictions are unavailable.',
  };
}
