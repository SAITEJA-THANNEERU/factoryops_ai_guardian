import { createClient, type SupabaseClient } from '@supabase/supabase-js';
import type {
  DiscoveredColumn,
  DiscoveredTable,
  DomainRole,
  DomainTableMapping,
  SchemaDiscoveryResult,
} from '../../../src/types/guardian.ts';
import { getEnvConfig, validateExternalServiceUrl } from '../../core/config.ts';

interface OpenApiProperty {
  type?: string;
  format?: string;
  description?: string;
}

interface OpenApiDefinition {
  description?: string;
  required?: string[];
  properties?: Record<string, OpenApiProperty>;
}

interface PostgrestOpenApiDoc {
  definitions?: Record<string, OpenApiDefinition>;
}

const DOMAIN_PATTERNS: Record<DomainRole, RegExp[]> = {
  machines: [/^machines?$/i, /equipment/i, /assets?$/i, /machine_/i],
  production: [/production/i, /output/i, /throughput/i, /oee/i, /shift_/i],
  maintenance: [/maintenance/i, /service_log/i, /pm_schedule/i, /repairs?/i],
  incidents: [/incident/i, /alert/i, /downtime/i, /triage/i, /fault/i],
  work_orders: [/work_?order/i, /tickets?/i, /tasks?$/i, /dispatch/i],
  quality_defects: [/defect/i, /quality/i, /inspection/i, /vision/i, /scrap/i],
  predictions: [/predict/i, /anomal/i, /failure_?risk/i, /health_?score/i, /forecast/i, /ml_/i, /rul/i],
  sops: [/^sops?$/i, /procedures?/i, /manuals?/i],
  spare_parts: [/spare_?parts?/i, /inventory/i, /parts?$/i],
  factories: [/^factories$/i, /^plants?$/i, /^sites?$/i],
};

let cachedClient: SupabaseClient | null = null;
let cachedClientKey: string | null = null;
let cachedSchema: SchemaDiscoveryResult | null = null;
let cachedSchemaExpiresAt = 0;

const SCHEMA_CACHE_TTL_MS = 60_000;

export function getServerSupabaseClient(): {
  client: SupabaseClient | null;
  accessMode: 'service_role' | 'anon' | 'none';
  error?: string;
} {
  const cfg = getEnvConfig();
  if (!cfg.supabaseUrl) {
    return { client: null, accessMode: 'none', error: 'SUPABASE_URL is not configured.' };
  }
  const urlCheck = validateExternalServiceUrl(cfg.supabaseUrl);
  if (!urlCheck.valid || !urlCheck.url) {
    return {
      client: null,
      accessMode: 'none',
      error: `Invalid SUPABASE_URL: ${urlCheck.reason ?? 'failed validation'}`,
    };
  }

  const key = cfg.supabaseServiceRoleKey || cfg.supabaseAnonKey;
  const accessMode = cfg.supabaseServiceRoleKey
    ? 'service_role'
    : cfg.supabaseAnonKey
      ? 'anon'
      : 'none';

  if (!key) {
    return {
      client: null,
      accessMode: 'none',
      error: 'Neither SUPABASE_SERVICE_ROLE_KEY nor SUPABASE_ANON_KEY is configured.',
    };
  }

  const cacheKey = `${cfg.supabaseUrl}::${accessMode}`;
  if (!cachedClient || cachedClientKey !== cacheKey) {
    cachedClient = createClient(cfg.supabaseUrl, key, {
      auth: {
        persistSession: false,
        autoRefreshToken: false,
        detectSessionInUrl: false,
      },
    });
    cachedClientKey = cacheKey;
  }

  return { client: cachedClient, accessMode };
}

export function isInternalGuardianTable(tableName: string): boolean {
  return tableName.trim().toLowerCase().startsWith('guardian_');
}

export function inferDomainRole(tableName: string): DomainRole | null {
  if (isInternalGuardianTable(tableName)) {
    return null;
  }
  for (const [role, patterns] of Object.entries(DOMAIN_PATTERNS) as Array<[DomainRole, RegExp[]]>) {
    if (patterns.some((rx) => rx.test(tableName))) {
      return role;
    }
  }
  return null;
}

export function parseManualSchemaMap(raw: string | null): Partial<DomainTableMapping> {
  if (!raw) return {};
  try {
    const parsed = JSON.parse(raw) as Record<string, unknown>;
    const result: Partial<DomainTableMapping> = {};
    const validRoles: DomainRole[] = [
      'machines',
      'production',
      'maintenance',
      'incidents',
      'work_orders',
      'quality_defects',
      'predictions',
      'sops',
      'spare_parts',
      'factories',
    ];
    for (const role of validRoles) {
      const val = parsed[role];
      if (typeof val === 'string') {
        const trimmed = val.trim();
        if (
          /^[a-zA-Z_][a-zA-Z0-9_]*$/.test(trimmed) &&
          !isInternalGuardianTable(trimmed)
        ) {
          result[role] = trimmed;
        }
      }
    }
    return result;
  } catch {
    return {};
  }
}

function emptyMapping(): DomainTableMapping {
  return {
    machines: null,
    production: null,
    maintenance: null,
    incidents: null,
    work_orders: null,
    quality_defects: null,
    predictions: null,
    sops: null,
    spare_parts: null,
    factories: null,
  };
}

/**
 * Introspects the existing FactoryOps Supabase database via PostgREST OpenAPI metadata
 * without inventing any tables or columns.
 */
export async function discoverFactoryOpsSchema(forceRefresh = false): Promise<SchemaDiscoveryResult> {
  if (!forceRefresh && cachedSchema && Date.now() < cachedSchemaExpiresAt) {
    return cachedSchema;
  }

  const cfg = getEnvConfig();
  const missingRequirements: string[] = [];
  if (!cfg.supabaseUrl) missingRequirements.push('SUPABASE_URL environment variable');
  if (!cfg.supabaseServiceRoleKey && !cfg.supabaseAnonKey) {
    missingRequirements.push('SUPABASE_SERVICE_ROLE_KEY (or SUPABASE_ANON_KEY) environment variable');
  }

  const { client, accessMode, error } = getServerSupabaseClient();
  if (!client || !cfg.supabaseUrl) {
    const result: SchemaDiscoveryResult = {
      status: 'not_configured',
      connectedAt: null,
      supabaseHost: null,
      accessMode: 'none',
      tables: [],
      domainMapping: emptyMapping(),
      missingRequirements:
        missingRequirements.length > 0
          ? missingRequirements
          : [error || 'Supabase credentials are not configured'],
      errorMessage: error || null,
    };
    cachedSchema = result;
    cachedSchemaExpiresAt = Date.now() + 10_000;
    return result;
  }

  const urlCheck = validateExternalServiceUrl(cfg.supabaseUrl);
  const host = urlCheck.host;
  const apiKey = cfg.supabaseServiceRoleKey || cfg.supabaseAnonKey || '';
  const openApiUrl = `${cfg.supabaseUrl.replace(/\/+$/, '')}/rest/v1/`;

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 8000);
    const resp = await fetch(openApiUrl, {
      method: 'GET',
      headers: {
        apikey: apiKey,
        Authorization: `Bearer ${apiKey}`,
        Accept: 'application/openapi+json',
      },
      signal: controller.signal,
    });
    clearTimeout(timer);

    if (!resp.ok) {
      const result: SchemaDiscoveryResult = {
        status: 'error',
        connectedAt: null,
        supabaseHost: host,
        accessMode,
        tables: [],
        domainMapping: emptyMapping(),
        missingRequirements: [
          `PostgREST schema endpoint returned HTTP ${resp.status}. Verify Supabase URL, keys, and exposed schemas.`,
        ],
        errorMessage: `Supabase schema introspection failed with HTTP ${resp.status}`,
      };
      cachedSchema = result;
      cachedSchemaExpiresAt = Date.now() + 15_000;
      return result;
    }

    const doc = (await resp.json()) as PostgrestOpenApiDoc;
    const definitions = doc.definitions ?? {};
    const tableNames = Object.keys(definitions)
      .filter((name) => !isInternalGuardianTable(name))
      .sort();
    const manualOverrides = parseManualSchemaMap(cfg.schemaMapRaw);
    const domainMapping = emptyMapping();

    const tables: DiscoveredTable[] = await Promise.all(
      tableNames.map(async (tableName) => {
        const def = definitions[tableName] ?? {};
        const requiredSet = new Set(def.required ?? []);
        const props = def.properties ?? {};
        const columns: DiscoveredColumn[] = Object.entries(props).map(([colName, prop]) => {
          const desc = prop.description ?? '';
          const isPrimaryKey = desc.includes('<pk/>');
          const fkMatch = desc.match(/<fk table='([^']+)' column='([^']+)'\/>/);
          return {
            name: colName,
            type: prop.type ?? 'unknown',
            format: prop.format,
            nullable: !requiredSet.has(colName),
            isPrimaryKey,
            foreignKey: fkMatch ? `${fkMatch[1]}.${fkMatch[2]}` : undefined,
          };
        });

        let rowCount: number | null = null;
        try {
          const { count } = await client
            .from(tableName)
            .select('*', { count: 'exact', head: true });
          if (typeof count === 'number') {
            rowCount = count;
          }
        } catch {
          rowCount = null;
        }

        const inferredRole = inferDomainRole(tableName);
        return {
          name: tableName,
          description: def.description,
          columns,
          rowCount,
          inferredRole,
        };
      })
    );

    const discoveredSet = new Set(tableNames);
    for (const role of Object.keys(domainMapping) as DomainRole[]) {
      const override = manualOverrides[role];
      if (override && discoveredSet.has(override)) {
        domainMapping[role] = override;
        continue;
      }
      const match = tables.find((t) => t.inferredRole === role);
      if (match) {
        domainMapping[role] = match.name;
      }
    }

    const unmappedRoles = (Object.keys(domainMapping) as DomainRole[]).filter(
      (role) => !domainMapping[role]
    );
    if (tables.length === 0) {
      missingRequirements.push(
        'Connected to Supabase, but no public tables were exposed by PostgREST. Confirm your FactoryOps schema is exposed or RLS allows server access.'
      );
    } else if (unmappedRoles.length > 0) {
      missingRequirements.push(
        `Optional unmapped FactoryOps roles (${unmappedRoles.join(', ')}). Core tables are connected; FACTORYOPS_SCHEMA_MAP can be configured later if needed.`
      );
    }

    const result: SchemaDiscoveryResult = {
      status: 'connected',
      connectedAt: new Date().toISOString(),
      supabaseHost: host,
      accessMode,
      tables,
      domainMapping,
      missingRequirements,
      errorMessage: null,
    };

    cachedSchema = result;
    cachedSchemaExpiresAt = Date.now() + SCHEMA_CACHE_TTL_MS;
    return result;
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : 'Unknown connection error';
    const result: SchemaDiscoveryResult = {
      status: 'error',
      connectedAt: null,
      supabaseHost: host,
      accessMode,
      tables: [],
      domainMapping: emptyMapping(),
      missingRequirements: ['Verify network reachability and Supabase project credentials.'],
      errorMessage: message,
    };
    cachedSchema = result;
    cachedSchemaExpiresAt = Date.now() + 15_000;
    return result;
  }
}
