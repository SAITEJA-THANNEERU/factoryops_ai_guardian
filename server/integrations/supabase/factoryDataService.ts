import type {
  DiscoveredTable,
  DomainRole,
  MachineTelemetrySnapshot,
  SchemaDiscoveryResult,
  SopReference,
  TechnicianProfile,
} from '../../../src/types/guardian.ts';
import { DENY_ALL_FACTORY_SCOPE } from '../../core/auth.ts';
import { discoverFactoryOpsSchema, getServerSupabaseClient } from './schemaDiscovery.ts';

export interface DomainQueryResult {
  role: DomainRole;
  tableName: string | null;
  available: boolean;
  rows: Record<string, unknown>[];
  totalCount: number | null;
  note: string;
}

export interface MachineLabel {
  id: string;
  name: string;
  status: string;
  riskLevel: string | null;
  lineName: string | null;
  healthScore: number | null;
  oee: number | null;
  temperatureC: number | null;
  vibrationMms: number | null;
  lastServiceDate: string | null;
  factoryId: string | null;
  attentionReasons: string[];
}

function findColumn(table: DiscoveredTable | undefined, candidates: RegExp[]): string | null {
  if (!table) return null;
  for (const rx of candidates) {
    const col = table.columns.find((c) => rx.test(c.name));
    if (col) return col.name;
  }
  return null;
}

function getOrderColumn(table: DiscoveredTable | undefined): string | null {
  return findColumn(table, [
    /^date$/i,
    /^timestamp$/i,
    /^created_at$/i,
    /^logged_timestamp$/i,
    /^creation_timestamp$/i,
    /^reported_at$/i,
    /^updated_at$/i,
    /^last_sync$/i,
    /^recorded_at$/i,
    /^id$/i,
  ]);
}

function toFiniteNumber(value: unknown): number | null {
  if (value === null || value === undefined || value === '') return null;
  const n = Number(value);
  return Number.isFinite(n) ? n : null;
}

/**
 * Strictly sanitizes filter text before passing to PostgREST .or()/.ilike()
 * to prevent filter-syntax injection.
 */
function sanitizeFilterToken(raw: string): string {
  return raw.replace(/[^a-zA-Z0-9 _.-]/g, '').trim().slice(0, 64);
}

function matchesMachineFilter(row: Record<string, unknown>, machineQuery: string): boolean {
  const needle = machineQuery.trim().toLowerCase();
  if (!needle) return true;
  return Object.entries(row).some(([key, value]) => {
    if (value === null || value === undefined) return false;
    if (
      /machine|equipment|asset|line|code|name|title|description|summary|id/i.test(key) &&
      String(value).toLowerCase().includes(needle)
    ) {
      return true;
    }
    return false;
  });
}

/**
 * Safely queries a discovered FactoryOps domain table in read-only mode.
 * Uses parameterized PostgREST filtering on discovered machine columns so large tables
 * (e.g. 6,486+ production_records) are filtered accurately at the database layer.
 */
export async function queryDomainTable(
  role: DomainRole,
  options: {
    machineFilter?: string | null;
    factoryFilter?: string | null;
    limit?: number;
    schema?: SchemaDiscoveryResult;
  } = {}
): Promise<DomainQueryResult> {
  if (options.factoryFilter === DENY_ALL_FACTORY_SCOPE) {
    return {
      role,
      tableName: null,
      available: true,
      rows: [],
      totalCount: 0,
      note: 'Access denied: session lacks a verified factory assignment.',
    };
  }
  const schema = options.schema ?? (await discoverFactoryOpsSchema());
  const limit = Math.min(Math.max(options.limit ?? 40, 1), 300);

  if (schema.status !== 'connected') {
    return {
      role,
      tableName: null,
      available: false,
      rows: [],
      totalCount: null,
      note:
        schema.status === 'not_configured'
          ? 'Shared FactoryOps Supabase credentials are not configured yet.'
          : `Supabase connection error: ${schema.errorMessage ?? 'unreachable'}`,
    };
  }

  const tableName = schema.domainMapping[role];
  if (!tableName) {
    return {
      role,
      tableName: null,
      available: false,
      rows: [],
      totalCount: null,
      note: `No existing FactoryOps table mapped to '${role}'. Discovered tables: ${
        schema.tables.map((t) => t.name).join(', ') || 'none'
      }.`,
    };
  }

  const { client } = getServerSupabaseClient();
  if (!client) {
    return {
      role,
      tableName,
      available: false,
      rows: [],
      totalCount: null,
      note: 'Supabase server client unavailable.',
    };
  }

  const tableMeta = schema.tables.find((t) => t.name === tableName);
  const orderCol = getOrderColumn(tableMeta);

  try {
    let query = client.from(tableName).select('*', { count: 'exact' });
    const sanitizedFactory = options.factoryFilter
      ? sanitizeFilterToken(options.factoryFilter)
      : '';
    const hasFactoryIdCol = Boolean(
      tableMeta?.columns.some((c) => c.name === 'factory_id')
    );
    if (sanitizedFactory && hasFactoryIdCol) {
      query = query.eq('factory_id', sanitizedFactory);
    }

    const sanitizedMachine = options.machineFilter
      ? sanitizeFilterToken(options.machineFilter)
      : '';

    const candidateFilterCols = tableMeta
      ? tableMeta.columns
          .filter(
            (c) =>
              c.type === 'string' &&
              /^(machine_id|machine_code|machine_name|name|line_id|line_name|asset_code)$/i.test(
                c.name
              )
          )
          .map((c) => c.name)
      : [];

    if (sanitizedMachine && candidateFilterCols.length > 0) {
      // Also support matching "M-104" against "M104" or vice versa
      const compactToken = sanitizedMachine.replace(/-/g, '');
      const patterns = new Set([sanitizedMachine]);
      if (compactToken && compactToken !== sanitizedMachine) {
        patterns.add(compactToken);
      }
      const clauses: string[] = [];
      for (const col of candidateFilterCols) {
        for (const pat of patterns) {
          clauses.push(`${col}.ilike.%${pat}%`);
        }
      }
      if (clauses.length > 0) {
        query = query.or(clauses.join(','));
      }
    }

    if (orderCol) {
      query = query.order(orderCol, { ascending: false, nullsFirst: false });
    }

    const fetchLimit =
      sanitizedMachine && candidateFilterCols.length === 0 ? Math.min(limit * 3, 300) : limit;
    const { data, error, count } = await query.limit(fetchLimit);

    if (error) {
      return {
        role,
        tableName,
        available: false,
        rows: [],
        totalCount: null,
        note: `Query on '${tableName}' returned error: ${error.message}`,
      };
    }

    let rows = (data ?? []) as Record<string, unknown>[];
    if (sanitizedMachine && candidateFilterCols.length === 0) {
      rows = rows.filter((row) => matchesMachineFilter(row, sanitizedMachine)).slice(0, limit);
    }

    return {
      role,
      tableName,
      available: true,
      rows,
      totalCount: typeof count === 'number' ? count : rows.length,
      note: `Retrieved ${rows.length}${
        typeof count === 'number' && count > rows.length ? ` of ${count}` : ''
      } record(s) from '${tableName}'${
        sanitizedMachine ? ` matching '${sanitizedMachine}'` : ''
      }.`,
    };
  } catch (err: unknown) {
    return {
      role,
      tableName,
      available: false,
      rows: [],
      totalCount: null,
      note: `Failed reading '${tableName}': ${err instanceof Error ? err.message : 'unknown error'}`,
    };
  }
}

export function getMachineAttentionReasons(row: Record<string, unknown>): string[] {
  const reasons: string[] = [];
  const status = String(
    row.status ?? row.operational_status ?? row.state ?? row.health_status ?? ''
  ).toLowerCase();
  const risk = String(
    row.risk_level ?? row.failure_risk ?? row.severity ?? row.priority ?? ''
  ).toLowerCase();

  if (/critical|down|fault|error|offline|stopped|breakdown/.test(status)) {
    reasons.push(`Status: ${String(row.status ?? status)}`);
  } else if (/warning|degraded|maintenance|overdue|alert/.test(status)) {
    reasons.push(`Status: ${String(row.status ?? status)}`);
  }

  if (/critical|high|urgent/.test(risk)) {
    reasons.push(`Risk: ${String(row.risk_level ?? row.failure_risk ?? risk)}`);
  }

  const healthScore = toFiniteNumber(row.health_score);
  if (healthScore !== null && healthScore < 70) {
    reasons.push(`Health score ${healthScore.toFixed(1)}% (< 70%)`);
  }

  const oee = toFiniteNumber(row.oee);
  if (oee !== null && oee > 0 && oee < 65) {
    reasons.push(`OEE ${oee.toFixed(1)}% (< 65%)`);
  }

  const riskScore = toFiniteNumber(row.failure_probability ?? row.risk_score ?? row.anomaly_score);
  if (riskScore !== null && (riskScore >= 0.7 || (riskScore > 1 && riskScore >= 70))) {
    reasons.push(`Risk score ${riskScore}`);
  }

  const lastServiceRaw = row.last_service_date;
  const intervalDays = toFiniteNumber(row.maintenance_interval_days);
  if (typeof lastServiceRaw === 'string' && intervalDays !== null && intervalDays > 0) {
    const lastMs = Date.parse(lastServiceRaw);
    if (!Number.isNaN(lastMs)) {
      const daysSince = Math.floor((Date.now() - lastMs) / 86_400_000);
      if (daysSince > intervalDays) {
        reasons.push(`PM overdue (${daysSince}d since service vs ${intervalDays}d interval)`);
      }
    }
  }

  return reasons;
}

export function isRowRequiringAttention(row: Record<string, unknown>): boolean {
  return getMachineAttentionReasons(row).length > 0;
}

export function extractMachineLabel(
  row: Record<string, unknown>,
  fallbackIndex: number
): MachineLabel {
  const idVal =
    row.machine_code ??
    row.machine_id ??
    row.code ??
    row.asset_code ??
    row.id ??
    `row-${fallbackIndex + 1}`;
  const nameVal =
    row.machine_name ??
    row.name ??
    row.equipment_name ??
    row.title ??
    row.label ??
    String(idVal);
  const statusVal =
    row.status ??
    row.operational_status ??
    row.state ??
    row.health_status ??
    'Unknown';
  const riskVal =
    row.risk_level ??
    row.failure_risk ??
    row.risk ??
    row.criticality ??
    null;

  return {
    id: String(idVal),
    name: String(nameVal),
    status: String(statusVal),
    riskLevel: riskVal !== null && riskVal !== undefined ? String(riskVal) : null,
    lineName:
      row.line_name !== null && row.line_name !== undefined
        ? String(row.line_name)
        : row.line !== null && row.line !== undefined
          ? String(row.line)
          : null,
    healthScore: toFiniteNumber(row.health_score),
    oee: toFiniteNumber(row.oee),
    temperatureC: toFiniteNumber(row.temperature_c),
    vibrationMms: toFiniteNumber(row.vibration_mms),
    lastServiceDate:
      typeof row.last_service_date === 'string' ? row.last_service_date.slice(0, 10) : null,
    factoryId: typeof row.factory_id === 'string' ? row.factory_id : null,
    attentionReasons: getMachineAttentionReasons(row),
  };
}

export function isCriticalIncidentRow(row: Record<string, unknown>): boolean {
  const severity = String(row.severity ?? row.priority ?? row.level ?? '').toLowerCase();
  const status = String(row.status ?? row.state ?? '').toLowerCase();
  const closed = /closed|resolved|completed|dismissed/.test(status);
  return !closed && /critical|p1|sev1|high|urgent|emergency/.test(severity);
}

/**
 * Read-only lookup directly against the existing FactoryOps `sops` table in Supabase.
 * Used as confirmed documentation context when the external Advanced RAG API is pending
 * or unreachable — NEVER disguised as external vector retrieval.
 */
export async function querySopsFromSupabase(
  queryText: string,
  schema?: SchemaDiscoveryResult,
  factoryFilter?: string | null
): Promise<{ available: boolean; tableName: string | null; references: SopReference[]; note: string }> {
  if (factoryFilter === DENY_ALL_FACTORY_SCOPE) {
    return {
      available: true,
      tableName: null,
      references: [],
      note: 'Access denied: session lacks a verified factory assignment.',
    };
  }
  const resolvedSchema = schema ?? (await discoverFactoryOpsSchema());
  const sopsRes = await queryDomainTable('sops', {
    limit: 25,
    schema: resolvedSchema,
    factoryFilter,
  });
  if (!sopsRes.available) {
    return {
      available: false,
      tableName: sopsRes.tableName,
      references: [],
      note: sopsRes.note,
    };
  }

  const tokens = queryText
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter((t) => t.length >= 3);

  const scored = sopsRes.rows.map((row, idx) => {
    const title = String(row.title ?? row.sop_id ?? `SOP ${idx + 1}`);
    const machineType = String(row.machine_type ?? '');
    const category = String(row.category ?? '');
    const steps = Array.isArray(row.steps)
      ? row.steps.map((s) => String(s)).join(' ')
      : String(row.steps ?? '');
    const safety = Array.isArray(row.safety_precautions)
      ? row.safety_precautions.map((s) => String(s)).join(' ')
      : String(row.safety_precautions ?? '');
    const haystack = `${title} ${machineType} ${category} ${steps} ${safety}`.toLowerCase();

    let hits = 0;
    for (const tok of tokens) {
      if (haystack.includes(tok)) hits += 1;
    }

    const excerptParts = [
      machineType ? `Machine type: ${machineType}` : null,
      category ? `Category: ${category}` : null,
      steps ? steps.slice(0, 260) : null,
      safety ? `Safety: ${safety.slice(0, 140)}` : null,
    ].filter(Boolean);

    return {
      hits,
      ref: {
        id: String(row.sop_id ?? row.id ?? `DB-SOP-${idx + 1}`),
        title,
        source: `Supabase (${sopsRes.tableName})`,
        section: row.version
          ? /^v/i.test(String(row.version).trim())
            ? String(row.version).trim()
            : `v${String(row.version).trim()}`
          : category || undefined,
        excerpt: excerptParts.join(' · '),
        relevanceScore: tokens.length > 0 ? Number((hits / tokens.length).toFixed(2)) : undefined,
      } satisfies SopReference,
    };
  });

  scored.sort((a, b) => b.hits - a.hits);
  const matched = scored.filter((item) => item.hits > 0).slice(0, 4);
  const chosen = (matched.length > 0 ? matched : scored.slice(0, 2)).map((x) => x.ref);

  return {
    available: true,
    tableName: sopsRes.tableName,
    references: chosen,
    note: `Retrieved ${chosen.length} SOP record(s) directly from FactoryOps table '${sopsRes.tableName}' (${sopsRes.rows.length} total available).`,
  };
}

/**
 * Read-only keyword/metadata lookup against the existing FactoryOps `rag_documents` table.
 * NEVER modifies, inserts, or rebuilds vector embeddings — only reads existing chunks
 * transparently labeled `Supabase (rag_documents)` when the external RAG server is offline.
 */
export async function queryRagDocumentsFromSupabase(
  queryText: string,
  schema?: SchemaDiscoveryResult,
  topK = 4,
  factoryFilter?: string | null
): Promise<{ available: boolean; tableName: string | null; references: SopReference[]; note: string }> {
  if (factoryFilter === DENY_ALL_FACTORY_SCOPE) {
    return {
      available: true,
      tableName: null,
      references: [],
      note: 'Access denied: session lacks a verified factory assignment.',
    };
  }
  const { client } = getServerSupabaseClient();
  if (!client) {
    return {
      available: false,
      tableName: null,
      references: [],
      note: 'Supabase client not configured.',
    };
  }

  const resolvedSchema = schema ?? (await discoverFactoryOpsSchema());
  const ragTable = resolvedSchema.tables.find((t) => t.name === 'rag_documents');
  if (!ragTable) {
    return {
      available: false,
      tableName: null,
      references: [],
      note: "No 'rag_documents' table discovered in Supabase.",
    };
  }

  const stopWords = new Set([
    'the', 'and', 'for', 'with', 'are', 'that', 'this', 'what', 'how', 'why',
    'which', 'show', 'find', 'relevant', 'from', 'have', 'machine', 'about',
  ]);
  const tokens = Array.from(
    new Set(
      queryText
        .toLowerCase()
        .split(/[^a-z0-9]+/)
        .filter((t) => t.length >= 3 && !stopWords.has(t))
    )
  ).slice(0, 6);

  try {
    const hasFactoryCol = ragTable.columns.some((c) => c.name === 'factory_id');
    let query = client.from('rag_documents').select(hasFactoryCol ? 'id, content, metadata, factory_id' : 'id, content, metadata');
    const sanitizedFactory = factoryFilter ? sanitizeFilterToken(factoryFilter) : '';
    if (sanitizedFactory && hasFactoryCol) {
      query = query.eq('factory_id', sanitizedFactory);
    }
    if (tokens.length > 0) {
      const orExpr = tokens
        .map((t) => sanitizeFilterToken(t))
        .filter(Boolean)
        .map((t) => `content.ilike.%${t}%`)
        .join(',');
      if (orExpr) {
        query = query.or(orExpr);
      }
    }

    const { data, error } = await query.limit(40);
    if (error) {
      return {
        available: false,
        tableName: 'rag_documents',
        references: [],
        note: `Error querying 'rag_documents': ${error.message}`,
      };
    }

    const rawRows = (data ?? []) as Array<{
      id?: string | number;
      content?: string | null;
      metadata?: Record<string, unknown> | null;
      factory_id?: string | null;
    }>;

    // If rag_documents lacks a top-level factory_id column, still filter out rows tagged for another factory in metadata
    const sanitizedFactoryFilter = factoryFilter ? sanitizeFilterToken(factoryFilter) : '';
    const rows = sanitizedFactoryFilter
      ? rawRows.filter((row) => {
          const metaFactory =
            row.metadata && typeof row.metadata.factory_id === 'string'
              ? row.metadata.factory_id.trim()
              : null;
          if (typeof row.factory_id === 'string' && row.factory_id.trim()) {
            return row.factory_id.trim() === sanitizedFactoryFilter;
          }
          if (metaFactory) {
            return metaFactory === sanitizedFactoryFilter;
          }
          // Shared/global SOP knowledge chunks without factory_id remain readable
          return true;
        })
      : rawRows;

    if (rows.length === 0) {
      return {
        available: true,
        tableName: 'rag_documents',
        references: [],
        note: "Queried 'rag_documents' (0 keyword matches).",
      };
    }

    const scored = rows.map((row, idx) => {
      const content = String(row.content ?? '');
      const meta = row.metadata && typeof row.metadata === 'object' ? row.metadata : {};
      const title =
        (typeof meta.title === 'string' && meta.title) ||
        (typeof meta.source === 'string' && meta.source) ||
        (typeof meta.document === 'string' && meta.document) ||
        (typeof meta.filename === 'string' && meta.filename) ||
        `Maintenance Knowledge Chunk #${row.id ?? idx + 1}`;
      const section =
        typeof meta.section === 'string'
          ? meta.section
          : typeof meta.category === 'string'
            ? meta.category
            : typeof meta.page === 'number' || typeof meta.page === 'string'
              ? `p.${meta.page}`
              : undefined;
      const haystack = `${title} ${content}`.toLowerCase();
      let hits = 0;
      for (const tok of tokens) {
        if (haystack.includes(tok)) hits += 1;
      }
      return {
        hits,
        ref: {
          id: `DOC-${row.id ?? idx + 1}`,
          title,
          source: 'Supabase (rag_documents)',
          section,
          excerpt: content.replace(/\s+/g, ' ').trim().slice(0, 320),
          relevanceScore: tokens.length > 0 ? Number((hits / tokens.length).toFixed(2)) : undefined,
        } satisfies SopReference,
      };
    });

    scored.sort((a, b) => b.hits - a.hits);
    const chosen = scored.slice(0, topK).map((s) => s.ref);

    return {
      available: true,
      tableName: 'rag_documents',
      references: chosen,
      note: `Retrieved ${chosen.length} document chunk(s) directly from existing FactoryOps table 'rag_documents' (${ragTable.rowCount ?? rows.length} total indexed chunks, read-only keyword match).`,
    };
  } catch (err: unknown) {
    return {
      available: false,
      tableName: 'rag_documents',
      references: [],
      note: err instanceof Error ? err.message : "Failed reading 'rag_documents'.",
    };
  }
}

/**
 * Resolves real factory_id and machine_name from the discovered `machines` or `factories` table
 * so approved inserts into `work_orders` / `incidents` / `maintenance_records` satisfy FK constraints.
 */
export async function resolveFactoryContextForMachine(
  targetMachine: string | null,
  schema?: SchemaDiscoveryResult,
  factoryFilter?: string | null
): Promise<{ factoryId: string | null; machineName: string | null; lineId: string | null; lineName: string | null }> {
  if (factoryFilter === DENY_ALL_FACTORY_SCOPE) {
    return { factoryId: null, machineName: null, lineId: null, lineName: null };
  }
  const resolvedSchema = schema ?? (await discoverFactoryOpsSchema());
  if (resolvedSchema.status !== 'connected') {
    return { factoryId: factoryFilter ?? null, machineName: null, lineId: null, lineName: null };
  }

  if (targetMachine) {
    const mRes = await queryDomainTable('machines', {
      machineFilter: targetMachine,
      factoryFilter,
      limit: 1,
      schema: resolvedSchema,
    });
    if (mRes.available && mRes.rows.length > 0) {
      const row = mRes.rows[0];
      return {
        factoryId: typeof row.factory_id === 'string' ? row.factory_id : factoryFilter ?? null,
        machineName:
          typeof row.machine_name === 'string'
            ? row.machine_name
            : typeof row.name === 'string'
              ? row.name
              : null,
        lineId: typeof row.line_id === 'string' ? row.line_id : null,
        lineName: typeof row.line_name === 'string' ? row.line_name : null,
      };
    }
    if (factoryFilter) {
      return { factoryId: factoryFilter, machineName: null, lineId: null, lineName: null };
    }
  }

  if (factoryFilter) {
    return { factoryId: factoryFilter, machineName: null, lineId: null, lineName: null };
  }

  const fRes = await queryDomainTable('factories', { limit: 1, schema: resolvedSchema });
  if (fRes.available && fRes.rows.length > 0) {
    return {
      factoryId: typeof fRes.rows[0].id === 'string' ? fRes.rows[0].id : null,
      machineName: null,
      lineId: null,
      lineName: null,
    };
  }

  return { factoryId: null, machineName: null, lineId: null, lineName: null };
}

/**
 * Controlled post-approval write helper.
 * Strictly validates that targetTable and every column exist in the live discovered schema.
 * Never overwrites or deletes existing FactoryOps records; insert-only with verified fields.
 */
export async function executeApprovedSupabaseInsert(
  targetTable: string | null,
  proposedFields: Record<string, string | number | boolean | null>
): Promise<{
  executed: boolean;
  mode: 'supabase_write' | 'staged_draft_only' | 'not_executed';
  recordId: string | null;
  message: string;
}> {
  const schema = await discoverFactoryOpsSchema();
  if (schema.status !== 'connected') {
    return {
      executed: false,
      mode: 'staged_draft_only',
      recordId: null,
      message:
        'Approved in Guardian. Supabase is not connected yet, so the draft payload was recorded for manual/future dispatch.',
    };
  }

  if (!targetTable) {
    return {
      executed: false,
      mode: 'staged_draft_only',
      recordId: null,
      message:
        'Approved in Guardian. No matching write table was mapped in the discovered FactoryOps schema; payload preserved in Resolution Tracking.',
    };
  }

  const tableMeta = schema.tables.find((t) => t.name === targetTable);
  if (!tableMeta) {
    return {
      executed: false,
      mode: 'staged_draft_only',
      recordId: null,
      message: `Approved in Guardian. Table '${targetTable}' was not found in discovered schema; write skipped safely to avoid schema mismatch.`,
    };
  }

  const validColumnNames = new Set(tableMeta.columns.map((c) => c.name));
  const sanitizedPayload: Record<string, string | number | boolean | null> = {};
  for (const [key, val] of Object.entries(proposedFields)) {
    if (validColumnNames.has(key) && val !== undefined) {
      sanitizedPayload[key] = val;
    }
  }

  if (Object.keys(sanitizedPayload).length === 0) {
    return {
      executed: false,
      mode: 'staged_draft_only',
      recordId: null,
      message: `Approved in Guardian. None of the draft fields matched exact columns on '${targetTable}' (${Array.from(
        validColumnNames
      ).join(', ')}). Recorded cleanly without modifying the table.`,
    };
  }

  // Check NOT NULL columns before hitting PostgREST so users get a clear diagnostic message
  const missingRequired = tableMeta.columns
    .filter((c) => !c.nullable && sanitizedPayload[c.name] === undefined && !/created_at|updated_at/i.test(c.name))
    .map((c) => c.name);

  if (missingRequired.length > 0) {
    return {
      executed: false,
      mode: 'staged_draft_only',
      recordId: null,
      message: `Approved in Guardian. Skipped direct insert into '${targetTable}' because required NOT NULL column(s) were not provided: ${missingRequired.join(
        ', '
      )}. Draft preserved cleanly in Resolution Tracking.`,
    };
  }

  const { client } = getServerSupabaseClient();
  if (!client) {
    return {
      executed: false,
      mode: 'staged_draft_only',
      recordId: null,
      message: 'Approved in Guardian. Server Supabase client unavailable at execution time.',
    };
  }

  try {
    const { data, error } = await client
      .from(targetTable)
      .insert(sanitizedPayload as never)
      .select()
      .maybeSingle();

    if (error) {
      return {
        executed: false,
        mode: 'staged_draft_only',
        recordId: null,
        message: `Approved in Guardian, but Supabase insert into '${targetTable}' was rejected: ${error.message}`,
      };
    }

    const insertedObj = data && typeof data === 'object' ? (data as Record<string, unknown>) : null;
    const insertedId =
      insertedObj?.work_order_id ??
      insertedObj?.incident_id ??
      insertedObj?.maintenance_id ??
      insertedObj?.id ??
      null;

    return {
      executed: true,
      mode: 'supabase_write',
      recordId: insertedId ? String(insertedId) : null,
      message: `Created record in FactoryOps table '${targetTable}'${
        insertedId ? ` (ID: ${String(insertedId)})` : ''
      }.`,
    };
  } catch (err: unknown) {
    return {
      executed: false,
      mode: 'staged_draft_only',
      recordId: null,
      message: `Approved in Guardian, but write dispatch failed: ${
        err instanceof Error ? err.message : 'unknown error'
      }`,
    };
  }
}

/**
 * Checks real machine telemetry/status in Supabase for post-maintenance recovery verification.
 * Never assumes a machine is healthy just because a work order was closed.
 */
export async function verifyMachineRecoveryFromDatabase(
  targetMachine: string | null,
  factoryFilter?: string | null
): Promise<{
  verificationStatus:
    | 'verification_pending'
    | 'telemetry_checked_healthy'
    | 'anomaly_persists'
    | 'telemetry_unavailable';
  details: string;
}> {
  if (factoryFilter === DENY_ALL_FACTORY_SCOPE) {
    return {
      verificationStatus: 'telemetry_unavailable',
      details: 'Access denied: session lacks a verified factory assignment.',
    };
  }
  if (!targetMachine) {
    return {
      verificationStatus: 'verification_pending',
      details: 'No specific machine identifier linked to this action. Manual operational verification required.',
    };
  }

  const schema = await discoverFactoryOpsSchema();
  if (schema.status !== 'connected') {
    return {
      verificationStatus: 'telemetry_unavailable',
      details:
        'Shared FactoryOps Supabase database is not connected. Cannot verify post-action machine recovery; status remains pending.',
    };
  }

  const machineQuery = await queryDomainTable('machines', {
    machineFilter: targetMachine,
    factoryFilter,
    limit: 5,
    schema,
  });

  if (!machineQuery.available || machineQuery.rows.length === 0) {
    return {
      verificationStatus: 'telemetry_unavailable',
      details: `No live machine telemetry record found for '${targetMachine}' in '${
        machineQuery.tableName ?? 'unmapped machines table'
      }'. Verification pending.`,
    };
  }

  const matchedRow = machineQuery.rows[0];
  const label = extractMachineLabel(matchedRow, 0);
  const telemetrySummary = [
    `status='${label.status}'`,
    label.healthScore !== null ? `health=${label.healthScore}%` : null,
    label.oee !== null ? `OEE=${label.oee}%` : null,
    label.temperatureC !== null ? `temp=${label.temperatureC}°C` : null,
    label.vibrationMms !== null ? `vibration=${label.vibrationMms}mm/s` : null,
  ]
    .filter(Boolean)
    .join(', ');

  if (label.attentionReasons.length > 0) {
    return {
      verificationStatus: 'anomaly_persists',
      details: `Live database telemetry for ${label.name} (${label.id}) reports ${telemetrySummary}. Flagged reasons: ${label.attentionReasons.join(
        '; '
      )}. Recovery is NOT confirmed.`,
    };
  }

  return {
    verificationStatus: 'telemetry_checked_healthy',
    details: `Verified against live table '${machineQuery.tableName}': ${label.name} (${label.id}) reports ${telemetrySummary}.`,
  };
}

/**
 * Fetches authorized technician/maintenance staff strictly using a safe column projection
 * from the existing FactoryOps `users` table (NEVER selects password_hash, salt, or email).
 */
export async function fetchFactoryTechnicians(factoryFilter?: string | null): Promise<TechnicianProfile[]> {
  if (factoryFilter === DENY_ALL_FACTORY_SCOPE) return [];
  const schema = await discoverFactoryOpsSchema();
  if (schema.status !== 'connected') return [];
  const usersTable = schema.tables.find((t) => t.name === 'users');
  if (!usersTable) return [];

  const { client } = getServerSupabaseClient();
  if (!client) return [];

  try {
    const validCols = new Set(usersTable.columns.map((c) => c.name));
    const safeCols = ['id', 'name', 'role', 'factory_id', 'factory_name', 'status'].filter((c) =>
      validCols.has(c)
    );
    if (!safeCols.includes('id') || !safeCols.includes('name')) return [];

    let query = client.from('users').select(safeCols.join(','));
    const sanitizedFactory = factoryFilter ? sanitizeFilterToken(factoryFilter) : '';
    if (sanitizedFactory && validCols.has('factory_id')) {
      query = query.eq('factory_id', sanitizedFactory);
    }

    const { data, error } = await query.limit(100);
    if (error || !data) return [];

    const rows = data as unknown as Array<Record<string, unknown>>;
    const profiles: TechnicianProfile[] = rows
      .filter((r) => {
        const st = String(r.status ?? 'active').toLowerCase();
        return st !== 'inactive' && st !== 'disabled' && st !== 'deleted';
      })
      .map((r) => ({
        id: String(r.id),
        name: String(r.name),
        role: String(r.role ?? 'Staff'),
        factoryId: typeof r.factory_id === 'string' ? r.factory_id : null,
        factoryName: typeof r.factory_name === 'string' ? r.factory_name : null,
        status: String(r.status ?? 'Active'),
      }));

    // Prioritize technician/maintenance/engineer roles first without hiding valid factory operators
    const rank = (role: string) => {
      const lower = role.toLowerCase();
      if (/technician|maintenance/.test(lower)) return 0;
      if (/engineer|supervisor|lead/.test(lower)) return 1;
      if (/operator/.test(lower)) return 2;
      return 3;
    };

    return profiles.sort((a, b) => rank(a.role) - rank(b.role) || a.name.localeCompare(b.name));
  } catch {
    return [];
  }
}

/**
 * Fetches a single active FactoryOps user profile strictly via safe column projection
 * (NEVER selects password_hash, salt, or email) so server-side session auth can derive
 * authoritative role and factory_id claims without trusting frontend payload fields.
 */
export async function fetchFactoryUserForAuth(userId: string): Promise<TechnicianProfile | null> {
  const cleanId = sanitizeFilterToken(userId);
  if (!cleanId) return null;

  const schema = await discoverFactoryOpsSchema();
  if (schema.status !== 'connected') return null;
  const usersTable = schema.tables.find((t) => t.name === 'users');
  if (!usersTable) return null;

  const { client } = getServerSupabaseClient();
  if (!client) return null;

  try {
    const validCols = new Set(usersTable.columns.map((c) => c.name));
    const safeCols = ['id', 'name', 'role', 'factory_id', 'factory_name', 'status'].filter((c) =>
      validCols.has(c)
    );
    if (!safeCols.includes('id') || !safeCols.includes('role')) return null;

    const { data, error } = await client
      .from('users')
      .select(safeCols.join(','))
      .eq('id', cleanId)
      .limit(1);

    if (error || !data || data.length === 0) return null;
    const row = data[0] as unknown as Record<string, unknown>;
    const st = String(row.status ?? 'active').toLowerCase();
    if (st === 'inactive' || st === 'disabled' || st === 'deleted') {
      return null;
    }

    return {
      id: String(row.id),
      name: String(row.name ?? row.id),
      role: String(row.role ?? ''),
      factoryId: typeof row.factory_id === 'string' && row.factory_id.trim() ? row.factory_id.trim() : null,
      factoryName: typeof row.factory_name === 'string' ? row.factory_name : null,
      status: String(row.status ?? 'Active'),
    };
  } catch {
    return null;
  }
}

/**
 * Captures a structured machine telemetry snapshot directly from live Supabase data.
 * Never fabricates missing telemetry fields — marks `dataAvailable: false` when absent.
 */
export async function captureMachineTelemetrySnapshot(
  targetMachine: string | null,
  factoryFilter?: string | null
): Promise<MachineTelemetrySnapshot> {
  const capturedAt = new Date().toISOString();
  if (!targetMachine || factoryFilter === DENY_ALL_FACTORY_SCOPE) {
    return {
      capturedAt,
      machineId: null,
      machineName: null,
      status: null,
      healthScore: null,
      oee: null,
      temperatureC: null,
      vibrationMms: null,
      flaggedReasons: [],
      sourceTable: null,
      dataAvailable: false,
    };
  }

  const schema = await discoverFactoryOpsSchema();
  if (schema.status !== 'connected') {
    return {
      capturedAt,
      machineId: targetMachine,
      machineName: null,
      status: null,
      healthScore: null,
      oee: null,
      temperatureC: null,
      vibrationMms: null,
      flaggedReasons: [],
      sourceTable: null,
      dataAvailable: false,
    };
  }

  const machineQuery = await queryDomainTable('machines', {
    machineFilter: targetMachine,
    factoryFilter,
    limit: 3,
    schema,
  });

  if (!machineQuery.available || machineQuery.rows.length === 0) {
    return {
      capturedAt,
      machineId: targetMachine,
      machineName: null,
      status: null,
      healthScore: null,
      oee: null,
      temperatureC: null,
      vibrationMms: null,
      flaggedReasons: [],
      sourceTable: machineQuery.tableName,
      dataAvailable: false,
    };
  }

  const label = extractMachineLabel(machineQuery.rows[0], 0);
  const hasAnyMetric =
    label.status !== 'Unknown' ||
    label.healthScore !== null ||
    label.oee !== null ||
    label.temperatureC !== null ||
    label.vibrationMms !== null;

  return {
    capturedAt,
    machineId: label.id,
    machineName: label.name,
    status: label.status,
    healthScore: label.healthScore,
    oee: label.oee,
    temperatureC: label.temperatureC,
    vibrationMms: label.vibrationMms,
    flaggedReasons: label.attentionReasons,
    sourceTable: machineQuery.tableName,
    dataAvailable: hasAnyMetric,
  };
}

/**
 * Updates strictly an existing official work order row in Supabase using schema-verified columns.
 */
export async function updateOfficialWorkOrderStatus(
  workOrderId: string | null,
  patch: {
    status?: string;
    startTime?: string;
    endTime?: string;
    completedAt?: string;
    actionTaken?: string;
    rootCause?: string;
    technicianId?: string | null;
    technicianName?: string | null;
    assignedTo?: string | null;
    dueDate?: string | null;
  }
): Promise<{ updated: boolean; reason?: string }> {
  if (!workOrderId || workOrderId.startsWith('DRAFT-')) {
    return { updated: false, reason: 'Work order is staged locally (no Supabase row ID).' };
  }

  const schema = await discoverFactoryOpsSchema();
  if (schema.status !== 'connected') {
    return { updated: false, reason: 'Supabase not connected.' };
  }

  const woTable = schema.domainMapping.work_orders;
  if (!woTable) {
    return { updated: false, reason: 'No work_orders table discovered.' };
  }

  const tableMeta = schema.tables.find((t) => t.name === woTable);
  if (!tableMeta) {
    return { updated: false, reason: `Table '${woTable}' metadata unavailable.` };
  }

  const validCols = new Set(tableMeta.columns.map((c) => c.name));
  const candidate: Record<string, unknown> = {
    status: patch.status,
    start_time: patch.startTime,
    end_time: patch.endTime,
    completed_at: patch.completedAt,
    action_taken: patch.actionTaken,
    root_cause: patch.rootCause,
    technician_id: patch.technicianId,
    technician_name: patch.technicianName,
    assigned_to: patch.assignedTo,
    due_date: patch.dueDate,
  };

  const payload: Record<string, unknown> = {};
  for (const [key, val] of Object.entries(candidate)) {
    if (validCols.has(key) && val !== undefined) {
      payload[key] = val;
    }
  }

  if (Object.keys(payload).length === 0) {
    return { updated: false, reason: 'No matching schema columns to update.' };
  }

  const matchCol = validCols.has('work_order_id') ? 'work_order_id' : 'id';
  const { client } = getServerSupabaseClient();
  if (!client) {
    return { updated: false, reason: 'Supabase server client unavailable.' };
  }

  try {
    const { data, error } = await client
      .from(woTable)
      .update(payload as never)
      .eq(matchCol, sanitizeFilterToken(workOrderId))
      .select(matchCol);

    if (error) {
      return { updated: false, reason: error.message };
    }
    if (!Array.isArray(data) || data.length === 0) {
      return {
        updated: false,
        reason: `Work order row '${workOrderId}' was not found in '${woTable}' (0 rows updated).`,
      };
    }
    return { updated: true };
  } catch (err: unknown) {
    return { updated: false, reason: err instanceof Error ? err.message : 'Update failed.' };
  }
}

/**
 * Best-effort schema-validated insert into the existing FactoryOps `notifications` table.
 * Never throws so an external notification sync failure cannot break the workflow.
 */
export async function insertFactoryNotificationSafe(payload: {
  id: string;
  recipientUserId: string | null;
  recipientRole: string;
  factoryId: string | null;
  title: string;
  message: string;
  notificationType: string;
  priority: string;
  relatedModule: string;
  relatedRecordId: string | null;
  targetPath: string;
}): Promise<{ synced: boolean; reason?: string }> {
  const schema = await discoverFactoryOpsSchema();
  if (schema.status !== 'connected') {
    return { synced: false, reason: 'Supabase not connected — stored in-app only.' };
  }

  const notifTable = schema.tables.find((t) => t.name === 'notifications');
  if (!notifTable) {
    return { synced: false, reason: "No 'notifications' table found in Supabase — stored in-app only." };
  }

  const validCols = new Set(notifTable.columns.map((c) => c.name));
  const candidate: Record<string, unknown> = {
    id: payload.id,
    recipient_user_id: payload.recipientUserId,
    recipient_role: payload.recipientRole,
    factory_id: payload.factoryId,
    title: payload.title,
    message: payload.message,
    notification_type: payload.notificationType,
    priority: payload.priority,
    related_module: payload.relatedModule,
    related_record_id: payload.relatedRecordId,
    target_path: payload.targetPath,
    is_read: false,
    created_at: new Date().toISOString(),
  };

  const sanitized: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(candidate)) {
    if (validCols.has(k) && v !== undefined) {
      sanitized[k] = v;
    }
  }

  const { client } = getServerSupabaseClient();
  if (!client) {
    return { synced: false, reason: 'Supabase server client unavailable.' };
  }

  try {
    const { error } = await client.from('notifications').insert(sanitized as never);
    if (error) {
      return { synced: false, reason: `Supabase notifications sync skipped: ${error.message}` };
    }
    return { synced: true };
  } catch (err: unknown) {
    return {
      synced: false,
      reason: `Supabase notifications sync failed: ${err instanceof Error ? err.message : 'unknown error'}`,
    };
  }
}

