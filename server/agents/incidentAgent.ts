import type {
  AgentExecutionStep,
  EvidenceItem,
  SchemaDiscoveryResult,
} from '../../src/types/guardian.ts';
import {
  isCriticalIncidentRow,
  queryDomainTable,
} from '../integrations/supabase/factoryDataService.ts';
import { makeId } from '../services/guardianStore.ts';

export interface IncidentAgentOutput {
  step: AgentExecutionStep;
  confirmedFacts: EvidenceItem[];
  rawContext: {
    analytics: {
      totalIncidentsSampled: number;
      openIncidents: number;
      criticalOpenIncidents: number;
      totalDowntimeMinutes: number;
      totalDefectUnits: number;
      recurringCategories: Array<{ category: string; count: number }>;
      recurringMachines: Array<{ machineId: string; count: number }>;
      sensorAnomaliesCount: number;
    };
    incidents: Record<string, unknown>[];
    qualityDefects: Record<string, unknown>[];
  };
  limitations: string[];
}

function toNum(v: unknown): number {
  const n = Number(v);
  return Number.isFinite(n) ? n : 0;
}

/**
 * Specialized Incident Agent:
 * Retrieves active & historical incidents and data_quality_metrics sensor anomalies
 * with deterministic recurrence, severity, downtime, and defect analytics.
 */
export async function runIncidentAgent(params: {
  query: string;
  targetMachine: string | null;
  factoryFilter?: string | null;
  schema: SchemaDiscoveryResult;
}): Promise<IncidentAgentOutput> {
  const start = Date.now();
  const confirmedFacts: EvidenceItem[] = [];
  const limitations: string[] = [];

  const [incidentsRes, defectsRes] = await Promise.all([
    queryDomainTable('incidents', {
      machineFilter: params.targetMachine,
      factoryFilter: params.factoryFilter,
      limit: 100,
      schema: params.schema,
    }),
    queryDomainTable('quality_defects', {
      machineFilter: params.targetMachine,
      factoryFilter: params.factoryFilter,
      limit: 25,
      schema: params.schema,
    }),
  ]);

  const openIncidents = incidentsRes.rows.filter((r) => {
    const st = String(r.status ?? r.state ?? '').toLowerCase();
    return !/closed|resolved|completed|dismissed/.test(st);
  }).length;

  const criticalOpenIncidents = incidentsRes.rows.filter(isCriticalIncidentRow).length;
  const totalDowntimeMinutes = Number(
    incidentsRes.rows.reduce((acc, r) => acc + toNum(r.downtime_minutes), 0).toFixed(1)
  );
  const totalDefectUnits = incidentsRes.rows.reduce((acc, r) => acc + toNum(r.defect_units), 0);

  const catCounts = new Map<string, number>();
  const machineCounts = new Map<string, number>();
  for (const r of incidentsRes.rows) {
    const cat = String(r.failure_category ?? r.incident_type ?? '').trim();
    if (cat) catCounts.set(cat, (catCounts.get(cat) ?? 0) + 1);
    const mId = String(r.machine_id ?? '').trim();
    if (mId) machineCounts.set(mId, (machineCounts.get(mId) ?? 0) + 1);
  }

  const recurringCategories = Array.from(catCounts.entries())
    .sort((a, b) => b[1] - a[1])
    .slice(0, 6)
    .map(([category, count]) => ({ category, count }));

  const recurringMachines = Array.from(machineCounts.entries())
    .filter(([, count]) => count > 1)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 6)
    .map(([machineId, count]) => ({ machineId, count }));

  const sensorAnomaliesCount = defectsRes.rows.reduce(
    (acc, r) => acc + toNum(r.anomalies_detected),
    0
  );

  if (incidentsRes.available) {
    confirmedFacts.push({
      id: makeId('EV'),
      category: 'confirmed_fact',
      source: `Supabase (${incidentsRes.tableName})`,
      summary: `${incidentsRes.note} Open: ${openIncidents}; Critical/High open: ${criticalOpenIncidents}; Downtime: ${totalDowntimeMinutes} min; Defect units: ${totalDefectUnits}.${
        recurringCategories.length > 0
          ? ` Top categories: ${recurringCategories
              .slice(0, 3)
              .map((c) => `${c.category} (${c.count})`)
              .join(', ')}.`
          : ''
      }`,
      machineRef: params.targetMachine ?? undefined,
    });
  } else {
    limitations.push(`Incident records: ${incidentsRes.note}`);
  }

  if (defectsRes.available) {
    confirmedFacts.push({
      id: makeId('EV'),
      category: 'confirmed_fact',
      source: `Supabase (${defectsRes.tableName})`,
      summary: `${defectsRes.note} Total anomalies_detected across queried sensors: ${sensorAnomaliesCount}.`,
      machineRef: params.targetMachine ?? undefined,
    });
  } else {
    limitations.push(`Quality / defect records: ${defectsRes.note}`);
  }

  const trimRows = (rows: Record<string, unknown>[], keys: string[], max = 16) =>
    rows.slice(0, max).map((r) => {
      const out: Record<string, unknown> = {};
      for (const k of keys) {
        if (r[k] !== undefined && r[k] !== null) out[k] = r[k];
      }
      return out;
    });

  const totalRecords = incidentsRes.rows.length + defectsRes.rows.length;
  const hasAnySource = incidentsRes.available || defectsRes.available;

  return {
    step: {
      node: 'incident_agent',
      agent: 'incident',
      status: hasAnySource ? 'executed' : 'degraded',
      durationMs: Date.now() - start,
      summary: hasAnySource
        ? `Analyzed ${incidentsRes.rows.length} incident(s) (${openIncidents} open, ${criticalOpenIncidents} critical/high) and ${defectsRes.rows.length} quality/sensor metric(s) (${sensorAnomaliesCount} anomalies).`
        : 'Executed in degraded mode: FactoryOps incident tables are not connected yet.',
      recordsRetrieved: totalRecords,
    },
    confirmedFacts,
    rawContext: {
      analytics: {
        totalIncidentsSampled: incidentsRes.rows.length,
        openIncidents,
        criticalOpenIncidents,
        totalDowntimeMinutes,
        totalDefectUnits,
        recurringCategories,
        recurringMachines,
        sensorAnomaliesCount,
      },
      incidents: trimRows(incidentsRes.rows, [
        'incident_id',
        'date',
        'machine_id',
        'machine_name',
        'line_name',
        'incident_type',
        'severity',
        'failure_category',
        'title',
        'problem_description',
        'root_cause',
        'action_taken',
        'downtime_minutes',
        'defect_units',
        'status',
      ]),
      qualityDefects: trimRows(defectsRes.rows, [
        'sensor_name',
        'machine_id',
        'uptime_percentage',
        'data_completeness_pct',
        'latency_ms',
        'anomalies_detected',
        'status',
        'last_sync',
      ]),
    },
    limitations,
  };
}
