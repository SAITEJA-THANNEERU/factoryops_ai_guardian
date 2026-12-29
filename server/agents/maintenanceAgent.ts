import type {
  AgentExecutionStep,
  EvidenceItem,
  SchemaDiscoveryResult,
} from '../../src/types/guardian.ts';
import {
  extractMachineLabel,
  queryDomainTable,
} from '../integrations/supabase/factoryDataService.ts';
import { fetchExistingMlInsights } from '../integrations/ml/mlService.ts';
import { makeId } from '../services/guardianStore.ts';

export interface MaintenanceAgentOutput {
  step: AgentExecutionStep;
  confirmedFacts: EvidenceItem[];
  modelPredictions: EvidenceItem[];
  rawContext: {
    analytics: {
      totalMachinesQueried: number;
      machinesRequiringAttention: Array<{ id: string; name: string; healthScore: number | null; oee: number | null; reasons: string[] }>;
      openWorkOrders: number;
      overdueMaintenanceCount: number;
      totalMaintenanceCostUsd: number;
      totalMaintenanceDowntimeMinutes: number;
      lowStockSpareParts: Array<{ partNumber: string; name: string; stock: number; reorderLevel: number }>;
    };
    machines: Record<string, unknown>[];
    maintenanceLogs: Record<string, unknown>[];
    workOrders: Record<string, unknown>[];
    predictions: Record<string, unknown>[];
  };
  limitations: string[];
}

function toNum(v: unknown): number {
  const n = Number(v);
  return Number.isFinite(n) ? n : 0;
}

/**
 * Specialized Maintenance Agent:
 * Retrieves real machine health, maintenance history, open work orders, spare parts stock,
 * and existing predictive maintenance outputs with deterministic server-side analytics.
 */
export async function runMaintenanceAgent(params: {
  query: string;
  targetMachine: string | null;
  factoryFilter?: string | null;
  schema: SchemaDiscoveryResult;
}): Promise<MaintenanceAgentOutput> {
  const start = Date.now();
  const confirmedFacts: EvidenceItem[] = [];
  const modelPredictions: EvidenceItem[] = [];
  const limitations: string[] = [];

  const [machinesRes, maintRes, woRes, partsRes, mlRes] = await Promise.all([
    queryDomainTable('machines', {
      machineFilter: params.targetMachine,
      factoryFilter: params.factoryFilter,
      limit: 50,
      schema: params.schema,
    }),
    queryDomainTable('maintenance', {
      machineFilter: params.targetMachine,
      factoryFilter: params.factoryFilter,
      limit: 60,
      schema: params.schema,
    }),
    queryDomainTable('work_orders', {
      machineFilter: params.targetMachine,
      factoryFilter: params.factoryFilter,
      limit: 60,
      schema: params.schema,
    }),
    queryDomainTable('spare_parts', {
      machineFilter: null,
      factoryFilter: params.factoryFilter,
      limit: 30,
      schema: params.schema,
    }),
    fetchExistingMlInsights({
      machineId: params.targetMachine,
      includeAnomalies: false,
      schema: params.schema,
    }),
  ]);

  const machineLabels = machinesRes.rows.map((r, i) => extractMachineLabel(r, i));
  const machinesRequiringAttention = machineLabels
    .filter((m) => m.attentionReasons.length > 0)
    .map((m) => ({
      id: m.id,
      name: m.name,
      healthScore: m.healthScore,
      oee: m.oee,
      reasons: m.attentionReasons,
    }));

  const openWorkOrders = woRes.rows.filter((r) => {
    const st = String(r.status ?? '').toLowerCase();
    return !/completed|closed|cancelled|resolved/.test(st);
  }).length;

  const todayMs = Date.now();
  const overdueMaintenanceCount = maintRes.rows.filter((r) => {
    const st = String(r.status ?? '').toLowerCase();
    if (/completed|closed|done|cancelled/.test(st)) return false;
    const sched = typeof r.scheduled_date === 'string' ? Date.parse(r.scheduled_date) : NaN;
    return !Number.isNaN(sched) && sched < todayMs;
  }).length;

  const totalMaintenanceCostUsd = Number(
    maintRes.rows
      .reduce((acc, r) => acc + toNum(r.total_cost ?? r.cost_usd), 0)
      .toFixed(2)
  );
  const totalMaintenanceDowntimeMinutes = Number(
    maintRes.rows.reduce((acc, r) => acc + toNum(r.downtime_minutes), 0).toFixed(1)
  );

  const lowStockSpareParts = partsRes.rows
    .filter((r) => {
      const stock = toNum(r.stock_quantity);
      const minLvl = toNum(r.min_reorder_level);
      return minLvl > 0 && stock <= minLvl;
    })
    .map((r) => ({
      partNumber: String(r.part_number ?? r.id ?? 'N/A'),
      name: String(r.name ?? 'Unnamed part'),
      stock: toNum(r.stock_quantity),
      reorderLevel: toNum(r.min_reorder_level),
    }));

  if (machinesRes.available) {
    confirmedFacts.push({
      id: makeId('EV'),
      category: 'confirmed_fact',
      source: `Supabase (${machinesRes.tableName})`,
      summary: `${machinesRes.note} ${machinesRequiringAttention.length} machine(s) flagged for attention${
        machinesRequiringAttention.length > 0
          ? `: ${machinesRequiringAttention
              .slice(0, 4)
              .map((m) => `${m.id} (${m.reasons.join(', ')})`)
              .join('; ')}`
          : ''
      }.`,
      machineRef: params.targetMachine ?? undefined,
    });
  } else {
    limitations.push(`Machines data: ${machinesRes.note}`);
  }

  if (maintRes.available) {
    confirmedFacts.push({
      id: makeId('EV'),
      category: 'confirmed_fact',
      source: `Supabase (${maintRes.tableName})`,
      summary: `${maintRes.note} Overdue/pending past schedule: ${overdueMaintenanceCount}; logged downtime: ${totalMaintenanceDowntimeMinutes} min; total cost: $${totalMaintenanceCostUsd.toLocaleString()}.`,
      machineRef: params.targetMachine ?? undefined,
    });
  } else {
    limitations.push(`Maintenance logs: ${maintRes.note}`);
  }

  if (woRes.available) {
    confirmedFacts.push({
      id: makeId('EV'),
      category: 'confirmed_fact',
      source: `Supabase (${woRes.tableName})`,
      summary: `${woRes.note} Open/active work orders in sample: ${openWorkOrders}.`,
      machineRef: params.targetMachine ?? undefined,
    });
  } else {
    limitations.push(`Work orders: ${woRes.note}`);
  }

  if (partsRes.available && lowStockSpareParts.length > 0) {
    confirmedFacts.push({
      id: makeId('EV'),
      category: 'confirmed_fact',
      source: `Supabase (${partsRes.tableName})`,
      summary: `${lowStockSpareParts.length} spare part(s) at or below reorder threshold: ${lowStockSpareParts
        .slice(0, 4)
        .map((p) => `${p.partNumber} (${p.stock}/${p.reorderLevel})`)
        .join(', ')}.`,
    });
  }

  if (mlRes.source !== 'unavailable' && mlRes.parsedPredictions.length > 0) {
    const srcLabel =
      mlRes.source === 'ml_api' ? 'FactoryOps ML API' : 'Supabase Predictions Table';
    for (const pred of mlRes.parsedPredictions.slice(0, 6)) {
      modelPredictions.push({
        id: makeId('EV'),
        category: 'model_prediction',
        source: srcLabel,
        summary: pred.summary,
        machineRef: pred.machineId ?? params.targetMachine ?? undefined,
      });
    }
  } else {
    limitations.push(`Predictive maintenance: ${mlRes.message}`);
  }

  const totalRecords =
    machinesRes.rows.length +
    maintRes.rows.length +
    woRes.rows.length +
    partsRes.rows.length +
    mlRes.predictions.length;

  const hasAnySource =
    machinesRes.available || maintRes.available || woRes.available || mlRes.source !== 'unavailable';

  // Keep raw payload concise for Gemini context while preserving key fields
  const trimRows = (rows: Record<string, unknown>[], keys: string[], max = 12) =>
    rows.slice(0, max).map((r) => {
      const out: Record<string, unknown> = {};
      for (const k of keys) {
        if (r[k] !== undefined && r[k] !== null) out[k] = r[k];
      }
      return out;
    });

  return {
    step: {
      node: 'maintenance_agent',
      agent: 'maintenance',
      status: hasAnySource ? 'executed' : 'degraded',
      durationMs: Date.now() - start,
      summary: hasAnySource
        ? `Analyzed ${machinesRes.rows.length} machine(s) (${machinesRequiringAttention.length} flagged), ${maintRes.rows.length} maintenance log(s), ${woRes.rows.length} work order(s) (${openWorkOrders} open), ${lowStockSpareParts.length} low-stock part(s).`
        : 'Executed in degraded mode: FactoryOps Supabase / ML endpoints are not yet configured.',
      recordsRetrieved: totalRecords,
    },
    confirmedFacts,
    modelPredictions,
    rawContext: {
      analytics: {
        totalMachinesQueried: machinesRes.rows.length,
        machinesRequiringAttention,
        openWorkOrders,
        overdueMaintenanceCount,
        totalMaintenanceCostUsd,
        totalMaintenanceDowntimeMinutes,
        lowStockSpareParts,
      },
      machines: trimRows(machinesRes.rows, [
        'machine_id',
        'machine_name',
        'name',
        'line_name',
        'status',
        'health_score',
        'oee',
        'temperature_c',
        'vibration_mms',
        'pressure_bar',
        'last_service_date',
        'maintenance_interval_days',
      ]),
      maintenanceLogs: trimRows(maintRes.rows, [
        'maintenance_id',
        'machine_id',
        'machine_name',
        'maintenance_type',
        'priority',
        'status',
        'scheduled_date',
        'completed_date',
        'failure_category',
        'problem_description',
        'root_cause',
        'action_taken',
        'downtime_minutes',
        'total_cost',
        'technician_name',
      ]),
      workOrders: trimRows(woRes.rows, [
        'work_order_id',
        'machine_id',
        'machine_name',
        'priority',
        'status',
        'title',
        'problem_description',
        'failure_category',
        'assigned_to',
        'technician_name',
        'due_date',
        'downtime_minutes',
      ]),
      predictions: mlRes.predictions.slice(0, 10),
    },
    limitations,
  };
}
