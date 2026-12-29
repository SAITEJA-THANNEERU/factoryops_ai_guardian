import type {
  AgentExecutionStep,
  EvidenceItem,
  SchemaDiscoveryResult,
} from '../../src/types/guardian.ts';
import { queryDomainTable } from '../integrations/supabase/factoryDataService.ts';
import { fetchExistingMlInsights } from '../integrations/ml/mlService.ts';
import { makeId } from '../services/guardianStore.ts';

export interface ProductionAgentOutput {
  step: AgentExecutionStep;
  confirmedFacts: EvidenceItem[];
  modelPredictions: EvidenceItem[];
  rawContext: {
    analytics: {
      recordsSampled: number;
      totalPlannedUnits: number;
      totalActualUnits: number;
      outputVarianceUnits: number;
      attainmentPct: number | null;
      totalDefectUnits: number;
      defectRatePct: number | null;
      avgOeePct: number | null;
      avgAvailabilityPct: number | null;
      avgPerformancePct: number | null;
      avgQualityPct: number | null;
      totalDowntimeMinutes: number;
      underperformingMachines: Array<{ machineId: string; planned: number; actual: number; gap: number; avgOee: number | null }>;
      dailySummary: Array<{ date: string; planned: number; actual: number; defects: number; avgOee: number | null }>;
    };
    productionRecords: Record<string, unknown>[];
    anomalies: Record<string, unknown>[];
  };
  limitations: string[];
}

function toNum(v: unknown): number | null {
  if (v === null || v === undefined || v === '') return null;
  const n = Number(v);
  return Number.isFinite(n) ? n : null;
}

/**
 * Specialized Production Agent:
 * Analyzes real FactoryOps `production_records` (planned_units vs actual_units,
 * defects, downtime, OEE/availability/performance/quality) with deterministic aggregates.
 */
export async function runProductionAgent(params: {
  query: string;
  targetMachine: string | null;
  factoryFilter?: string | null;
  schema: SchemaDiscoveryResult;
}): Promise<ProductionAgentOutput> {
  const start = Date.now();
  const confirmedFacts: EvidenceItem[] = [];
  const modelPredictions: EvidenceItem[] = [];
  const limitations: string[] = [];

  const [prodRes, mlRes] = await Promise.all([
    queryDomainTable('production', {
      machineFilter: params.targetMachine,
      factoryFilter: params.factoryFilter,
      limit: 180,
      schema: params.schema,
    }),
    fetchExistingMlInsights({
      machineId: params.targetMachine,
      includeAnomalies: true,
      schema: params.schema,
    }),
  ]);

  let totalPlannedUnits = 0;
  let totalActualUnits = 0;
  let totalDefectUnits = 0;
  let totalDowntimeMinutes = 0;
  let oeeSum = 0;
  let oeeCount = 0;
  let availSum = 0;
  let availCount = 0;
  let perfSum = 0;
  let perfCount = 0;
  let qualSum = 0;
  let qualCount = 0;

  const byMachine = new Map<
    string,
    { planned: number; actual: number; oeeSum: number; oeeCount: number }
  >();
  const byDate = new Map<
    string,
    { planned: number; actual: number; defects: number; oeeSum: number; oeeCount: number }
  >();

  for (const r of prodRes.rows) {
    const planned = toNum(r.planned_units ?? r.target_units ?? r.planned_output) ?? 0;
    const actual = toNum(r.actual_units ?? r.actual_output ?? r.units_produced) ?? 0;
    const defects = toNum(r.defect_units ?? r.defective_units) ?? 0;
    const downtime = toNum(r.downtime_minutes ?? r.unplanned_downtime_minutes) ?? 0;
    const oee = toNum(r.oee_percent ?? r.oee);
    const avail = toNum(r.availability_percent);
    const perf = toNum(r.performance_percent);
    const qual = toNum(r.quality_percent);

    totalPlannedUnits += planned;
    totalActualUnits += actual;
    totalDefectUnits += defects;
    totalDowntimeMinutes += downtime;

    if (oee !== null) {
      oeeSum += oee;
      oeeCount += 1;
    }
    if (avail !== null) {
      availSum += avail;
      availCount += 1;
    }
    if (perf !== null) {
      perfSum += perf;
      perfCount += 1;
    }
    if (qual !== null) {
      qualSum += qual;
      qualCount += 1;
    }

    const mId = String(r.machine_id ?? 'unknown');
    const mEntry = byMachine.get(mId) ?? { planned: 0, actual: 0, oeeSum: 0, oeeCount: 0 };
    mEntry.planned += planned;
    mEntry.actual += actual;
    if (oee !== null) {
      mEntry.oeeSum += oee;
      mEntry.oeeCount += 1;
    }
    byMachine.set(mId, mEntry);

    const dateKey = String(r.date ?? r.timestamp ?? 'unknown').slice(0, 10);
    const dEntry = byDate.get(dateKey) ?? {
      planned: 0,
      actual: 0,
      defects: 0,
      oeeSum: 0,
      oeeCount: 0,
    };
    dEntry.planned += planned;
    dEntry.actual += actual;
    dEntry.defects += defects;
    if (oee !== null) {
      dEntry.oeeSum += oee;
      dEntry.oeeCount += 1;
    }
    byDate.set(dateKey, dEntry);
  }

  const outputVarianceUnits = totalActualUnits - totalPlannedUnits;
  const attainmentPct =
    totalPlannedUnits > 0 ? Number(((totalActualUnits / totalPlannedUnits) * 100).toFixed(1)) : null;
  const defectRatePct =
    totalActualUnits > 0 ? Number(((totalDefectUnits / totalActualUnits) * 100).toFixed(2)) : null;
  const avgOeePct = oeeCount > 0 ? Number((oeeSum / oeeCount).toFixed(1)) : null;
  const avgAvailabilityPct = availCount > 0 ? Number((availSum / availCount).toFixed(1)) : null;
  const avgPerformancePct = perfCount > 0 ? Number((perfSum / perfCount).toFixed(1)) : null;
  const avgQualityPct = qualCount > 0 ? Number((qualSum / qualCount).toFixed(1)) : null;

  const underperformingMachines = Array.from(byMachine.entries())
    .map(([machineId, m]) => ({
      machineId,
      planned: Math.round(m.planned),
      actual: Math.round(m.actual),
      gap: Math.round(m.actual - m.planned),
      avgOee: m.oeeCount > 0 ? Number((m.oeeSum / m.oeeCount).toFixed(1)) : null,
    }))
    .sort((a, b) => a.gap - b.gap)
    .slice(0, 6);

  const dailySummary = Array.from(byDate.entries())
    .sort((a, b) => a[0].localeCompare(b[0]))
    .slice(-10)
    .map(([date, d]) => ({
      date,
      planned: Math.round(d.planned),
      actual: Math.round(d.actual),
      defects: Math.round(d.defects),
      avgOee: d.oeeCount > 0 ? Number((d.oeeSum / d.oeeCount).toFixed(1)) : null,
    }));

  if (prodRes.available) {
    confirmedFacts.push({
      id: makeId('EV'),
      category: 'confirmed_fact',
      source: `Supabase (${prodRes.tableName})`,
      summary: `${prodRes.note} Planned: ${Math.round(totalPlannedUnits).toLocaleString()} units vs Actual: ${Math.round(
        totalActualUnits
      ).toLocaleString()} units (${attainmentPct !== null ? `${attainmentPct}% attainment` : 'N/A'}). Defects: ${Math.round(
        totalDefectUnits
      ).toLocaleString()}${defectRatePct !== null ? ` (${defectRatePct}%)` : ''}; Avg OEE: ${
        avgOeePct !== null ? `${avgOeePct}%` : 'N/A'
      }; Downtime: ${Math.round(totalDowntimeMinutes)} min.`,
      machineRef: params.targetMachine ?? undefined,
    });
  } else {
    limitations.push(`Production records: ${prodRes.note}`);
  }

  if (mlRes.parsedAnomalies.length > 0) {
    for (const anom of mlRes.parsedAnomalies.slice(0, 6)) {
      modelPredictions.push({
        id: makeId('EV'),
        category: 'model_prediction',
        source: 'FactoryOps Anomaly Detection ML',
        summary: anom.summary,
        machineRef: anom.machineId ?? params.targetMachine ?? undefined,
      });
    }
  } else {
    limitations.push(`Anomaly detection ML: ${mlRes.message}`);
  }

  const totalRecords = prodRes.rows.length + mlRes.anomalies.length;
  const hasAnySource = prodRes.available || mlRes.anomalies.length > 0;

  return {
    step: {
      node: 'production_agent',
      agent: 'production',
      status: hasAnySource ? 'executed' : 'degraded',
      durationMs: Date.now() - start,
      summary: hasAnySource
        ? `Aggregated ${prodRes.rows.length} production record(s): ${Math.round(
            totalActualUnits
          ).toLocaleString()}/${Math.round(totalPlannedUnits).toLocaleString()} units${
            avgOeePct !== null ? ` · Avg OEE ${avgOeePct}%` : ''
          }.`
        : 'Executed in degraded mode: FactoryOps production tables / anomaly ML not connected yet.',
      recordsRetrieved: totalRecords,
    },
    confirmedFacts,
    modelPredictions,
    rawContext: {
      analytics: {
        recordsSampled: prodRes.rows.length,
        totalPlannedUnits: Math.round(totalPlannedUnits),
        totalActualUnits: Math.round(totalActualUnits),
        outputVarianceUnits: Math.round(outputVarianceUnits),
        attainmentPct,
        totalDefectUnits: Math.round(totalDefectUnits),
        defectRatePct,
        avgOeePct,
        avgAvailabilityPct,
        avgPerformancePct,
        avgQualityPct,
        totalDowntimeMinutes: Math.round(totalDowntimeMinutes),
        underperformingMachines,
        dailySummary,
      },
      productionRecords: prodRes.rows.slice(0, 10).map((r) => ({
        date: r.date,
        shift: r.shift,
        machine_id: r.machine_id,
        planned_units: r.planned_units ?? r.target_units,
        actual_units: r.actual_units,
        defect_units: r.defect_units ?? r.defective_units,
        downtime_minutes: r.downtime_minutes,
        oee_percent: r.oee_percent,
        status: r.status,
      })),
      anomalies: mlRes.anomalies.slice(0, 10),
    },
    limitations,
  };
}
