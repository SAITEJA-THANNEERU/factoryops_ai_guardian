import type { FactoryOverviewData } from '../../src/types/guardian.ts';
import { getEnvConfig, isPasscodeAuthAllowed } from '../core/config.ts';
import { getApprovalAuthMode, getTechnicianAuthMode } from '../core/auth.ts';
import { isGeminiConfigured } from '../core/geminiClient.ts';
import { discoverFactoryOpsSchema } from '../integrations/supabase/schemaDiscovery.ts';
import {
  extractMachineLabel,
  isCriticalIncidentRow,
  isRowRequiringAttention,
  queryDomainTable,
} from '../integrations/supabase/factoryDataService.ts';
import { checkRagIntegrationStatus } from '../integrations/rag/ragService.ts';
import { checkMlIntegrationStatus } from '../integrations/ml/mlService.ts';
import {
  getApprovalItems,
  getInvestigations,
  getPersistenceStatus,
  getRecommendations,
  getResolutionRecords,
} from './guardianStore.ts';

function pickNumeric(row: Record<string, unknown>, keys: string[]): number | null {
  for (const key of keys) {
    if (key in row && row[key] !== null && row[key] !== undefined && row[key] !== '') {
      const n = Number(row[key]);
      if (Number.isFinite(n)) return n;
    }
  }
  return null;
}

/**
 * Aggregates real FactoryOps overview metrics strictly from discovered Supabase tables
 * plus Guardian's own workflow state. Never fabricates machine or incident numbers.
 */
export async function buildFactoryOverview(
  forceSchemaRefresh = false,
  factoryFilter?: string | null
): Promise<FactoryOverviewData> {
  const cfg = getEnvConfig();
  const schema = await discoverFactoryOpsSchema(forceSchemaRefresh);
  const [rag, ml] = await Promise.all([
    checkRagIntegrationStatus(),
    checkMlIntegrationStatus(schema),
  ]);

  const investigations = getInvestigations(factoryFilter);
  const recommendations = getRecommendations(factoryFilter);
  const approvals = getApprovalItems(factoryFilter);
  const resolutions = getResolutionRecords(factoryFilter);
  const persistence = getPersistenceStatus();

  let monitoredMachines: number | null = null;
  let activeAlerts: number | null = null;
  let criticalIncidents: number | null = null;
  let machinesRequiringAttention: number | null = null;
  let sparePartsLowStock: number | null = null;
  let sopCount: number | null = null;
  let sensorAnomalies: number | null = null;
  const machinesSnapshot: FactoryOverviewData['machinesSnapshot'] = [];
  const incidentBreakdown: FactoryOverviewData['incidentBreakdown'] = [];
  const productionTrend: FactoryOverviewData['productionTrend'] = [];

  if (schema.status === 'connected') {
    const [machinesRes, incidentsRes, productionRes, partsRes, sopsRes, dqRes] = await Promise.all([
      queryDomainTable('machines', { limit: 100, factoryFilter, schema }),
      queryDomainTable('incidents', { limit: 200, factoryFilter, schema }),
      queryDomainTable('production', { limit: 250, factoryFilter, schema }),
      queryDomainTable('spare_parts', { limit: 100, factoryFilter, schema }),
      queryDomainTable('sops', { limit: 50, factoryFilter, schema }),
      queryDomainTable('quality_defects', { limit: 50, factoryFilter, schema }),
    ]);

    if (machinesRes.available) {
      monitoredMachines = machinesRes.totalCount ?? machinesRes.rows.length;
      const machineLabels = machinesRes.rows.map((row, idx) => extractMachineLabel(row, idx));
      machinesRequiringAttention = machinesRes.rows.filter(isRowRequiringAttention).length;

      // Sort attention-requiring machines first so operators immediately see priority assets
      const sortedLabels = [...machineLabels].sort((a, b) => {
        if (b.attentionReasons.length !== a.attentionReasons.length) {
          return b.attentionReasons.length - a.attentionReasons.length;
        }
        const aHealth = a.healthScore ?? 999;
        const bHealth = b.healthScore ?? 999;
        return aHealth - bHealth;
      });

      for (const label of sortedLabels.slice(0, 15)) {
        machinesSnapshot.push({
          id: label.id,
          name: label.name,
          status: label.status,
          riskLevel: label.riskLevel,
          sourceTable: machinesRes.tableName ?? 'machines',
          lineName: label.lineName,
          healthScore: label.healthScore,
          oee: label.oee,
          temperatureC: label.temperatureC,
          vibrationMms: label.vibrationMms,
          lastServiceDate: label.lastServiceDate,
          attentionReasons: label.attentionReasons,
        });
      }
    }

    if (incidentsRes.available) {
      const openRows = incidentsRes.rows.filter((r) => {
        const st = String(r.status ?? r.state ?? '').toLowerCase();
        return !/closed|resolved|completed|dismissed/.test(st);
      });
      activeAlerts = openRows.length;
      criticalIncidents = incidentsRes.rows.filter(isCriticalIncidentRow).length;

      const severityCounts = new Map<string, number>();
      for (const row of incidentsRes.rows) {
        const sev = String(row.severity ?? row.priority ?? row.status ?? 'Unspecified');
        severityCounts.set(sev, (severityCounts.get(sev) ?? 0) + 1);
      }
      for (const [label, count] of severityCounts.entries()) {
        incidentBreakdown.push({ label, count });
      }
    }

    if (productionRes.available) {
      // Aggregate latest production records by date using real FactoryOps columns
      const daily = new Map<
        string,
        {
          planned: number;
          actual: number;
          defects: number;
          downtime: number;
          oeeSum: number;
          oeeCount: number;
        }
      >();

      for (const row of productionRes.rows) {
        const rawPeriod =
          row.date ??
          row.shift_date ??
          row.recorded_at ??
          row.timestamp ??
          row.created_at ??
          row.period;
        if (!rawPeriod) continue;
        const periodStr = String(rawPeriod).slice(0, 10);

        const planned = pickNumeric(row, [
          'planned_units',
          'target_units',
          'planned_output',
          'target_output',
          'planned_quantity',
          'target',
          'planned',
        ]);
        const actual = pickNumeric(row, [
          'actual_units',
          'actual_output',
          'output',
          'actual_quantity',
          'units_produced',
          'actual',
          'quantity',
        ]);
        if (planned === null && actual === null) continue;

        const defects = pickNumeric(row, ['defect_units', 'defective_units']) ?? 0;
        const downtime = pickNumeric(row, ['downtime_minutes', 'unplanned_downtime_minutes']) ?? 0;
        const oee = pickNumeric(row, ['oee_percent', 'oee']);

        const bucket = daily.get(periodStr) ?? {
          planned: 0,
          actual: 0,
          defects: 0,
          downtime: 0,
          oeeSum: 0,
          oeeCount: 0,
        };
        bucket.planned += planned ?? 0;
        bucket.actual += actual ?? 0;
        bucket.defects += defects;
        bucket.downtime += downtime;
        if (oee !== null) {
          bucket.oeeSum += oee;
          bucket.oeeCount += 1;
        }
        daily.set(periodStr, bucket);
      }

      const sortedDates = Array.from(daily.entries())
        .sort((a, b) => a[0].localeCompare(b[0]))
        .slice(-14);

      for (const [period, agg] of sortedDates) {
        productionTrend.push({
          period,
          planned: Math.round(agg.planned),
          actual: Math.round(agg.actual),
          defects: Math.round(agg.defects),
          avgOee: agg.oeeCount > 0 ? Number((agg.oeeSum / agg.oeeCount).toFixed(1)) : null,
          downtimeMinutes: Math.round(agg.downtime),
        });
      }
    }

    if (partsRes.available) {
      sparePartsLowStock = partsRes.rows.filter((r) => {
        const stock = pickNumeric(r, ['stock_quantity']) ?? 0;
        const minLvl = pickNumeric(r, ['min_reorder_level']) ?? 0;
        return minLvl > 0 && stock <= minLvl;
      }).length;
    }

    if (sopsRes.available) {
      sopCount = sopsRes.totalCount ?? sopsRes.rows.length;
    }

    if (dqRes.available) {
      sensorAnomalies = dqRes.rows.reduce(
        (acc, r) => acc + (pickNumeric(r, ['anomalies_detected']) ?? 0),
        0
      );
    }
  }

  const dbConnected = schema.status === 'connected';
  const hasSupabaseSops = dbConnected && Boolean(schema.domainMapping.sops);

  const agentReadiness: FactoryOverviewData['agentReadiness'] = [
    {
      agent: 'maintenance',
      label: 'Maintenance Agent',
      status:
        dbConnected && (schema.domainMapping.machines || schema.domainMapping.maintenance)
          ? 'ready'
          : 'awaiting_data',
      detail:
        dbConnected && schema.domainMapping.maintenance
          ? `Connected to '${schema.domainMapping.maintenance}'${
              schema.domainMapping.work_orders ? `, '${schema.domainMapping.work_orders}'` : ''
            }${schema.domainMapping.spare_parts ? ` & '${schema.domainMapping.spare_parts}'` : ''}`
          : 'Awaiting FactoryOps Supabase connection & maintenance table discovery.',
    },
    {
      agent: 'incident',
      label: 'Incident Agent',
      status: dbConnected && schema.domainMapping.incidents ? 'ready' : 'awaiting_data',
      detail:
        dbConnected && schema.domainMapping.incidents
          ? `Connected to '${schema.domainMapping.incidents}'${
              schema.domainMapping.quality_defects
                ? ` & '${schema.domainMapping.quality_defects}'`
                : ''
            }`
          : 'Awaiting FactoryOps Supabase connection & incidents table discovery.',
    },
    {
      agent: 'production',
      label: 'Production Agent',
      status: dbConnected && schema.domainMapping.production ? 'ready' : 'awaiting_data',
      detail:
        dbConnected && schema.domainMapping.production
          ? `Connected to '${schema.domainMapping.production}' (live OEE, defects & downtime aggregation)`
          : 'Awaiting FactoryOps Supabase connection & production table discovery.',
    },
    {
      agent: 'knowledge',
      label: 'Knowledge Agent (RAG / SOPs)',
      status:
        rag.state === 'connected'
          ? 'ready'
          : hasSupabaseSops
            ? 'ready'
            : 'pending_integration',
      detail:
        rag.state === 'connected'
          ? `External RAG (${rag.endpointHost}) status: ${rag.healthStage ?? 'healthy'}${rag.authenticatedVerified ? ' · /chat auth verified' : ' · awaiting authenticated /chat check'}`
          : hasSupabaseSops
            ? `Reading confirmed SOPs from Supabase '${schema.domainMapping.sops}' (${sopCount ?? 0} rows). External RAG endpoint (${rag.endpointHost ?? 'unset'}) returned: ${rag.message}`
            : 'Clean interface ready; awaiting RAG_API_URL connection to existing Advanced RAG app.',
    },
  ];

  // Clear non-blocking configuration warnings for optional pending environment variables
  const pendingConfigNotices: string[] = [];
  if (!cfg.schemaMapRaw) {
    pendingConfigNotices.push(
      'FACTORYOPS_SCHEMA_MAP is optional and unset (automatic live schema discovery is active).'
    );
  }
  if (!cfg.mlApiUrl && !schema.domainMapping.predictions) {
    pendingConfigNotices.push(
      'ML_API_URL / ML_API_KEY are not configured yet — predictive failure scores remain disabled (never fabricated).'
    );
  }
  if (rag.state !== 'connected') {
    pendingConfigNotices.push(
      rag.state === 'error'
        ? `External Advanced RAG (${rag.endpointHost}) check returned an error: ${rag.message}`
        : 'RAG_API_URL is not configured yet — external vector retrieval is on standby.'
    );
  }
  if (!isPasscodeAuthAllowed()) {
    if (!cfg.factoryOpsBridgeJwtSecret) {
      pendingConfigNotices.push(
        'FACTORYOPS_BRIDGE_JWT_SECRET is unset — configure the FactoryOps SSO bridge to authenticate production users.'
      );
    }
  } else {
    if (getApprovalAuthMode() === 'needs_setup') {
      pendingConfigNotices.push(
        'GUARDIAN_APPROVAL_PASSCODE is unset — claim a one-time manager passcode in the Approval Center before executing approvals (development only).'
      );
    }
    if (getTechnicianAuthMode() === 'needs_setup') {
      pendingConfigNotices.push(
        'GUARDIAN_TECHNICIAN_PASSCODE is unset — claim a one-time technician passcode in the Technician Workspace before updating work orders (development only).'
      );
    }
  }
  if (!cfg.monitoringEnabled) {
    pendingConfigNotices.push(
      'MONITORING_ENABLED is false — periodic database polling is paused until enabled manually in Resolution Tracking or via environment variable.'
    );
  }
  if (!isGeminiConfigured()) {
    pendingConfigNotices.push(
      'GEMINI_API_KEY is not configured — Master Guardian AI reasoning, intent routing, and recommendation synthesis are unavailable until set in Settings > Secrets.'
    );
  }
  if (persistence.ephemeralWarning) {
    pendingConfigNotices.push(
      `Guardian workflow state uses local JSON storage without a mounted persistent disk. Attach a Render disk or apply ${persistence.supabaseMigrationFile}.`
    );
  }

  const geminiReady = isGeminiConfigured();
  const guardianStatus: FactoryOverviewData['guardianStatus'] =
    !dbConnected && !geminiReady
      ? 'degraded'
      : !dbConnected
        ? 'degraded_no_database'
        : !geminiReady
          ? 'degraded_no_llm'
          : 'operational';

  return {
    guardianStatus,
    llmStatus: geminiReady ? 'connected' : 'not_configured',
    supabase: schema,
    rag,
    ml,
    metrics: {
      monitoredMachines,
      activeAlerts,
      criticalIncidents,
      machinesRequiringAttention,
      pendingRecommendations: recommendations.filter((r) => r.approvalStatus === 'pending_review')
        .length,
      actionsAwaitingApproval: approvals.filter(
        (a) => a.status === 'pending' || a.status === 'revision_requested'
      ).length,
      activeInvestigations: investigations.filter((i) => i.status !== 'closed').length,
      openResolutions: resolutions.filter(
        (r) =>
          r.workflowStatus !== 'verified' &&
          (r.taskStatus !== 'completed' ||
            (r.verificationStatus !== 'verified_healthy' &&
              r.verificationStatus !== 'telemetry_checked_healthy'))
      ).length,
      sparePartsLowStock,
      sopCount,
      sensorAnomalies,
    },
    machinesSnapshot,
    incidentBreakdown,
    productionTrend,
    agentReadiness,
    persistence,
    pendingConfigNotices,
  };
}
