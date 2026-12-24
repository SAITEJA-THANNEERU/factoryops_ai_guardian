import type {
  ApprovalItem,
  InvestigationRecord,
  MonitoringAlert,
  MonitoringConfig,
  PriorityLevel,
  RecommendationRecord,
  RiskLevel,
  ScheduledJobRecord,
} from '../../src/types/guardian.ts';
import { discoverFactoryOpsSchema } from '../integrations/supabase/schemaDiscovery.ts';
import {
  extractMachineLabel,
  isCriticalIncidentRow,
  isRowRequiringAttention,
  queryDomainTable,
  resolveFactoryContextForMachine,
} from '../integrations/supabase/factoryDataService.ts';
import {
  appendActivity,
  appendScheduledJob,
  findActiveAlertByDedupKey,
  getMonitoringConfig,
  getResolutionRecords,
  makeId,
  saveApprovalItem,
  saveInvestigation,
  saveMonitoringAlert,
  saveRecommendations,
  updateMonitoringConfig,
} from './guardianStore.ts';
import { dispatchNotification } from './notificationService.ts';

let monitoringTimer: ReturnType<typeof setInterval> | null = null;
let schedulerTimer: ReturnType<typeof setInterval> | null = null;
let monitoringInFlight = false;
let schedulerInFlight = false;

function mapPriorityLabel(priority: PriorityLevel): string {
  return priority === 'P1'
    ? 'Critical'
    : priority === 'P2'
      ? 'High'
      : priority === 'P3'
        ? 'Medium'
        : 'Low';
}

async function stageAlertDraftForHumanApproval(params: {
  dedupKey: string;
  category: MonitoringAlert['category'];
  severity: MonitoringAlert['severity'];
  machineId: string | null;
  title: string;
  details: string;
  priority: PriorityLevel;
  riskLevel: RiskLevel;
  evidenceSummary: string;
}): Promise<{ alert: MonitoringAlert; createdNew: boolean }> {
  const now = new Date().toISOString();
  const existing = findActiveAlertByDedupKey(params.dedupKey);
  if (existing) {
    existing.lastSeenAt = now;
    existing.occurrences += 1;
    existing.details = params.details;
    saveMonitoringAlert(existing);
    return { alert: existing, createdNew: false };
  }

  // Create Investigation + Recommendation + Pending Approval Draft (NEVER auto-approves!)
  const invId = makeId('INV');
  const recId = makeId('REC');
  const aprId = makeId('APR');

  const schema = await discoverFactoryOpsSchema();
  const factoryCtx = await resolveFactoryContextForMachine(params.machineId, schema);
  const workOrderTable = schema.domainMapping.work_orders;
  const genWoId = makeId('WO-MON');

  const investigation: InvestigationRecord = {
    id: invId,
    query: `[Periodic Monitoring] ${params.title}`,
    problemDescription: params.title,
    affectedMachine: params.machineId,
    machineStatus: params.details,
    productionImpact:
      params.category === 'production_drop'
        ? params.details
        : 'Assessed via periodic database monitoring; review production telemetry in Guardian Chat.',
    maintenanceHistorySummary:
      'Triggered automatically by periodic database polling (not real-time streaming). Review machine service log before approval.',
    incidentHistorySummary:
      params.category === 'critical_incident' ? params.details : 'See Incidents table in Supabase.',
    predictiveMaintenanceSummary:
      'ML prediction service unconfigured — no automated failure probability fabricated.',
    contradictions: [],
    missingData: ['No continuous real-time sensor stream connected; detection is based on periodic DB checks.'],
    priority: params.priority,
    riskLevel: params.riskLevel,
    agentsInvolved:
      params.category === 'critical_incident'
        ? ['incident', 'maintenance']
        : params.category === 'production_drop'
          ? ['production', 'maintenance']
          : ['maintenance'],
    status: 'awaiting_approval',
    confirmedFacts: [
      {
        id: makeId('EV'),
        category: 'confirmed_fact',
        source: 'Periodic Supabase Check',
        summary: params.evidenceSummary,
        machineRef: params.machineId ?? undefined,
        timestamp: now,
      },
    ],
    modelPredictions: [],
    aiHypotheses: [],
    sopReferences: [],
    recommendedNextSteps: [
      'Manager reviews this staged draft in the Approval Center.',
      'Assign an authorized technician upon approval.',
      'Confirm machine recovery via live telemetry after technician completion.',
    ],
    executionTrace: [
      {
        node: 'periodic_monitor',
        agent: 'master',
        status: 'executed',
        durationMs: 0,
        summary: `Detected ${params.category} (${params.dedupKey})`,
        recordsRetrieved: 1,
      },
    ],
    createdAt: now,
    updatedAt: now,
  };
  saveInvestigation(investigation);

  const proposedFields: Record<string, string | number | boolean | null> = {
    id: genWoId,
    work_order_id: genWoId,
    factory_id: factoryCtx.factoryId,
    machine_id: params.machineId || 'PLANT',
    machine_name: factoryCtx.machineName,
    line_id: factoryCtx.lineId,
    line_name: factoryCtx.lineName,
    title: `[Monitoring] ${params.title}`,
    problem_description: `${params.details} (Linked Guardian Investigation: ${invId})`,
    priority: mapPriorityLabel(params.priority),
    status: 'Open',
    work_order_type: 'Corrective',
    creation_timestamp: now,
  };

  const rec: RecommendationRecord = {
    id: recId,
    investigationId: invId,
    title: `Review & Dispatch: ${params.title}`,
    reason: params.details,
    recommendedAction: `Inspect ${params.machineId ?? 'affected equipment'} and execute corrective maintenance per relevant SOP.`,
    riskLevel: params.riskLevel,
    priority: params.priority,
    priorityRationale: `Staged by periodic monitoring (${params.category}) — requires mandatory manager approval before dispatch.`,
    affectedMachine: params.machineId,
    supportingEvidence: [params.evidenceSummary],
    expectedBenefit: 'Mitigates operational risk detected in periodic database check (exact savings unmeasured).',
    sparePartsNote: null,
    requiresApproval: true,
    approvalStatus: 'pending_review',
    approvalItemId: aprId,
    draftAction: {
      actionType: 'work_order',
      title: `[Monitoring] ${params.title}`,
      targetMachine: params.machineId,
      priority: params.priority,
      riskLevel: params.riskLevel,
      suggestedAssignee: null,
      summary: params.details,
      steps: [
        'Verify live machine condition on shop floor.',
        'Consult relevant SOP before servicing.',
        'Log findings and confirm completion in Technician Workspace.',
      ],
      targetTable: workOrderTable,
      proposedFields,
    },
    createdAt: now,
  };
  saveRecommendations([rec]);

  const approval: ApprovalItem = {
    id: aprId,
    recommendationId: recId,
    investigationId: invId,
    actionType: 'work_order',
    title: rec.draftAction.title,
    targetMachine: params.machineId,
    priority: params.priority,
    riskLevel: params.riskLevel,
    suggestedAssignee: null,
    summary: params.details,
    reason: `Periodic database monitoring alert (${params.category}). Human approval mandatory.`,
    steps: rec.draftAction.steps,
    targetTable: workOrderTable,
    proposedFields,
    status: 'pending',
    reviewedBy: null,
    reviewNotes: null,
    reviewedAt: null,
    executionResult: null,
    createdAt: now,
  };
  saveApprovalItem(approval);

  const alert: MonitoringAlert = {
    id: makeId('ALT'),
    dedupKey: params.dedupKey,
    category: params.category,
    severity: params.severity,
    machineId: params.machineId,
    title: params.title,
    details: params.details,
    status: 'active',
    linkedInvestigationId: invId,
    linkedApprovalId: aprId,
    detectedAt: now,
    lastSeenAt: now,
    occurrences: 1,
  };
  saveMonitoringAlert(alert);

  appendActivity({
    category: 'monitoring_alert',
    actor: 'Guardian Periodic Monitor',
    title: `Alert & pending draft staged: ${params.title}`,
    details: `Linked to ${invId} and awaiting manager approval (${aprId}). No autonomous action executed.`,
    relatedId: alert.id,
    severity: params.severity === 'critical' ? 'critical' : 'warning',
  });

  await dispatchNotification({
    recipientName: 'Operations Manager',
    recipientRole: 'manager',
    factoryId: factoryCtx.factoryId,
    title: `Monitoring Alert: ${params.title}`,
    message: `Staged draft ${aprId} for review (linked investigation ${invId}). Approval required before execution.`,
    priority: params.priority,
    relatedResolutionId: null,
    relatedWorkOrderId: null,
  });

  return { alert, createdNew: true };
}

/**
 * Periodic database polling check (explicitly NOT disguised as real-time streaming).
 * Checks machines, critical incidents, maintenance, and production for significant issues.
 * Deduplicates unresolved alerts and ALWAYS routes new findings through human approval.
 */
export async function runPeriodicMonitoringCheck(actor = 'Periodic Monitor'): Promise<{
  checkedAt: string;
  machinesChecked: number;
  incidentsChecked: number;
  productionRowsChecked: number;
  newAlerts: number;
  deduplicatedAlerts: number;
  note: string;
}> {
  if (monitoringInFlight) {
    return {
      checkedAt: new Date().toISOString(),
      machinesChecked: 0,
      incidentsChecked: 0,
      productionRowsChecked: 0,
      newAlerts: 0,
      deduplicatedAlerts: 0,
      note: 'Monitoring sweep skipped — previous check is still running.',
    };
  }

  monitoringInFlight = true;
  const checkedAt = new Date().toISOString();
  let machinesChecked = 0;
  let incidentsChecked = 0;
  let productionRowsChecked = 0;
  let newAlerts = 0;
  let deduplicatedAlerts = 0;

  try {
    const schema = await discoverFactoryOpsSchema(false);
    if (schema.status !== 'connected') {
      updateMonitoringConfig({ lastMonitoringRunAt: checkedAt });
      return {
        checkedAt,
        machinesChecked,
        incidentsChecked,
        productionRowsChecked,
        newAlerts,
        deduplicatedAlerts,
        note: 'Supabase not connected — periodic database monitoring skipped.',
      };
    }

    const [machinesRes, incidentsRes, prodRes] = await Promise.all([
      queryDomainTable('machines', { limit: 100, schema }),
      queryDomainTable('incidents', { limit: 100, schema }),
      queryDomainTable('production', { limit: 100, schema }),
    ]);

    if (machinesRes.available) {
      machinesChecked = machinesRes.rows.length;
      for (const row of machinesRes.rows) {
        if (!isRowRequiringAttention(row)) continue;
        const label = extractMachineLabel(row, 0);
        const dedupKey = `machine_health:${label.id}`;
        const res = await stageAlertDraftForHumanApproval({
          dedupKey,
          category: 'machine_health',
          severity: /critical|down|fault|breakdown/i.test(label.status) ? 'critical' : 'warning',
          machineId: label.id,
          title: `Machine ${label.id} (${label.name}) requires attention`,
          details: `Flagged reasons: ${label.attentionReasons.join('; ')}.`,
          priority: /critical|down|fault|breakdown/i.test(label.status) ? 'P1' : 'P2',
          riskLevel: /critical|down|fault|breakdown/i.test(label.status) ? 'critical' : 'high',
          evidenceSummary: `Table '${machinesRes.tableName}': ${label.id} status='${label.status}', health=${label.healthScore ?? 'N/A'}%, OEE=${label.oee ?? 'N/A'}%.`,
        });
        if (res.createdNew) newAlerts += 1;
        else deduplicatedAlerts += 1;
      }
    }

    if (incidentsRes.available) {
      incidentsChecked = incidentsRes.rows.length;
      const openCritical = incidentsRes.rows.filter(isCriticalIncidentRow).slice(0, 5);
      for (const row of openCritical) {
        const incId = String(row.incident_id ?? row.id ?? 'INC');
        const machineId = typeof row.machine_id === 'string' ? row.machine_id : null;
        const title = String(row.title ?? row.incident_type ?? `Critical Incident ${incId}`);
        const res = await stageAlertDraftForHumanApproval({
          dedupKey: `critical_incident:${incId}`,
          category: 'critical_incident',
          severity: 'critical',
          machineId,
          title: `Open high-severity incident ${incId}: ${title}`,
          details: String(row.problem_description ?? row.description ?? title).slice(0, 400),
          priority: 'P1',
          riskLevel: 'critical',
          evidenceSummary: `Table '${incidentsRes.tableName}': ${incId} severity='${String(row.severity ?? row.priority ?? 'High')}', status='${String(row.status ?? 'Open')}'.`,
        });
        if (res.createdNew) newAlerts += 1;
        else deduplicatedAlerts += 1;
      }
    }

    if (prodRes.available) {
      productionRowsChecked = prodRes.rows.length;
      // Check for significant output shortfall (>= 30% below planned) on latest rows
      let worstDropRow: Record<string, unknown> | null = null;
      let worstDropPct = 0;
      for (const row of prodRes.rows) {
        const planned = Number(row.planned_units ?? row.target_units ?? 0);
        const actual = Number(row.actual_units ?? row.output ?? 0);
        if (planned >= 20 && actual >= 0) {
          const dropPct = ((planned - actual) / planned) * 100;
          if (dropPct >= 30 && dropPct > worstDropPct) {
            worstDropPct = dropPct;
            worstDropRow = row;
          }
        }
      }
      if (worstDropRow) {
        const machineId = typeof worstDropRow.machine_id === 'string' ? worstDropRow.machine_id : null;
        const dateStr = String(worstDropRow.date ?? worstDropRow.recorded_at ?? '').slice(0, 10);
        const res = await stageAlertDraftForHumanApproval({
          dedupKey: `production_drop:${machineId ?? 'plant'}:${dateStr}`,
          category: 'production_drop',
          severity: worstDropPct >= 50 ? 'critical' : 'warning',
          machineId,
          title: `Production drop (${worstDropPct.toFixed(1)}% below plan) on ${machineId ?? 'line'}`,
          details: `Planned ${String(worstDropRow.planned_units ?? worstDropRow.target_units)} vs actual ${String(worstDropRow.actual_units ?? worstDropRow.output)} on ${dateStr}.`,
          priority: worstDropPct >= 50 ? 'P1' : 'P2',
          riskLevel: worstDropPct >= 50 ? 'high' : 'medium',
          evidenceSummary: `Table '${prodRes.tableName}': ${worstDropPct.toFixed(1)}% shortfall on ${dateStr}.`,
        });
        if (res.createdNew) newAlerts += 1;
        else deduplicatedAlerts += 1;
      }
    }

    updateMonitoringConfig({ lastMonitoringRunAt: checkedAt });
    const note = `Periodic DB check completed by ${actor}: scanned ${machinesChecked} machines, ${incidentsChecked} incidents, ${productionRowsChecked} production records. Created ${newAlerts} new alert(s), deduplicated ${deduplicatedAlerts} existing.`;
    appendActivity({
      category: 'monitoring_alert',
      actor,
      title: 'Periodic database monitoring sweep completed',
      details: note,
      relatedId: null,
      severity: newAlerts > 0 ? 'warning' : 'info',
    });

    return {
      checkedAt,
      machinesChecked,
      incidentsChecked,
      productionRowsChecked,
      newAlerts,
      deduplicatedAlerts,
      note,
    };
  } finally {
    monitoringInFlight = false;
  }
}

/**
 * Scheduled follow-up tasks: overdue work orders, pending technician updates,
 * verification reminders, and unresolved incidents. Deduplicated and non-destructive.
 */
export async function runScheduledFollowUpJobs(actor = 'Scheduler'): Promise<ScheduledJobRecord[]> {
  if (schedulerInFlight) return [];
  schedulerInFlight = true;

  const now = new Date().toISOString();
  const nowMs = Date.now();
  const today = now.slice(0, 10);
  const results: ScheduledJobRecord[] = [];

  try {
    const resolutions = getResolutionRecords();

    // 1. Overdue work orders
    const overdue = resolutions.filter(
      (r) =>
        r.expectedCompletionDate &&
        r.expectedCompletionDate < today &&
        r.workflowStatus !== 'verified' &&
        r.workflowStatus !== 'completed_awaiting_verification'
    );
    let overdueCreated = 0;
    for (const r of overdue) {
      const dedupKey = `overdue_work_order:${r.id}`;
      if (!findActiveAlertByDedupKey(dedupKey)) {
        saveMonitoringAlert({
          id: makeId('ALT'),
          dedupKey,
          category: 'overdue_work_order',
          severity: 'warning',
          machineId: r.targetMachine,
          title: `Overdue work order: ${r.workOrderRef ?? r.id}`,
          details: `Expected completion ${r.expectedCompletionDate} has passed; current status is ${r.workflowStatus ?? r.taskStatus}.`,
          status: 'active',
          linkedInvestigationId: r.investigationId,
          linkedApprovalId: r.approvalItemId,
          detectedAt: now,
          lastSeenAt: now,
          occurrences: 1,
        });
        overdueCreated += 1;
      }
    }
    results.push(
      appendScheduledJob({
        id: makeId('JOB'),
        jobType: 'overdue_work_orders',
        status: 'completed',
        itemsChecked: resolutions.length,
        alertsGenerated: overdueCreated,
        summary: `Checked ${resolutions.length} work order(s); flagged ${overdueCreated} newly overdue.`,
        ranAt: now,
      })
    );

    // 2. Pending technician updates (>24h in assigned/accepted/in_progress)
    const staleTech = resolutions.filter((r) => {
      const st = r.workflowStatus ?? 'assigned';
      if (st !== 'assigned' && st !== 'accepted' && st !== 'in_progress') return false;
      const ageHrs = (nowMs - Date.parse(r.updatedAt)) / 36e5;
      return ageHrs >= 24;
    });
    results.push(
      appendScheduledJob({
        id: makeId('JOB'),
        jobType: 'pending_technician_updates',
        status: 'completed',
        itemsChecked: resolutions.length,
        alertsGenerated: staleTech.length,
        summary: `${staleTech.length} active task(s) awaiting technician update >24h.`,
        ranAt: now,
      })
    );

    // 3. Resolution verification reminders
    const awaitingVerify = resolutions.filter(
      (r) =>
        r.workflowStatus === 'completed_awaiting_verification' ||
        r.verificationStatus === 'verification_pending' ||
        r.verificationStatus === 'insufficient_telemetry'
    );
    results.push(
      appendScheduledJob({
        id: makeId('JOB'),
        jobType: 'verification_reminders',
        status: 'completed',
        itemsChecked: resolutions.length,
        alertsGenerated: awaitingVerify.length,
        summary: `${awaitingVerify.length} action(s) awaiting Guardian telemetry verification.`,
        ranAt: now,
      })
    );

    // 4. Maintenance follow-ups (reopened work orders)
    const reopened = resolutions.filter((r) => r.workflowStatus === 'reopened');
    results.push(
      appendScheduledJob({
        id: makeId('JOB'),
        jobType: 'maintenance_followups',
        status: 'completed',
        itemsChecked: resolutions.length,
        alertsGenerated: reopened.length,
        summary: `${reopened.length} reopened work order(s) require follow-up approval/execution.`,
        ranAt: now,
      })
    );

    updateMonitoringConfig({ lastSchedulerRunAt: now });
    appendActivity({
      category: 'monitoring_alert',
      actor,
      title: 'Scheduled follow-up jobs completed',
      details: results.map((j) => `${j.jobType}: ${j.summary}`).join(' | '),
      relatedId: null,
      severity: 'info',
    });

    return results;
  } finally {
    schedulerInFlight = false;
  }
}

export function stopMonitoringTimers(): void {
  if (monitoringTimer) {
    clearInterval(monitoringTimer);
    monitoringTimer = null;
  }
  if (schedulerTimer) {
    clearInterval(schedulerTimer);
    schedulerTimer = null;
  }
}

export function applyMonitoringTimers(config?: MonitoringConfig): void {
  stopMonitoringTimers();

  const activeConfig = config ?? getMonitoringConfig();
  if (!activeConfig.enabled) return;

  const monMs = Math.max(activeConfig.monitoringIntervalMinutes, 1) * 60_000;
  const schMs = Math.max(activeConfig.schedulerIntervalMinutes, 1) * 60_000;

  monitoringTimer = setInterval(() => {
    void runPeriodicMonitoringCheck('Scheduled Monitor').catch((err) => {
      console.error('[FactoryOps Guardian] Periodic monitoring error:', err instanceof Error ? err.message : err);
    });
  }, monMs);
  schedulerTimer = setInterval(() => {
    void runScheduledFollowUpJobs('Scheduled Runner').catch((err) => {
      console.error('[FactoryOps Guardian] Scheduled follow-up error:', err instanceof Error ? err.message : err);
    });
  }, schMs);
}
