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
import { checkMlIntegrationStatus } from '../integrations/ml/mlService.ts';
import { dispatchNotification } from './notificationService.ts';

let monitoringTimer: ReturnType<typeof setInterval> | null = null;
let schedulerTimer: ReturnType<typeof setInterval> | null = null;
let monitoringInFlight = false;
let schedulerInFlight = false;
let consecutiveFailures = 0;
let lastMonitoringError: string | null = null;

export function getMonitoringHealth(): {
  inFlight: boolean;
  schedulerInFlight: boolean;
  consecutiveFailures: number;
  lastError: string | null;
} {
  return {
    inFlight: monitoringInFlight,
    schedulerInFlight,
    consecutiveFailures,
    lastError: lastMonitoringError,
  };
}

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
  const [factoryCtx, mlStatus] = await Promise.all([
    resolveFactoryContextForMachine(params.machineId, schema),
    checkMlIntegrationStatus(schema),
  ]);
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
      mlStatus.state === 'connected'
        ? `ML source available (${mlStatus.name}): ${mlStatus.message}`
        : `Predictive ML unavailable (${mlStatus.state}): ${mlStatus.message}`,
    contradictions: [],
    missingData: ['No continuous real-time sensor stream connected; detection is based on periodic DB checks.'],
    factoryId: factoryCtx.factoryId,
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
    factoryId: factoryCtx.factoryId,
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
    factoryId: factoryCtx.factoryId,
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
    factoryId: factoryCtx.factoryId,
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
    factoryId: factoryCtx.factoryId,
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
      // Track worst drop (>= 30% below planned) per machine, alerting up to top 5 affected machines
      const worstByMachine = new Map<string, { row: Record<string, unknown>; dropPct: number }>();
      for (const row of prodRes.rows) {
        const planned = Number(row.planned_units ?? row.target_units ?? 0);
        const actual = Number(row.actual_units ?? row.output ?? 0);
        if (planned >= 20 && actual >= 0) {
          const dropPct = ((planned - actual) / planned) * 100;
          if (dropPct >= 30) {
            const mKey = typeof row.machine_id === 'string' && row.machine_id.trim()
              ? row.machine_id.trim()
              : 'plant';
            const prev = worstByMachine.get(mKey);
            if (!prev || dropPct > prev.dropPct) {
              worstByMachine.set(mKey, { row, dropPct });
            }
          }
        }
      }
      const topDrops = Array.from(worstByMachine.values())
        .sort((a, b) => b.dropPct - a.dropPct)
        .slice(0, 5);
      for (const { row: dropRow, dropPct } of topDrops) {
        const machineId = typeof dropRow.machine_id === 'string' ? dropRow.machine_id : null;
        const dateStr = String(dropRow.date ?? dropRow.recorded_at ?? '').slice(0, 10);
        const res = await stageAlertDraftForHumanApproval({
          dedupKey: `production_drop:${machineId ?? 'plant'}:${dateStr}`,
          category: 'production_drop',
          severity: dropPct >= 50 ? 'critical' : 'warning',
          machineId,
          title: `Production drop (${dropPct.toFixed(1)}% below plan) on ${machineId ?? 'line'}`,
          details: `Planned ${String(dropRow.planned_units ?? dropRow.target_units)} vs actual ${String(dropRow.actual_units ?? dropRow.output)} on ${dateStr}.`,
          priority: dropPct >= 50 ? 'P1' : 'P2',
          riskLevel: dropPct >= 50 ? 'high' : 'medium',
          evidenceSummary: `Table '${prodRes.tableName}': ${dropPct.toFixed(1)}% shortfall on ${dateStr}.`,
        });
        if (res.createdNew) newAlerts += 1;
        else deduplicatedAlerts += 1;
      }
    }

    const failedSources: string[] = [];
    if (!machinesRes.available) failedSources.push(`machines (${machinesRes.note})`);
    if (!incidentsRes.available) failedSources.push(`incidents (${incidentsRes.note})`);
    if (!prodRes.available) failedSources.push(`production (${prodRes.note})`);

    if (failedSources.length === 3) {
      consecutiveFailures += 1;
      lastMonitoringError = `All monitoring queries failed: ${failedSources.join('; ')}`;
      updateMonitoringConfig({ lastMonitoringRunAt: checkedAt });
      appendActivity({
        category: 'monitoring_alert',
        actor,
        title: 'Periodic database monitoring failed',
        details: lastMonitoringError,
        relatedId: null,
        severity: 'critical',
      });
      return {
        checkedAt,
        machinesChecked,
        incidentsChecked,
        productionRowsChecked,
        newAlerts,
        deduplicatedAlerts,
        note: lastMonitoringError,
      };
    }

    consecutiveFailures = 0;
    lastMonitoringError = failedSources.length > 0 ? `Partial query failure: ${failedSources.join('; ')}` : null;

    updateMonitoringConfig({ lastMonitoringRunAt: checkedAt });
    const note = `Periodic DB check completed by ${actor}: scanned ${machinesChecked} machines, ${incidentsChecked} incidents, ${productionRowsChecked} production records. Created ${newAlerts} new alert(s), deduplicated ${deduplicatedAlerts} existing.${
      lastMonitoringError ? ` Warning: ${lastMonitoringError}` : ''
    }`;
    appendActivity({
      category: 'monitoring_alert',
      actor,
      title: 'Periodic database monitoring sweep completed',
      details: note,
      relatedId: null,
      severity: failedSources.length > 0 || newAlerts > 0 ? 'warning' : 'info',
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
  } catch (err: unknown) {
    consecutiveFailures += 1;
    lastMonitoringError = err instanceof Error ? err.message : 'Unexpected monitoring error';
    appendActivity({
      category: 'monitoring_alert',
      actor,
      title: 'Periodic monitoring sweep encountered an error',
      details: lastMonitoringError,
      relatedId: null,
      severity: 'critical',
    });
    throw err;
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
          factoryId: r.factoryId ?? null,
          title: `Overdue work order: ${r.workOrderRef ?? r.id}`,
          details: `Expected completion ${r.expectedCompletionDate} has passed; current status is ${r.workflowStatus ?? r.taskStatus}.`,
          status: 'active',
          linkedInvestigationId: r.investigationId,
          linkedApprovalId: r.approvalItemId,
          detectedAt: now,
          lastSeenAt: now,
          occurrences: 1,
        });
        await dispatchNotification({
          recipientUserId: r.assignedTechnicianId ?? null,
          recipientName: r.assignedTechnician ?? 'Operations Manager',
          recipientRole: r.assignedTechnician ? 'technician' : 'manager',
          factoryId: r.factoryId ?? null,
          title: `Overdue Work Order: ${r.workOrderRef ?? r.id}`,
          message: `Expected completion date ${r.expectedCompletionDate} has passed for ${r.title}.`,
          priority: r.priority ?? 'P2',
          relatedResolutionId: r.id,
          relatedWorkOrderId: r.supabaseWritten ? r.workOrderRef : null,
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
    let staleAlertsCreated = 0;
    for (const r of staleTech) {
      const dedupKey = `pending_technician_update:${r.id}`;
      const existing = findActiveAlertByDedupKey(dedupKey);
      if (existing) {
        existing.lastSeenAt = now;
        existing.occurrences += 1;
        saveMonitoringAlert(existing);
      } else {
        saveMonitoringAlert({
          id: makeId('ALT'),
          dedupKey,
          category: 'pending_technician_update',
          severity: 'warning',
          machineId: r.targetMachine,
          factoryId: r.factoryId ?? null,
          title: `Pending technician update: ${r.workOrderRef ?? r.id}`,
          details: `No status update for >24h (current stage: ${r.workflowStatus ?? r.taskStatus}).`,
          status: 'active',
          linkedInvestigationId: r.investigationId,
          linkedApprovalId: r.approvalItemId,
          detectedAt: now,
          lastSeenAt: now,
          occurrences: 1,
        });
        await dispatchNotification({
          recipientUserId: r.assignedTechnicianId ?? null,
          recipientName: r.assignedTechnician ?? 'Operations Manager',
          recipientRole: r.assignedTechnician ? 'technician' : 'manager',
          factoryId: r.factoryId ?? null,
          title: `Status Update Needed: ${r.workOrderRef ?? r.id}`,
          message: `Task '${r.title}' has not been updated in over 24 hours. Please update progress in Technician Workspace.`,
          priority: r.priority ?? 'P3',
          relatedResolutionId: r.id,
          relatedWorkOrderId: r.supabaseWritten ? r.workOrderRef : null,
        });
        staleAlertsCreated += 1;
      }
    }
    results.push(
      appendScheduledJob({
        id: makeId('JOB'),
        jobType: 'pending_technician_updates',
        status: 'completed',
        itemsChecked: resolutions.length,
        alertsGenerated: staleAlertsCreated,
        summary: `${staleTech.length} active task(s) awaiting technician update >24h (${staleAlertsCreated} new alert(s)).`,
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
    let verifyAlertsCreated = 0;
    for (const r of awaitingVerify) {
      const dedupKey = `verification_reminder:${r.id}`;
      const existing = findActiveAlertByDedupKey(dedupKey);
      if (existing) {
        existing.lastSeenAt = now;
        existing.occurrences += 1;
        saveMonitoringAlert(existing);
      } else {
        saveMonitoringAlert({
          id: makeId('ALT'),
          dedupKey,
          category: 'verification_reminder',
          severity: 'info',
          machineId: r.targetMachine,
          factoryId: r.factoryId ?? null,
          title: `Verification reminder: ${r.workOrderRef ?? r.id}`,
          details: `Resolution status '${r.workflowStatus ?? r.taskStatus}' awaits telemetry verification (${r.verificationStatus}).`,
          status: 'active',
          linkedInvestigationId: r.investigationId,
          linkedApprovalId: r.approvalItemId,
          detectedAt: now,
          lastSeenAt: now,
          occurrences: 1,
        });
        await dispatchNotification({
          recipientName: 'Operations Manager',
          recipientRole: 'manager',
          factoryId: r.factoryId ?? null,
          title: `Verification Reminder: ${r.workOrderRef ?? r.id}`,
          message: `Completed maintenance on ${r.targetMachine ?? 'equipment'} still needs recovery verification (${r.verificationStatus}).`,
          priority: r.priority ?? 'P3',
          relatedResolutionId: r.id,
          relatedWorkOrderId: r.supabaseWritten ? r.workOrderRef : null,
        });
        verifyAlertsCreated += 1;
      }
    }
    results.push(
      appendScheduledJob({
        id: makeId('JOB'),
        jobType: 'verification_reminders',
        status: 'completed',
        itemsChecked: resolutions.length,
        alertsGenerated: verifyAlertsCreated,
        summary: `${awaitingVerify.length} action(s) awaiting telemetry verification (${verifyAlertsCreated} new alert(s)).`,
        ranAt: now,
      })
    );

    // 4. Maintenance follow-ups (reopened work orders)
    const reopened = resolutions.filter((r) => r.workflowStatus === 'reopened');
    let followUpAlertsCreated = 0;
    for (const r of reopened) {
      const dedupKey = `overdue_maintenance:${r.id}`;
      const existing = findActiveAlertByDedupKey(dedupKey);
      if (existing) {
        existing.lastSeenAt = now;
        existing.occurrences += 1;
        saveMonitoringAlert(existing);
      } else {
        saveMonitoringAlert({
          id: makeId('ALT'),
          dedupKey,
          category: 'overdue_maintenance',
          severity: 'critical',
          machineId: r.targetMachine,
          factoryId: r.factoryId ?? null,
          title: `Follow-up required (reopened): ${r.workOrderRef ?? r.id}`,
          details: `Post-maintenance telemetry check reopened '${r.title}'. Review follow-up draft in Approval Center.`,
          status: 'active',
          linkedInvestigationId: r.followUpInvestigationId ?? r.investigationId,
          linkedApprovalId: r.approvalItemId,
          detectedAt: now,
          lastSeenAt: now,
          occurrences: 1,
        });
        await dispatchNotification({
          recipientName: 'Operations Manager',
          recipientRole: 'manager',
          factoryId: r.factoryId ?? null,
          title: `Follow-Up Needed: ${r.workOrderRef ?? r.id}`,
          message: `Reopened work order for ${r.targetMachine ?? 'equipment'} requires review and re-assignment.`,
          priority: 'P1',
          relatedResolutionId: r.id,
          relatedWorkOrderId: r.supabaseWritten ? r.workOrderRef : null,
        });
        followUpAlertsCreated += 1;
      }
    }
    results.push(
      appendScheduledJob({
        id: makeId('JOB'),
        jobType: 'maintenance_followups',
        status: 'completed',
        itemsChecked: resolutions.length,
        alertsGenerated: followUpAlertsCreated,
        summary: `${reopened.length} reopened work order(s) require follow-up (${followUpAlertsCreated} new alert(s)).`,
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
