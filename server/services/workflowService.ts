import type {
  ApprovalItem,
  FinalResolutionReport,
  InvestigationRecord,
  LifecycleEvent,
  PriorityLevel,
  RecommendationRecord,
  ResolutionRecord,
  VerificationOutcome,
  WorkOrderWorkflowStatus,
} from '../../src/types/guardian.ts';
import { isValidTechTransition } from '../../src/utils/rbac.ts';
import { DENY_ALL_FACTORY_SCOPE } from '../core/auth.ts';
import {
  captureMachineTelemetrySnapshot,
  executeApprovedSupabaseInsert,
  fetchFactoryTechnicians,
  resolveFactoryContextForMachine,
  updateOfficialWorkOrderStatus,
} from '../integrations/supabase/factoryDataService.ts';
import { discoverFactoryOpsSchema } from '../integrations/supabase/schemaDiscovery.ts';
import {
  appendActivity,
  getApprovalItemById,
  getInvestigationById,
  getRecommendationById,
  getResolutionByApprovalId,
  getResolutionById,
  makeId,
  saveApprovalItem,
  saveInvestigation,
  saveRecommendations,
  saveResolutionRecord,
  updateInvestigationStatus,
  updateRecommendationStatus,
} from './guardianStore.ts';
import { dispatchNotification } from './notificationService.ts';

export class ForbiddenError extends Error {
  status = 403;
  constructor(message: string) {
    super(message);
    this.name = 'ForbiddenError';
  }
}

function appendTimeline(
  record: ResolutionRecord,
  event: Omit<LifecycleEvent, 'id' | 'timestamp'>,
  timestamp = new Date().toISOString()
): void {
  if (!Array.isArray(record.timeline)) {
    record.timeline = [];
  }
  record.timeline.push({
    ...event,
    id: makeId('EVT'),
    timestamp,
  });
}

function mapPriorityToLabel(priority: PriorityLevel | undefined): string {
  if (priority === 'P1') return 'Critical';
  if (priority === 'P2') return 'High';
  if (priority === 'P3') return 'Medium';
  return 'Low';
}

function mapWorkflowToWorkOrderStatus(status: WorkOrderWorkflowStatus): string {
  switch (status) {
    case 'assigned':
      return 'Scheduled';
    case 'accepted':
      return 'Open';
    case 'in_progress':
      return 'In Progress';
    case 'on_hold':
      return 'Pending Parts';
    case 'completed_awaiting_verification':
      return 'Pending Verification';
    case 'verified':
      return 'Completed';
    case 'reopened':
      return 'Reopened';
  }
}

function mapWorkflowToLegacyTaskStatus(
  status: WorkOrderWorkflowStatus
): ResolutionRecord['taskStatus'] {
  if (status === 'verified' || status === 'completed_awaiting_verification') return 'completed';
  if (status === 'in_progress' || status === 'accepted') return 'in_progress';
  if (status === 'on_hold') return 'delayed';
  if (status === 'reopened') return 'failed';
  return 'approved';
}

export async function updateApprovalDraft(params: {
  approvalId: string;
  editorName: string;
  title?: string;
  summary?: string;
  reason?: string;
  steps?: string[];
  priority?: PriorityLevel;
  riskLevel?: ApprovalItem['riskLevel'];
  targetMachine?: string | null;
  suggestedAssignee?: string | null;
  callerFactoryFilter?: string | null;
}): Promise<ApprovalItem> {
  const item = getApprovalItemById(params.approvalId);
  if (!item) {
    throw new Error(`Approval item '${params.approvalId}' not found.`);
  }
  if (
    params.callerFactoryFilter === DENY_ALL_FACTORY_SCOPE ||
    (params.callerFactoryFilter && item.factoryId !== params.callerFactoryFilter)
  ) {
    throw new ForbiddenError('Forbidden: Cannot edit an approval draft belonging to another factory.');
  }
  if (item.status !== 'pending' && item.status !== 'revision_requested') {
    throw new Error(`Only 'pending' or 'revision_requested' drafts can be edited (current status: ${item.status}).`);
  }

  if (typeof params.title === 'string' && params.title.trim()) {
    item.title = params.title.trim().slice(0, 180);
    item.proposedFields = { ...item.proposedFields, title: item.title };
  }
  if (typeof params.summary === 'string' && params.summary.trim()) {
    item.summary = params.summary.trim().slice(0, 2000);
    item.proposedFields = { ...item.proposedFields, problem_description: item.summary };
  }
  if (typeof params.reason === 'string' && params.reason.trim()) {
    item.reason = params.reason.trim().slice(0, 1200);
  }
  if (Array.isArray(params.steps)) {
    const cleanSteps = params.steps.map((s) => String(s).trim()).filter(Boolean).slice(0, 20);
    if (cleanSteps.length > 0) item.steps = cleanSteps;
  }
  if (params.priority) {
    item.priority = params.priority;
    item.proposedFields = { ...item.proposedFields, priority: mapPriorityToLabel(params.priority) };
  }
  if (params.riskLevel) {
    item.riskLevel = params.riskLevel;
  }
  if (params.targetMachine !== undefined) {
    item.targetMachine = params.targetMachine ? params.targetMachine.trim().slice(0, 80) : null;
    if (item.targetMachine) {
      item.proposedFields = { ...item.proposedFields, machine_id: item.targetMachine };
    }
  }
  if (params.suggestedAssignee !== undefined) {
    item.suggestedAssignee = params.suggestedAssignee ? params.suggestedAssignee.trim().slice(0, 120) : null;
  }

  const wasRevision = item.status === 'revision_requested';
  item.status = 'pending';
  item.reviewNotes = wasRevision
    ? `${item.reviewNotes ? `${item.reviewNotes} — ` : ''}Revised & resubmitted by ${params.editorName}.`
    : item.reviewNotes;
  saveApprovalItem(item);
  updateRecommendationStatus(item.recommendationId, 'pending_review', item.id);

  appendActivity({
    category: 'approval_decision',
    actor: params.editorName,
    title: wasRevision ? `Revised & resubmitted draft: ${item.title}` : `Updated pending draft: ${item.title}`,
    details: `Draft ${item.id} updated and ready for manager approval.`,
    relatedId: item.id,
    factoryId: item.factoryId ?? null,
    severity: 'info',
  });

  return item;
}

export async function processApprovalDecision(params: {
  approvalId: string;
  decision: 'approve' | 'reject' | 'revise';
  reviewerName: string;
  notes?: string;
  assignedTechnician?: string;
  assignedTechnicianId?: string;
  expectedCompletionDate?: string;
  callerFactoryFilter?: string | null;
  simulateNotificationFailureForTest?: boolean;
}): Promise<{ approval: ApprovalItem; resolution: ResolutionRecord | null }> {
  const item = getApprovalItemById(params.approvalId);
  if (!item) {
    throw new Error(`Approval item '${params.approvalId}' not found.`);
  }
  if (
    params.callerFactoryFilter === DENY_ALL_FACTORY_SCOPE ||
    (params.callerFactoryFilter && item.factoryId !== params.callerFactoryFilter)
  ) {
    throw new ForbiddenError('Forbidden: Cannot decide on an approval item belonging to another factory.');
  }
  if (item.status !== 'pending' && item.status !== 'revision_requested') {
    throw new Error(
      `Approval item '${params.approvalId}' has already been ${item.status}. Duplicate approval execution is blocked.`
    );
  }
  if (params.decision === 'approve') {
    const existingRes = getResolutionByApprovalId(item.id);
    if (existingRes) {
      throw new Error(
        `Approval item '${params.approvalId}' already generated resolution '${existingRes.id}' (${existingRes.workOrderRef ?? 'no WO ref'}). Duplicate work-order creation is blocked.`
      );
    }
  }

  const now = new Date().toISOString();
  const cleanNotes = params.notes?.trim() || null;

  if (params.decision === 'reject') {
    item.status = 'rejected';
    item.reviewedBy = params.reviewerName;
    item.reviewNotes = cleanNotes;
    item.reviewedAt = now;
    item.executionResult = {
      executed: false,
      mode: 'not_executed',
      recordId: null,
      message: 'Rejected by authorized manager. No factory database changes were executed.',
    };
    saveApprovalItem(item);
    updateRecommendationStatus(item.recommendationId, 'rejected');

    appendActivity({
      category: 'approval_decision',
      actor: params.reviewerName,
      title: `Rejected draft: ${item.title}`,
      details: cleanNotes || 'Rejected without additional comments.',
      relatedId: item.id,
      factoryId: item.factoryId ?? null,
      severity: 'warning',
    });

    return { approval: item, resolution: null };
  }

  if (params.decision === 'revise') {
    item.status = 'revision_requested';
    item.reviewedBy = params.reviewerName;
    item.reviewNotes = cleanNotes;
    item.reviewedAt = now;
    saveApprovalItem(item);
    updateRecommendationStatus(item.recommendationId, 'revision_requested');

    appendActivity({
      category: 'approval_decision',
      actor: params.reviewerName,
      title: `Requested revision: ${item.title}`,
      details: cleanNotes || 'Manager requested revision before execution.',
      relatedId: item.id,
      factoryId: item.factoryId ?? null,
      severity: 'info',
    });

    return { approval: item, resolution: null };
  }

  // Resolve real authorized technician from FactoryOps `users` table if ID provided
  let resolvedTechId: string | null = null;
  let resolvedTechName: string | null = params.assignedTechnician?.trim() || item.suggestedAssignee || null;
  let resolvedFactoryId: string | null =
    item.factoryId ??
    (typeof item.proposedFields.factory_id === 'string' ? item.proposedFields.factory_id : null) ??
    params.callerFactoryFilter ??
    null;

  if (params.assignedTechnicianId?.trim()) {
    const technicians = await fetchFactoryTechnicians();
    const matched = technicians.find((t) => t.id === params.assignedTechnicianId?.trim());
    if (!matched) {
      throw new Error(
        `Technician ID '${params.assignedTechnicianId.trim()}' was not found in active FactoryOps users.`
      );
    }
    if (resolvedFactoryId && matched.factoryId && matched.factoryId !== resolvedFactoryId) {
      throw new ForbiddenError(
        `Forbidden: Technician '${matched.name}' belongs to factory '${matched.factoryId}', which does not match this approval's factory ('${resolvedFactoryId}').`
      );
    }
    resolvedTechId = matched.id;
    resolvedTechName = matched.name;
    if (!resolvedFactoryId && matched.factoryId) {
      resolvedFactoryId = matched.factoryId;
    }
  }

  const expectedDate =
    params.expectedCompletionDate?.trim() ||
    new Date(Date.now() + 2 * 86_400_000).toISOString().slice(0, 10);

  // Capture live BEFORE telemetry snapshot prior to execution (never fabricated)
  const beforeSnapshot = await captureMachineTelemetrySnapshot(item.targetMachine, resolvedFactoryId);

  // Enrich official work-order fields with investigation link, technician assignment, and due date
  const baseDescription = String(item.proposedFields.problem_description ?? item.summary ?? '');
  const linkedDescription =
    item.investigationId && !baseDescription.includes(item.investigationId)
      ? `${baseDescription} [Guardian Investigation: ${item.investigationId}]`.trim()
      : baseDescription;

  item.suggestedAssignee = resolvedTechName;
  item.proposedFields = {
    ...item.proposedFields,
    ...(item.actionType === 'work_order'
      ? {
          problem_description: linkedDescription,
          due_date: expectedDate,
          status: resolvedTechName ? 'Scheduled' : 'Open',
        }
      : {}),
    ...(resolvedTechId ? { technician_id: resolvedTechId } : {}),
    ...(resolvedTechName
      ? {
          assigned_to: resolvedTechName,
          technician_name: resolvedTechName,
        }
      : {}),
  };

  // Controlled single write to Supabase (schema-validated insert only)
  const executionResult = await executeApprovedSupabaseInsert(
    item.targetTable,
    item.proposedFields
  );

  item.status = 'approved';
  item.reviewedBy = params.reviewerName;
  item.reviewNotes = cleanNotes;
  item.reviewedAt = now;
  item.executionResult = executionResult;
  saveApprovalItem(item);

  updateRecommendationStatus(item.recommendationId, 'approved');
  const linkedInv = getInvestigationById(item.investigationId);
  if (linkedInv) {
    updateInvestigationStatus(item.investigationId, 'action_approved');
  }

  const executedAt = new Date().toISOString();
  const resolution: ResolutionRecord = {
    id: makeId('RES'),
    approvalItemId: item.id,
    investigationId: item.investigationId,
    actionType: item.actionType,
    title: item.title,
    targetMachine: item.targetMachine,
    targetMachineName: beforeSnapshot.machineName,
    maintenanceDescription: item.summary,
    priority: item.priority,
    sopInstructions: linkedInv?.sopReferences ?? [],
    assignedTechnician: resolvedTechName,
    assignedTechnicianId: resolvedTechId,
    factoryId: resolvedFactoryId,
    assignedAt: resolvedTechName ? executedAt : null,
    expectedCompletionDate: expectedDate,
    workOrderRef: executionResult.recordId ?? `DRAFT-${item.id}`,
    supabaseWritten: executionResult.executed,
    approvedBy: params.reviewerName,
    approvedAt: now,
    executedAt,
    taskStatus: 'approved',
    workflowStatus: 'assigned',
    technicianFindings: null,
    completionNotes: null,
    acceptedAt: null,
    startedAt: null,
    completedAt: null,
    verifiedAt: null,
    notificationIds: [],
    beforeSnapshot,
    afterSnapshot: null,
    followUpInvestigationId: null,
    finalReport: null,
    timeline: [],
    verificationStatus: 'verification_pending',
    verificationDetails:
      'Work order approved and awaiting technician execution. Post-maintenance telemetry verification has not run yet.',
    lastVerifiedAt: null,
    followUpRecommendation:
      resolvedTechName
        ? `Assigned to ${resolvedTechName}. Awaiting acceptance and completion confirmation in Technician Workspace.`
        : 'No technician assigned yet. Assign an authorized technician from FactoryOps staff before execution.',
    createdAt: now,
    updatedAt: executedAt,
  };

  appendTimeline(
    resolution,
    {
      stage: 'Manager Approval',
      actor: params.reviewerName,
      role: 'manager',
      summary: cleanNotes ? `Approved draft (${cleanNotes})` : 'Approved operational draft.',
    },
    now
  );
  appendTimeline(
    resolution,
    {
      stage: 'Work Order Created',
      actor: 'FactoryOps Guardian',
      role: 'guardian',
      summary: executionResult.message,
    },
    executedAt
  );
  if (resolvedTechName) {
    appendTimeline(
      resolution,
      {
        stage: 'Technician Assigned',
        actor: params.reviewerName,
        role: 'manager',
        summary: `Assigned to ${resolvedTechName}${resolvedTechId ? ` (${resolvedTechId})` : ''} · Expected completion ${expectedDate}.`,
      },
      executedAt
    );
  } else {
    appendTimeline(
      resolution,
      {
        stage: 'Awaiting Assignment',
        actor: 'FactoryOps Guardian',
        role: 'system',
        summary: 'No technician was selected at approval time. Manager assignment required.',
      },
      executedAt
    );
  }

  // Dispatch notification to assigned technician (or alert manager if unassigned)
  const notif = await dispatchNotification({
    recipientUserId: resolvedTechId,
    recipientName: resolvedTechName ?? 'Operations Manager',
    recipientRole: resolvedTechName ? 'technician' : 'manager',
    factoryId: resolvedFactoryId,
    title: resolvedTechName
      ? `Work Order Assigned: ${resolution.workOrderRef}`
      : `Unassigned Work Order: ${resolution.workOrderRef}`,
    message: resolvedTechName
      ? `${item.title} on ${item.targetMachine ?? 'plant equipment'} (${item.priority}). Expected by ${expectedDate}. Review SOPs and update progress in Technician Workspace.`
      : `Approved work order ${resolution.workOrderRef} has no assigned technician. Assign a staff member in Resolution Tracking.`,
    priority: item.priority,
    relatedResolutionId: resolution.id,
    relatedWorkOrderId: executionResult.recordId,
    simulateFailureForTest: params.simulateNotificationFailureForTest,
  });

  resolution.notificationIds = [notif.id];
  appendTimeline(
    resolution,
    {
      stage: resolvedTechName ? 'Technician Notified' : 'Manager Alerted',
      actor: 'Notification Service',
      role: 'system',
      summary:
        notif.status === 'delivered'
          ? `Notification ${notif.id} delivered to ${notif.recipientName}${notif.supabaseSynced ? ' (synced to Supabase)' : ' (in-app)'}.`
          : `Notification ${notif.id} failed for ${notif.recipientName}: ${notif.failureReason ?? 'unknown error'}.`,
    },
    notif.createdAt
  );

  saveResolutionRecord(resolution);

  appendActivity({
    category: 'approval_decision',
    actor: params.reviewerName,
    title: `Approved action: ${item.title}`,
    details: `${executionResult.message}${resolvedTechName ? ` · Assigned: ${resolvedTechName}` : ' · Unassigned'}${cleanNotes ? ` · Notes: ${cleanNotes}` : ''}`,
    relatedId: item.id,
    factoryId: resolvedFactoryId,
    severity: 'success',
  });

  return { approval: item, resolution };
}

export async function assignTechnicianToResolution(params: {
  resolutionId: string;
  technicianId?: string;
  technicianName?: string;
  expectedCompletionDate?: string;
  actorName: string;
  callerFactoryFilter?: string | null;
}): Promise<ResolutionRecord> {
  const record = getResolutionById(params.resolutionId);
  if (!record) {
    throw new Error(`Resolution record '${params.resolutionId}' not found.`);
  }
  if (
    params.callerFactoryFilter === DENY_ALL_FACTORY_SCOPE ||
    (params.callerFactoryFilter && record.factoryId !== params.callerFactoryFilter)
  ) {
    throw new ForbiddenError('Forbidden: Cannot assign technician on a resolution belonging to another factory.');
  }

  let techId: string | null = null;
  let techName: string | null = params.technicianName?.trim() || null;
  let factoryId: string | null = record.factoryId ?? null;

  if (params.technicianId?.trim()) {
    const technicians = await fetchFactoryTechnicians();
    const match = technicians.find((t) => t.id === params.technicianId?.trim());
    if (!match) {
      throw new Error(`Technician ID '${params.technicianId}' not found in FactoryOps users.`);
    }
    if (record.factoryId && match.factoryId && match.factoryId !== record.factoryId) {
      throw new ForbiddenError(
        `Forbidden: Technician '${match.name}' belongs to factory '${match.factoryId}', not '${record.factoryId}'.`
      );
    }
    techId = match.id;
    techName = match.name;
    if (!factoryId && match.factoryId) {
      factoryId = match.factoryId;
      record.factoryId = factoryId;
    }
  }

  if (!techName) {
    throw new Error('Select a real FactoryOps technician or provide an authorized assignee name.');
  }

  const now = new Date().toISOString();
  record.assignedTechnicianId = techId;
  record.assignedTechnician = techName;
  record.assignedAt = now;
  if (params.expectedCompletionDate?.trim()) {
    record.expectedCompletionDate = params.expectedCompletionDate.trim();
  }
  record.updatedAt = now;

  const woSync = await updateOfficialWorkOrderStatus(record.workOrderRef, {
    technicianId: techId,
    technicianName: techName,
    assignedTo: techName,
    dueDate: record.expectedCompletionDate,
  });

  const notif = await dispatchNotification({
    recipientUserId: techId,
    recipientName: techName,
    recipientRole: 'technician',
    factoryId,
    title: `Assigned: ${record.workOrderRef ?? record.id}`,
    message: `${record.title} on ${record.targetMachine ?? 'plant equipment'}. Expected by ${record.expectedCompletionDate ?? 'TBD'}.`,
    priority: record.priority ?? 'P2',
    relatedResolutionId: record.id,
    relatedWorkOrderId: record.supabaseWritten ? record.workOrderRef : null,
  });

  record.notificationIds = [...(record.notificationIds ?? []), notif.id];
  appendTimeline(
    record,
    {
      stage: 'Technician Assigned',
      actor: params.actorName,
      role: 'manager',
      summary: `Assigned to ${techName}${techId ? ` (${techId})` : ''}. Notification ${notif.id} (${notif.status}).${
        woSync.updated ? ' Official work order synced.' : woSync.reason ? ` Work order sync note: ${woSync.reason}` : ''
      }`,
    },
    now
  );

  saveResolutionRecord(record);

  appendActivity({
    category: 'resolution_update',
    actor: params.actorName,
    title: `Assigned ${techName} to ${record.workOrderRef ?? record.id}`,
    details: `Expected completion: ${record.expectedCompletionDate ?? 'not specified'}. Notification status: ${notif.status}.${
      !woSync.updated && woSync.reason ? ` Supabase WO sync: ${woSync.reason}` : ''
    }`,
    relatedId: record.id,
    factoryId: record.factoryId ?? null,
    severity: woSync.updated || !record.supabaseWritten ? 'info' : 'warning',
  });

  return record;
}

function buildFinalResolutionReport(params: {
  record: ResolutionRecord;
  investigation: InvestigationRecord | undefined;
  recommendation: RecommendationRecord | undefined;
  verificationResult: FinalResolutionReport['verificationResult'];
  remainingRisks: string[];
  finalStatus: string;
}): FinalResolutionReport {
  const { record, investigation, recommendation } = params;
  return {
    id: makeId('RPT'),
    resolutionId: record.id,
    investigationId: record.investigationId,
    originalProblem: investigation?.problemDescription || record.title,
    affectedMachine: record.targetMachine,
    investigationFindings: (investigation?.confirmedFacts ?? []).map((f) => f.summary).slice(0, 8),
    approvedRecommendation:
      recommendation?.recommendedAction || record.maintenanceDescription || record.title,
    workOrderId: record.workOrderRef,
    assignedTechnician: record.assignedTechnician,
    maintenancePerformed:
      record.technicianFindings || record.maintenanceDescription || 'Maintenance confirmed by technician.',
    technicianCompletionNotes: record.completionNotes ?? null,
    beforeCondition: record.beforeSnapshot ?? null,
    afterCondition: record.afterSnapshot ?? null,
    verificationResult: params.verificationResult,
    remainingRisks: params.remainingRisks,
    finalResolutionStatus: params.finalStatus,
    generatedAt: new Date().toISOString(),
  };
}

export async function verifyAndFinalizeResolution(params: {
  resolutionId: string;
  actorName: string;
  callerFactoryFilter?: string | null;
  simulateMissingTelemetry?: boolean;
  simulatePersistentAnomaly?: boolean;
}): Promise<ResolutionRecord> {
  const record = getResolutionById(params.resolutionId);
  if (!record) {
    throw new Error(`Resolution record '${params.resolutionId}' not found.`);
  }
  if (
    params.callerFactoryFilter === DENY_ALL_FACTORY_SCOPE ||
    (params.callerFactoryFilter && record.factoryId !== params.callerFactoryFilter)
  ) {
    throw new ForbiddenError('Forbidden: Cannot verify a resolution belonging to another factory.');
  }

  const now = new Date().toISOString();
  const afterSnapshot = params.simulateMissingTelemetry
    ? {
        capturedAt: now,
        machineId: record.targetMachine,
        machineName: record.targetMachineName ?? null,
        status: null,
        healthScore: null,
        oee: null,
        temperatureC: null,
        vibrationMms: null,
        flaggedReasons: [],
        sourceTable: null,
        dataAvailable: false,
      }
    : await captureMachineTelemetrySnapshot(record.targetMachine, record.factoryId);

  if (params.simulatePersistentAnomaly && afterSnapshot.dataAvailable) {
    afterSnapshot.flaggedReasons = [
      ...afterSnapshot.flaggedReasons,
      'Simulated persistent abnormal vibration/temperature post-maintenance check',
    ];
  }

  record.afterSnapshot = afterSnapshot;
  record.lastVerifiedAt = now;
  record.updatedAt = now;

  const inv = getInvestigationById(record.investigationId);
  const approval = getApprovalItemById(record.approvalItemId);
  const rec = approval ? getRecommendationById(approval.recommendationId) : undefined;

  let outcome: VerificationOutcome;
  let reportOutcome: FinalResolutionReport['verificationResult'];

  if (!afterSnapshot.dataAvailable) {
    outcome = 'insufficient_telemetry';
    reportOutcome = 'insufficient_telemetry';
    // Do NOT falsely claim machine recovered!
    record.verificationStatus = outcome;
    record.verificationDetails = `Insufficient live telemetry available for '${record.targetMachine ?? 'equipment'}' to verify recovery. Status remains awaiting verification.`;
    record.followUpRecommendation =
      'Verify machine condition manually on the shop floor or wait for telemetry ingestion before closing.';
    appendTimeline(
      record,
      {
        stage: 'Guardian Verification',
        actor: 'FactoryOps Guardian',
        role: 'guardian',
        summary: 'Insufficient live telemetry — recovery NOT assumed. Remains awaiting verification.',
      },
      now
    );

    await dispatchNotification({
      recipientName: 'Operations Manager',
      recipientRole: 'manager',
      factoryId: record.factoryId ?? null,
      title: `Verification Pending (No Telemetry): ${record.workOrderRef ?? record.id}`,
      message: `Technician confirmed completion on ${record.targetMachine ?? 'equipment'}, but live telemetry is unavailable. Manual verification required.`,
      priority: record.priority ?? 'P2',
      relatedResolutionId: record.id,
      relatedWorkOrderId: record.supabaseWritten ? record.workOrderRef : null,
    });
  } else if (afterSnapshot.flaggedReasons.length > 0) {
    outcome = 'verification_failed';
    reportOutcome = 'verification_failed';
    record.workflowStatus = 'reopened';
    record.taskStatus = 'failed';
    record.verificationStatus = outcome;
    record.verificationDetails = `Post-maintenance live telemetry for ${afterSnapshot.machineName ?? record.targetMachine} still reports anomalies: ${afterSnapshot.flaggedReasons.join('; ')}. Work order reopened.`;

    const reopenSync = await updateOfficialWorkOrderStatus(record.workOrderRef, {
      status: 'Reopened',
    });
    if (!reopenSync.updated && record.supabaseWritten && reopenSync.reason) {
      record.verificationDetails += ` (Note: Supabase status sync warning — ${reopenSync.reason})`;
    }

    // Automatically create follow-up Investigation + Recommendation + Pending Approval Draft (NEVER auto-approves!)
    const followInvId = makeId('INV');
    const followRecId = makeId('REC');
    const followAprId = makeId('APR');
    const schema = await discoverFactoryOpsSchema();
    const factoryCtx = await resolveFactoryContextForMachine(record.targetMachine, schema, record.factoryId);
    const followFactoryId = factoryCtx.factoryId ?? record.factoryId ?? null;
    const followWoId = makeId('WO-FUP');

    const followInv: InvestigationRecord = {
      id: followInvId,
      query: `[Follow-Up] Issue persists on ${record.targetMachine ?? 'equipment'} after ${record.workOrderRef ?? record.id}`,
      problemDescription: `Post-maintenance verification failed on ${record.targetMachine ?? 'equipment'}`,
      affectedMachine: record.targetMachine,
      machineStatus: `Flagged after maintenance: ${afterSnapshot.flaggedReasons.join('; ')}`,
      productionImpact: 'Equipment remains flagged after initial corrective work order; production risk persists.',
      maintenanceHistorySummary: `Previous work order ${record.workOrderRef ?? record.id} completed by ${record.assignedTechnician ?? 'unassigned'}. Findings: ${record.technicianFindings ?? 'none recorded'}.`,
      incidentHistorySummary: 'See linked original investigation for full incident context.',
      predictiveMaintenanceSummary: 'No external ML prediction fabricated — flagged strictly by live post-maintenance telemetry.',
      contradictions: [],
      missingData: [],
      factoryId: followFactoryId,
      priority: 'P1',
      riskLevel: 'high',
      agentsInvolved: ['maintenance', 'incident'],
      status: 'awaiting_approval',
      confirmedFacts: [
        {
          id: makeId('EV'),
          category: 'confirmed_fact',
          source: `Supabase (${afterSnapshot.sourceTable ?? 'machines'})`,
          summary: `After maintenance snapshot: status='${afterSnapshot.status}', health=${afterSnapshot.healthScore ?? 'N/A'}%, OEE=${afterSnapshot.oee ?? 'N/A'}%, reasons=${afterSnapshot.flaggedReasons.join('; ')}`,
          machineRef: record.targetMachine ?? undefined,
          timestamp: now,
        },
      ],
      modelPredictions: [],
      aiHypotheses: [],
      sopReferences: record.sopInstructions ?? [],
      recommendedNextSteps: [
        'Manager reviews follow-up corrective draft in Approval Center.',
        'Dispatch senior maintenance technician for deeper root-cause teardown.',
      ],
      executionTrace: [],
      createdAt: now,
      updatedAt: now,
    };
    saveInvestigation(followInv);

    const proposedFields: Record<string, string | number | boolean | null> = {
      id: followWoId,
      work_order_id: followWoId,
      factory_id: factoryCtx.factoryId,
      machine_id: record.targetMachine || 'PLANT',
      machine_name: factoryCtx.machineName,
      line_id: factoryCtx.lineId,
      line_name: factoryCtx.lineName,
      title: `[Follow-Up] Persistent fault on ${record.targetMachine ?? 'equipment'}`,
      problem_description: `Follow-up to ${record.workOrderRef ?? record.id}. Persistent anomalies: ${afterSnapshot.flaggedReasons.join('; ')} [Investigation: ${followInvId}]`,
      priority: mapPriorityToLabel('P1'),
      status: 'Open',
      work_order_type: 'Corrective',
      creation_timestamp: now,
    };

    const followRec: RecommendationRecord = {
      id: followRecId,
      investigationId: followInvId,
      title: `Follow-Up Investigation & Escalated Repair (${record.targetMachine ?? 'equipment'})`,
      reason: record.verificationDetails,
      recommendedAction: 'Perform deeper diagnostic inspection and escalate component replacement.',
      riskLevel: 'high',
      priority: 'P1',
      priorityRationale: 'Previous maintenance did not clear live telemetry anomalies.',
      affectedMachine: record.targetMachine,
      supportingEvidence: afterSnapshot.flaggedReasons,
      expectedBenefit: 'Addresses persistent fault to prevent unplanned downtime (exact savings unmeasured).',
      requiresApproval: true,
      approvalStatus: 'pending_review',
      approvalItemId: followAprId,
      draftAction: {
        actionType: 'work_order',
        title: `[Follow-Up] Persistent fault on ${record.targetMachine ?? 'equipment'}`,
        targetMachine: record.targetMachine,
        priority: 'P1',
        riskLevel: 'high',
        suggestedAssignee: null,
        summary: `Escalated follow-up after ${record.workOrderRef ?? record.id} failed post-maintenance telemetry check.`,
        steps: [
          'Review original technician findings and completion notes.',
          'Perform root-cause inspection against applicable SOP.',
          'Confirm replacement/calibration before re-verification.',
        ],
        targetTable: schema.domainMapping.work_orders,
        proposedFields,
      },
      factoryId: followFactoryId,
      createdAt: now,
    };
    saveRecommendations([followRec]);

    const followApproval: ApprovalItem = {
      id: followAprId,
      recommendationId: followRecId,
      investigationId: followInvId,
      actionType: 'work_order',
      title: followRec.draftAction.title,
      targetMachine: record.targetMachine,
      priority: 'P1',
      riskLevel: 'high',
      suggestedAssignee: null,
      summary: followRec.draftAction.summary,
      reason: 'Automated follow-up staged after verification failed. Human approval is mandatory.',
      steps: followRec.draftAction.steps,
      targetTable: schema.domainMapping.work_orders,
      proposedFields,
      status: 'pending',
      reviewedBy: null,
      reviewNotes: null,
      reviewedAt: null,
      factoryId: followFactoryId,
      executionResult: null,
      createdAt: now,
    };
    saveApprovalItem(followApproval);

    record.followUpInvestigationId = followInvId;
    record.followUpRecommendation = `Verification failed — reopened and staged follow-up Investigation ${followInvId} & Approval Draft ${followAprId} for manager review.`;

    appendTimeline(
      record,
      {
        stage: 'Verification Failed & Reopened',
        actor: 'FactoryOps Guardian',
        role: 'guardian',
        summary: `Anomaly persists (${afterSnapshot.flaggedReasons.join('; ')}). Reopened and created follow-up draft ${followAprId} (pending manager approval).`,
      },
      now
    );

    await dispatchNotification({
      recipientName: 'Operations Manager',
      recipientRole: 'manager',
      factoryId: factoryCtx.factoryId,
      title: `Reopened: Verification Failed (${record.targetMachine ?? record.id})`,
      message: `Post-maintenance telemetry still flags anomalies. Follow-up Investigation ${followInvId} and pending approval draft ${followAprId} created.`,
      priority: 'P1',
      relatedResolutionId: record.id,
      relatedWorkOrderId: record.supabaseWritten ? record.workOrderRef : null,
    });
  } else {
    outcome = 'verified_healthy';
    reportOutcome = 'verified_healthy';
    record.workflowStatus = 'verified';
    record.taskStatus = 'completed';
    record.verifiedAt = now;
    record.verificationStatus = outcome;
    record.verificationDetails = `Verified against live table '${afterSnapshot.sourceTable}': ${afterSnapshot.machineName ?? record.targetMachine} status='${afterSnapshot.status}', health=${afterSnapshot.healthScore ?? 'N/A'}%, OEE=${afterSnapshot.oee ?? 'N/A'}% (0 active flagged reasons).`;
    record.followUpRecommendation = 'Machine recovered to nominal condition. Continue routine periodic monitoring.';

    const completeSync = await updateOfficialWorkOrderStatus(record.workOrderRef, {
      status: 'Completed',
      completedAt: record.completedAt ?? now,
      endTime: record.completedAt ?? now,
      actionTaken: record.technicianFindings || record.completionNotes || undefined,
    });
    if (!completeSync.updated && record.supabaseWritten && completeSync.reason) {
      record.verificationDetails += ` (Note: Supabase status sync warning — ${completeSync.reason})`;
    }

    if (inv) {
      updateInvestigationStatus(record.investigationId, 'closed');
    }

    appendTimeline(
      record,
      {
        stage: 'Verified Healthy',
        actor: 'FactoryOps Guardian',
        role: 'guardian',
        summary: `Live telemetry confirmed nominal recovery on ${afterSnapshot.machineName ?? record.targetMachine}.${
          !completeSync.updated && record.supabaseWritten && completeSync.reason
            ? ` Work order sync note: ${completeSync.reason}`
            : ''
        }`,
      },
      now
    );

    await dispatchNotification({
      recipientName: 'Operations Manager',
      recipientRole: 'manager',
      factoryId: record.factoryId ?? null,
      title: `Verified Resolved: ${record.workOrderRef ?? record.id}`,
      message: `${record.targetMachine ?? 'Equipment'} verified healthy after technician completion. Final Resolution Report generated.`,
      priority: 'P3',
      relatedResolutionId: record.id,
      relatedWorkOrderId: record.supabaseWritten ? record.workOrderRef : null,
    });
  }

  // Generate structured Final Resolution Report (13 required fields)
  const report = buildFinalResolutionReport({
    record,
    investigation: inv,
    recommendation: rec,
    verificationResult: reportOutcome,
    remainingRisks:
      outcome === 'verified_healthy'
        ? ['None detected in current live telemetry snapshot; continue scheduled preventive checks.']
        : outcome === 'insufficient_telemetry'
          ? ['Telemetry unavailable — recovery unconfirmed until inspected manually.']
          : afterSnapshot.flaggedReasons,
    finalStatus:
      outcome === 'verified_healthy'
        ? 'Verified & Closed'
        : outcome === 'verification_failed'
          ? 'Reopened — Follow-Up Pending Approval'
          : 'Awaiting Manual Verification',
  });

  record.finalReport = report;
  if (outcome === 'verified_healthy') {
    appendTimeline(
      record,
      {
        stage: 'Final Report Generated',
        actor: 'FactoryOps Guardian',
        role: 'guardian',
        summary: `Generated Final Resolution Report ${report.id}.`,
      },
      report.generatedAt
    );
  }

  saveResolutionRecord(record);

  appendActivity({
    category: 'final_report',
    actor: params.actorName,
    title: `Verification ${outcome}: ${record.workOrderRef ?? record.id}`,
    details: `${record.verificationDetails} (Report ${report.id})`,
    relatedId: record.id,
    factoryId: record.factoryId ?? null,
    severity:
      outcome === 'verified_healthy'
        ? 'success'
        : outcome === 'verification_failed'
          ? 'critical'
          : 'warning',
  });

  return record;
}

export async function returnWorkOrderForRework(params: {
  resolutionId: string;
  reason: string;
  actorName: string;
  callerFactoryFilter?: string | null;
}): Promise<ResolutionRecord> {
  const record = getResolutionById(params.resolutionId);
  if (!record) {
    throw new Error(`Work order resolution '${params.resolutionId}' not found.`);
  }
  if (
    params.callerFactoryFilter === DENY_ALL_FACTORY_SCOPE ||
    (params.callerFactoryFilter && record.factoryId !== params.callerFactoryFilter)
  ) {
    throw new ForbiddenError('Forbidden: Cannot return a work order belonging to another factory.');
  }
  if (record.workflowStatus === 'verified') {
    throw new Error('Cannot return a verified and closed work order for rework.');
  }
  const cleanReason = params.reason.trim();
  if (cleanReason.length < 3) {
    throw new Error('A clear rework reason (at least 3 characters) is required.');
  }

  const now = new Date().toISOString();
  record.workflowStatus = 'reopened';
  record.taskStatus = 'failed';
  record.verificationStatus = 'verification_pending';
  record.verificationDetails = `Returned for rework by ${params.actorName}: ${cleanReason}`;
  record.followUpRecommendation = `Technician rework required: ${cleanReason}`;
  record.updatedAt = now;

  const reopenSync = await updateOfficialWorkOrderStatus(record.workOrderRef, {
    status: 'Reopened',
  });
  const syncSuffix =
    !reopenSync.updated && record.supabaseWritten && reopenSync.reason
      ? ` (Supabase WO sync warning: ${reopenSync.reason})`
      : '';

  appendTimeline(
    record,
    {
      stage: 'Returned for Rework',
      actor: params.actorName,
      role: 'manager',
      summary: `${cleanReason}${syncSuffix}`,
    },
    now
  );

  saveResolutionRecord(record);

  await dispatchNotification({
    recipientUserId: record.assignedTechnicianId ?? null,
    recipientName: record.assignedTechnician ?? 'Assigned Technician',
    recipientRole: 'technician',
    factoryId: record.factoryId ?? null,
    title: `Rework Required: ${record.workOrderRef ?? record.id}`,
    message: `${params.actorName} returned work order for rework on ${record.targetMachine ?? 'equipment'}: ${cleanReason}`,
    priority: 'P1',
    relatedResolutionId: record.id,
    relatedWorkOrderId: record.supabaseWritten ? record.workOrderRef : null,
  });

  appendActivity({
    category: 'resolution_update',
    actor: params.actorName,
    title: `Returned for rework: ${record.workOrderRef ?? record.id}`,
    details: `${cleanReason}${syncSuffix}`,
    relatedId: record.id,
    factoryId: record.factoryId ?? null,
    severity: 'warning',
  });

  return record;
}

export async function updateTechnicianWorkOrder(params: {
  resolutionId: string;
  workflowStatus: 'accepted' | 'in_progress' | 'on_hold' | 'completed_awaiting_verification';
  findings?: string;
  completionNotes?: string;
  actorName: string;
  actorRole: 'technician' | 'manager' | 'planner';
  actorRagRole?: string | null;
  actorUserId?: string | null;
  callerFactoryFilter?: string | null;
  simulateMissingTelemetry?: boolean;
  simulatePersistentAnomaly?: boolean;
}): Promise<ResolutionRecord> {
  const record = getResolutionById(params.resolutionId);
  if (!record) {
    throw new Error(`Work order resolution '${params.resolutionId}' not found.`);
  }

  if (
    params.callerFactoryFilter === DENY_ALL_FACTORY_SCOPE ||
    (params.callerFactoryFilter && record.factoryId !== params.callerFactoryFilter)
  ) {
    throw new ForbiddenError('Forbidden: Cannot update a work order belonging to another factory.');
  }

  if (
    params.actorRole !== 'technician' ||
    (params.actorRagRole && params.actorRagRole !== 'TECHNICIAN')
  ) {
    throw new ForbiddenError(
      'Forbidden: Only the assigned TECHNICIAN can accept, start, pause, or complete work orders. Manager/Admin roles have read-only oversight.'
    );
  }

  if (record.workflowStatus === 'verified') {
    throw new Error('This work order has already been verified and closed.');
  }

  // Strict ownership: technicians must match the assigned technician ID (unassigned WOs cannot be executed)
  if (!record.assignedTechnicianId || !params.actorUserId || params.actorUserId !== record.assignedTechnicianId) {
    throw new ForbiddenError(
      record.assignedTechnicianId
        ? `Forbidden: Work order '${record.workOrderRef ?? record.id}' is assigned to ${
            record.assignedTechnician ?? record.assignedTechnicianId
          }. Technicians can only update their own assigned work orders.`
        : `Forbidden: Work order '${record.workOrderRef ?? record.id}' has not been assigned to you yet. A Manager must assign a technician first.`
    );
  }

  const currentStatus = record.workflowStatus ?? 'assigned';
  if (!isValidTechTransition(currentStatus, params.workflowStatus)) {
    throw new Error(
      `Invalid work-order transition from '${currentStatus}' to '${params.workflowStatus}'.`
    );
  }

  const now = new Date().toISOString();
  record.workflowStatus = params.workflowStatus;
  record.taskStatus = mapWorkflowToLegacyTaskStatus(params.workflowStatus);
  record.updatedAt = now;

  if (params.findings?.trim()) {
    record.technicianFindings = params.findings.trim();
  }
  if (params.completionNotes?.trim()) {
    record.completionNotes = params.completionNotes.trim();
  }

  if (params.workflowStatus === 'accepted') {
    record.acceptedAt = now;
  } else if (params.workflowStatus === 'in_progress') {
    record.startedAt = record.startedAt ?? now;
  } else if (params.workflowStatus === 'completed_awaiting_verification') {
    record.completedAt = now;
    record.verificationStatus = 'verification_pending';
    record.verificationDetails =
      'Technician submitted completion. Awaiting Manager review and live telemetry verification before closure.';
    updateInvestigationStatus(record.investigationId, 'monitoring_recovery');

    // Capture live post-maintenance telemetry as supporting evidence WITHOUT auto-verifying or closing.
    if (params.simulateMissingTelemetry) {
      record.afterSnapshot = {
        capturedAt: now,
        machineId: record.targetMachine,
        machineName: record.targetMachineName ?? null,
        status: null,
        healthScore: null,
        oee: null,
        temperatureC: null,
        vibrationMms: null,
        flaggedReasons: [],
        sourceTable: null,
        dataAvailable: false,
      };
    } else if (params.simulatePersistentAnomaly) {
      record.afterSnapshot = {
        capturedAt: now,
        machineId: record.targetMachine,
        machineName: record.targetMachineName ?? record.targetMachine,
        status: 'Critical',
        healthScore: 48,
        oee: 52,
        temperatureC: 94,
        vibrationMms: 8.6,
        flaggedReasons: ['High temperature persists (94°C)', 'Critical health score (48%)'],
        sourceTable: 'machines',
        dataAvailable: true,
      };
    } else {
      try {
        record.afterSnapshot = await captureMachineTelemetrySnapshot(
          record.targetMachine,
          params.callerFactoryFilter
        );
      } catch {
        // Keep completion submission intact if telemetry lookup temporarily fails
      }
    }
  }

  const techWoSync = await updateOfficialWorkOrderStatus(record.workOrderRef, {
    status: mapWorkflowToWorkOrderStatus(params.workflowStatus),
    startTime: params.workflowStatus === 'in_progress' ? record.startedAt ?? now : undefined,
    endTime: params.workflowStatus === 'completed_awaiting_verification' ? now : undefined,
    completedAt: params.workflowStatus === 'completed_awaiting_verification' ? now : undefined,
    actionTaken: record.technicianFindings ?? undefined,
  });

  const stageLabel =
    params.workflowStatus === 'accepted'
      ? 'Technician Accepted'
      : params.workflowStatus === 'in_progress'
        ? 'Maintenance In Progress'
        : params.workflowStatus === 'on_hold'
          ? 'Maintenance On Hold'
          : 'Completion Submitted (Awaiting Verification)';

  const syncSuffix =
    !techWoSync.updated && record.supabaseWritten && techWoSync.reason
      ? ` (Supabase WO sync warning: ${techWoSync.reason})`
      : '';

  appendTimeline(
    record,
    {
      stage: stageLabel,
      actor: params.actorName,
      role: 'technician',
      summary: `${
        params.completionNotes?.trim() ||
        params.findings?.trim() ||
        `Status updated to ${params.workflowStatus.replace(/_/g, ' ')}.`
      }${syncSuffix}`,
    },
    now
  );

  saveResolutionRecord(record);

  if (params.workflowStatus === 'completed_awaiting_verification') {
    await dispatchNotification({
      recipientName: 'Operations Manager',
      recipientRole: 'manager',
      factoryId: record.factoryId ?? null,
      title: `Ready for Verification: ${record.workOrderRef ?? record.id}`,
      message: `${params.actorName} confirmed completion on ${record.targetMachine ?? 'equipment'}. Review supporting telemetry and verify or return for rework.`,
      priority: 'P2',
      relatedResolutionId: record.id,
      relatedWorkOrderId: record.supabaseWritten ? record.workOrderRef : null,
    });
  }

  appendActivity({
    category: 'technician_update',
    actor: params.actorName,
    title: `${stageLabel}: ${record.workOrderRef ?? record.id}`,
    details: `${record.title}${record.technicianFindings ? ` · Findings: ${record.technicianFindings}` : ''}${record.completionNotes ? ` · Notes: ${record.completionNotes}` : ''}${syncSuffix}`,
    relatedId: record.id,
    factoryId: record.factoryId ?? null,
    ownerUserId: params.actorUserId ?? null,
    severity:
      !techWoSync.updated && record.supabaseWritten
        ? 'warning'
        : params.workflowStatus === 'on_hold'
          ? 'warning'
          : 'info',
  });

  return record;
}

export async function updateResolutionProgress(params: {
  resolutionId: string;
  taskStatus?: ResolutionRecord['taskStatus'];
  assignedTechnician?: string;
  assignedTechnicianId?: string;
  expectedCompletionDate?: string;
  runRecoveryVerification?: boolean;
  actorName: string;
  callerFactoryFilter?: string | null;
}): Promise<ResolutionRecord> {
  const record = getResolutionById(params.resolutionId);
  if (!record) {
    throw new Error(`Resolution record '${params.resolutionId}' not found.`);
  }
  if (
    params.callerFactoryFilter === DENY_ALL_FACTORY_SCOPE ||
    (params.callerFactoryFilter && record.factoryId !== params.callerFactoryFilter)
  ) {
    throw new ForbiddenError('Forbidden: Cannot update a resolution belonging to another factory.');
  }

  if (params.assignedTechnicianId || params.assignedTechnician?.trim()) {
    await assignTechnicianToResolution({
      resolutionId: record.id,
      technicianId: params.assignedTechnicianId,
      technicianName: params.assignedTechnician,
      expectedCompletionDate: params.expectedCompletionDate,
      actorName: params.actorName,
      callerFactoryFilter: params.callerFactoryFilter,
    });
  }

  const now = new Date().toISOString();
  const refreshed = getResolutionById(params.resolutionId) ?? record;

  if (params.taskStatus) {
    refreshed.taskStatus = params.taskStatus;
    if (params.taskStatus === 'completed') {
      refreshed.workflowStatus = 'completed_awaiting_verification';
      refreshed.verificationStatus = 'verification_pending';
      refreshed.verificationDetails =
        'Task marked completed. Machine health is NOT assumed healthy until verified via live telemetry.';
      updateInvestigationStatus(refreshed.investigationId, 'monitoring_recovery');
    } else if (params.taskStatus === 'in_progress') {
      refreshed.workflowStatus = 'in_progress';
    } else if (params.taskStatus === 'delayed') {
      refreshed.workflowStatus = 'on_hold';
    } else if (params.taskStatus === 'failed') {
      refreshed.workflowStatus = 'reopened';
    }
    refreshed.updatedAt = now;
    saveResolutionRecord(refreshed);
  }

  if (params.runRecoveryVerification) {
    return verifyAndFinalizeResolution({
      resolutionId: refreshed.id,
      actorName: params.actorName,
      callerFactoryFilter: params.callerFactoryFilter,
    });
  }

  return refreshed;
}
