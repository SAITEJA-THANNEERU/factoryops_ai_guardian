import type {
  ActivityLogEntry,
  ApprovalItem,
  ConversationSession,
  InvestigationRecord,
  MonitoringAlert,
  MonitoringConfig,
  NotificationRecord,
  RecommendationRecord,
  ResolutionRecord,
  ScheduledJobRecord,
} from '../../src/types/guardian.ts';
import type { ClaimedCredentialRecord } from '../core/auth.ts';
import { getServerSupabaseClient } from '../integrations/supabase/schemaDiscovery.ts';

export interface HydratedGuardianState {
  conversations: ConversationSession[];
  investigations: InvestigationRecord[];
  recommendations: RecommendationRecord[];
  approvals: ApprovalItem[];
  resolutions: ResolutionRecord[];
  notifications: NotificationRecord[];
  monitoringAlerts: MonitoringAlert[];
  monitoringConfig: MonitoringConfig | null;
  scheduledJobs: ScheduledJobRecord[];
  activities: ActivityLogEntry[];
  claimedManagerCredential: ClaimedCredentialRecord | null;
  claimedTechnicianCredential: ClaimedCredentialRecord | null;
}

export interface RepositoryStatus {
  supabaseTablesReady: boolean;
  checkedAt: string | null;
  fallbackReason: string | null;
  lastSyncAt: string | null;
  lastSyncError: string | null;
  tablesVerified: string[];
  missingTables: string[];
  missingColumns: Record<string, string[]>;
  roundTripVerified: boolean;
  roundTripCheckedAt: string | null;
  roundTripError: string | null;
  roundTripTablesPassed: string[];
  localMigrationSummary: {
    attemptedAt: string | null;
    migratedCount: number;
    errorCount: number;
    lastError: string | null;
  };
}

export const GUARDIAN_REQUIRED_TABLE_COLUMNS: Record<string, readonly string[]> = {
  guardian_conversations: [
    'id',
    'title',
    'active_machine',
    'last_investigation_id',
    'summary',
    'factory_id',
    'owner_user_id',
    'messages',
    'message_count',
    'created_at',
    'updated_at',
    'version',
  ],
  guardian_investigations: [
    'id',
    'conversation_id',
    'query',
    'problem_description',
    'affected_machine',
    'factory_id',
    'owner_user_id',
    'priority',
    'risk_level',
    'status',
    'payload',
    'created_at',
    'updated_at',
    'version',
  ],
  guardian_recommendations: [
    'id',
    'investigation_id',
    'title',
    'priority',
    'risk_level',
    'approval_status',
    'approval_item_id',
    'factory_id',
    'owner_user_id',
    'payload',
    'created_at',
    'version',
  ],
  guardian_approvals: [
    'id',
    'recommendation_id',
    'investigation_id',
    'action_type',
    'title',
    'target_machine',
    'factory_id',
    'owner_user_id',
    'priority',
    'risk_level',
    'status',
    'reviewed_by',
    'review_notes',
    'reviewed_at',
    'payload',
    'created_at',
    'version',
  ],
  guardian_resolutions: [
    'id',
    'approval_item_id',
    'investigation_id',
    'work_order_ref',
    'target_machine',
    'factory_id',
    'assigned_technician_id',
    'assigned_technician',
    'workflow_status',
    'verification_status',
    'payload',
    'created_at',
    'updated_at',
    'version',
  ],
  guardian_notifications: [
    'id',
    'recipient_user_id',
    'recipient_role',
    'factory_id',
    'title',
    'message',
    'priority',
    'status',
    'is_read',
    'read_at',
    'payload',
    'created_at',
    'version',
  ],
  guardian_monitoring_alerts: [
    'id',
    'dedup_key',
    'category',
    'severity',
    'machine_id',
    'factory_id',
    'status',
    'payload',
    'detected_at',
    'last_seen_at',
    'version',
  ],
  guardian_scheduled_jobs: [
    'id',
    'job_type',
    'status',
    'summary',
    'payload',
    'ran_at',
  ],
  guardian_activities: [
    'id',
    'category',
    'actor',
    'title',
    'details',
    'related_id',
    'factory_id',
    'owner_user_id',
    'severity',
    'created_at',
  ],
  guardian_monitoring_config: [
    'id',
    'enabled',
    'monitoring_interval_minutes',
    'scheduler_interval_minutes',
    'last_monitoring_run_at',
    'last_scheduler_run_at',
    'updated_at',
  ],
  guardian_credentials: [
    'role_key',
    'salt',
    'hash',
    'operator_name',
    'claimed_at',
    'updated_at',
  ],
};

const repoStatus: RepositoryStatus = {
  supabaseTablesReady: false,
  checkedAt: null,
  fallbackReason: 'Not yet probed — run startup hydration to verify Guardian tables.',
  lastSyncAt: null,
  lastSyncError: null,
  tablesVerified: [],
  missingTables: [],
  missingColumns: {},
  roundTripVerified: false,
  roundTripCheckedAt: null,
  roundTripError: null,
  roundTripTablesPassed: [],
  localMigrationSummary: {
    attemptedAt: null,
    migratedCount: 0,
    errorCount: 0,
    lastError: null,
  },
};

function isMissingTableError(error: { code?: string; message?: string } | null | undefined): boolean {
  if (!error) return false;
  if (error.code === 'PGRST205' || error.code === '42P01') return true;
  const msg = (error.message ?? '').toLowerCase();
  return msg.includes('could not find the table') || msg.includes('does not exist');
}

function isMissingColumnError(error: { code?: string; message?: string } | null | undefined): boolean {
  if (!error) return false;
  if (error.code === '42703' || error.code === 'PGRST204') return true;
  const msg = (error.message ?? '').toLowerCase();
  return msg.includes('column') && msg.includes('does not exist');
}

export function getRepositoryStatus(): Readonly<RepositoryStatus> {
  return {
    ...repoStatus,
    tablesVerified: [...repoStatus.tablesVerified],
    missingTables: [...repoStatus.missingTables],
    missingColumns: Object.fromEntries(
      Object.entries(repoStatus.missingColumns).map(([k, v]) => [k, [...v]])
    ),
    roundTripTablesPassed: [...repoStatus.roundTripTablesPassed],
    localMigrationSummary: { ...repoStatus.localMigrationSummary },
  };
}

function recordSyncResult(ok: boolean, errorMessage?: string): void {
  if (ok) {
    repoStatus.lastSyncAt = new Date().toISOString();
    repoStatus.lastSyncError = null;
  } else {
    repoStatus.lastSyncError = errorMessage ?? 'Unknown Supabase persistence error.';
  }
}

/**
 * Checks whether all 11 dedicated `guardian_*` tables AND their required columns exist in Supabase.
 * Uses GET with an explicit column list so PostgREST validates both table presence and column schema
 * even when tables are empty. Never creates or alters tables automatically.
 */
export async function probeGuardianTables(): Promise<boolean> {
  repoStatus.checkedAt = new Date().toISOString();
  repoStatus.tablesVerified = [];
  repoStatus.missingTables = [];
  repoStatus.missingColumns = {};

  const { client, accessMode, error } = getServerSupabaseClient();
  if (!client) {
    repoStatus.supabaseTablesReady = false;
    repoStatus.fallbackReason = error ?? 'Supabase credentials not configured.';
    return false;
  }
  if (accessMode !== 'service_role') {
    repoStatus.supabaseTablesReady = false;
    repoStatus.fallbackReason =
      'SUPABASE_SERVICE_ROLE_KEY is required for Guardian table persistence (RLS denies anon access).';
    return false;
  }

  try {
    const entries = Object.entries(GUARDIAN_REQUIRED_TABLE_COLUMNS);
    const verified: string[] = [];
    const missingTables: string[] = [];
    const missingColumns: Record<string, string[]> = {};
    const errors: string[] = [];

    for (const [tbl, columns] of entries) {
      // Use GET with exact expected column list so PostgREST returns JSON errors for missing tables or columns
      const { error: probeErr } = await client.from(tbl).select(columns.join(',')).limit(1);
      if (!probeErr) {
        verified.push(tbl);
        continue;
      }
      if (isMissingTableError(probeErr)) {
        missingTables.push(tbl);
        errors.push(`Table '${tbl}' missing`);
        continue;
      }
      if (isMissingColumnError(probeErr)) {
        // Identify which exact column(s) are missing
        const badCols: string[] = [];
        for (const col of columns) {
          const { error: colErr } = await client.from(tbl).select(col).limit(1);
          if (colErr) badCols.push(col);
        }
        missingColumns[tbl] = badCols.length > 0 ? badCols : [probeErr.message];
        errors.push(`Table '${tbl}' missing column(s): ${missingColumns[tbl].join(', ')}`);
        continue;
      }
      errors.push(`Failed probing '${tbl}': ${probeErr.message}`);
    }

    repoStatus.tablesVerified = verified;
    repoStatus.missingTables = missingTables;
    repoStatus.missingColumns = missingColumns;

    if (errors.length > 0) {
      repoStatus.supabaseTablesReady = false;
      repoStatus.fallbackReason = `${errors.join('; ')}. Verify supabase/migrations/001_guardian_state.sql and 002_guardian_state_hardening.sql.`;
      return false;
    }

    repoStatus.supabaseTablesReady = true;
    repoStatus.fallbackReason = null;
    return true;
  } catch (err: unknown) {
    repoStatus.supabaseTablesReady = false;
    repoStatus.fallbackReason = err instanceof Error ? err.message : 'Unexpected error probing Guardian tables.';
    return false;
  }
}

/**
 * Loads existing persisted Guardian records from Supabase when dedicated tables exist.
 * Returns null if tables are absent or Supabase is unavailable so local JSON fallback remains safe.
 */
export async function loadGuardianStateFromSupabase(): Promise<HydratedGuardianState | null> {
  const ready = await probeGuardianTables();
  if (!ready) return null;

  const { client } = getServerSupabaseClient();
  if (!client) return null;

  try {
    const [
      convRes,
      invRes,
      recRes,
      appRes,
      resRes,
      notifRes,
      alertRes,
      jobRes,
      actRes,
      cfgRes,
      credRes,
    ] = await Promise.all([
      client.from('guardian_conversations').select('*').order('updated_at', { ascending: false }).limit(60),
      client.from('guardian_investigations').select('payload').order('created_at', { ascending: false }).limit(200),
      client.from('guardian_recommendations').select('payload').order('created_at', { ascending: false }).limit(300),
      client.from('guardian_approvals').select('payload').order('created_at', { ascending: false }).limit(300),
      client.from('guardian_resolutions').select('payload').order('updated_at', { ascending: false }).limit(300),
      client.from('guardian_notifications').select('payload').order('created_at', { ascending: false }).limit(300),
      client.from('guardian_monitoring_alerts').select('payload').order('last_seen_at', { ascending: false }).limit(200),
      client.from('guardian_scheduled_jobs').select('payload').order('ran_at', { ascending: false }).limit(100),
      client.from('guardian_activities').select('*').order('created_at', { ascending: false }).limit(500),
      client.from('guardian_monitoring_config').select('*').eq('id', 'default').maybeSingle(),
      client.from('guardian_credentials').select('*'),
    ]);

    const firstError =
      convRes.error ||
      invRes.error ||
      recRes.error ||
      appRes.error ||
      resRes.error ||
      notifRes.error ||
      alertRes.error ||
      jobRes.error ||
      actRes.error ||
      cfgRes.error ||
      credRes.error;
    if (firstError) {
      if (isMissingTableError(firstError)) {
        repoStatus.supabaseTablesReady = false;
        repoStatus.fallbackReason = `Guardian tables are not ready in Supabase yet (${firstError.message}). Apply supabase/migrations/001_guardian_state.sql and 002_guardian_state_hardening.sql manually after approval.`;
      }
      recordSyncResult(false, firstError.message);
      return null;
    }

    const conversations: ConversationSession[] = ((convRes.data ?? []) as Array<Record<string, unknown>>).map((row) => {
      const messages = Array.isArray(row.messages) ? (row.messages as ConversationSession['messages']) : [];
      return {
        id: String(row.id),
        title: String(row.title ?? 'Operations Thread'),
        activeMachine: typeof row.active_machine === 'string' ? row.active_machine : null,
        lastInvestigationId: typeof row.last_investigation_id === 'string' ? row.last_investigation_id : null,
        summary: String(row.summary ?? ''),
        factoryId: typeof row.factory_id === 'string' ? row.factory_id : null,
        ownerUserId: typeof row.owner_user_id === 'string' ? row.owner_user_id : null,
        messages,
        messageCount: typeof row.message_count === 'number' ? row.message_count : messages.length,
        createdAt: String(row.created_at ?? new Date().toISOString()),
        updatedAt: String(row.updated_at ?? new Date().toISOString()),
      };
    });

    const unwrapPayload = <T>(rows: unknown[] | null | undefined): T[] =>
      ((rows ?? []) as Array<{ payload?: T }>)
        .map((r) => r.payload)
        .filter((p): p is T => Boolean(p && typeof p === 'object'));

    const activities: ActivityLogEntry[] = ((actRes.data ?? []) as Array<Record<string, unknown>>).map((row) => ({
      id: String(row.id),
      timestamp: String(row.created_at ?? new Date().toISOString()),
      category: String(row.category) as ActivityLogEntry['category'],
      actor: String(row.actor ?? 'System'),
      title: String(row.title ?? ''),
      details: String(row.details ?? ''),
      relatedId: typeof row.related_id === 'string' ? row.related_id : null,
      factoryId: typeof row.factory_id === 'string' ? row.factory_id : null,
      ownerUserId: typeof row.owner_user_id === 'string' ? row.owner_user_id : null,
      severity: String(row.severity ?? 'info') as ActivityLogEntry['severity'],
    }));

    const cfgRow = cfgRes.data as Record<string, unknown> | null;
    const monitoringConfig: MonitoringConfig | null = cfgRow
      ? {
          enabled: Boolean(cfgRow.enabled),
          monitoringIntervalMinutes: Number(cfgRow.monitoring_interval_minutes ?? 15),
          schedulerIntervalMinutes: Number(cfgRow.scheduler_interval_minutes ?? 30),
          lastMonitoringRunAt:
            typeof cfgRow.last_monitoring_run_at === 'string' ? cfgRow.last_monitoring_run_at : null,
          lastSchedulerRunAt:
            typeof cfgRow.last_scheduler_run_at === 'string' ? cfgRow.last_scheduler_run_at : null,
          mode: 'periodic_database_polling',
        }
      : null;

    let claimedManagerCredential: ClaimedCredentialRecord | null = null;
    let claimedTechnicianCredential: ClaimedCredentialRecord | null = null;
    if (!credRes.error && Array.isArray(credRes.data)) {
      for (const row of credRes.data as Array<Record<string, unknown>>) {
        const rec: ClaimedCredentialRecord = {
          salt: String(row.salt),
          hash: String(row.hash),
          operatorName: String(row.operator_name ?? 'Operator'),
          claimedAt: String(row.claimed_at ?? new Date().toISOString()),
        };
        if (row.role_key === 'manager') claimedManagerCredential = rec;
        if (row.role_key === 'technician') claimedTechnicianCredential = rec;
      }
    }

    recordSyncResult(true);
    return {
      conversations,
      investigations: unwrapPayload<InvestigationRecord>(invRes.data),
      recommendations: unwrapPayload<RecommendationRecord>(recRes.data),
      approvals: unwrapPayload<ApprovalItem>(appRes.data),
      resolutions: unwrapPayload<ResolutionRecord>(resRes.data),
      notifications: unwrapPayload<NotificationRecord>(notifRes.data),
      monitoringAlerts: unwrapPayload<MonitoringAlert>(alertRes.data),
      monitoringConfig,
      scheduledJobs: unwrapPayload<ScheduledJobRecord>(jobRes.data),
      activities,
      claimedManagerCredential,
      claimedTechnicianCredential,
    };
  } catch (err: unknown) {
    recordSyncResult(false, err instanceof Error ? err.message : 'Failed reading Guardian tables.');
    return null;
  }
}

type SupabaseWriteResult = { error: { code?: string; message: string } | null };

let writeQueue: Promise<void> = Promise.resolve();

/**
 * Runs a Supabase write operation strictly sequentially (FIFO).
 * Prevents foreign-key race conditions where a child upsert (e.g. `guardian_recommendations`)
 * arrives at PostgREST before its parent upsert (`guardian_investigations` / `guardian_conversations`) commits.
 */
export function enqueueSupabaseWrite(
  table: string,
  opFactory: () => PromiseLike<SupabaseWriteResult>,
  options?: { force?: boolean }
): Promise<boolean> {
  if (!options?.force && !repoStatus.supabaseTablesReady) {
    return Promise.resolve(false);
  }
  const task = writeQueue.then(async () => {
    if (!options?.force && !repoStatus.supabaseTablesReady) return false;
    try {
      const { error } = await opFactory();
      if (error) {
        if (isMissingTableError(error)) {
          repoStatus.supabaseTablesReady = false;
          repoStatus.fallbackReason = `Table '${table}' became unavailable (${error.message}).`;
        }
        recordSyncResult(false, `[${table}] ${error.message}`);
        console.error(`[GuardianRepository] Failed syncing '${table}':`, error.message);
        return false;
      }
      recordSyncResult(true);
      return true;
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'unknown write error';
      recordSyncResult(false, `[${table}] ${msg}`);
      console.error(`[GuardianRepository] Exception syncing '${table}':`, msg);
      return false;
    }
  });
  // Keep queue chain alive even if an individual write fails
  writeQueue = task.then(
    () => undefined,
    () => undefined
  );
  return task;
}

/**
 * Resolves once all currently queued Supabase writes have settled.
 */
export function flushSupabaseWriteQueue(): Promise<void> {
  return writeQueue;
}

function runWrite(table: string, opFactory: () => PromiseLike<SupabaseWriteResult>): void {
  void enqueueSupabaseWrite(table, opFactory);
}

function mapConversationRow(conv: ConversationSession) {
  return {
    id: conv.id,
    title: conv.title,
    active_machine: conv.activeMachine,
    last_investigation_id: conv.lastInvestigationId,
    summary: conv.summary,
    factory_id: conv.factoryId ?? null,
    owner_user_id: conv.ownerUserId ?? null,
    messages: conv.messages,
    message_count: conv.messages.length,
    created_at: conv.createdAt,
    updated_at: conv.updatedAt,
  };
}

function mapInvestigationRow(record: InvestigationRecord) {
  return {
    id: record.id,
    conversation_id: record.conversationId ?? null,
    query: record.query,
    problem_description: record.problemDescription,
    affected_machine: record.affectedMachine,
    factory_id: record.factoryId ?? null,
    owner_user_id: record.ownerUserId ?? null,
    priority: record.priority,
    risk_level: record.riskLevel,
    status: record.status,
    payload: record,
    created_at: record.createdAt,
    updated_at: record.updatedAt,
  };
}

function mapRecommendationRow(record: RecommendationRecord) {
  return {
    id: record.id,
    investigation_id: record.investigationId,
    title: record.title,
    priority: record.priority,
    risk_level: record.riskLevel,
    approval_status: record.approvalStatus,
    approval_item_id: record.approvalItemId,
    factory_id: record.factoryId ?? null,
    owner_user_id: record.ownerUserId ?? null,
    payload: record,
    created_at: record.createdAt,
  };
}

function mapApprovalRow(item: ApprovalItem) {
  return {
    id: item.id,
    recommendation_id: item.recommendationId,
    investigation_id: item.investigationId,
    action_type: item.actionType,
    title: item.title,
    target_machine: item.targetMachine,
    factory_id: item.factoryId ?? null,
    owner_user_id: item.ownerUserId ?? null,
    priority: item.priority,
    risk_level: item.riskLevel,
    status: item.status,
    reviewed_by: item.reviewedBy,
    review_notes: item.reviewNotes,
    reviewed_at: item.reviewedAt,
    payload: item,
    created_at: item.createdAt,
  };
}

function mapResolutionRow(record: ResolutionRecord) {
  return {
    id: record.id,
    approval_item_id: record.approvalItemId,
    investigation_id: record.investigationId,
    work_order_ref: record.workOrderRef,
    target_machine: record.targetMachine,
    factory_id: record.factoryId ?? null,
    assigned_technician_id: record.assignedTechnicianId ?? null,
    assigned_technician: record.assignedTechnician,
    workflow_status: record.workflowStatus ?? record.taskStatus,
    verification_status: record.verificationStatus,
    payload: record,
    created_at: record.createdAt,
    updated_at: record.updatedAt,
  };
}

function mapNotificationRow(notif: NotificationRecord) {
  return {
    id: notif.id,
    recipient_user_id: notif.recipientUserId,
    recipient_role: notif.recipientRole,
    factory_id: notif.factoryId ?? null,
    title: notif.title,
    message: notif.message,
    priority: notif.priority,
    status: notif.status,
    is_read: notif.isRead,
    read_at: notif.readAt,
    payload: notif,
    created_at: notif.createdAt,
  };
}

function mapMonitoringAlertRow(alert: MonitoringAlert) {
  return {
    id: alert.id,
    dedup_key: alert.dedupKey,
    category: alert.category,
    severity: alert.severity,
    machine_id: alert.machineId,
    factory_id: alert.factoryId ?? null,
    status: alert.status,
    payload: alert,
    detected_at: alert.detectedAt,
    last_seen_at: alert.lastSeenAt,
  };
}

function mapScheduledJobRow(job: ScheduledJobRecord) {
  return {
    id: job.id,
    job_type: job.jobType,
    status: job.status,
    summary: job.summary,
    payload: job,
    ran_at: job.ranAt,
  };
}

function mapActivityRow(entry: ActivityLogEntry) {
  return {
    id: entry.id,
    category: entry.category,
    actor: entry.actor,
    title: entry.title,
    details: entry.details,
    related_id: entry.relatedId,
    factory_id: entry.factoryId ?? null,
    owner_user_id: entry.ownerUserId ?? null,
    severity: entry.severity,
    created_at: entry.timestamp,
  };
}

function mapMonitoringConfigRow(cfg: MonitoringConfig) {
  return {
    id: 'default',
    enabled: cfg.enabled,
    monitoring_interval_minutes: cfg.monitoringIntervalMinutes,
    scheduler_interval_minutes: cfg.schedulerIntervalMinutes,
    last_monitoring_run_at: cfg.lastMonitoringRunAt,
    last_scheduler_run_at: cfg.lastSchedulerRunAt,
    updated_at: new Date().toISOString(),
  };
}

function mapCredentialRow(roleKey: 'manager' | 'technician', cred: ClaimedCredentialRecord) {
  return {
    role_key: roleKey,
    salt: cred.salt,
    hash: cred.hash,
    operator_name: cred.operatorName,
    claimed_at: cred.claimedAt,
    updated_at: new Date().toISOString(),
  };
}

export function syncConversationToSupabase(conv: ConversationSession): void {
  const { client } = getServerSupabaseClient();
  if (!client || !repoStatus.supabaseTablesReady) return;
  const row = mapConversationRow(conv);
  runWrite('guardian_conversations', () =>
    client.from('guardian_conversations').upsert(row as never, { onConflict: 'id' })
  );
}

export function deleteConversationFromSupabase(conversationId: string): void {
  const { client } = getServerSupabaseClient();
  if (!client || !repoStatus.supabaseTablesReady) return;
  runWrite('guardian_conversations', () =>
    client.from('guardian_conversations').delete().eq('id', conversationId)
  );
}

export function syncInvestigationToSupabase(record: InvestigationRecord): void {
  const { client } = getServerSupabaseClient();
  if (!client || !repoStatus.supabaseTablesReady) return;
  const row = mapInvestigationRow(record);
  runWrite('guardian_investigations', () =>
    client.from('guardian_investigations').upsert(row as never, { onConflict: 'id' })
  );
}

export function syncRecommendationToSupabase(record: RecommendationRecord): void {
  const { client } = getServerSupabaseClient();
  if (!client || !repoStatus.supabaseTablesReady) return;
  const row = mapRecommendationRow(record);
  runWrite('guardian_recommendations', () =>
    client.from('guardian_recommendations').upsert(row as never, { onConflict: 'id' })
  );
}

export function syncApprovalToSupabase(item: ApprovalItem): void {
  const { client } = getServerSupabaseClient();
  if (!client || !repoStatus.supabaseTablesReady) return;
  const row = mapApprovalRow(item);
  runWrite('guardian_approvals', () =>
    client.from('guardian_approvals').upsert(row as never, { onConflict: 'id' })
  );
}

export function syncResolutionToSupabase(record: ResolutionRecord): void {
  const { client } = getServerSupabaseClient();
  if (!client || !repoStatus.supabaseTablesReady) return;
  const row = mapResolutionRow(record);
  runWrite('guardian_resolutions', () =>
    client.from('guardian_resolutions').upsert(row as never, { onConflict: 'id' })
  );
}

export function syncNotificationToSupabase(notif: NotificationRecord): void {
  const { client } = getServerSupabaseClient();
  if (!client || !repoStatus.supabaseTablesReady) return;
  const row = mapNotificationRow(notif);
  runWrite('guardian_notifications', () =>
    client.from('guardian_notifications').upsert(row as never, { onConflict: 'id' })
  );
}

export function syncMonitoringAlertToSupabase(alert: MonitoringAlert): void {
  const { client } = getServerSupabaseClient();
  if (!client || !repoStatus.supabaseTablesReady) return;
  const row = mapMonitoringAlertRow(alert);
  runWrite('guardian_monitoring_alerts', () =>
    client.from('guardian_monitoring_alerts').upsert(row as never, { onConflict: 'id' })
  );
}

export function syncScheduledJobToSupabase(job: ScheduledJobRecord): void {
  const { client } = getServerSupabaseClient();
  if (!client || !repoStatus.supabaseTablesReady) return;
  const row = mapScheduledJobRow(job);
  runWrite('guardian_scheduled_jobs', () =>
    client.from('guardian_scheduled_jobs').upsert(row as never, { onConflict: 'id' })
  );
}

export function syncActivityToSupabase(entry: ActivityLogEntry): void {
  const { client } = getServerSupabaseClient();
  if (!client || !repoStatus.supabaseTablesReady) return;
  const row = mapActivityRow(entry);
  runWrite('guardian_activities', () =>
    client.from('guardian_activities').upsert(row as never, { onConflict: 'id' })
  );
}

export function syncMonitoringConfigToSupabase(cfg: MonitoringConfig): void {
  const { client } = getServerSupabaseClient();
  if (!client || !repoStatus.supabaseTablesReady) return;
  const row = mapMonitoringConfigRow(cfg);
  runWrite('guardian_monitoring_config', () =>
    client.from('guardian_monitoring_config').upsert(row as never, { onConflict: 'id' })
  );
}

export function syncCredentialToSupabase(
  roleKey: 'manager' | 'technician',
  cred: ClaimedCredentialRecord
): void {
  const { client } = getServerSupabaseClient();
  if (!client || !repoStatus.supabaseTablesReady) return;
  const row = mapCredentialRow(roleKey, cred);
  runWrite('guardian_credentials', () =>
    client.from('guardian_credentials').upsert(row as never, { onConflict: 'role_key' })
  );
}

export interface LocalMigrationPayload {
  conversations: ConversationSession[];
  investigations: InvestigationRecord[];
  recommendations: RecommendationRecord[];
  approvals: ApprovalItem[];
  resolutions: ResolutionRecord[];
  notifications: NotificationRecord[];
  monitoringAlerts: MonitoringAlert[];
  scheduledJobs: ScheduledJobRecord[];
  activities: ActivityLogEntry[];
  monitoringConfig: MonitoringConfig | null;
  claimedManagerCredential: ClaimedCredentialRecord | null;
  claimedTechnicianCredential: ClaimedCredentialRecord | null;
}

/**
 * Safely migrates local-only Guardian records into Supabase in foreign-key order
 * (`conversations` -> `investigations` -> `recommendations` -> remaining tables).
 * Never overwrites existing remote rows because callers pass only IDs absent from Supabase.
 */
export async function migrateLocalRecordsToSupabase(
  localOnly: LocalMigrationPayload
): Promise<{ migratedCount: number; errorCount: number; lastError: string | null }> {
  const { client } = getServerSupabaseClient();
  if (!client || !repoStatus.supabaseTablesReady) {
    return {
      migratedCount: 0,
      errorCount: 0,
      lastError: null,
    };
  }

  const totalItems =
    localOnly.conversations.length +
    localOnly.investigations.length +
    localOnly.recommendations.length +
    localOnly.approvals.length +
    localOnly.resolutions.length +
    localOnly.notifications.length +
    localOnly.monitoringAlerts.length +
    localOnly.scheduledJobs.length +
    localOnly.activities.length +
    (localOnly.monitoringConfig ? 1 : 0) +
    (localOnly.claimedManagerCredential ? 1 : 0) +
    (localOnly.claimedTechnicianCredential ? 1 : 0);

  if (totalItems === 0) {
    repoStatus.localMigrationSummary = {
      attemptedAt: new Date().toISOString(),
      migratedCount: 0,
      errorCount: 0,
      lastError: null,
    };
    return { migratedCount: 0, errorCount: 0, lastError: null };
  }

  let migratedCount = 0;
  let errorCount = 0;
  let lastError: string | null = null;

  const pushRows = async (
    table: string,
    rows: Record<string, unknown>[],
    conflictKey: string
  ): Promise<void> => {
    if (rows.length === 0) return;
    const { error } = await client
      .from(table)
      .upsert(rows as never, { onConflict: conflictKey, ignoreDuplicates: true });
    if (error) {
      errorCount += rows.length;
      lastError = `[${table}] ${error.message}`;
      recordSyncResult(false, lastError);
      console.error(`[GuardianRepository] Local migration error on '${table}':`, error.message);
    } else {
      migratedCount += rows.length;
      recordSyncResult(true);
    }
  };

  // FK-safe order
  await pushRows('guardian_conversations', localOnly.conversations.map(mapConversationRow), 'id');
  await pushRows('guardian_investigations', localOnly.investigations.map(mapInvestigationRow), 'id');
  await pushRows('guardian_recommendations', localOnly.recommendations.map(mapRecommendationRow), 'id');
  await pushRows('guardian_approvals', localOnly.approvals.map(mapApprovalRow), 'id');
  await pushRows('guardian_resolutions', localOnly.resolutions.map(mapResolutionRow), 'id');
  await pushRows('guardian_notifications', localOnly.notifications.map(mapNotificationRow), 'id');
  await pushRows('guardian_monitoring_alerts', localOnly.monitoringAlerts.map(mapMonitoringAlertRow), 'id');
  await pushRows('guardian_scheduled_jobs', localOnly.scheduledJobs.map(mapScheduledJobRow), 'id');
  await pushRows('guardian_activities', localOnly.activities.map(mapActivityRow), 'id');
  if (localOnly.monitoringConfig) {
    await pushRows('guardian_monitoring_config', [mapMonitoringConfigRow(localOnly.monitoringConfig)], 'id');
  }
  const creds: Record<string, unknown>[] = [];
  if (localOnly.claimedManagerCredential) {
    creds.push(mapCredentialRow('manager', localOnly.claimedManagerCredential));
  }
  if (localOnly.claimedTechnicianCredential) {
    creds.push(mapCredentialRow('technician', localOnly.claimedTechnicianCredential));
  }
  await pushRows('guardian_credentials', creds, 'role_key');

  repoStatus.localMigrationSummary = {
    attemptedAt: new Date().toISOString(),
    migratedCount,
    errorCount,
    lastError,
  };
  return { migratedCount, errorCount, lastError };
}

/**
 * Non-destructive Supabase persistence round-trip verification.
 * Upserts a single isolated sentinel record across Guardian's workflow tables, reads each row back
 * to confirm persistence, and deletes all sentinel rows in reverse FK order inside `finally`.
 * Never touches FactoryOps operational tables, monitoring config, or credential rows.
 */
export async function verifySupabaseRoundTrip(): Promise<{
  ok: boolean;
  passedTables: string[];
  error: string | null;
}> {
  repoStatus.roundTripCheckedAt = new Date().toISOString();
  repoStatus.roundTripTablesPassed = [];
  repoStatus.roundTripVerified = false;
  repoStatus.roundTripError = null;

  const { client, accessMode } = getServerSupabaseClient();
  if (!client || accessMode !== 'service_role' || !repoStatus.supabaseTablesReady) {
    const msg = 'Supabase service_role connection or Guardian tables are not ready for round-trip verification.';
    repoStatus.roundTripError = msg;
    return { ok: false, passedTables: [], error: msg };
  }

  const tag = `__GUARDIAN_RT_${Date.now()}__`;
  const now = new Date().toISOString();
  const convId = `${tag}_CONV`;
  const invId = `${tag}_INV`;
  const recId = `${tag}_REC`;
  const appId = `${tag}_APP`;
  const resId = `${tag}_RES`;
  const notifId = `${tag}_NOTIF`;
  const alertId = `${tag}_ALERT`;
  const jobId = `${tag}_JOB`;
  const actId = `${tag}_ACT`;
  const passed: string[] = [];

  const checkUpsertAndRead = async (
    table: string,
    id: string,
    row: Record<string, unknown>
  ): Promise<void> => {
    const { error: upsertErr } = await client.from(table).upsert(row as never, { onConflict: 'id' });
    if (upsertErr) {
      throw new Error(`[${table}] write failed: ${upsertErr.message}`);
    }
    const { data: readBack, error: readErr } = await client
      .from(table)
      .select('id')
      .eq('id', id)
      .maybeSingle();
    if (readErr) {
      throw new Error(`[${table}] read failed: ${readErr.message}`);
    }
    if (!readBack || (readBack as { id?: string }).id !== id) {
      throw new Error(`[${table}] read-back verification did not return inserted sentinel row.`);
    }
    passed.push(table);
  };

  try {
    await checkUpsertAndRead(
      'guardian_conversations',
      convId,
      mapConversationRow({
        id: convId,
        title: 'Persistence Verification Sentinel',
        activeMachine: null,
        lastInvestigationId: null,
        summary: 'transient verification row',
        factoryId: null,
        ownerUserId: null,
        messages: [],
        messageCount: 0,
        createdAt: now,
        updatedAt: now,
      })
    );

    await checkUpsertAndRead(
      'guardian_investigations',
      invId,
      mapInvestigationRow({
        id: invId,
        conversationId: convId,
        query: 'Persistence verification sentinel',
        problemDescription: 'transient verification row',
        affectedMachine: null,
        machineStatus: 'unknown',
        productionImpact: 'none',
        maintenanceHistorySummary: 'none',
        incidentHistorySummary: 'none',
        predictiveMaintenanceSummary: 'none',
        priority: 'P4',
        riskLevel: 'low',
        agentsInvolved: [],
        status: 'closed',
        confirmedFacts: [],
        modelPredictions: [],
        aiHypotheses: [],
        sopReferences: [],
        recommendedNextSteps: [],
        executionTrace: [],
        createdAt: now,
        updatedAt: now,
      })
    );

    await checkUpsertAndRead(
      'guardian_recommendations',
      recId,
      mapRecommendationRow({
        id: recId,
        investigationId: invId,
        title: 'Persistence Verification Sentinel',
        reason: 'transient verification row',
        recommendedAction: 'delete after check',
        riskLevel: 'low',
        priority: 'P4',
        priorityRationale: 'verification',
        affectedMachine: null,
        supportingEvidence: [],
        approvalStatus: 'pending_review',
        approvalItemId: appId,
        draftAction: {
          actionType: 'notification',
          title: 'Sentinel',
          targetMachine: null,
          priority: 'P4',
          riskLevel: 'low',
          suggestedAssignee: null,
          summary: 'transient verification row',
          steps: [],
          targetTable: null,
          proposedFields: {},
        },
        createdAt: now,
      })
    );

    await checkUpsertAndRead(
      'guardian_approvals',
      appId,
      mapApprovalRow({
        id: appId,
        recommendationId: recId,
        investigationId: invId,
        actionType: 'notification',
        title: 'Persistence Verification Sentinel',
        targetMachine: null,
        priority: 'P4',
        riskLevel: 'low',
        suggestedAssignee: null,
        summary: 'transient verification row',
        reason: 'verification',
        steps: [],
        targetTable: null,
        proposedFields: {},
        status: 'pending',
        reviewedBy: null,
        reviewNotes: null,
        reviewedAt: null,
        executionResult: null,
        createdAt: now,
      })
    );

    await checkUpsertAndRead(
      'guardian_resolutions',
      resId,
      mapResolutionRow({
        id: resId,
        approvalItemId: appId,
        investigationId: invId,
        actionType: 'notification',
        title: 'Persistence Verification Sentinel',
        targetMachine: null,
        assignedTechnician: null,
        workOrderRef: null,
        taskStatus: 'approved',
        workflowStatus: 'assigned',
        verificationStatus: 'verification_pending',
        verificationDetails: 'transient verification row',
        lastVerifiedAt: null,
        followUpRecommendation: null,
        createdAt: now,
        updatedAt: now,
      })
    );

    await checkUpsertAndRead(
      'guardian_notifications',
      notifId,
      mapNotificationRow({
        id: notifId,
        recipientUserId: null,
        recipientName: 'Verification',
        recipientRole: 'manager',
        channel: 'in_app',
        title: 'Persistence Verification Sentinel',
        message: 'transient verification row',
        priority: 'P4',
        relatedResolutionId: null,
        relatedWorkOrderId: null,
        status: 'skipped',
        supabaseSynced: true,
        failureReason: null,
        isRead: true,
        readAt: now,
        createdAt: now,
      })
    );

    await checkUpsertAndRead(
      'guardian_monitoring_alerts',
      alertId,
      mapMonitoringAlertRow({
        id: alertId,
        dedupKey: `${tag}_DEDUP`,
        category: 'verification_reminder',
        severity: 'info',
        machineId: null,
        title: 'Persistence Verification Sentinel',
        details: 'transient verification row',
        status: 'resolved',
        linkedInvestigationId: null,
        linkedApprovalId: null,
        detectedAt: now,
        lastSeenAt: now,
        occurrences: 1,
      })
    );

    await checkUpsertAndRead(
      'guardian_scheduled_jobs',
      jobId,
      mapScheduledJobRow({
        id: jobId,
        jobType: 'verification_reminders',
        status: 'skipped',
        itemsChecked: 0,
        alertsGenerated: 0,
        summary: 'transient verification row',
        ranAt: now,
      })
    );

    await checkUpsertAndRead(
      'guardian_activities',
      actId,
      mapActivityRow({
        id: actId,
        timestamp: now,
        category: 'integration_check',
        actor: 'system',
        title: 'Persistence Verification Sentinel',
        details: 'transient verification row',
        relatedId: null,
        severity: 'info',
      })
    );

    // Verify read-only queries succeed on config & credentials without modifying real rows
    const [{ error: cfgErr }, { error: credErr }] = await Promise.all([
      client.from('guardian_monitoring_config').select('id').eq('id', 'default').maybeSingle(),
      client.from('guardian_credentials').select('role_key').limit(1),
    ]);
    if (cfgErr) throw new Error(`[guardian_monitoring_config] read failed: ${cfgErr.message}`);
    if (credErr) throw new Error(`[guardian_credentials] read failed: ${credErr.message}`);
    passed.push('guardian_monitoring_config (read-only)', 'guardian_credentials (read-only)');

    repoStatus.roundTripVerified = true;
    repoStatus.roundTripTablesPassed = passed;
    repoStatus.roundTripError = null;
    recordSyncResult(true);
    return { ok: true, passedTables: passed, error: null };
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : 'Unexpected round-trip persistence failure.';
    repoStatus.roundTripVerified = false;
    repoStatus.roundTripTablesPassed = passed;
    repoStatus.roundTripError = msg;
    recordSyncResult(false, msg);
    return { ok: false, passedTables: passed, error: msg };
  } finally {
    // Always remove sentinel rows in reverse FK order
    const cleanupPairs: Array<[string, string]> = [
      ['guardian_activities', actId],
      ['guardian_scheduled_jobs', jobId],
      ['guardian_monitoring_alerts', alertId],
      ['guardian_notifications', notifId],
      ['guardian_resolutions', resId],
      ['guardian_approvals', appId],
      ['guardian_recommendations', recId],
      ['guardian_investigations', invId],
      ['guardian_conversations', convId],
    ];
    for (const [table, id] of cleanupPairs) {
      try {
        const { error: delErr } = await client.from(table).delete().eq('id', id);
        if (delErr) {
          console.error(`[GuardianRepository] Cleanup warning on '${table}' (${id}):`, delErr.message);
        }
      } catch (cleanupErr) {
        console.error(
          `[GuardianRepository] Cleanup exception on '${table}' (${id}):`,
          cleanupErr instanceof Error ? cleanupErr.message : cleanupErr
        );
      }
    }
  }
}
