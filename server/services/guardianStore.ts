import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type {
  ActivityLogEntry,
  ApprovalItem,
  ConversationSession,
  ConversationSummary,
  GuardianChatMessage,
  InvestigationRecord,
  MonitoringAlert,
  MonitoringConfig,
  NotificationRecord,
  RecommendationRecord,
  ResolutionRecord,
  ScheduledJobRecord,
} from '../../src/types/guardian.ts';
import {
  DENY_ALL_FACTORY_SCOPE,
  bindCredentialStorage,
  bindTechnicianCredentialStorage,
  type ClaimedCredentialRecord,
} from '../core/auth.ts';
import { getEnvConfig } from '../core/config.ts';
import {
  deleteConversationFromSupabase,
  getRepositoryStatus,
  loadGuardianStateFromSupabase,
  migrateLocalRecordsToSupabase,
  syncActivityToSupabase,
  syncApprovalToSupabase,
  syncConversationToSupabase,
  syncCredentialToSupabase,
  syncInvestigationToSupabase,
  syncMonitoringAlertToSupabase,
  syncMonitoringConfigToSupabase,
  syncNotificationToSupabase,
  syncRecommendationToSupabase,
  syncResolutionToSupabase,
  syncScheduledJobToSupabase,
} from './guardianRepository.ts';

interface GuardianStateSnapshot {
  investigations: InvestigationRecord[];
  recommendations: RecommendationRecord[];
  approvals: ApprovalItem[];
  resolutions: ResolutionRecord[];
  notifications: NotificationRecord[];
  monitoringAlerts: MonitoringAlert[];
  monitoringConfig: MonitoringConfig;
  scheduledJobs: ScheduledJobRecord[];
  activities: ActivityLogEntry[];
  chatHistory: GuardianChatMessage[];
  conversations: ConversationSession[];
  claimedManagerCredential: ClaimedCredentialRecord | null;
  claimedTechnicianCredential: ClaimedCredentialRecord | null;
}

const DATA_DIR = path.resolve(process.cwd(), 'data');
const STATE_FILE = path.resolve(DATA_DIR, 'guardian-state.json');
const DEFAULT_CONVERSATION_ID = 'CONV-DEFAULT';

if (!STATE_FILE.startsWith(DATA_DIR + path.sep)) {
  throw new Error('Invalid Guardian state storage path.');
}

function defaultMonitoringConfig(): MonitoringConfig {
  const cfg = getEnvConfig();
  return {
    enabled: cfg.monitoringEnabled,
    monitoringIntervalMinutes: cfg.monitoringIntervalMinutes,
    schedulerIntervalMinutes: cfg.schedulerIntervalMinutes,
    lastMonitoringRunAt: null,
    lastSchedulerRunAt: null,
    mode: 'periodic_database_polling',
  };
}

function defaultState(): GuardianStateSnapshot {
  return {
    investigations: [],
    recommendations: [],
    approvals: [],
    resolutions: [],
    notifications: [],
    monitoringAlerts: [],
    monitoringConfig: defaultMonitoringConfig(),
    scheduledJobs: [],
    activities: [],
    chatHistory: [],
    conversations: [],
    claimedManagerCredential: null,
    claimedTechnicianCredential: null,
  };
}

let state: GuardianStateSnapshot = loadStateFromDisk();

function loadStateFromDisk(): GuardianStateSnapshot {
  try {
    if (!fs.existsSync(STATE_FILE)) {
      return defaultState();
    }
    const raw = fs.readFileSync(STATE_FILE, 'utf-8');
    const parsed = JSON.parse(raw) as Partial<GuardianStateSnapshot>;
    const legacyChat = Array.isArray(parsed.chatHistory) ? parsed.chatHistory : [];
    const conversations = Array.isArray(parsed.conversations) ? parsed.conversations : [];
    if (conversations.length === 0 && legacyChat.length > 0) {
      const now = new Date().toISOString();
      conversations.push({
        id: DEFAULT_CONVERSATION_ID,
        title: legacyChat[0]?.content?.slice(0, 48) || 'Operations Thread',
        activeMachine: null,
        lastInvestigationId: null,
        summary: '',
        messages: legacyChat,
        messageCount: legacyChat.length,
        createdAt: legacyChat[0]?.timestamp ?? now,
        updatedAt: legacyChat[legacyChat.length - 1]?.timestamp ?? now,
      });
    }
    return {
      investigations: Array.isArray(parsed.investigations) ? parsed.investigations : [],
      recommendations: Array.isArray(parsed.recommendations) ? parsed.recommendations : [],
      approvals: Array.isArray(parsed.approvals) ? parsed.approvals : [],
      resolutions: Array.isArray(parsed.resolutions) ? parsed.resolutions : [],
      notifications: Array.isArray(parsed.notifications) ? parsed.notifications : [],
      monitoringAlerts: Array.isArray(parsed.monitoringAlerts) ? parsed.monitoringAlerts : [],
      monitoringConfig: {
        ...defaultMonitoringConfig(),
        ...(parsed.monitoringConfig ?? {}),
        mode: 'periodic_database_polling',
      },
      scheduledJobs: Array.isArray(parsed.scheduledJobs) ? parsed.scheduledJobs : [],
      activities: Array.isArray(parsed.activities) ? parsed.activities : [],
      chatHistory: legacyChat,
      conversations,
      claimedManagerCredential: parsed.claimedManagerCredential ?? null,
      claimedTechnicianCredential: parsed.claimedTechnicianCredential ?? null,
    };
  } catch {
    return defaultState();
  }
}

function persistState(): void {
  try {
    if (!fs.existsSync(DATA_DIR)) {
      fs.mkdirSync(DATA_DIR, { recursive: true });
    }
    const tmpPath = `${STATE_FILE}.tmp`;
    fs.writeFileSync(tmpPath, JSON.stringify(state, null, 2), 'utf-8');
    fs.renameSync(tmpPath, STATE_FILE);
  } catch (err) {
    console.error('[GuardianStore] Failed to persist state:', err);
  }
}

bindCredentialStorage(
  () => state.claimedManagerCredential,
  (cred) => {
    state.claimedManagerCredential = cred;
    persistState();
    syncCredentialToSupabase('manager', cred);
  }
);

bindTechnicianCredentialStorage(
  () => state.claimedTechnicianCredential,
  (cred) => {
    state.claimedTechnicianCredential = cred;
    persistState();
    syncCredentialToSupabase('technician', cred);
  }
);

let hydrationPromise: Promise<void> | null = null;

function mergeById<T extends { id: string }>(
  remoteItems: T[],
  localItems: T[]
): { merged: T[]; localOnly: T[] } {
  const remoteIds = new Set(remoteItems.map((item) => item.id));
  const localOnly = localItems.filter((item) => !remoteIds.has(item.id));
  return {
    merged: [...remoteItems, ...localOnly],
    localOnly,
  };
}

/**
 * Hydrates in-memory Guardian state from Supabase when dedicated `guardian_*` tables exist.
 * Preserves and safely migrates any local-only JSON records (by ID) without overwriting remote rows.
 */
export function hydrateStoreFromSupabase(): Promise<void> {
  if (hydrationPromise) return hydrationPromise;
  hydrationPromise = (async () => {
    const remote = await loadGuardianStateFromSupabase();
    if (!remote) return;

    const convMerge = mergeById(remote.conversations, state.conversations);
    const invMerge = mergeById(remote.investigations, state.investigations);
    const recMerge = mergeById(remote.recommendations, state.recommendations);
    const appMerge = mergeById(remote.approvals, state.approvals);
    const resMerge = mergeById(remote.resolutions, state.resolutions);
    const notifMerge = mergeById(remote.notifications, state.notifications);
    const alertMerge = mergeById(remote.monitoringAlerts, state.monitoringAlerts);
    const jobMerge = mergeById(remote.scheduledJobs, state.scheduledJobs);
    const actMerge = mergeById(remote.activities, state.activities);

    const localOnlyConfig = !remote.monitoringConfig && fs.existsSync(STATE_FILE)
      ? state.monitoringConfig
      : null;
    const localOnlyManagerCred = !remote.claimedManagerCredential
      ? state.claimedManagerCredential
      : null;
    const localOnlyTechCred = !remote.claimedTechnicianCredential
      ? state.claimedTechnicianCredential
      : null;

    const migrationResult = await migrateLocalRecordsToSupabase({
      conversations: convMerge.localOnly,
      investigations: invMerge.localOnly,
      recommendations: recMerge.localOnly,
      approvals: appMerge.localOnly,
      resolutions: resMerge.localOnly,
      notifications: notifMerge.localOnly,
      monitoringAlerts: alertMerge.localOnly,
      scheduledJobs: jobMerge.localOnly,
      activities: actMerge.localOnly,
      monitoringConfig: localOnlyConfig,
      claimedManagerCredential: localOnlyManagerCred,
      claimedTechnicianCredential: localOnlyTechCred,
    });
    if (migrationResult.migratedCount > 0 || migrationResult.errorCount > 0) {
      console.log(
        `[GuardianStore] Local JSON migration complete: migrated=${migrationResult.migratedCount}, errors=${migrationResult.errorCount}${
          migrationResult.lastError ? ` (${migrationResult.lastError})` : ''
        }`
      );
    }

    state.conversations = convMerge.merged.sort((a, b) => b.updatedAt.localeCompare(a.updatedAt));
    state.investigations = invMerge.merged.sort((a, b) => b.createdAt.localeCompare(a.createdAt));
    state.recommendations = recMerge.merged.sort((a, b) => b.createdAt.localeCompare(a.createdAt));
    state.approvals = appMerge.merged.sort((a, b) => b.createdAt.localeCompare(a.createdAt));
    state.resolutions = resMerge.merged.sort((a, b) => b.updatedAt.localeCompare(a.updatedAt));
    state.notifications = notifMerge.merged.sort((a, b) => b.createdAt.localeCompare(a.createdAt));
    state.monitoringAlerts = alertMerge.merged.sort((a, b) => b.lastSeenAt.localeCompare(a.lastSeenAt));
    state.scheduledJobs = jobMerge.merged.sort((a, b) => b.ranAt.localeCompare(a.ranAt));
    state.activities = actMerge.merged.sort((a, b) => b.timestamp.localeCompare(a.timestamp));

    if (remote.monitoringConfig) {
      state.monitoringConfig = {
        ...state.monitoringConfig,
        ...remote.monitoringConfig,
        mode: 'periodic_database_polling',
      };
    }
    if (remote.claimedManagerCredential) state.claimedManagerCredential = remote.claimedManagerCredential;
    if (remote.claimedTechnicianCredential) state.claimedTechnicianCredential = remote.claimedTechnicianCredential;
    state.chatHistory = state.conversations[0]?.messages ?? state.chatHistory;
  })();
  return hydrationPromise;
}

export function getPersistenceStatus(): {
  backend: 'supabase' | 'local_json_file';
  supabaseTablesReady: boolean;
  fallbackReason: string | null;
  stateFileExists: boolean;
  stateFileBytes: number;
  ephemeralWarning: boolean;
  supabaseMigrationFile: string;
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
} {
  const cfg = getEnvConfig();
  const repo = getRepositoryStatus();
  let exists = false;
  let bytes = 0;
  try {
    if (fs.existsSync(STATE_FILE)) {
      exists = true;
      bytes = fs.statSync(STATE_FILE).size;
    }
  } catch {
    exists = false;
    bytes = 0;
  }
  return {
    backend: repo.supabaseTablesReady ? 'supabase' : 'local_json_file',
    supabaseTablesReady: repo.supabaseTablesReady,
    fallbackReason: repo.fallbackReason,
    stateFileExists: exists,
    stateFileBytes: bytes,
    ephemeralWarning: !repo.supabaseTablesReady && cfg.nodeEnv === 'production' && !cfg.renderDiskMounted,
    supabaseMigrationFile: 'supabase/migrations/001_guardian_state.sql + 002_guardian_state_hardening.sql',
    lastSyncAt: repo.lastSyncAt,
    lastSyncError: repo.lastSyncError,
    tablesVerified: repo.tablesVerified,
    missingTables: repo.missingTables,
    missingColumns: repo.missingColumns,
    roundTripVerified: repo.roundTripVerified,
    roundTripCheckedAt: repo.roundTripCheckedAt,
    roundTripError: repo.roundTripError,
    roundTripTablesPassed: repo.roundTripTablesPassed,
    localMigrationSummary: repo.localMigrationSummary,
  };
}

/**
 * Strict factory scope matching:
 * - DENY_ALL_FACTORY_SCOPE always returns false (unlinked non-SUPER_ADMIN sessions).
 * - Unfiltered callers (`!filterFactoryId`, reserved for verified SUPER_ADMIN or internal jobs) see all items.
 * - Single-factory callers NEVER see unscoped (`!itemFactoryId`) or cross-factory records.
 */
export function matchesFactoryScope(
  itemFactoryId: string | null | undefined,
  filterFactoryId?: string | null
): boolean {
  if (filterFactoryId === DENY_ALL_FACTORY_SCOPE) return false;
  if (!filterFactoryId) return true;
  if (!itemFactoryId) return false;
  return itemFactoryId === filterFactoryId;
}

export function makeId(prefix: string): string {
  return `${prefix}-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
}

export function appendActivity(
  entry: Omit<ActivityLogEntry, 'id' | 'timestamp'>
): ActivityLogEntry {
  const full: ActivityLogEntry = {
    ...entry,
    id: makeId('ACT'),
    timestamp: new Date().toISOString(),
  };
  state.activities.unshift(full);
  if (state.activities.length > 500) {
    state.activities = state.activities.slice(0, 500);
  }
  persistState();
  syncActivityToSupabase(full);
  return full;
}

export function getActivities(
  category?: string,
  limit = 150,
  factoryId?: string | null
): ActivityLogEntry[] {
  const filtered = state.activities.filter((a) => {
    if (category && a.category !== category) return false;
    if (!matchesFactoryScope(a.factoryId, factoryId)) return false;
    return true;
  });
  return filtered.slice(0, limit);
}

export function saveInvestigation(record: InvestigationRecord): InvestigationRecord {
  const existingIdx = state.investigations.findIndex((i) => i.id === record.id);
  if (existingIdx >= 0) {
    state.investigations[existingIdx] = record;
  } else {
    state.investigations.unshift(record);
  }
  persistState();
  syncInvestigationToSupabase(record);
  return record;
}

export function getInvestigations(factoryId?: string | null): InvestigationRecord[] {
  if (!factoryId) return state.investigations;
  return state.investigations.filter((i) => matchesFactoryScope(i.factoryId, factoryId));
}

export function getInvestigationById(id: string): InvestigationRecord | undefined {
  return state.investigations.find((i) => i.id === id);
}

export function updateInvestigationStatus(
  id: string,
  status: InvestigationRecord['status']
): InvestigationRecord | null {
  const inv = state.investigations.find((i) => i.id === id);
  if (!inv) return null;
  inv.status = status;
  inv.updatedAt = new Date().toISOString();
  persistState();
  syncInvestigationToSupabase(inv);
  return inv;
}

export function saveRecommendations(records: RecommendationRecord[]): void {
  for (const rec of records) {
    state.recommendations.unshift(rec);
    syncRecommendationToSupabase(rec);
  }
  persistState();
}

export function getRecommendations(factoryId?: string | null): RecommendationRecord[] {
  if (!factoryId) return state.recommendations;
  return state.recommendations.filter((r) => matchesFactoryScope(r.factoryId, factoryId));
}

export function getRecommendationById(id: string): RecommendationRecord | undefined {
  return state.recommendations.find((r) => r.id === id);
}

export function updateRecommendationStatus(
  id: string,
  approvalStatus: RecommendationRecord['approvalStatus'],
  approvalItemId?: string | null
): RecommendationRecord | null {
  const rec = state.recommendations.find((r) => r.id === id);
  if (!rec) return null;
  rec.approvalStatus = approvalStatus;
  if (approvalItemId !== undefined) {
    rec.approvalItemId = approvalItemId;
  }
  persistState();
  syncRecommendationToSupabase(rec);
  return rec;
}

export function saveApprovalItem(item: ApprovalItem): ApprovalItem {
  const idx = state.approvals.findIndex((a) => a.id === item.id);
  if (idx >= 0) {
    state.approvals[idx] = item;
  } else {
    state.approvals.unshift(item);
  }
  persistState();
  syncApprovalToSupabase(item);
  return item;
}

export function getApprovalItems(factoryId?: string | null): ApprovalItem[] {
  if (!factoryId) return state.approvals;
  return state.approvals.filter((a) => matchesFactoryScope(a.factoryId, factoryId));
}

export function getApprovalItemById(id: string): ApprovalItem | undefined {
  return state.approvals.find((a) => a.id === id);
}

export function saveResolutionRecord(record: ResolutionRecord): ResolutionRecord {
  const idx = state.resolutions.findIndex((r) => r.id === record.id);
  if (idx >= 0) {
    state.resolutions[idx] = record;
  } else {
    state.resolutions.unshift(record);
  }
  persistState();
  syncResolutionToSupabase(record);
  return record;
}

export function getResolutionRecords(factoryId?: string | null): ResolutionRecord[] {
  if (!factoryId) return state.resolutions;
  return state.resolutions.filter((r) => matchesFactoryScope(r.factoryId, factoryId));
}

export function getResolutionById(id: string): ResolutionRecord | undefined {
  return state.resolutions.find((r) => r.id === id);
}

export function getResolutionByApprovalId(approvalItemId: string): ResolutionRecord | undefined {
  return state.resolutions.find((r) => r.approvalItemId === approvalItemId);
}

// Notifications
export function saveNotification(notification: NotificationRecord): NotificationRecord {
  const idx = state.notifications.findIndex((n) => n.id === notification.id);
  if (idx >= 0) {
    state.notifications[idx] = notification;
  } else {
    state.notifications.unshift(notification);
  }
  if (state.notifications.length > 300) {
    state.notifications = state.notifications.slice(0, 300);
  }
  persistState();
  syncNotificationToSupabase(notification);
  return notification;
}

export function getNotifications(filters?: {
  recipientRole?: 'technician' | 'manager';
  unreadOnly?: boolean;
  factoryId?: string | null;
}): NotificationRecord[] {
  return state.notifications.filter((n) => {
    if (filters?.recipientRole && n.recipientRole !== filters.recipientRole) return false;
    if (filters?.unreadOnly && n.isRead) return false;
    if (!matchesFactoryScope(n.factoryId, filters?.factoryId)) return false;
    return true;
  });
}

export function markNotificationRead(id: string): NotificationRecord | null {
  const notif = state.notifications.find((n) => n.id === id);
  if (!notif) return null;
  notif.isRead = true;
  notif.readAt = new Date().toISOString();
  persistState();
  syncNotificationToSupabase(notif);
  return notif;
}

export function getNotificationById(id: string): NotificationRecord | undefined {
  return state.notifications.find((n) => n.id === id);
}

// Monitoring Alerts & Config
export function getMonitoringAlerts(factoryId?: string | null): MonitoringAlert[] {
  if (!factoryId) return state.monitoringAlerts;
  return state.monitoringAlerts.filter((a) => matchesFactoryScope(a.factoryId, factoryId));
}

export function getMonitoringAlertById(id: string): MonitoringAlert | undefined {
  return state.monitoringAlerts.find((a) => a.id === id);
}

export function findActiveAlertByDedupKey(dedupKey: string): MonitoringAlert | undefined {
  return state.monitoringAlerts.find((a) => a.dedupKey === dedupKey && a.status === 'active');
}

export function saveMonitoringAlert(alert: MonitoringAlert): MonitoringAlert {
  const idx = state.monitoringAlerts.findIndex((a) => a.id === alert.id);
  if (idx >= 0) {
    state.monitoringAlerts[idx] = alert;
  } else {
    state.monitoringAlerts.unshift(alert);
  }
  if (state.monitoringAlerts.length > 200) {
    state.monitoringAlerts = state.monitoringAlerts.slice(0, 200);
  }
  persistState();
  syncMonitoringAlertToSupabase(alert);
  return alert;
}

export function resolveAlertById(id: string): MonitoringAlert | null {
  const alert = state.monitoringAlerts.find((a) => a.id === id);
  if (!alert) return null;
  alert.status = 'resolved';
  alert.lastSeenAt = new Date().toISOString();
  persistState();
  syncMonitoringAlertToSupabase(alert);
  return alert;
}

export function getMonitoringConfig(): MonitoringConfig {
  return state.monitoringConfig;
}

export function updateMonitoringConfig(patch: Partial<MonitoringConfig>): MonitoringConfig {
  state.monitoringConfig = {
    ...state.monitoringConfig,
    ...patch,
    mode: 'periodic_database_polling',
  };
  persistState();
  syncMonitoringConfigToSupabase(state.monitoringConfig);
  return state.monitoringConfig;
}

export function appendScheduledJob(record: ScheduledJobRecord): ScheduledJobRecord {
  state.scheduledJobs.unshift(record);
  if (state.scheduledJobs.length > 100) {
    state.scheduledJobs = state.scheduledJobs.slice(0, 100);
  }
  persistState();
  syncScheduledJobToSupabase(record);
  return record;
}

export function getScheduledJobs(limit = 40): ScheduledJobRecord[] {
  return state.scheduledJobs.slice(0, limit);
}

// =============================================================================
// Conversational Session Memory (Multi-Turn Context & Follow-Up Support)
// =============================================================================

export function createConversation(
  title?: string,
  activeMachine?: string | null,
  scope?: { factoryId?: string | null; ownerUserId?: string | null }
): ConversationSession {
  const now = new Date().toISOString();
  const conv: ConversationSession = {
    id: makeId('CONV'),
    title: title?.trim() || 'New Operations Thread',
    activeMachine: activeMachine ?? null,
    lastInvestigationId: null,
    summary: '',
    factoryId: scope?.factoryId ?? null,
    ownerUserId: scope?.ownerUserId ?? null,
    messages: [],
    messageCount: 0,
    createdAt: now,
    updatedAt: now,
  };
  state.conversations.unshift(conv);
  if (state.conversations.length > 40) {
    state.conversations = state.conversations.slice(0, 40);
  }
  persistState();
  syncConversationToSupabase(conv);
  return conv;
}

export function getConversationSummaries(factoryId?: string | null): ConversationSummary[] {
  return state.conversations
    .filter((c) => matchesFactoryScope(c.factoryId, factoryId))
    .map(({ messages: _msgs, ...summary }) => ({
      ...summary,
      messageCount: _msgs.length,
    }))
    .sort((a, b) => b.updatedAt.localeCompare(a.updatedAt));
}

export function getConversationById(id: string): ConversationSession | undefined {
  return state.conversations.find((c) => c.id === id);
}

export function getOrCreateConversation(conversationId?: string | null): ConversationSession {
  if (conversationId) {
    const found = state.conversations.find((c) => c.id === conversationId);
    if (found) return found;
  }
  if (state.conversations.length > 0) {
    return state.conversations[0];
  }
  return createConversation('Operations Thread');
}

export function appendMessageToConversation(
  conversationId: string,
  msg: GuardianChatMessage
): ConversationSession {
  const conv = getOrCreateConversation(conversationId);
  conv.messages.push({ ...msg, conversationId: conv.id });
  if (conv.messages.length > 80) {
    conv.messages = conv.messages.slice(-80);
  }
  if (conv.messages.length === 1 && msg.role === 'user') {
    conv.title = msg.content.replace(/^\[Machine [^\]]+\]\s*/i, '').slice(0, 52) || conv.title;
  }
  conv.messageCount = conv.messages.length;
  conv.updatedAt = new Date().toISOString();

  state.chatHistory = conv.messages;
  persistState();
  syncConversationToSupabase(conv);
  return conv;
}

export function updateConversationContext(
  conversationId: string,
  patch: Partial<Pick<ConversationSession, 'activeMachine' | 'lastInvestigationId' | 'summary' | 'title'>>
): ConversationSession | null {
  const conv = state.conversations.find((c) => c.id === conversationId);
  if (!conv) return null;
  if (patch.activeMachine !== undefined) conv.activeMachine = patch.activeMachine;
  if (patch.lastInvestigationId !== undefined) conv.lastInvestigationId = patch.lastInvestigationId;
  if (patch.summary !== undefined) conv.summary = patch.summary;
  if (patch.title !== undefined) conv.title = patch.title;
  conv.updatedAt = new Date().toISOString();
  persistState();
  syncConversationToSupabase(conv);
  return conv;
}

export function deleteConversation(conversationId: string): boolean {
  const before = state.conversations.length;
  state.conversations = state.conversations.filter((c) => c.id !== conversationId);
  if (state.conversations.length !== before) {
    state.chatHistory = state.conversations[0]?.messages ?? [];
    persistState();
    deleteConversationFromSupabase(conversationId);
    return true;
  }
  return false;
}

export function appendChatMessage(msg: GuardianChatMessage): void {
  const conv = getOrCreateConversation(msg.conversationId);
  appendMessageToConversation(conv.id, msg);
}

export function getChatHistory(): GuardianChatMessage[] {
  return state.conversations[0]?.messages ?? state.chatHistory;
}

export function clearChatHistory(): void {
  if (state.conversations.length > 0) {
    state.conversations[0].messages = [];
    state.conversations[0].messageCount = 0;
    state.conversations[0].activeMachine = null;
    state.conversations[0].lastInvestigationId = null;
    state.conversations[0].summary = '';
    state.conversations[0].updatedAt = new Date().toISOString();
    syncConversationToSupabase(state.conversations[0]);
  }
  state.chatHistory = [];
  persistState();
}
