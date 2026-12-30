import type { RoleCapabilities } from '../utils/rbac';

export type AgentName = 'maintenance' | 'incident' | 'production' | 'knowledge';

export type RiskLevel = 'low' | 'medium' | 'high' | 'critical';

export type PriorityLevel = 'P1' | 'P2' | 'P3' | 'P4';

export type IntegrationState = 'connected' | 'not_configured' | 'error';

export type DomainRole =
  | 'machines'
  | 'production'
  | 'maintenance'
  | 'incidents'
  | 'work_orders'
  | 'quality_defects'
  | 'predictions'
  | 'sops'
  | 'spare_parts'
  | 'factories';

export interface DiscoveredColumn {
  name: string;
  type: string;
  format?: string;
  nullable: boolean;
  isPrimaryKey?: boolean;
  foreignKey?: string;
}

export interface DiscoveredTable {
  name: string;
  description?: string;
  columns: DiscoveredColumn[];
  rowCount: number | null;
  inferredRole: DomainRole | null;
}

export interface DomainTableMapping {
  machines: string | null;
  production: string | null;
  maintenance: string | null;
  incidents: string | null;
  work_orders: string | null;
  quality_defects: string | null;
  predictions: string | null;
  sops: string | null;
  spare_parts: string | null;
  factories: string | null;
}

export interface SchemaDiscoveryResult {
  status: IntegrationState;
  connectedAt: string | null;
  supabaseHost: string | null;
  accessMode: 'service_role' | 'anon' | 'none';
  tables: DiscoveredTable[];
  domainMapping: DomainTableMapping;
  missingRequirements: string[];
  errorMessage: string | null;
}

export type ServiceHealthStage =
  | 'configured'
  | 'available'
  | 'healthy'
  | 'authenticated'
  | 'degraded'
  | 'unavailable';

export interface ExternalIntegrationStatus {
  name: string;
  state: IntegrationState;
  endpointHost: string | null;
  lastCheckedAt: string | null;
  message: string;
  requiredEnvVars: string[];
  diagnosticHint?: string;
  healthStage?: ServiceHealthStage;
  authenticatedVerified?: boolean;
  lastQueryAt?: string | null;
  lastHttpStatus?: number | null;
  healthHttpStatus?: number | null;
  lastChatHttpStatus?: number | null;
}

export interface EvidenceItem {
  id: string;
  category: 'confirmed_fact' | 'model_prediction' | 'ai_hypothesis';
  source: string;
  summary: string;
  machineRef?: string;
  timestamp?: string;
  rawSnippet?: Record<string, unknown>;
}

export interface SopReference {
  id: string;
  title: string;
  source: string;
  section?: string;
  excerpt: string;
  relevanceScore?: number;
}

export interface AgentExecutionStep {
  node: string;
  agent?: AgentName | 'master' | 'investigation_engine' | 'decision_engine' | 'approval_layer';
  status: 'executed' | 'skipped' | 'degraded' | 'error';
  durationMs: number;
  summary: string;
  recordsRetrieved: number;
}

export interface DraftActionPayload {
  actionType:
    | 'work_order'
    | 'incident_report'
    | 'maintenance_schedule'
    | 'technician_assignment'
    | 'notification';
  title: string;
  targetMachine: string | null;
  priority: PriorityLevel;
  riskLevel: RiskLevel;
  suggestedAssignee: string | null;
  summary: string;
  steps: string[];
  targetTable: string | null;
  proposedFields: Record<string, string | number | boolean | null>;
}

export interface RecommendationRecord {
  id: string;
  investigationId: string;
  title: string;
  reason: string;
  recommendedAction: string;
  riskLevel: RiskLevel;
  priority: PriorityLevel;
  priorityRationale: string;
  affectedMachine: string | null;
  supportingEvidence: string[];
  expectedBenefit?: string | null;
  sparePartsNote?: string | null;
  requiresApproval?: boolean;
  approvalStatus: 'pending_review' | 'approved' | 'rejected' | 'revision_requested';
  approvalItemId: string | null;
  draftAction: DraftActionPayload;
  factoryId?: string | null;
  ownerUserId?: string | null;
  createdAt: string;
}

export interface InvestigationRecord {
  id: string;
  query: string;
  problemDescription: string;
  affectedMachine: string | null;
  machineStatus: string;
  productionImpact: string;
  maintenanceImpact?: string;
  maintenanceHistorySummary: string;
  incidentHistorySummary: string;
  predictiveMaintenanceSummary: string;
  contradictions?: string[];
  missingData?: string[];
  conversationId?: string | null;
  timeWindowDays?: number | null;
  factoryId?: string | null;
  ownerUserId?: string | null;
  priority: PriorityLevel;
  riskLevel: RiskLevel;
  agentsInvolved: AgentName[];
  status: 'open' | 'awaiting_approval' | 'action_approved' | 'monitoring_recovery' | 'closed';
  confirmedFacts: EvidenceItem[];
  modelPredictions: EvidenceItem[];
  aiHypotheses: EvidenceItem[];
  sopReferences: SopReference[];
  recommendedNextSteps: string[];
  executionTrace: AgentExecutionStep[];
  createdAt: string;
  updatedAt: string;
}

export interface ApprovalItem {
  id: string;
  recommendationId: string;
  investigationId: string;
  actionType: DraftActionPayload['actionType'];
  title: string;
  targetMachine: string | null;
  priority: PriorityLevel;
  riskLevel: RiskLevel;
  suggestedAssignee: string | null;
  summary: string;
  reason: string;
  steps: string[];
  targetTable: string | null;
  proposedFields: Record<string, string | number | boolean | null>;
  status: 'pending' | 'approved' | 'rejected' | 'revision_requested';
  reviewedBy: string | null;
  reviewNotes: string | null;
  reviewedAt: string | null;
  factoryId?: string | null;
  ownerUserId?: string | null;
  executionResult: {
    executed: boolean;
    mode: 'supabase_write' | 'staged_draft_only' | 'not_executed';
    recordId: string | null;
    message: string;
  } | null;
  createdAt: string;
}

export type WorkOrderWorkflowStatus =
  | 'assigned'
  | 'accepted'
  | 'in_progress'
  | 'on_hold'
  | 'completed_awaiting_verification'
  | 'verified'
  | 'reopened';

export type VerificationOutcome =
  | 'verification_pending'
  | 'verified_healthy'
  | 'verification_failed'
  | 'insufficient_telemetry'
  | 'telemetry_checked_healthy'
  | 'anomaly_persists'
  | 'telemetry_unavailable';

export interface TechnicianProfile {
  id: string;
  name: string;
  role: string;
  factoryId: string | null;
  factoryName: string | null;
  status: string;
}

export interface MachineTelemetrySnapshot {
  capturedAt: string;
  machineId: string | null;
  machineName: string | null;
  status: string | null;
  healthScore: number | null;
  oee: number | null;
  temperatureC: number | null;
  vibrationMms: number | null;
  flaggedReasons: string[];
  sourceTable: string | null;
  dataAvailable: boolean;
}

export interface LifecycleEvent {
  id: string;
  stage: string;
  actor: string;
  role: 'guardian' | 'manager' | 'technician' | 'system';
  summary: string;
  timestamp: string;
}

export interface FinalResolutionReport {
  id: string;
  resolutionId: string;
  investigationId: string;
  originalProblem: string;
  affectedMachine: string | null;
  investigationFindings: string[];
  approvedRecommendation: string;
  workOrderId: string | null;
  assignedTechnician: string | null;
  maintenancePerformed: string;
  technicianCompletionNotes: string | null;
  beforeCondition: MachineTelemetrySnapshot | null;
  afterCondition: MachineTelemetrySnapshot | null;
  verificationResult: 'verified_healthy' | 'verification_failed' | 'insufficient_telemetry' | 'verification_pending';
  remainingRisks: string[];
  finalResolutionStatus: string;
  generatedAt: string;
}

export interface NotificationRecord {
  id: string;
  recipientUserId: string | null;
  recipientName: string;
  recipientRole: 'technician' | 'manager';
  factoryId?: string | null;
  channel: 'in_app' | 'email' | 'webhook';
  title: string;
  message: string;
  priority: PriorityLevel;
  relatedResolutionId: string | null;
  relatedWorkOrderId: string | null;
  status: 'delivered' | 'failed' | 'skipped';
  supabaseSynced: boolean;
  failureReason: string | null;
  isRead: boolean;
  readAt: string | null;
  createdAt: string;
}

export interface ResolutionRecord {
  id: string;
  approvalItemId: string;
  investigationId: string;
  actionType: DraftActionPayload['actionType'];
  title: string;
  targetMachine: string | null;
  targetMachineName?: string | null;
  maintenanceDescription?: string;
  priority?: PriorityLevel;
  sopInstructions?: SopReference[];
  assignedTechnician: string | null;
  assignedTechnicianId?: string | null;
  factoryId?: string | null;
  assignedAt?: string | null;
  expectedCompletionDate?: string | null;
  workOrderRef: string | null;
  supabaseWritten?: boolean;
  approvedBy?: string | null;
  approvedAt?: string | null;
  executedAt?: string | null;
  /** Legacy field preserved for backward compatibility */
  taskStatus: 'approved' | 'in_progress' | 'completed' | 'delayed' | 'failed';
  /** Granular post-approval Technician Workspace lifecycle status */
  workflowStatus?: WorkOrderWorkflowStatus;
  technicianFindings?: string | null;
  completionNotes?: string | null;
  acceptedAt?: string | null;
  startedAt?: string | null;
  completedAt?: string | null;
  verifiedAt?: string | null;
  notificationIds?: string[];
  beforeSnapshot?: MachineTelemetrySnapshot | null;
  afterSnapshot?: MachineTelemetrySnapshot | null;
  followUpInvestigationId?: string | null;
  finalReport?: FinalResolutionReport | null;
  timeline?: LifecycleEvent[];
  verificationStatus: VerificationOutcome;
  verificationDetails: string;
  lastVerifiedAt: string | null;
  followUpRecommendation: string | null;
  updatedAt: string;
  createdAt: string;
}

export interface MonitoringAlert {
  id: string;
  dedupKey: string;
  category: 'machine_health' | 'critical_incident' | 'production_drop' | 'overdue_maintenance' | 'overdue_work_order' | 'pending_technician_update' | 'verification_reminder';
  severity: 'info' | 'warning' | 'critical';
  machineId: string | null;
  factoryId?: string | null;
  title: string;
  details: string;
  status: 'active' | 'resolved';
  linkedInvestigationId: string | null;
  linkedApprovalId: string | null;
  detectedAt: string;
  lastSeenAt: string;
  occurrences: number;
}

export interface MonitoringConfig {
  enabled: boolean;
  monitoringIntervalMinutes: number;
  schedulerIntervalMinutes: number;
  lastMonitoringRunAt: string | null;
  lastSchedulerRunAt: string | null;
  mode: 'periodic_database_polling';
}

export interface ScheduledJobRecord {
  id: string;
  jobType: 'overdue_work_orders' | 'pending_technician_updates' | 'maintenance_followups' | 'verification_reminders' | 'unresolved_incidents';
  status: 'completed' | 'skipped' | 'error';
  itemsChecked: number;
  alertsGenerated: number;
  summary: string;
  ranAt: string;
}

export interface ActivityLogEntry {
  id: string;
  timestamp: string;
  category:
    | 'guardian_query'
    | 'agent_routing'
    | 'schema_discovery'
    | 'investigation'
    | 'approval_decision'
    | 'resolution_update'
    | 'integration_check'
    | 'technician_update'
    | 'notification'
    | 'monitoring_alert'
    | 'final_report';
  actor: string;
  title: string;
  details: string;
  relatedId: string | null;
  factoryId?: string | null;
  ownerUserId?: string | null;
  severity: 'info' | 'warning' | 'critical' | 'success';
}

export interface GuardianChatMessage {
  id: string;
  role: 'user' | 'guardian';
  content: string;
  timestamp: string;
  investigationId?: string;
  agentsActivated?: AgentName[];
  executionTrace?: AgentExecutionStep[];
  confirmedFacts?: EvidenceItem[];
  modelPredictions?: EvidenceItem[];
  aiHypotheses?: EvidenceItem[];
  sopReferences?: SopReference[];
  recommendations?: RecommendationRecord[];
  dataLimitations?: string[];
  conversationId?: string;
  resolvedMachine?: string | null;
  reusedContextFromId?: string | null;
  needsClarification?: boolean;
  followUpSuggestions?: string[];
  contradictions?: string[];
  missingData?: string[];
}

export interface ConversationSummary {
  id: string;
  title: string;
  activeMachine: string | null;
  lastInvestigationId: string | null;
  summary: string;
  factoryId?: string | null;
  ownerUserId?: string | null;
  messageCount: number;
  updatedAt: string;
  createdAt: string;
}

export interface ConversationSession extends ConversationSummary {
  messages: GuardianChatMessage[];
}

export interface FactoryOverviewData {
  guardianStatus: 'operational' | 'degraded_no_database' | 'degraded_no_llm' | 'degraded';
  llmStatus: IntegrationState;
  supabase: SchemaDiscoveryResult;
  rag: ExternalIntegrationStatus;
  ml: ExternalIntegrationStatus;
  metrics: {
    monitoredMachines: number | null;
    activeAlerts: number | null;
    criticalIncidents: number | null;
    machinesRequiringAttention: number | null;
    pendingRecommendations: number;
    actionsAwaitingApproval: number;
    activeInvestigations: number;
    openResolutions: number;
    sparePartsLowStock: number | null;
    sopCount: number | null;
    sensorAnomalies: number | null;
  };
  machinesSnapshot: Array<{
    id: string;
    name: string;
    status: string;
    riskLevel: string | null;
    sourceTable: string;
    lineName?: string | null;
    healthScore?: number | null;
    oee?: number | null;
    temperatureC?: number | null;
    vibrationMms?: number | null;
    lastServiceDate?: string | null;
    attentionReasons?: string[];
  }>;
  incidentBreakdown: Array<{
    label: string;
    count: number;
  }>;
  productionTrend: Array<{
    period: string;
    planned: number | null;
    actual: number | null;
    defects?: number | null;
    avgOee?: number | null;
    downtimeMinutes?: number | null;
  }>;
  agentReadiness: Array<{
    agent: AgentName;
    label: string;
    status: 'ready' | 'awaiting_data' | 'pending_integration';
    detail: string;
  }>;
  persistence?: {
    backend: 'supabase' | 'local_json_file';
    supabaseTablesReady: boolean;
    fallbackReason: string | null;
    stateFileExists: boolean;
    stateFileBytes: number;
    ephemeralWarning: boolean;
    supabaseMigrationFile: string;
    lastSyncAt: string | null;
    lastSyncError: string | null;
    tablesVerified?: string[];
    missingTables?: string[];
    missingColumns?: Record<string, string[]>;
    roundTripVerified?: boolean;
    roundTripCheckedAt?: string | null;
    roundTripError?: string | null;
    roundTripTablesPassed?: string[];
    localMigrationSummary?: {
      attemptedAt: string | null;
      migratedCount: number;
      errorCount: number;
      lastError: string | null;
    };
  };
  pendingConfigNotices: string[];
}

export interface ManagerAuthStatus {
  authenticated: boolean;
  role: 'manager' | 'planner' | 'technician' | null;
  operatorName: string | null;
  userId?: string | null;
  ragRole?: 'SUPER_ADMIN' | 'ADMIN' | 'MANAGER_SUPERVISOR' | 'PRODUCTION_PLANNER' | 'TECHNICIAN' | null;
  factoryId?: string | null;
  factoryScope?: 'GLOBAL' | 'SINGLE_FACTORY' | null;
  authSource?: 'factoryops_bridge' | 'passcode' | 'claimed_passcode' | null;
  permissions?: RoleCapabilities;
  bridgeConfigured?: boolean;
  requireAuth?: boolean;
  isProduction?: boolean;
  passcodeAuthAllowed?: boolean;
  mode: 'env_passcode' | 'claimed_passcode' | 'needs_setup';
  technicianMode?: 'env_passcode' | 'claimed_passcode' | 'needs_setup';
}
