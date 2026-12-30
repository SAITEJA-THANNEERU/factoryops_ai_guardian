import type {
  ActivityLogEntry,
  ApprovalItem,
  ConversationSession,
  ConversationSummary,
  FactoryOverviewData,
  FinalResolutionReport,
  GuardianChatMessage,
  InvestigationRecord,
  ManagerAuthStatus,
  MonitoringAlert,
  MonitoringConfig,
  NotificationRecord,
  RecommendationRecord,
  ResolutionRecord,
  ScheduledJobRecord,
  SchemaDiscoveryResult,
  TechnicianProfile,
} from '../types/guardian';

export class ApiError extends Error {
  status: number;
  constructor(message: string, status: number) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
  }
}

async function apiRequest<T>(
  path: string,
  options: RequestInit & { token?: string | null } = {}
): Promise<T> {
  const { token, headers, ...rest } = options;
  const mergedHeaders: Record<string, string> = {
    'Content-Type': 'application/json',
    ...(headers as Record<string, string> | undefined),
  };
  if (token) {
    mergedHeaders.Authorization = `Bearer ${token}`;
  }

  const resp = await fetch(path, {
    ...rest,
    headers: mergedHeaders,
  });

  const payload = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    const msg =
      typeof payload?.error === 'string'
        ? payload.error
        : `Request failed with HTTP ${resp.status}`;
    throw new ApiError(msg, resp.status);
  }
  return payload as T;
}

export const guardianApi = {
  getOverview(refresh = false, token?: string | null): Promise<FactoryOverviewData> {
    return apiRequest(`/api/guardian/overview${refresh ? '?refresh=true' : ''}`, { token });
  },

  getSchema(refresh = false, token?: string | null): Promise<SchemaDiscoveryResult> {
    return apiRequest(`/api/guardian/schema${refresh ? '?refresh=true' : ''}`, { token });
  },

  getTechnicians(token?: string | null): Promise<{ technicians: TechnicianProfile[] }> {
    return apiRequest('/api/guardian/technicians', { token });
  },

  getConversations(token?: string | null): Promise<{ conversations: ConversationSummary[] }> {
    return apiRequest('/api/guardian/conversations', { token });
  },

  createConversation(
    payload?: {
      title?: string;
      activeMachine?: string | null;
    },
    token?: string | null
  ): Promise<ConversationSession> {
    return apiRequest('/api/guardian/conversations', {
      method: 'POST',
      body: JSON.stringify(payload ?? {}),
      token,
    });
  },

  getConversation(id: string, token?: string | null): Promise<ConversationSession> {
    return apiRequest(`/api/guardian/conversations/${encodeURIComponent(id)}`, { token });
  },

  deleteConversation(
    id: string,
    token?: string | null
  ): Promise<{ deleted: boolean; ragHistoryCleared?: boolean }> {
    return apiRequest(`/api/guardian/conversations/${encodeURIComponent(id)}`, {
      method: 'DELETE',
      token,
    });
  },

  getChatHistory(token?: string | null): Promise<{ messages: GuardianChatMessage[] }> {
    return apiRequest('/api/guardian/chat/history', { token });
  },

  clearChatHistory(token?: string | null): Promise<{ cleared: boolean; ragHistoryCleared?: boolean }> {
    return apiRequest('/api/guardian/chat/history', { method: 'DELETE', token });
  },

  sendChatMessage(
    message: string,
    conversationId?: string | null,
    token?: string | null
  ): Promise<{
    conversation: ConversationSession;
    userMessage: GuardianChatMessage;
    guardianMessage: GuardianChatMessage;
    investigation: InvestigationRecord | null;
    recommendations: RecommendationRecord[];
    stagedApprovals: ApprovalItem[];
  }> {
    return apiRequest('/api/guardian/chat', {
      method: 'POST',
      body: JSON.stringify({ message, conversationId: conversationId ?? null }),
      token,
    });
  },

  getInvestigations(token?: string | null): Promise<{ investigations: InvestigationRecord[] }> {
    return apiRequest('/api/guardian/investigations', { token });
  },

  getRecommendations(token?: string | null): Promise<{ recommendations: RecommendationRecord[] }> {
    return apiRequest('/api/guardian/recommendations', { token });
  },

  getApprovals(token?: string | null): Promise<{ approvals: ApprovalItem[] }> {
    return apiRequest('/api/guardian/approvals', { token });
  },

  createDraftAction(
    payload: {
      actionType: ApprovalItem['actionType'];
      title: string;
      targetMachine?: string | null;
      priority: ApprovalItem['priority'];
      riskLevel: ApprovalItem['riskLevel'];
      suggestedAssignee?: string | null;
      summary: string;
      reason: string;
      steps: string[];
    },
    token?: string | null
  ): Promise<ApprovalItem> {
    return apiRequest('/api/guardian/work-order-drafts', {
      method: 'POST',
      body: JSON.stringify(payload),
      token,
    });
  },

  updateApprovalDraft(
    approvalId: string,
    payload: {
      title?: string;
      summary?: string;
      reason?: string;
      steps?: string[];
      priority?: ApprovalItem['priority'];
      riskLevel?: ApprovalItem['riskLevel'];
      targetMachine?: string | null;
      suggestedAssignee?: string | null;
    },
    token: string | null
  ): Promise<ApprovalItem> {
    return apiRequest(`/api/guardian/approvals/${encodeURIComponent(approvalId)}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
      token,
    });
  },

  decideApproval(
    approvalId: string,
    payload: {
      decision: 'approve' | 'reject' | 'revise';
      notes?: string;
      assignedTechnician?: string;
      assignedTechnicianId?: string;
      expectedCompletionDate?: string;
    },
    token: string | null
  ): Promise<{ approval: ApprovalItem; resolution: ResolutionRecord | null }> {
    return apiRequest(`/api/guardian/approvals/${encodeURIComponent(approvalId)}/decision`, {
      method: 'POST',
      body: JSON.stringify(payload),
      token,
    });
  },

  getResolutions(token?: string | null): Promise<{ resolutions: ResolutionRecord[] }> {
    return apiRequest('/api/guardian/resolutions', { token });
  },

  updateResolution(
    resolutionId: string,
    payload: {
      taskStatus?: ResolutionRecord['taskStatus'];
      assignedTechnician?: string;
      assignedTechnicianId?: string;
      expectedCompletionDate?: string;
      runRecoveryVerification?: boolean;
    },
    token: string | null
  ): Promise<ResolutionRecord> {
    return apiRequest(`/api/guardian/resolutions/${encodeURIComponent(resolutionId)}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
      token,
    });
  },

  assignTechnician(
    resolutionId: string,
    payload: {
      technicianId?: string;
      technicianName?: string;
      expectedCompletionDate?: string;
    },
    token: string | null
  ): Promise<ResolutionRecord> {
    return apiRequest(`/api/guardian/resolutions/${encodeURIComponent(resolutionId)}/assign`, {
      method: 'POST',
      body: JSON.stringify(payload),
      token,
    });
  },

  verifyResolution(
    resolutionId: string,
    token: string | null
  ): Promise<ResolutionRecord> {
    return apiRequest(`/api/guardian/resolutions/${encodeURIComponent(resolutionId)}/verify`, {
      method: 'POST',
      body: JSON.stringify({}),
      token,
    });
  },

  reworkResolution(
    resolutionId: string,
    reason: string,
    token: string | null
  ): Promise<ResolutionRecord> {
    return apiRequest(`/api/guardian/resolutions/${encodeURIComponent(resolutionId)}/rework`, {
      method: 'POST',
      body: JSON.stringify({ reason }),
      token,
    });
  },

  getResolutionReport(
    resolutionId: string,
    token?: string | null
  ): Promise<{ report: FinalResolutionReport | null }> {
    return apiRequest(`/api/guardian/resolutions/${encodeURIComponent(resolutionId)}/report`, {
      token,
    });
  },

  getTechnicianWorkOrders(token?: string | null): Promise<{ workOrders: ResolutionRecord[] }> {
    return apiRequest('/api/guardian/technician/work-orders', { token });
  },

  updateTechnicianWorkOrder(
    resolutionId: string,
    payload: {
      workflowStatus: 'accepted' | 'in_progress' | 'on_hold' | 'completed_awaiting_verification';
      findings?: string;
      completionNotes?: string;
    },
    token: string | null
  ): Promise<ResolutionRecord> {
    return apiRequest(
      `/api/guardian/technician/work-orders/${encodeURIComponent(resolutionId)}/update`,
      {
        method: 'POST',
        body: JSON.stringify(payload),
        token,
      }
    );
  },

  getNotifications(
    filters?: {
      role?: 'technician' | 'manager';
      unreadOnly?: boolean;
    },
    token?: string | null
  ): Promise<{
    notifications: NotificationRecord[];
    channels: Array<{ channel: string; enabled: boolean; note: string }>;
  }> {
    const params = new URLSearchParams();
    if (filters?.role) params.set('role', filters.role);
    if (filters?.unreadOnly) params.set('unreadOnly', 'true');
    const qs = params.toString();
    return apiRequest(`/api/guardian/notifications${qs ? `?${qs}` : ''}`, { token });
  },

  markNotificationRead(id: string, token?: string | null): Promise<NotificationRecord> {
    return apiRequest(`/api/guardian/notifications/${encodeURIComponent(id)}/read`, {
      method: 'PATCH',
      token,
    });
  },

  retryNotification(id: string, token: string | null): Promise<NotificationRecord> {
    return apiRequest(`/api/guardian/notifications/${encodeURIComponent(id)}/retry`, {
      method: 'POST',
      token,
    });
  },

  getMonitoringStatus(token?: string | null): Promise<{
    config: MonitoringConfig;
    health?: {
      lastMonitoringError?: string | null;
      lastSchedulerError?: string | null;
      lastSuccessfulRunAt?: string | null;
      consecutiveFailures?: number;
      lastError?: string | null;
    };
    alerts: MonitoringAlert[];
    scheduledJobs: ScheduledJobRecord[];
  }> {
    return apiRequest('/api/guardian/monitoring/status', { token });
  },

  updateMonitoringConfig(
    payload: {
      enabled?: boolean;
      monitoringIntervalMinutes?: number;
      schedulerIntervalMinutes?: number;
    },
    token: string | null
  ): Promise<MonitoringConfig> {
    return apiRequest('/api/guardian/monitoring/config', {
      method: 'PATCH',
      body: JSON.stringify(payload),
      token,
    });
  },

  runMonitoringNow(token: string | null): Promise<{
    monitoring: {
      checkedAt: string;
      machinesChecked: number;
      incidentsChecked: number;
      productionRowsChecked: number;
      newAlerts: number;
      deduplicatedAlerts: number;
      note: string;
    };
    scheduledJobs: ScheduledJobRecord[];
  }> {
    return apiRequest('/api/guardian/monitoring/run-now', {
      method: 'POST',
      token,
    });
  },

  resolveMonitoringAlert(id: string, token: string | null): Promise<MonitoringAlert> {
    return apiRequest(`/api/guardian/monitoring/alerts/${encodeURIComponent(id)}/resolve`, {
      method: 'POST',
      token,
    });
  },

  getActivities(category?: string, token?: string | null): Promise<{ activities: ActivityLogEntry[] }> {
    const qs = category && category !== 'all' ? `?category=${encodeURIComponent(category)}` : '';
    return apiRequest(`/api/guardian/activity${qs}`, { token });
  },

  probeRag(
    token: string | null,
    question?: string
  ): Promise<{
    connected: boolean;
    status: string;
    healthStage: string;
    httpStatus: number | null;
    answerReceived: boolean;
    referenceCount: number;
    retriedAfter401: boolean;
    message: string;
  }> {
    return apiRequest('/api/guardian/rag/probe', {
      method: 'POST',
      body: JSON.stringify(question ? { question } : {}),
      token,
    });
  },

  getAuthStatus(token: string | null): Promise<ManagerAuthStatus> {
    return apiRequest('/api/guardian/auth/status', { token });
  },

  loginWithBridgeToken(bridgeToken: string): Promise<ManagerAuthStatus & { token: string }> {
    return apiRequest('/api/guardian/auth/bridge', {
      method: 'POST',
      body: JSON.stringify({ bridgeToken }),
    });
  },

  claimManagerPasscode(
    passcode: string,
    operatorName: string
  ): Promise<ManagerAuthStatus & { token: string; role: 'manager' }> {
    return apiRequest('/api/guardian/auth/claim', {
      method: 'POST',
      body: JSON.stringify({ passcode, operatorName }),
    });
  },

  loginManager(
    passcode: string,
    operatorName: string
  ): Promise<ManagerAuthStatus & { token: string; role: 'manager' }> {
    return apiRequest('/api/guardian/auth/login', {
      method: 'POST',
      body: JSON.stringify({ passcode, operatorName }),
    });
  },

  claimTechnicianPasscode(
    passcode: string,
    operatorName: string
  ): Promise<ManagerAuthStatus & { token: string; role: 'technician' }> {
    return apiRequest('/api/guardian/auth/technician/claim', {
      method: 'POST',
      body: JSON.stringify({ passcode, operatorName }),
    });
  },

  loginTechnician(
    passcode: string,
    operatorName: string
  ): Promise<ManagerAuthStatus & { token: string; role: 'technician' }> {
    return apiRequest('/api/guardian/auth/technician/login', {
      method: 'POST',
      body: JSON.stringify({ passcode, operatorName }),
    });
  },

  logoutManager(token: string | null): Promise<{ authenticated: boolean }> {
    return apiRequest('/api/guardian/auth/logout', { method: 'POST', token });
  },
};
