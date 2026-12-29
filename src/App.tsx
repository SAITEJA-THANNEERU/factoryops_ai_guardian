import { useCallback, useEffect, useRef, useState } from 'react';
import {
  Activity,
  Bell,
  CheckSquare,
  ClipboardCheck,
  Database,
  History,
  LayoutDashboard,
  Lightbulb,
  LogOut,
  Menu,
  MessageSquare,
  RefreshCw,
  RotateCcw,
  Search,
  SearchCode,
  Shield,
  Wrench,
  X,
} from 'lucide-react';
import type {
  ActivityLogEntry,
  ApprovalItem,
  ConversationSession,
  ConversationSummary,
  FactoryOverviewData,
  GuardianChatMessage,
  InvestigationRecord,
  ManagerAuthStatus,
  NotificationRecord,
  RecommendationRecord,
  ResolutionRecord,
  TechnicianProfile,
} from './types/guardian';
import { ApiError, guardianApi } from './services/guardianApi';
import { createSsoBridgeController, resolveTrustedParentOrigins } from './utils/ssoBridge';
import { AuthGateView } from './components/AuthGateView';
import { GuardianDashboard } from './pages/GuardianDashboard';
import { GuardianChat } from './pages/GuardianChat';
import { InvestigationsView } from './pages/InvestigationsView';
import { RecommendationsView } from './pages/RecommendationsView';
import { ApprovalCenterView } from './pages/ApprovalCenterView';
import { TechnicianWorkspaceView } from './pages/TechnicianWorkspaceView';
import { ResolutionTrackingView } from './pages/ResolutionTrackingView';
import { ActivityHistoryView } from './pages/ActivityHistoryView';
import { SchemaIntegrationsView } from './pages/SchemaIntegrationsView';

type TabKey =
  | 'overview'
  | 'chat'
  | 'investigations'
  | 'recommendations'
  | 'approvals'
  | 'technician'
  | 'resolutions'
  | 'activity'
  | 'schema';

const NAV_ITEMS: Array<{ key: TabKey; label: string; icon: typeof LayoutDashboard }> = [
  { key: 'overview', label: 'Overview', icon: LayoutDashboard },
  { key: 'chat', label: 'Guardian Chat', icon: MessageSquare },
  { key: 'investigations', label: 'Investigations', icon: SearchCode },
  { key: 'recommendations', label: 'Recommendations', icon: Lightbulb },
  { key: 'approvals', label: 'Approval Center', icon: CheckSquare },
  { key: 'technician', label: 'Technician Workspace', icon: Wrench },
  { key: 'resolutions', label: 'Resolution Tracking', icon: ClipboardCheck },
  { key: 'activity', label: 'Activity History', icon: History },
  { key: 'schema', label: 'Schema & Integrations', icon: Database },
];

const VALID_TABS: readonly TabKey[] = [
  'overview',
  'chat',
  'investigations',
  'recommendations',
  'approvals',
  'technician',
  'resolutions',
  'activity',
  'schema',
];

function readInitialTab(): TabKey {
  if (typeof window === 'undefined') return 'overview';
  const hashKey = window.location.hash.replace(/^#\/?/, '').split('?')[0].toLowerCase();
  if ((VALID_TABS as readonly string[]).includes(hashKey)) {
    return hashKey as TabKey;
  }
  const pathKey = window.location.pathname.replace(/^\/+|\/+$/g, '').split('/')[0].toLowerCase();
  if ((VALID_TABS as readonly string[]).includes(pathKey)) {
    return pathKey as TabKey;
  }
  return 'overview';
}

export default function App() {
  const [activeTab, setActiveTab] = useState<TabKey>(readInitialTab);
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [notifOpen, setNotifOpen] = useState(false);
  const [globalSearch, setGlobalSearch] = useState('');

  const [overview, setOverview] = useState<FactoryOverviewData | null>(null);
  const [conversations, setConversations] = useState<ConversationSummary[]>([]);
  const [activeConversation, setActiveConversation] = useState<ConversationSession | null>(null);
  const [messages, setMessages] = useState<GuardianChatMessage[]>([]);
  const [pendingMachineContext, setPendingMachineContext] = useState<string | null>(null);
  const [pendingPrompt, setPendingPrompt] = useState<string | null>(null);

  const [investigations, setInvestigations] = useState<InvestigationRecord[]>([]);
  const [recommendations, setRecommendations] = useState<RecommendationRecord[]>([]);
  const [approvals, setApprovals] = useState<ApprovalItem[]>([]);
  const [resolutions, setResolutions] = useState<ResolutionRecord[]>([]);
  const [activities, setActivities] = useState<ActivityLogEntry[]>([]);
  const [technicians, setTechnicians] = useState<TechnicianProfile[]>([]);
  const [notifications, setNotifications] = useState<NotificationRecord[]>([]);

  // In-memory role Bearer token (never persisted to localStorage/sessionStorage)
  const [authToken, setAuthToken] = useState<string | null>(null);
  const authTokenRef = useRef<string | null>(null);
  authTokenRef.current = authToken;
  const [authStatus, setAuthStatus] = useState<ManagerAuthStatus>({
    authenticated: false,
    role: null,
    operatorName: null,
    mode: 'needs_setup',
    technicianMode: 'needs_setup',
  });

  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);

  const loadAll = useCallback(
    async (forceSchemaRefresh = false, targetConvId?: string | null) => {
      setRefreshing(true);
      try {
        const auth = await guardianApi.getAuthStatus(authToken);
        setAuthStatus(auth);

        // When auth enforcement is active and user has no session yet, do not hit protected endpoints
        if (auth.requireAuth && !auth.authenticated) {
          setTechnicians([]);
          setOverview(null);
          setConversations([]);
          setActiveConversation(null);
          setMessages([]);
          setInvestigations([]);
          setRecommendations([]);
          setApprovals([]);
          setResolutions([]);
          setActivities([]);
          setNotifications([]);
          if (authToken) {
            setAuthToken(null);
          }
          return;
        }

        const [ov, convList, inv, rec, apr, res, act, techRes, notifRes] = await Promise.all([
          guardianApi.getOverview(forceSchemaRefresh, authToken),
          guardianApi.getConversations(authToken),
          guardianApi.getInvestigations(authToken),
          guardianApi.getRecommendations(authToken),
          guardianApi.getApprovals(authToken),
          guardianApi.getResolutions(authToken),
          guardianApi.getActivities(undefined, authToken),
          guardianApi.getTechnicians(authToken).catch(() => ({ technicians: [] })),
          guardianApi.getNotifications(undefined, authToken).catch(() => ({ notifications: [], channels: [] })),
        ]);
        setOverview(ov);
        setConversations(convList.conversations);
        setInvestigations(inv.investigations);
        setRecommendations(rec.recommendations);
        setApprovals(apr.approvals);
        setResolutions(res.resolutions);
        setActivities(act.activities);
        setTechnicians(techRes.technicians);
        setNotifications(notifRes.notifications);

        const desiredId = targetConvId ?? activeConversation?.id ?? convList.conversations[0]?.id;
        if (desiredId) {
          const exists = convList.conversations.some((c) => c.id === desiredId);
          if (exists) {
            const fullConv = await guardianApi.getConversation(desiredId, authToken);
            setActiveConversation(fullConv);
            setMessages(fullConv.messages);
          } else if (convList.conversations[0]) {
            const first = await guardianApi.getConversation(convList.conversations[0].id, authToken);
            setActiveConversation(first);
            setMessages(first.messages);
          } else {
            setActiveConversation(null);
            setMessages([]);
          }
        } else {
          setActiveConversation(null);
          setMessages([]);
        }
      } catch (err) {
        if (err instanceof ApiError && err.status === 401) {
          setAuthToken(null);
          setAuthStatus((prev) => ({
            ...prev,
            authenticated: false,
            role: null,
            operatorName: null,
            userId: null,
            ragRole: null,
            factoryId: null,
            factoryScope: null,
            authSource: null,
            requireAuth: true,
          }));
        } else {
          console.error('[FactoryOps Guardian] Failed to load state:', err);
        }
      } finally {
        setLoading(false);
        setRefreshing(false);
      }
    },
    [authToken, activeConversation?.id]
  );

  const clearSessionState = useCallback(() => {
    authTokenRef.current = null;
    setAuthToken(null);
    setTechnicians([]);
    setOverview(null);
    setConversations([]);
    setActiveConversation(null);
    setMessages([]);
    setInvestigations([]);
    setRecommendations([]);
    setApprovals([]);
    setResolutions([]);
    setActivities([]);
    setNotifications([]);
    setAuthStatus((prev) => ({
      ...prev,
      authenticated: false,
      role: null,
      operatorName: null,
      userId: null,
      ragRole: null,
      factoryId: null,
      factoryScope: null,
      authSource: null,
    }));
  }, []);

  async function handleSignOut() {
    const currentToken = authTokenRef.current;
    if (currentToken) {
      await guardianApi.logoutManager(currentToken).catch(() => undefined);
    }
    clearSessionState();
  }

  // FactoryOps SSO iframe bridge (exact origin + window.parent source validation; never stores bridge JWT)
  useEffect(() => {
    const trustedOrigins = resolveTrustedParentOrigins(
      import.meta.env.VITE_TRUSTED_PARENT_ORIGIN as string | undefined
    );

    const controller = createSsoBridgeController({
      trustedOrigins,
      parentWindow: window.parent,
      selfWindow: window,
      loginWithBridgeToken: (token) => guardianApi.loginWithBridgeToken(token),
      onAuthenticated: (session) => {
        authTokenRef.current = session.token;
        setAuthToken(session.token);
        setAuthStatus(session);
      },
      onLogout: async () => {
        const currentToken = authTokenRef.current;
        if (currentToken) {
          await guardianApi.logoutManager(currentToken).catch(() => undefined);
        }
        clearSessionState();
      },
      onAuthError: () => {
        // Invalid or expired bridge token rejected by server — remain unauthenticated
      },
    });

    const onMessage = (event: MessageEvent) => {
      void controller.handleMessage(event);
    };

    window.addEventListener('message', onMessage);
    controller.sendReady();

    return () => {
      controller.dispose();
      window.removeEventListener('message', onMessage);
    };
  }, [clearSessionState]);

  useEffect(() => {
    const onHashChange = () => {
      setActiveTab(readInitialTab());
    };
    window.addEventListener('hashchange', onHashChange);
    return () => window.removeEventListener('hashchange', onHashChange);
  }, []);

  useEffect(() => {
    loadAll(false);
    // Intentionally run once on mount & when authToken changes
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [authToken]);

  const pendingApprovalCount = approvals.filter(
    (a) => a.status === 'pending' || a.status === 'revision_requested'
  ).length;
  const unreadNotifCount = notifications.filter((n) => !n.isRead).length;
  const activeWorkOrderCount = resolutions.filter((r) => r.workflowStatus !== 'verified').length;

  function handleNavigate(tab: string) {
    const nextTab = (VALID_TABS as readonly string[]).includes(tab) ? (tab as TabKey) : 'overview';
    setActiveTab(nextTab);
    try {
      const targetHash = nextTab === 'overview' ? '' : `#/${nextTab}`;
      if (window.location.hash !== targetHash) {
        window.history.replaceState(null, '', targetHash || window.location.pathname + window.location.search);
      }
    } catch {
      // ignore history errors inside restricted frames
    }
    setMobileNavOpen(false);
    setNotifOpen(false);
  }

  function handleGlobalSearchSubmit(e: React.FormEvent) {
    e.preventDefault();
    const q = globalSearch.trim();
    if (!q) return;
    setPendingPrompt(q);
    setPendingMachineContext('');
    setGlobalSearch('');
    setActiveTab('chat');
    setMobileNavOpen(false);
  }

  async function handleSelectConversation(id: string) {
    try {
      const conv = await guardianApi.getConversation(id, authToken);
      setActiveConversation(conv);
      setMessages(conv.messages);
    } catch (err) {
      console.error('[FactoryOps Guardian] Failed to switch conversation:', err);
    }
  }

  async function handleNewConversation() {
    try {
      const created = await guardianApi.createConversation({ title: 'New Operations Thread' }, authToken);
      setActiveConversation(created);
      setMessages([]);
      setConversations((prev) => [
        {
          id: created.id,
          title: created.title,
          activeMachine: created.activeMachine,
          lastInvestigationId: created.lastInvestigationId,
          summary: created.summary,
          messageCount: 0,
          createdAt: created.createdAt,
          updatedAt: created.updatedAt,
        },
        ...prev,
      ]);
    } catch (err) {
      console.error('[FactoryOps Guardian] Failed to create conversation:', err);
    }
  }

  async function handleDeleteConversation(id: string) {
    try {
      await guardianApi.deleteConversation(id, authToken);
      const remaining = conversations.filter((c) => c.id !== id);
      setConversations(remaining);
      if (remaining[0]) {
        const nextConv = await guardianApi.getConversation(remaining[0].id, authToken);
        setActiveConversation(nextConv);
        setMessages(nextConv.messages);
      } else {
        setActiveConversation(null);
        setMessages([]);
      }
    } catch (err) {
      console.error('[FactoryOps Guardian] Failed to delete conversation:', err);
    }
  }

  function handleFollowUp(machineId: string | null, prompt: string) {
    setPendingMachineContext(machineId ?? '');
    setPendingPrompt(prompt);
    setActiveTab('chat');
    setMobileNavOpen(false);
  }

  async function handleMarkRead(id: string) {
    try {
      await guardianApi.markNotificationRead(id, authToken);
      setNotifications((prev) =>
        prev.map((n) => (n.id === id ? { ...n, isRead: true } : n))
      );
    } catch {
      // ignore silently
    }
  }

  async function handleRetryNotif(id: string) {
    try {
      const updated = await guardianApi.retryNotification(id, authToken);
      setNotifications((prev) => prev.map((n) => (n.id === id ? updated : n)));
    } catch {
      // manager sign-in required
    }
  }

  const dbConnected = overview?.supabase.status === 'connected';
  const ragExternalVerified = overview?.rag.healthStage === 'authenticated' || Boolean(overview?.rag.authenticatedVerified);
  const ragHealthOnly = !ragExternalVerified && overview?.rag.healthStage === 'healthy';
  const hasSupabaseSops = Boolean(overview?.supabase.domainMapping.sops);
  const bellCount = unreadNotifCount;

  return (
    <div className="min-h-screen bg-[#FAFCF9] text-[#17212B] flex flex-col">
      {/* Top Two-Row FactoryOps Ecosystem Chrome */}
      <header className="sticky top-0 z-30 bg-white border-b border-[#E5EAE8]">
        {/* Row 1: Brand, Search, Status & Controls */}
        <div className="mx-auto flex h-16 max-w-[1600px] items-center justify-between gap-4 px-4 sm:px-6">
          {/* Left: Mobile Menu + Brand Wordmark + Context Badge */}
          <div className="flex items-center gap-3 min-w-0 shrink-0">
            <button
              onClick={() => setMobileNavOpen(true)}
              aria-label="Open navigation"
              className="lg:hidden inline-flex h-9 w-9 items-center justify-center rounded-lg border border-[#E5EAE8] bg-white text-[#64748B] hover:bg-[#F4F7F6] hover:text-[#17212B] transition-colors"
            >
              <Menu className="h-5 w-5" />
            </button>

            <button
              onClick={() => handleNavigate('overview')}
              className="flex items-center gap-2.5 text-left focus:outline-none focus-visible:ring-2 focus-visible:ring-[#087EAF] rounded-lg"
            >
              <span className="inline-flex h-9 w-9 items-center justify-center rounded-lg bg-[#087EAF] text-white shadow-xs shrink-0">
                <Shield className="h-5 w-5 stroke-[2]" />
              </span>
              <span className="flex items-baseline gap-1.5 whitespace-nowrap">
                <span className="text-[17px] font-bold tracking-tight text-[#17212B]">
                  FactoryOps
                </span>
                <span className="text-[13px] font-semibold text-[#087EAF]">Guardian</span>
              </span>
            </button>

            <div className="hidden xl:flex items-center gap-2.5 border-l border-[#E5EAE8] pl-3 ml-1">
              <div className="leading-tight">
                <p className="text-[12px] font-semibold text-[#17212B] whitespace-nowrap">
                  Master AI Agent Layer
                </p>
                <p className="text-[11px] text-[#64748B] flex items-center gap-1.5 whitespace-nowrap">
                  <span
                    className={`inline-block h-1.5 w-1.5 rounded-full ${
                      dbConnected ? 'bg-[#10B981]' : 'bg-[#F59E0B]'
                    }`}
                  />
                  {dbConnected
                    ? `Shared DB · ${overview?.supabase.tables.length ?? 0} tables`
                    : 'Awaiting DB Connection'}
                </p>
              </div>
            </div>
          </div>

          {/* Center: Clean Search Input matching FactoryOps header */}
          <form
            onSubmit={handleGlobalSearchSubmit}
            className="hidden md:flex flex-1 max-w-md mx-2"
          >
            <div className="relative w-full">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-[#94A3B8]" />
              <input
                type="text"
                value={globalSearch}
                onChange={(e) => setGlobalSearch(e.target.value)}
                placeholder="Ask Guardian about machines, work orders, incidents..."
                className="w-full rounded-lg border border-[#E5EAE8] bg-[#F4F7F6] pl-9 pr-14 py-2 text-[13px] text-[#17212B] placeholder:text-[#94A3B8] focus:bg-white focus:border-[#087EAF] focus:outline-none focus:ring-2 focus:ring-[#087EAF]/15 transition-colors"
              />
              <span className="pointer-events-none absolute right-2.5 top-1/2 -translate-y-1/2 rounded border border-[#E5EAE8] bg-white px-1.5 py-0.5 text-[10px] font-medium text-[#94A3B8]">
                Enter
              </span>
            </div>
          </form>

          {/* Right: Live Status Indicators, Notification Center Bell, Sync & Ask Guardian */}
          <div className="flex items-center gap-2 shrink-0">
            <div
              className={`hidden sm:inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] font-medium whitespace-nowrap ${
                dbConnected
                  ? 'border-[#A7F3D0] bg-[#ECFDF5] text-[#059669]'
                  : 'border-[#FDE68A] bg-[#FFFBEB] text-[#B45309]'
              }`}
            >
              <Database className="h-3.5 w-3.5" />
              {dbConnected ? 'Live Supabase' : 'DB Pending'}
            </div>

            <div
              className={`hidden 2xl:inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] font-medium whitespace-nowrap ${
                ragExternalVerified
                  ? 'border-[#A7F3D0] bg-[#ECFDF5] text-[#059669]'
                  : ragHealthOnly || hasSupabaseSops
                    ? 'border-[#BAE6FD] bg-[#EAF5FA] text-[#087EAF]'
                    : 'border-[#E5EAE8] bg-[#F4F7F6] text-[#64748B]'
              }`}
            >
              {ragExternalVerified
                ? 'External RAG'
                : ragHealthOnly
                  ? 'RAG Unverified'
                  : hasSupabaseSops
                    ? 'SOPs / Docs RAG'
                    : 'RAG Standby'}
            </div>

            {/* Notification Center Popover Trigger */}
            <div className="relative">
              <button
                onClick={() => setNotifOpen((v) => !v)}
                title="Open Notification Center"
                aria-label={`Open Notification Center (${bellCount} unread)`}
                className="relative inline-flex h-9 w-9 items-center justify-center rounded-lg border border-[#E5EAE8] bg-white text-[#64748B] hover:bg-[#F4F7F6] hover:text-[#17212B] transition-colors shrink-0"
              >
                <Bell className="h-4 w-4" />
                {bellCount > 0 && (
                  <span className="absolute -top-1 -right-1 inline-flex h-4 min-w-[16px] items-center justify-center rounded-full bg-[#F43F5E] px-1 font-mono text-[10px] font-semibold text-white tabular-nums">
                    {bellCount > 9 ? '9+' : bellCount}
                  </span>
                )}
              </button>

              {notifOpen && (
                <div className="absolute right-0 mt-2 w-80 sm:w-96 rounded-xl border border-[#E5EAE8] bg-white shadow-xl z-50 overflow-hidden">
                  <div className="flex items-center justify-between border-b border-[#E5EAE8] px-4 py-3">
                    <div>
                      <p className="text-[13px] font-semibold text-[#17212B]">Notification Center</p>
                      <p className="text-[11px] text-[#64748B]">
                        {unreadNotifCount} unread · In-app &amp; Supabase synced
                      </p>
                    </div>
                    <button
                      onClick={() => setNotifOpen(false)}
                      className="rounded p-1 text-[#64748B] hover:bg-[#F4F7F6]"
                    >
                      <X className="h-4 w-4" />
                    </button>
                  </div>

                  <div className="max-h-80 overflow-y-auto divide-y divide-[#E5EAE8]">
                    {notifications.length === 0 ? (
                      <div className="px-4 py-8 text-center text-[12px] text-[#64748B]">
                        No notifications yet. Technician assignments and monitoring alerts appear here.
                      </div>
                    ) : (
                      notifications.slice(0, 12).map((n) => (
                        <div
                          key={n.id}
                          className={`px-4 py-3 text-[12px] space-y-1 ${n.isRead ? 'bg-white' : 'bg-[#EAF5FA]/40'}`}
                        >
                          <div className="flex items-start justify-between gap-2">
                            <p className="font-semibold text-[#17212B] leading-snug">{n.title}</p>
                            <span
                              className={`rounded-full border px-1.5 py-0.5 text-[10px] font-semibold shrink-0 ${
                                n.status === 'failed'
                                  ? 'border-[#FECDD3] bg-[#FFF1F2] text-[#E11D48]'
                                  : 'border-[#BAE6FD] bg-[#EAF5FA] text-[#087EAF]'
                              }`}
                            >
                              {n.recipientRole}
                            </span>
                          </div>
                          <p className="text-[#475569] leading-snug">{n.message}</p>
                          <div className="flex items-center justify-between pt-1 text-[11px] text-[#94A3B8]">
                            <span>
                              {n.recipientName}
                              {n.supabaseSynced ? ' · DB synced' : n.status === 'failed' ? ' · Failed' : ''}
                            </span>
                            <div className="flex items-center gap-2">
                              {n.status === 'failed' && authStatus.role === 'manager' && (
                                <button
                                  onClick={() => handleRetryNotif(n.id)}
                                  className="inline-flex items-center gap-1 font-semibold text-[#E11D48] hover:underline"
                                >
                                  <RotateCcw className="h-3 w-3" />
                                  Retry
                                </button>
                              )}
                              {!n.isRead && (
                                <button
                                  onClick={() => handleMarkRead(n.id)}
                                  className="font-semibold text-[#087EAF] hover:underline"
                                >
                                  Mark read
                                </button>
                              )}
                            </div>
                          </div>
                        </div>
                      ))
                    )}
                  </div>

                  <div className="flex items-center justify-between border-t border-[#E5EAE8] bg-[#FAFCF9] px-4 py-2.5 text-[12px]">
                    <button
                      onClick={() => handleNavigate('technician')}
                      className="font-medium text-[#087EAF] hover:underline"
                    >
                      Technician Workspace
                    </button>
                    <button
                      onClick={() => handleNavigate('approvals')}
                      className="font-medium text-[#475569] hover:text-[#17212B]"
                    >
                      Approval Center ({pendingApprovalCount})
                    </button>
                  </div>
                </div>
              )}
            </div>

            <button
              onClick={() => loadAll(activeTab === 'schema')}
              disabled={refreshing}
              className="inline-flex items-center gap-1.5 rounded-lg border border-[#E5EAE8] bg-white px-3 py-2 text-[12px] font-medium text-[#17212B] hover:bg-[#F4F7F6] disabled:opacity-50 transition-colors whitespace-nowrap shrink-0"
            >
              <RefreshCw className={`h-3.5 w-3.5 text-[#64748B] ${refreshing ? 'animate-spin' : ''}`} />
              <span className="hidden sm:inline">Sync State</span>
            </button>

            {activeTab !== 'chat' && (
              <button
                onClick={() => handleNavigate('chat')}
                className="hidden sm:inline-flex items-center gap-1.5 rounded-lg bg-[#087EAF] px-3.5 py-2 text-[12px] font-medium text-white shadow-xs hover:bg-[#086B96] transition-colors whitespace-nowrap shrink-0"
              >
                <Activity className="h-3.5 w-3.5" />
                Ask Guardian
              </button>
            )}

            <button
              onClick={() => handleNavigate(authStatus.role === 'technician' ? 'technician' : 'approvals')}
              title={
                authStatus.authenticated
                  ? `Signed in as ${authStatus.operatorName} (${authStatus.role})`
                  : 'Sign in for manager or technician controls'
              }
              className="hidden lg:inline-flex items-center gap-2 rounded-lg border border-transparent pl-2 pr-1.5 py-1 hover:bg-[#F4F7F6] transition-colors shrink-0"
            >
              <span className="inline-flex h-8 w-8 items-center justify-center rounded-full bg-[#17212B] text-[11px] font-semibold text-white shrink-0">
                {(authStatus.operatorName || 'FG')
                  .split(' ')
                  .map((p) => p[0])
                  .join('')
                  .slice(0, 2)
                  .toUpperCase()}
              </span>
              <span className="text-left leading-tight hidden xl:block">
                <span className="block text-[12px] font-semibold text-[#17212B] max-w-[130px] truncate">
                  {authStatus.authenticated ? authStatus.operatorName : 'Guest Operator'}
                </span>
                <span className="block text-[10px] font-medium text-[#087EAF]">
                  {authStatus.authenticated
                    ? authStatus.role === 'technician'
                      ? 'Technician Session'
                      : 'Manager Verified'
                    : 'Sign In for Approvals'}
                </span>
              </span>
            </button>

            {authStatus.authenticated && (
              <button
                onClick={handleSignOut}
                title="Sign out"
                aria-label="Sign out"
                className="hidden lg:inline-flex h-9 w-9 items-center justify-center rounded-lg border border-[#E5EAE8] bg-white text-[#64748B] hover:bg-[#FFF1F2] hover:border-[#FECDD3] hover:text-[#E11D48] transition-colors shrink-0"
              >
                <LogOut className="h-4 w-4" />
              </button>
            )}
          </div>
        </div>

        {/* Row 2: Horizontal FactoryOps-Style Navigation Strip */}
        <nav
          aria-label="Primary navigation"
          className="hidden lg:block border-t border-[#E5EAE8] bg-white"
        >
          <div className="mx-auto flex max-w-[1600px] items-center gap-1 overflow-x-auto px-4 sm:px-6 py-2">
            {NAV_ITEMS.map((item) => {
              const Icon = item.icon;
              const active = activeTab === item.key;
              const count =
                item.key === 'approvals'
                  ? pendingApprovalCount
                  : item.key === 'technician'
                    ? activeWorkOrderCount
                    : 0;
              return (
                <button
                  key={item.key}
                  onClick={() => handleNavigate(item.key)}
                  className={`inline-flex items-center gap-2 rounded-lg px-3 py-1.5 text-[14px] font-medium transition-colors whitespace-nowrap shrink-0 ${
                    active
                      ? 'bg-[#EAF5FA] text-[#087EAF]'
                      : 'text-[#475569] hover:bg-[#F4F7F6] hover:text-[#17212B]'
                  }`}
                >
                  <Icon
                    className={`h-4 w-4 shrink-0 ${active ? 'text-[#087EAF]' : 'text-[#64748B]'}`}
                  />
                  <span>{item.label}</span>
                  {count > 0 && (
                    <span
                      className={`ml-0.5 rounded-full px-1.5 py-0.5 font-mono text-[10px] font-semibold tabular-nums ${
                        active
                          ? 'bg-[#087EAF] text-white'
                          : item.key === 'approvals'
                            ? 'bg-[#FFFBEB] text-[#B45309] border border-[#FDE68A]'
                            : 'bg-[#EAF5FA] text-[#087EAF] border border-[#BAE6FD]'
                      }`}
                    >
                      {count}
                    </span>
                  )}
                </button>
              );
            })}
          </div>
        </nav>
      </header>

      {/* Mobile Navigation Drawer */}
      {mobileNavOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div
            className="fixed inset-0 bg-[#17212B]/35 backdrop-blur-[1px]"
            onClick={() => setMobileNavOpen(false)}
            aria-hidden="true"
          />
          <aside className="relative z-10 flex w-72 max-w-[85vw] flex-col bg-white border-r border-[#E5EAE8] shadow-xl">
            <div className="flex h-16 items-center justify-between px-4 border-b border-[#E5EAE8]">
              <div className="flex items-center gap-2">
                <span className="inline-flex h-8 w-8 items-center justify-center rounded-lg bg-[#087EAF] text-white">
                  <Shield className="h-4 w-4" />
                </span>
                <span className="text-[15px] font-bold text-[#17212B]">
                  FactoryOps <span className="text-[#087EAF] font-semibold">Guardian</span>
                </span>
              </div>
              <button
                onClick={() => setMobileNavOpen(false)}
                aria-label="Close navigation"
                className="rounded-lg p-1.5 text-[#64748B] hover:bg-[#F4F7F6] hover:text-[#17212B]"
              >
                <X className="h-5 w-5" />
              </button>
            </div>

            <form onSubmit={handleGlobalSearchSubmit} className="p-3 border-b border-[#E5EAE8]">
              <div className="relative">
                <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-[#94A3B8]" />
                <input
                  type="text"
                  value={globalSearch}
                  onChange={(e) => setGlobalSearch(e.target.value)}
                  placeholder="Ask Guardian..."
                  className="w-full rounded-lg border border-[#E5EAE8] bg-[#F4F7F6] pl-9 pr-3 py-2 text-[13px] text-[#17212B] placeholder:text-[#94A3B8] focus:bg-white focus:border-[#087EAF] focus:outline-none"
                />
              </div>
            </form>

            <nav className="flex-1 px-3 py-3 space-y-1 overflow-y-auto">
              {NAV_ITEMS.map((item) => {
                const Icon = item.icon;
                const active = activeTab === item.key;
                return (
                  <button
                    key={item.key}
                    onClick={() => handleNavigate(item.key)}
                    className={`flex w-full items-center justify-between rounded-lg px-3 py-2.5 text-[14px] font-medium transition-colors ${
                      active
                        ? 'bg-[#EAF5FA] text-[#087EAF]'
                        : 'text-[#475569] hover:bg-[#F4F7F6] hover:text-[#17212B]'
                    }`}
                  >
                    <span className="flex items-center gap-3">
                      <Icon
                        className={`h-4 w-4 shrink-0 ${active ? 'text-[#087EAF]' : 'text-[#64748B]'}`}
                      />
                      <span>{item.label}</span>
                    </span>
                    {item.key === 'approvals' && pendingApprovalCount > 0 && (
                      <span className="rounded-full bg-[#FFFBEB] border border-[#FDE68A] px-1.5 py-0.5 font-mono text-[10px] font-semibold tabular-nums text-[#B45309]">
                        {pendingApprovalCount}
                      </span>
                    )}
                  </button>
                );
              })}
            </nav>

            <div className="border-t border-[#E5EAE8] px-4 py-3 text-[12px] text-[#64748B] space-y-1.5 bg-[#FAFCF9]">
              <div className="flex items-center justify-between">
                <span>Shared Supabase</span>
                <span className={dbConnected ? 'text-[#10B981] font-semibold' : 'text-[#F59E0B] font-semibold'}>
                  {dbConnected ? 'Connected' : 'Pending'}
                </span>
              </div>
              <div className="flex items-center justify-between">
                <span>Knowledge (RAG)</span>
                <span
                  className={
                    ragExternalVerified
                      ? 'text-[#10B981] font-semibold'
                      : ragHealthOnly || hasSupabaseSops
                        ? 'text-[#087EAF] font-semibold'
                        : 'text-[#94A3B8]'
                  }
                >
                  {ragExternalVerified
                    ? 'External RAG'
                    : ragHealthOnly
                      ? 'RAG Unverified'
                      : hasSupabaseSops
                        ? 'DB SOPs/Docs'
                        : 'Standby'}
                </span>
              </div>
            </div>
          </aside>
        </div>
      )}

      {/* Main Content Workspace */}
      <main className="flex-1 mx-auto w-full max-w-[1600px] px-4 sm:px-6 py-5 sm:py-6">
        {!loading && authStatus.requireAuth && !authStatus.authenticated ? (
          <AuthGateView
            authStatus={authStatus}
            onAuthenticated={(token, status) => {
              setAuthToken(token);
              setAuthStatus(status);
            }}
          />
        ) : (
          <>
        {activeTab === 'overview' && (
          <GuardianDashboard
            overview={overview}
            loading={loading}
            onRefresh={() => loadAll(true)}
            onNavigate={handleNavigate}
          />
        )}

        {activeTab === 'chat' && (
          <GuardianChat
            conversations={conversations}
            activeConversation={activeConversation}
            messages={messages}
            machines={overview?.machinesSnapshot.map((m) => ({ id: m.id, name: m.name })) ?? []}
            mlConfigured={overview?.ml.state === 'connected'}
            authStatus={authStatus}
            authToken={authToken}
            pendingMachineContext={pendingMachineContext}
            pendingPrompt={pendingPrompt}
            onConsumePendingContext={() => {
              setPendingMachineContext(null);
              setPendingPrompt(null);
            }}
            onSelectConversation={handleSelectConversation}
            onNewConversation={handleNewConversation}
            onDeleteConversation={handleDeleteConversation}
            onMessagesChange={setMessages}
            onAfterRun={(updatedConv) => {
              setActiveConversation(updatedConv);
              loadAll(false, updatedConv.id);
            }}
            onNavigate={handleNavigate}
          />
        )}

        {activeTab === 'investigations' && (
          <InvestigationsView
            investigations={investigations}
            onNavigate={handleNavigate}
            onFollowUp={handleFollowUp}
          />
        )}

        {activeTab === 'recommendations' && (
          <RecommendationsView
            recommendations={recommendations}
            onNavigate={handleNavigate}
          />
        )}

        {activeTab === 'approvals' && (
          <ApprovalCenterView
            approvals={approvals}
            technicians={technicians}
            authStatus={authStatus}
            authToken={authToken}
            onAuthChange={(token, status) => {
              setAuthToken(token);
              setAuthStatus(status);
            }}
            onRefresh={() => loadAll(false)}
          />
        )}

        {activeTab === 'technician' && (
          <TechnicianWorkspaceView
            workOrders={resolutions}
            technicians={technicians}
            authStatus={authStatus}
            authToken={authToken}
            onAuthChange={(token, status) => {
              setAuthToken(token);
              setAuthStatus(status);
            }}
            onRefresh={() => loadAll(false)}
          />
        )}

        {activeTab === 'resolutions' && (
          <ResolutionTrackingView
            resolutions={resolutions}
            technicians={technicians}
            authStatus={authStatus}
            authToken={authToken}
            onRefresh={() => loadAll(false)}
            onNavigate={handleNavigate}
            onFollowUp={handleFollowUp}
          />
        )}

        {activeTab === 'activity' && <ActivityHistoryView activities={activities} />}

        {activeTab === 'schema' && (
          <SchemaIntegrationsView
            overview={overview}
            refreshing={refreshing}
            authStatus={authStatus}
            authToken={authToken}
            onRefreshSchema={() => loadAll(true)}
          />
        )}
          </>
        )}
      </main>
    </div>
  );
}
