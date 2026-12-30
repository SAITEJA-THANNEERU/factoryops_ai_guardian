import { useCallback, useEffect, useRef, useState } from 'react';
import {
  Bell,
  CheckSquare,
  ClipboardCheck,
  Database,
  History,
  LayoutGrid,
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
import {
  ALL_NAV_TABS,
  getAllowedNavTabs,
  getRoleDisplayLabel,
  isNavTabAllowed,
  resolveRoleCapabilities,
  type NavTabKey,
} from './utils/rbac';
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

type TabKey = NavTabKey;

const NAV_ITEMS: Array<{ key: TabKey; label: string; icon: typeof LayoutGrid }> = [
  { key: 'overview', label: 'Overview', icon: LayoutGrid },
  { key: 'chat', label: 'Guardian Chat', icon: MessageSquare },
  { key: 'investigations', label: 'Investigations', icon: SearchCode },
  { key: 'recommendations', label: 'Recommendations', icon: Lightbulb },
  { key: 'approvals', label: 'Approval Center', icon: CheckSquare },
  { key: 'technician', label: 'Technician Workspace', icon: Wrench },
  { key: 'resolutions', label: 'Resolution Tracking', icon: ClipboardCheck },
  { key: 'activity', label: 'Activity History', icon: History },
  { key: 'schema', label: 'Schema & Integrations', icon: Database },
];

const VALID_TABS: readonly TabKey[] = ALL_NAV_TABS;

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
  const [techWorkOrders, setTechWorkOrders] = useState<ResolutionRecord[]>([]);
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
          setTechWorkOrders([]);
          setActivities([]);
          setNotifications([]);
          if (authToken) {
            setAuthToken(null);
          }
          return;
        }

        const effectiveCaps =
          auth.authenticated
            ? auth.permissions ?? resolveRoleCapabilities(auth.ragRole, auth.authSource, auth.factoryScope)
            : null;

        const canFetchRecommendations = !effectiveCaps || effectiveCaps.canViewRecommendations;
        const canFetchApprovals = !effectiveCaps || effectiveCaps.canViewApprovals;
        const canFetchResolutions = !effectiveCaps || effectiveCaps.canViewResolutions;
        const canFetchTechWos = !effectiveCaps || effectiveCaps.canViewTechnicianWorkspace;
        const canFetchTechProfiles = !effectiveCaps || effectiveCaps.canAssignTechnicians;

        const [ov, convList, inv, rec, apr, res, techWoRes, act, techRes, notifRes] = await Promise.all([
          guardianApi.getOverview(forceSchemaRefresh, authToken),
          guardianApi.getConversations(authToken),
          guardianApi.getInvestigations(authToken),
          canFetchRecommendations
            ? guardianApi.getRecommendations(authToken).catch(() => ({ recommendations: [] }))
            : Promise.resolve({ recommendations: [] }),
          canFetchApprovals
            ? guardianApi.getApprovals(authToken).catch(() => ({ approvals: [] }))
            : Promise.resolve({ approvals: [] }),
          canFetchResolutions
            ? guardianApi.getResolutions(authToken).catch(() => ({ resolutions: [] }))
            : Promise.resolve({ resolutions: [] }),
          canFetchTechWos
            ? guardianApi.getTechnicianWorkOrders(authToken).catch(() => ({ workOrders: [] }))
            : Promise.resolve({ workOrders: [] }),
          guardianApi.getActivities(undefined, authToken),
          canFetchTechProfiles
            ? guardianApi.getTechnicians(authToken).catch(() => ({ technicians: [] }))
            : Promise.resolve({ technicians: [] }),
          guardianApi.getNotifications(undefined, authToken).catch(() => ({ notifications: [], channels: [] })),
        ]);
        setOverview(ov);
        setConversations(convList.conversations);
        setInvestigations(inv.investigations);
        setRecommendations(rec.recommendations);
        setApprovals(apr.approvals);
        setResolutions(res.resolutions);
        setTechWorkOrders(techWoRes.workOrders);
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
    setTechWorkOrders([]);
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
      permissions: undefined,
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

  const effectiveRagRole = authStatus.authenticated ? authStatus.ragRole : null;
  const effectiveFallbackRole = authStatus.authenticated ? authStatus.role : null;
  const allowedTabKeys = getAllowedNavTabs(effectiveRagRole, effectiveFallbackRole);
  const visibleNavItems = NAV_ITEMS.filter((item) => allowedTabKeys.includes(item.key));
  const permissions = authStatus.authenticated
    ? authStatus.permissions ??
      resolveRoleCapabilities(authStatus.ragRole, authStatus.authSource, authStatus.factoryScope)
    : resolveRoleCapabilities(null, null, null);

  useEffect(() => {
    if (!authStatus.authenticated) return;
    if (!isNavTabAllowed(activeTab, effectiveRagRole, effectiveFallbackRole)) {
      setActiveTab('overview');
      try {
        window.history.replaceState(null, '', window.location.pathname + window.location.search);
      } catch {
        // ignore history errors inside restricted frames
      }
    }
  }, [activeTab, authStatus.authenticated, effectiveRagRole, effectiveFallbackRole]);

  const pendingApprovalCount = approvals.filter(
    (a) => a.status === 'pending' || a.status === 'revision_requested'
  ).length;
  const unreadNotifCount = notifications.filter((n) => !n.isRead).length;
  const activeWorkOrderCount = techWorkOrders.filter((r) => r.workflowStatus !== 'verified').length;

  function handleNavigate(tab: string) {
    const requested = (VALID_TABS as readonly string[]).includes(tab) ? (tab as TabKey) : 'overview';
    const nextTab = isNavTabAllowed(requested, effectiveRagRole, effectiveFallbackRole)
      ? requested
      : 'overview';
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

  const signedInSummary = authStatus.authenticated
    ? `Signed in as ${authStatus.operatorName || 'Operator'} (${getRoleDisplayLabel(authStatus.ragRole, authStatus.role)})`
    : 'Guest Operator · Sign in via FactoryOps';

  return (
    <div className="min-h-screen bg-[#FAFCF9] text-[#17212B] flex flex-col">
      {/* Unified Two-Row FactoryOps Guardian Header & Module Navigation Card */}
      <header className="sticky top-0 z-30 mx-auto w-full max-w-[1600px] px-3 sm:px-6 pt-3 pb-1">
        <div className="rounded-2xl border border-[#C6E2F0] bg-white shadow-[0_6px_22px_-8px_rgba(8,126,175,0.16),0_2px_6px_-2px_rgba(15,23,42,0.05)]">
          {/* Row 1 — Guardian Header */}
          <div className="flex min-h-[72px] items-center justify-between gap-2.5 sm:gap-3 rounded-t-2xl bg-gradient-to-r from-[#E6F4FB] via-[#F4FAFD] to-[#E8F5FC] px-3 sm:px-5 py-2.5">
            {/* Left: Mobile Menu + Shield Branding + Signed-In User + Master AI Agent Layer */}
            <div className="flex items-center gap-2.5 sm:gap-3 min-w-0 shrink-0">
              <button
                onClick={() => setMobileNavOpen(true)}
                aria-label="Open navigation"
                className="lg:hidden inline-flex h-10 w-10 items-center justify-center rounded-xl border border-[#CBE0EC] bg-white text-[#475569] shadow-[0_1px_2px_rgba(15,23,42,0.04)] hover:bg-[#F8FAFC] hover:text-[#0F172A] transition-colors shrink-0"
              >
                <Menu className="h-5 w-5" />
              </button>

              <div className="flex items-center gap-2.5 sm:gap-3 min-w-0">
                <button
                  onClick={() => handleNavigate('overview')}
                  aria-label="FactoryOps Guardian Home"
                  className="inline-flex h-11 w-11 items-center justify-center rounded-xl bg-gradient-to-b from-[#0A8BC0] to-[#06709C] text-white shadow-[0_3px_10px_-2px_rgba(8,126,175,0.45)] hover:from-[#087EAF] hover:to-[#055F85] transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-[#087EAF] shrink-0"
                >
                  <Shield className="h-5 w-5 stroke-[2]" />
                </button>
                <div className="min-w-0 leading-tight">
                  <button
                    onClick={() => handleNavigate('overview')}
                    className="flex items-baseline gap-1.5 whitespace-nowrap text-left focus:outline-none focus-visible:ring-2 focus-visible:ring-[#087EAF] rounded"
                  >
                    <span className="text-[17px] sm:text-[18px] font-bold tracking-tight text-[#0F172A]">
                      FactoryOps
                    </span>
                    <span className="text-[17px] sm:text-[18px] font-bold tracking-tight text-[#087EAF]">
                      Guardian
                    </span>
                  </button>
                  <button
                    onClick={() =>
                      handleNavigate(
                        isNavTabAllowed('approvals', effectiveRagRole, effectiveFallbackRole)
                          ? 'approvals'
                          : isNavTabAllowed('technician', effectiveRagRole, effectiveFallbackRole)
                            ? 'technician'
                            : 'overview'
                      )
                    }
                    title={signedInSummary}
                    className="block max-w-[190px] sm:max-w-[260px] truncate text-left text-[11.5px] sm:text-[12px] font-medium text-[#475569] hover:text-[#087EAF] transition-colors mt-0.5"
                  >
                    {signedInSummary}
                  </button>
                </div>
              </div>

              <span className="hidden xl:block h-9 w-px bg-[#CBE0EC] mx-1 shrink-0" aria-hidden="true" />

              <div className="hidden xl:flex flex-col leading-tight shrink-0">
                <p className="text-[13px] font-semibold text-[#0F172A] whitespace-nowrap">
                  Master AI Agent Layer
                </p>
                <p className="text-[12px] font-medium text-[#475569] flex items-center gap-1.5 whitespace-nowrap mt-0.5">
                  <span
                    className={`inline-block h-2 w-2 rounded-full shrink-0 ${
                      dbConnected ? 'bg-[#10B981]' : 'bg-[#F59E0B]'
                    }`}
                  />
                  {dbConnected
                    ? `Shared DB · ${overview?.supabase.tables.length ?? 0} tables`
                    : 'Awaiting DB Connection'}
                </p>
              </div>
            </div>

            {/* Center: Guardian Search Field */}
            <form
              onSubmit={handleGlobalSearchSubmit}
              className="hidden md:flex flex-1 min-w-[180px] max-w-[360px] mx-1"
            >
              <div className="relative w-full">
                <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-[#64748B]" />
                <input
                  type="text"
                  value={globalSearch}
                  onChange={(e) => setGlobalSearch(e.target.value)}
                  placeholder="Ask Guardian about machines, work orders, incidents..."
                  className="w-full h-10 rounded-xl border border-[#D4E4EE] bg-white pl-9 pr-14 text-[13px] text-[#0F172A] placeholder:text-[#64748B] shadow-[0_1px_2px_rgba(15,23,42,0.03)] focus:border-[#087EAF] focus:outline-none focus:ring-2 focus:ring-[#087EAF]/15 transition-colors"
                />
                <span className="pointer-events-none absolute right-2.5 top-1/2 -translate-y-1/2 rounded-md border border-[#E2E8F0] bg-[#F8FAFC] px-1.5 py-0.5 text-[11px] font-medium text-[#475569]">
                  Enter
                </span>
              </div>
            </form>

            {/* Right: Live Supabase Indicator, Notifications, Sync State, Reload & Sign Out */}
            <div className="flex items-center gap-1.5 sm:gap-2 shrink-0">
              <div
                className={`hidden sm:inline-flex h-9 items-center gap-1.5 rounded-full border px-3 text-[12px] font-semibold whitespace-nowrap ${
                  dbConnected
                    ? 'border-[#A7F3D0] bg-[#ECFDF5] text-[#059669]'
                    : 'border-[#FDE68A] bg-[#FFFBEB] text-[#B45309]'
                }`}
              >
                <Database className="h-3.5 w-3.5 shrink-0" />
                <span>{dbConnected ? 'Live Supabase' : 'DB Pending'}</span>
              </div>

              {/* Notification Center Popover Trigger */}
              <div className="relative">
                <button
                  onClick={() => setNotifOpen((v) => !v)}
                  title="Open Notification Center"
                  aria-label={`Open Notification Center (${bellCount} unread)`}
                  className="relative inline-flex h-10 w-10 items-center justify-center rounded-xl border border-[#D4E4EE] bg-white text-[#1E293B] shadow-[0_1px_2px_rgba(15,23,42,0.04)] hover:bg-[#F8FAFC] hover:text-[#087EAF] transition-colors shrink-0"
                >
                  <Bell className="h-4 w-4" />
                  {bellCount > 0 && (
                    <span className="absolute -top-1.5 -right-1.5 inline-flex h-[18px] min-w-[18px] items-center justify-center rounded-full bg-[#EF4444] px-1 text-[10px] font-bold text-white shadow-xs tabular-nums">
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
                                {n.status === 'failed' && permissions.canManageNotifications && (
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

                    {(isNavTabAllowed('technician', effectiveRagRole, effectiveFallbackRole) ||
                      isNavTabAllowed('approvals', effectiveRagRole, effectiveFallbackRole)) && (
                      <div className="flex items-center justify-between border-t border-[#E5EAE8] bg-[#FAFCF9] px-4 py-2.5 text-[12px]">
                        {isNavTabAllowed('technician', effectiveRagRole, effectiveFallbackRole) ? (
                          <button
                            onClick={() => handleNavigate('technician')}
                            className="font-medium text-[#087EAF] hover:underline"
                          >
                            Technician Workspace
                          </button>
                        ) : (
                          <span />
                        )}
                        {isNavTabAllowed('approvals', effectiveRagRole, effectiveFallbackRole) && (
                          <button
                            onClick={() => handleNavigate('approvals')}
                            className="font-medium text-[#475569] hover:text-[#17212B]"
                          >
                            Approval Center ({pendingApprovalCount})
                          </button>
                        )}
                      </div>
                    )}
                  </div>
                )}
              </div>

              <button
                onClick={() => loadAll(activeTab === 'schema')}
                disabled={refreshing}
                title="Sync State"
                aria-label="Sync State"
                className="inline-flex h-10 items-center gap-1.5 rounded-xl border border-[#D4E4EE] bg-white px-2.5 sm:px-3.5 text-[13px] font-semibold text-[#0F172A] shadow-[0_1px_2px_rgba(15,23,42,0.04)] hover:bg-[#F8FAFC] disabled:opacity-50 transition-colors whitespace-nowrap shrink-0"
              >
                <RefreshCw className={`h-3.5 w-3.5 text-[#334155] ${refreshing ? 'animate-spin' : ''}`} />
                <span className="hidden sm:inline">Sync State</span>
              </button>

              <button
                onClick={() => loadAll(true)}
                disabled={refreshing}
                title="Reload Guardian data and schema"
                aria-label="Reload"
                className="inline-flex h-10 items-center gap-1.5 rounded-xl border border-[#D4E4EE] bg-white px-2.5 sm:px-3.5 text-[13px] font-semibold text-[#0F172A] shadow-[0_1px_2px_rgba(15,23,42,0.04)] hover:bg-[#F8FAFC] disabled:opacity-50 transition-colors whitespace-nowrap shrink-0"
              >
                <RotateCcw className={`h-3.5 w-3.5 text-[#334155] ${refreshing ? 'animate-spin' : ''}`} />
                <span className="hidden sm:inline">Reload</span>
              </button>

              {authStatus.authenticated && (
                <button
                  onClick={handleSignOut}
                  title="Sign out"
                  aria-label="Sign out"
                  className="hidden sm:inline-flex h-10 w-10 items-center justify-center rounded-xl border border-[#D4E4EE] bg-white text-[#475569] shadow-[0_1px_2px_rgba(15,23,42,0.04)] hover:bg-[#FFF1F2] hover:border-[#FECDD3] hover:text-[#E11D48] transition-colors shrink-0"
                >
                  <LogOut className="h-4 w-4" />
                </button>
              )}
            </div>
          </div>

          {/* Row 2 — Role-Based Module Navigation */}
          <nav
            aria-label="Primary navigation"
            className="hidden lg:block rounded-b-2xl border-t border-[#D8EBF4] bg-white"
          >
            <div className="flex items-center gap-0.5 xl:gap-1 overflow-x-auto px-2.5 xl:px-3 py-2">
              {visibleNavItems.map((item) => {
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
                    className={`inline-flex h-9 items-center gap-1.5 rounded-xl border px-2 xl:px-2.5 2xl:px-3 text-[12px] xl:text-[12.5px] 2xl:text-[13px] transition-colors whitespace-nowrap shrink-0 ${
                      active
                        ? 'border-[#BAE6FD]/80 bg-[#E0F2FE] font-semibold text-[#0369A1] shadow-[0_1px_2px_rgba(8,126,175,0.08)]'
                        : 'border-transparent bg-transparent font-medium text-[#1E293B] hover:bg-[#F1F5F9] hover:text-[#0F172A]'
                    }`}
                  >
                    <Icon
                      className={`h-3.5 w-3.5 xl:h-4 xl:w-4 shrink-0 ${active ? 'text-[#087EAF]' : 'text-[#475569]'}`}
                    />
                    <span>{item.label}</span>
                    {count > 0 && (
                      <span
                        className={`ml-0.5 inline-flex h-[18px] min-w-[18px] xl:h-5 xl:min-w-[20px] items-center justify-center rounded-full px-1.5 text-[10.5px] xl:text-[11px] font-semibold tabular-nums ${
                          item.key === 'approvals'
                            ? 'border border-[#FDE68A] bg-[#FEF3C7] text-[#B45309]'
                            : 'border border-[#BAE6FD] bg-[#E0F2FE] text-[#0369A1]'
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
        </div>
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
              {visibleNavItems.map((item) => {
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
                    {count > 0 && (
                      <span
                        className={`rounded-full border px-1.5 py-0.5 font-mono text-[10px] font-semibold tabular-nums ${
                          item.key === 'approvals'
                            ? 'bg-[#FFFBEB] border-[#FDE68A] text-[#B45309]'
                            : 'bg-[#E0F2FE] border-[#BAE6FD] text-[#0369A1]'
                        }`}
                      >
                        {count}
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
            authStatus={authStatus}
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

        {activeTab === 'recommendations' &&
          isNavTabAllowed('recommendations', effectiveRagRole, effectiveFallbackRole) && (
            <RecommendationsView
              recommendations={recommendations}
              authStatus={authStatus}
              onNavigate={handleNavigate}
            />
          )}

        {activeTab === 'approvals' &&
          isNavTabAllowed('approvals', effectiveRagRole, effectiveFallbackRole) && (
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

        {activeTab === 'technician' &&
          isNavTabAllowed('technician', effectiveRagRole, effectiveFallbackRole) && (
            <TechnicianWorkspaceView
              workOrders={techWorkOrders}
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

        {activeTab === 'resolutions' &&
          isNavTabAllowed('resolutions', effectiveRagRole, effectiveFallbackRole) && (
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

        {activeTab === 'schema' &&
          isNavTabAllowed('schema', effectiveRagRole, effectiveFallbackRole) && (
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
