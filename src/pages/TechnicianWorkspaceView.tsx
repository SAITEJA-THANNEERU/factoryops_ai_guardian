import { useState } from 'react';
import {
  BookOpen,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Clock,
  Lock,
  LogOut,
  PauseCircle,
  PlayCircle,
  ShieldAlert,
  Wrench,
} from 'lucide-react';
import type {
  ManagerAuthStatus,
  ResolutionRecord,
  TechnicianProfile,
  WorkOrderWorkflowStatus,
} from '../types/guardian';
import { guardianApi } from '../services/guardianApi';
import {
  getRoleDisplayLabel,
  isValidTechTransition,
  resolveRoleCapabilities,
} from '../utils/rbac';

interface TechnicianWorkspaceViewProps {
  workOrders: ResolutionRecord[];
  technicians: TechnicianProfile[];
  authStatus: ManagerAuthStatus;
  authToken: string | null;
  onAuthChange: (token: string | null, status: ManagerAuthStatus) => void;
  onRefresh: () => void;
}

const STATUS_BADGES: Record<WorkOrderWorkflowStatus, { label: string; cls: string }> = {
  assigned: { label: 'Assigned', cls: 'bg-[#EAF5FA] text-[#087EAF] border-[#BAE6FD]' },
  accepted: { label: 'Accepted', cls: 'bg-[#EEF2FF] text-[#4338CA] border-[#C7D2FE]' },
  in_progress: { label: 'In Progress', cls: 'bg-[#FEF3C7] text-[#B45309] border-[#FDE68A]' },
  on_hold: { label: 'On Hold', cls: 'bg-[#F4F7F6] text-[#475569] border-[#E5EAE8]' },
  completed_awaiting_verification: {
    label: 'Awaiting Verification',
    cls: 'bg-[#FFFBEB] text-[#B45309] border-[#FDE68A]',
  },
  verified: { label: 'Verified', cls: 'bg-[#ECFDF5] text-[#059669] border-[#A7F3D0]' },
  reopened: { label: 'Reopened', cls: 'bg-[#FFF1F2] text-[#E11D48] border-[#FECDD3]' },
};

export function TechnicianWorkspaceView({
  workOrders,
  technicians,
  authStatus,
  authToken,
  onAuthChange,
  onRefresh,
}: TechnicianWorkspaceViewProps) {
  const [filter, setFilter] = useState<'all' | 'assigned' | 'in_progress' | 'awaiting' | 'verified' | 'reopened'>('all');
  const [techName, setTechName] = useState('Maintenance Technician');
  const [passcode, setPasscode] = useState('');
  const [authError, setAuthError] = useState<string | null>(null);
  const [authBusy, setAuthBusy] = useState(false);

  const [expandedSopId, setExpandedSopId] = useState<string | null>(null);
  const [completingId, setCompletingId] = useState<string | null>(null);
  const [findingsMap, setFindingsMap] = useState<Record<string, string>>({});
  const [notesMap, setNotesMap] = useState<Record<string, string>>({});
  const [busyId, setBusyId] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [actionSuccess, setActionSuccess] = useState<string | null>(null);

  const passcodeAllowed = authStatus.passcodeAuthAllowed !== false;
  const techMode = authStatus.technicianMode ?? 'needs_setup';
  const permissions = authStatus.authenticated
    ? authStatus.permissions ??
      resolveRoleCapabilities(authStatus.ragRole, authStatus.authSource, authStatus.factoryScope)
    : resolveRoleCapabilities(null, null, null);
  const isTechnicianActor = authStatus.authenticated && permissions.canExecuteWorkOrders;
  const isOversightReadOnly = authStatus.authenticated && permissions.isTechnicianOversightReadOnly;

  const filtered = workOrders.filter((wo) => {
    const st = wo.workflowStatus ?? 'assigned';
    if (filter === 'assigned') return st === 'assigned' || st === 'accepted';
    if (filter === 'in_progress') return st === 'in_progress' || st === 'on_hold';
    if (filter === 'awaiting') return st === 'completed_awaiting_verification';
    if (filter === 'verified') return st === 'verified';
    if (filter === 'reopened') return st === 'reopened';
    return true;
  });

  async function handleTechAuth(e: React.FormEvent) {
    e.preventDefault();
    setAuthError(null);
    setAuthBusy(true);
    try {
      const nameToUse = techName.trim() || 'Maintenance Technician';
      const res =
        techMode === 'needs_setup'
          ? await guardianApi.claimTechnicianPasscode(passcode, nameToUse)
          : await guardianApi.loginTechnician(passcode, nameToUse);

      onAuthChange(res.token, {
        ...authStatus,
        authenticated: true,
        role: 'technician',
        operatorName: res.operatorName,
        userId: res.userId ?? null,
        ragRole: res.ragRole ?? null,
        factoryId: res.factoryId ?? null,
        factoryScope: res.factoryScope ?? null,
        authSource: res.authSource ?? null,
        technicianMode: res.technicianMode,
      });
      setPasscode('');
    } catch (err: unknown) {
      setAuthError(err instanceof Error ? err.message : 'Technician sign-in failed');
    } finally {
      setAuthBusy(false);
    }
  }

  async function handleLogout() {
    await guardianApi.logoutManager(authToken).catch(() => undefined);
    onAuthChange(null, {
      ...authStatus,
      authenticated: false,
      role: null,
      operatorName: null,
      userId: null,
      ragRole: null,
      factoryId: null,
      factoryScope: null,
      authSource: null,
    });
  }

  async function handleStatusUpdate(
    id: string,
    workflowStatus: 'accepted' | 'in_progress' | 'on_hold' | 'completed_awaiting_verification'
  ) {
    setActionError(null);
    setActionSuccess(null);
    setBusyId(id);
    try {
      const updated = await guardianApi.updateTechnicianWorkOrder(
        id,
        {
          workflowStatus,
          findings: findingsMap[id],
          completionNotes: notesMap[id],
        },
        authToken
      );
      if (workflowStatus === 'completed_awaiting_verification') {
        setCompletingId(null);
        setActionSuccess(
          `Work order ${updated.workOrderRef ?? updated.id} submitted for Manager verification. Supporting live telemetry snapshot captured — it remains open until a Manager verifies or returns it for rework.`
        );
      } else {
        setActionSuccess(`Updated work order ${updated.workOrderRef ?? updated.id} to ${workflowStatus.replace(/_/g, ' ')}.`);
      }
      onRefresh();
    } catch (err: unknown) {
      setActionError(err instanceof Error ? err.message : 'Failed to update work order');
    } finally {
      setBusyId(null);
    }
  }

  const assignedCount = workOrders.filter((w) => (w.workflowStatus ?? 'assigned') === 'assigned' || w.workflowStatus === 'accepted').length;
  const inProgressCount = workOrders.filter((w) => w.workflowStatus === 'in_progress' || w.workflowStatus === 'on_hold').length;
  const awaitingCount = workOrders.filter((w) => w.workflowStatus === 'completed_awaiting_verification').length;
  const verifiedCount = workOrders.filter((w) => w.workflowStatus === 'verified').length;

  return (
    <div className="space-y-5">
      {/* Header Card */}
      <div className="rounded-xl border border-[#E5EAE8] bg-white px-6 py-4 shadow-[0_1px_2px_rgba(23,33,43,0.04)] flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h1 className="text-[20px] font-semibold text-[#17212B] flex items-center gap-2">
            <Wrench className="h-5 w-5 text-[#087EAF]" />
            Technician Workspace
          </h1>
          <p className="mt-0.5 text-[13px] text-[#64748B]">
            Execute manager-approved work orders, review SOPs, log findings, and confirm completion
            for Guardian telemetry verification
          </p>
        </div>
        <div className="flex items-center gap-2 shrink-0">
          <span className="inline-flex items-center gap-1.5 rounded-full border border-[#BAE6FD] bg-[#EAF5FA] px-3 py-1 text-[11px] font-semibold text-[#087EAF]">
            <ShieldAlert className="h-3.5 w-3.5" />
            Cannot Approve Recommendations
          </span>
        </div>
      </div>

      {/* Role Auth / Oversight Card */}
      <section
        className={`rounded-xl border p-5 shadow-[0_1px_2px_rgba(23,33,43,0.04)] ${
          isTechnicianActor
            ? 'border-[#A7F3D0] bg-[#ECFDF5]/60'
            : isOversightReadOnly
              ? 'border-[#BAE6FD] bg-[#EAF5FA]/60'
              : 'border-[#BAE6FD] bg-[#EAF5FA]/50'
        }`}
      >
        {isTechnicianActor || isOversightReadOnly ? (
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div>
              <p className="text-[14px] font-semibold text-[#17212B]">
                Signed in as {authStatus.operatorName}{' '}
                <span
                  className={`ml-1.5 rounded-full border bg-white px-2 py-0.5 text-[11px] font-semibold ${
                    isTechnicianActor
                      ? 'border-[#A7F3D0] text-[#059669]'
                      : 'border-[#BAE6FD] text-[#0369A1]'
                  }`}
                >
                  {getRoleDisplayLabel(authStatus.ragRole, authStatus.role)}
                </span>
                <span className="ml-1.5 rounded-full border border-[#BAE6FD] bg-[#EAF5FA] px-2 py-0.5 text-[11px] font-medium text-[#087EAF]">
                  {authStatus.factoryScope === 'GLOBAL' && authStatus.authSource === 'factoryops_bridge'
                    ? 'Global Scope'
                    : authStatus.factoryId
                      ? `Factory ${authStatus.factoryId}`
                      : 'Scoped Session'}
                </span>
                {isOversightReadOnly && (
                  <span className="ml-1.5 rounded-full border border-[#CBD5E1] bg-white px-2 py-0.5 text-[11px] font-semibold text-[#475569]">
                    Read-Only Supervisor Oversight
                  </span>
                )}
              </p>
              <p className="mt-0.5 text-[12px] text-[#475569]">
                {isTechnicianActor
                  ? 'Scoped strictly to work orders assigned to you. Accept, start, pause, or submit completion for Manager verification — approval and verification remain restricted.'
                  : 'Supervisor oversight mode: inspect execution progress, technician findings, and completion notes. Only the assigned technician can execute Accept, Start Work, Hold, or Confirm Completion.'}
              </p>
            </div>
            <button
              onClick={handleLogout}
              className="inline-flex items-center gap-1.5 rounded-lg border border-[#E5EAE8] bg-white px-3 py-1.5 text-[12px] font-medium text-[#17212B] hover:bg-[#F4F7F6]"
            >
              <LogOut className="h-3.5 w-3.5 text-[#64748B]" />
              Sign Out
            </button>
          </div>
        ) : !passcodeAllowed ? (
          <div className="flex items-start gap-3">
            <span className="inline-flex h-9 w-9 items-center justify-center rounded-lg bg-[#087EAF]/15 text-[#087EAF] shrink-0">
              <Lock className="h-5 w-5" />
            </span>
            <div>
              <h2 className="text-[14px] font-semibold text-[#17212B]">
                Verified FactoryOps SSO Session Required
              </h2>
              <p className="mt-0.5 text-[12px] text-[#475569]">
                Shared passcode login is disabled in production. Open Guardian from the main
                FactoryOps application with your Technician or Manager account to view and update
                assigned work orders.
              </p>
            </div>
          </div>
        ) : (
          <form onSubmit={handleTechAuth} className="space-y-4">
            <div className="flex items-start gap-3">
              <span className="inline-flex h-9 w-9 items-center justify-center rounded-lg bg-[#087EAF]/15 text-[#087EAF] shrink-0">
                <Lock className="h-5 w-5" />
              </span>
              <div>
                <h2 className="text-[14px] font-semibold text-[#17212B]">
                  {techMode === 'needs_setup'
                    ? 'Initialize Technician Workspace Passcode (Dev Only)'
                    : 'Technician Sign-In Required for Work-Order Updates (Dev Only)'}
                </h2>
                <p className="mt-0.5 text-[12px] text-[#475569]">
                  {techMode === 'needs_setup'
                    ? 'Development only: set a technician passcode for local testing. Production requires FactoryOps SSO.'
                    : 'Development only: individual technician identity and factory scope require FactoryOps SSO.'}
                </p>
              </div>
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-3 sm:items-end">
              <div>
                <label className="block text-[12px] font-medium text-[#475569] mb-1">
                  Technician Label
                </label>
                <input
                  type="text"
                  required
                  value={techName}
                  onChange={(e) => setTechName(e.target.value)}
                  className="w-full rounded-lg border border-[#E5EAE8] bg-white px-3 py-2 text-[13px] text-[#17212B] focus:border-[#087EAF] focus:outline-none"
                />
              </div>
              <div>
                <label className="block text-[12px] font-medium text-[#475569] mb-1">
                  {techMode === 'needs_setup' ? 'Set Passcode (min 6 chars)' : 'Technician Passcode'}
                </label>
                <input
                  type="password"
                  required
                  minLength={6}
                  value={passcode}
                  onChange={(e) => setPasscode(e.target.value)}
                  placeholder="Enter passcode"
                  className="w-full rounded-lg border border-[#E5EAE8] bg-white px-3 py-2 text-[13px] text-[#17212B] placeholder:text-[#94A3B8] focus:border-[#087EAF] focus:outline-none"
                />
              </div>
              <button
                type="submit"
                disabled={authBusy}
                className="rounded-lg bg-[#087EAF] px-4 py-2 text-[13px] font-medium text-white hover:bg-[#086B96] disabled:opacity-50 whitespace-nowrap"
              >
                {authBusy
                  ? 'Signing in...'
                  : techMode === 'needs_setup'
                    ? 'Claim Tech Passcode'
                    : 'Sign In as Technician'}
              </button>
            </div>
            {authError && <p className="text-[12px] font-medium text-[#E11D48]">{authError}</p>}
          </form>
        )}
      </section>

      {/* Summary KPIs */}
      <div className="grid grid-cols-2 gap-4 sm:grid-cols-4">
        <div className="rounded-xl border border-[#E5EAE8] bg-white p-5 shadow-[0_1px_2px_rgba(23,33,43,0.04)]">
          <p className="text-[11px] font-semibold uppercase tracking-wider text-[#64748B]">Assigned / Accepted</p>
          <p className="mt-2 text-[28px] font-bold leading-none tabular-nums text-[#087EAF]">{assignedCount}</p>
        </div>
        <div className="rounded-xl border border-[#E5EAE8] bg-white p-5 shadow-[0_1px_2px_rgba(23,33,43,0.04)]">
          <p className="text-[11px] font-semibold uppercase tracking-wider text-[#64748B]">In Progress / On Hold</p>
          <p className="mt-2 text-[28px] font-bold leading-none tabular-nums text-[#D97706]">{inProgressCount}</p>
        </div>
        <div className="rounded-xl border border-[#E5EAE8] bg-white p-5 shadow-[0_1px_2px_rgba(23,33,43,0.04)]">
          <p className="text-[11px] font-semibold uppercase tracking-wider text-[#64748B]">Awaiting Verification</p>
          <p className="mt-2 text-[28px] font-bold leading-none tabular-nums text-[#B45309]">{awaitingCount}</p>
        </div>
        <div className="rounded-xl border border-[#E5EAE8] bg-white p-5 shadow-[0_1px_2px_rgba(23,33,43,0.04)]">
          <p className="text-[11px] font-semibold uppercase tracking-wider text-[#64748B]">Verified Complete</p>
          <p className="mt-2 text-[28px] font-bold leading-none tabular-nums text-[#10B981]">{verifiedCount}</p>
        </div>
      </div>

      {/* Filter Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-1 rounded-lg border border-[#E5EAE8] bg-[#F4F7F6] p-1">
          {(
            [
              { key: 'all', label: 'All Work Orders' },
              { key: 'assigned', label: 'Assigned' },
              { key: 'in_progress', label: 'In Progress' },
              { key: 'awaiting', label: 'Awaiting Verification' },
              { key: 'verified', label: 'Verified' },
              { key: 'reopened', label: 'Reopened' },
            ] as const
          ).map((tab) => (
            <button
              key={tab.key}
              onClick={() => setFilter(tab.key)}
              className={`rounded-md px-3 py-1.5 text-[12px] font-medium transition-colors whitespace-nowrap ${
                filter === tab.key
                  ? 'bg-white text-[#087EAF] shadow-xs'
                  : 'text-[#64748B] hover:text-[#17212B]'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>
        <span className="font-mono text-[12px] text-[#64748B] tabular-nums">
          {filtered.length} work order{filtered.length === 1 ? '' : 's'}
        </span>
      </div>

      {actionError && (
        <div className="rounded-xl border border-[#FECDD3] bg-[#FFF1F2] px-4 py-3 text-[13px] text-[#BE123C]">
          {actionError}
        </div>
      )}
      {actionSuccess && (
        <div className="rounded-xl border border-[#A7F3D0] bg-[#ECFDF5] px-4 py-3 text-[13px] text-[#059669]">
          {actionSuccess}
        </div>
      )}

      {/* Work Order Cards */}
      {filtered.length === 0 ? (
        <div className="rounded-xl border border-[#E5EAE8] bg-white p-12 text-center shadow-[0_1px_2px_rgba(23,33,43,0.04)]">
          <p className="text-[14px] font-semibold text-[#17212B]">No work orders in this queue</p>
          <p className="mt-1 text-[13px] text-[#64748B]">
            Once a manager approves a draft in Approval Center, the official work order is dispatched
            here for technician acceptance and execution.
          </p>
        </div>
      ) : (
        <div className="space-y-4">
          {filtered.map((wo) => {
            const st = wo.workflowStatus ?? 'assigned';
            const badge = STATUS_BADGES[st];
            const busy = busyId === wo.id;
            const sops = wo.sopInstructions ?? [];
            const isSopOpen = expandedSopId === wo.id;
            const isCompleting = completingId === wo.id;
            const isAssignedToCurrentTech =
              isTechnicianActor &&
              Boolean(wo.assignedTechnicianId) &&
              Boolean(authStatus.userId) &&
              authStatus.userId === wo.assignedTechnicianId;
            const lockedByOtherTech =
              isTechnicianActor && !isAssignedToCurrentTech;
            const canUpdateThisWo = isAssignedToCurrentTech;
            const canAccept = canUpdateThisWo && isValidTechTransition(st, 'accepted');
            const canStart = canUpdateThisWo && isValidTechTransition(st, 'in_progress');
            const canHold = canUpdateThisWo && isValidTechTransition(st, 'on_hold');
            const canComplete = canUpdateThisWo && isValidTechTransition(st, 'completed_awaiting_verification');

            return (
              <article
                key={wo.id}
                className="rounded-xl border border-[#E5EAE8] bg-white p-6 space-y-4 shadow-[0_1px_2px_rgba(23,33,43,0.04)]"
              >
                <div className="flex flex-col gap-2 sm:flex-row sm:items-start sm:justify-between">
                  <div className="space-y-1.5">
                    <div className="flex flex-wrap items-center gap-2 text-[12px] text-[#64748B]">
                      <span className="rounded bg-[#EAF5FA] border border-[#BAE6FD] px-2 py-0.5 font-mono font-semibold text-[#087EAF]">
                        {wo.workOrderRef ?? wo.id}
                      </span>
                      {wo.priority && (
                        <span className="rounded bg-[#F4F7F6] border border-[#E5EAE8] px-1.5 py-0.5 font-mono font-semibold text-[#17212B]">
                          {wo.priority}
                        </span>
                      )}
                      <span>
                        Machine: <strong className="text-[#17212B]">{wo.targetMachine ?? 'Plant-wide'}</strong>
                        {wo.targetMachineName ? ` (${wo.targetMachineName})` : ''}
                      </span>
                      <span aria-hidden="true">·</span>
                      <span>
                        Assignee: <strong className="text-[#17212B]">{wo.assignedTechnician ?? 'Unassigned'}</strong>
                      </span>
                      {wo.expectedCompletionDate && (
                        <>
                          <span aria-hidden="true">·</span>
                          <span className="inline-flex items-center gap-1">
                            <Clock className="h-3.5 w-3.5 text-[#94A3B8]" />
                            Due {wo.expectedCompletionDate}
                          </span>
                        </>
                      )}
                    </div>
                    <h3 className="text-[16px] font-semibold text-[#17212B]">{wo.title}</h3>
                  </div>

                  <span
                    className={`inline-flex rounded-full border px-2.5 py-0.5 text-[11px] font-semibold whitespace-nowrap shrink-0 ${badge.cls}`}
                  >
                    {badge.label}
                  </span>
                </div>

                <p className="text-[13px] text-[#475569] leading-relaxed">
                  {wo.maintenanceDescription || 'Execute maintenance task per linked investigation and SOP guidance.'}
                </p>

                {/* SOP Instructions */}
                {sops.length > 0 && (
                  <div className="rounded-lg border border-[#E5EAE8] bg-[#FAFCF9]">
                    <button
                      type="button"
                      onClick={() => setExpandedSopId(isSopOpen ? null : wo.id)}
                      className="flex w-full items-center justify-between px-4 py-2.5 text-left text-[12px] font-semibold text-[#087EAF]"
                    >
                      <span className="inline-flex items-center gap-1.5">
                        <BookOpen className="h-4 w-4" />
                        SOP Instructions &amp; Safety Precautions ({sops.length})
                      </span>
                      {isSopOpen ? <ChevronUp className="h-4 w-4" /> : <ChevronDown className="h-4 w-4" />}
                    </button>
                    {isSopOpen && (
                      <div className="border-t border-[#E5EAE8] px-4 py-3 space-y-2.5 text-[12px]">
                        {sops.map((sop) => (
                          <div key={sop.id} className="space-y-0.5">
                            <p className="font-semibold text-[#17212B]">
                              {sop.id} · {sop.title}
                            </p>
                            <p className="text-[#475569]">{sop.excerpt}</p>
                            <p className="text-[11px] text-[#94A3B8]">Source: {sop.source}</p>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                )}

                {/* Existing Technician Findings */}
                {(wo.technicianFindings || wo.completionNotes) && (
                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 rounded-lg border border-[#E5EAE8] bg-[#FAFCF9] p-3.5 text-[12px]">
                    <div>
                      <p className="text-[11px] font-semibold uppercase tracking-wider text-[#64748B]">
                        Recorded Findings
                      </p>
                      <p className="mt-1 text-[#17212B]">{wo.technicianFindings || '—'}</p>
                    </div>
                    <div>
                      <p className="text-[11px] font-semibold uppercase tracking-wider text-[#64748B]">
                        Completion Notes
                      </p>
                      <p className="mt-1 text-[#17212B]">{wo.completionNotes || '—'}</p>
                    </div>
                  </div>
                )}

                {/* Read-only Final Report Summary once verified */}
                {wo.finalReport && (
                  <div className="rounded-lg border border-[#A7F3D0] bg-[#ECFDF5]/60 p-3.5 text-[12px] space-y-1">
                    <p className="font-semibold text-[#059669]">
                      Final Resolution Report {wo.finalReport.id} · {wo.finalReport.finalResolutionStatus}
                    </p>
                    <p className="text-[#17212B]">
                      Verification Result:{' '}
                      <strong className="capitalize">
                        {wo.finalReport.verificationResult.replace(/_/g, ' ')}
                      </strong>
                    </p>
                    <p className="text-[#475569]">{wo.verificationDetails}</p>
                  </div>
                )}

                {/* Progress Timeline */}
                {wo.timeline && wo.timeline.length > 0 && (
                  <div className="border-t border-[#E5EAE8] pt-3">
                    <p className="text-[11px] font-semibold uppercase tracking-wider text-[#64748B] mb-2">
                      Execution Timeline
                    </p>
                    <div className="space-y-1.5">
                      {wo.timeline.slice(-5).map((ev) => (
                        <div key={ev.id} className="flex flex-wrap items-baseline gap-2 text-[12px]">
                          <span className="font-mono text-[11px] text-[#94A3B8] tabular-nums">
                            {new Date(ev.timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
                          </span>
                          <span className="font-semibold text-[#17212B]">{ev.stage}</span>
                          <span className="text-[#64748B]">· {ev.actor}: {ev.summary}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {/* Action Controls — Strictly assigned TECHNICIAN only; oversight roles are read-only */}
                {st !== 'verified' && (
                  <div className="border-t border-[#E5EAE8] pt-4 space-y-3">
                    {isOversightReadOnly ? (
                      <div className="flex flex-wrap items-center justify-between gap-2 text-[12px] text-[#475569]">
                        <span className="inline-flex items-center gap-1.5 font-medium">
                          <Lock className="h-3.5 w-3.5 text-[#64748B]" />
                          Read-only supervisor oversight — work-order execution belongs to{' '}
                          <strong className="text-[#17212B]">
                            {wo.assignedTechnician ?? 'an assigned technician'}
                          </strong>
                          .
                        </span>
                        {st === 'completed_awaiting_verification' && (
                          <span className="rounded-full border border-[#FDE68A] bg-[#FFFBEB] px-2.5 py-0.5 text-[11px] font-semibold text-[#B45309]">
                            Review in Resolution Tracking
                          </span>
                        )}
                      </div>
                    ) : isCompleting && canComplete ? (
                      <div className="rounded-lg border border-[#BAE6FD] bg-[#EAF5FA]/40 p-4 space-y-3">
                        <p className="text-[13px] font-semibold text-[#17212B]">
                          Submit Completion for Manager Verification
                        </p>
                        <p className="text-[12px] text-[#475569]">
                          Submitting marks this work order as <strong>Awaiting Verification</strong>,
                          captures a supporting telemetry snapshot, and notifies your Manager to
                          verify recovery or return it for rework.
                        </p>
                        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                          <div>
                            <label className="block text-[11px] font-semibold text-[#475569] mb-1">
                              Maintenance Findings / Action Taken
                            </label>
                            <textarea
                              rows={2}
                              value={findingsMap[wo.id] ?? wo.technicianFindings ?? ''}
                              onChange={(e) =>
                                setFindingsMap((prev) => ({ ...prev, [wo.id]: e.target.value }))
                              }
                              placeholder="Describe inspection findings, parts replaced, or adjustments made..."
                              className="w-full rounded-lg border border-[#E5EAE8] bg-white px-3 py-2 text-[12px] text-[#17212B] focus:border-[#087EAF] focus:outline-none"
                            />
                          </div>
                          <div>
                            <label className="block text-[11px] font-semibold text-[#475569] mb-1">
                              Completion Notes / Safety Check
                            </label>
                            <textarea
                              rows={2}
                              value={notesMap[wo.id] ?? wo.completionNotes ?? ''}
                              onChange={(e) =>
                                setNotesMap((prev) => ({ ...prev, [wo.id]: e.target.value }))
                              }
                              placeholder="LOTO removed, guard reinstalled, test cycle completed..."
                              className="w-full rounded-lg border border-[#E5EAE8] bg-white px-3 py-2 text-[12px] text-[#17212B] focus:border-[#087EAF] focus:outline-none"
                            />
                          </div>
                        </div>
                        <div className="flex justify-end gap-2">
                          <button
                            type="button"
                            onClick={() => setCompletingId(null)}
                            className="rounded-lg border border-[#E5EAE8] bg-white px-3 py-1.5 text-[12px] font-medium text-[#64748B]"
                          >
                            Cancel
                          </button>
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() =>
                              handleStatusUpdate(wo.id, 'completed_awaiting_verification')
                            }
                            className="inline-flex items-center gap-1.5 rounded-lg bg-[#10B981] px-4 py-1.5 text-[12px] font-medium text-white hover:bg-[#059669] disabled:opacity-40"
                          >
                            <CheckCircle2 className="h-3.5 w-3.5" />
                            {busy ? 'Submitting...' : 'Confirm Completion'}
                          </button>
                        </div>
                      </div>
                    ) : (
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="text-[12px] text-[#64748B]">
                          {st === 'completed_awaiting_verification'
                            ? 'Submitted — awaiting Manager verification or rework feedback.'
                            : lockedByOtherTech
                              ? wo.assignedTechnicianId
                                ? `Assigned to ${wo.assignedTechnician ?? wo.assignedTechnicianId} — you can only update your own work orders.`
                                : 'Unassigned — awaiting Manager assignment.'
                              : canUpdateThisWo
                                ? `Ready to update as ${authStatus.operatorName}`
                                : 'Sign in as the assigned technician to update work-order status.'}
                        </span>
                        {canUpdateThisWo && (
                          <div className="flex flex-wrap items-center gap-2">
                            {canAccept && (
                              <button
                                disabled={busy}
                                onClick={() => handleStatusUpdate(wo.id, 'accepted')}
                                className="inline-flex items-center gap-1.5 rounded-lg border border-[#BAE6FD] bg-[#EAF5FA] px-3 py-1.5 text-[12px] font-medium text-[#087EAF] hover:bg-[#d8eef7] disabled:opacity-40"
                              >
                                Accept
                              </button>
                            )}
                            {canStart && (
                              <button
                                disabled={busy}
                                onClick={() => handleStatusUpdate(wo.id, 'in_progress')}
                                className="inline-flex items-center gap-1.5 rounded-lg bg-[#087EAF] px-3 py-1.5 text-[12px] font-medium text-white hover:bg-[#086B96] disabled:opacity-40"
                              >
                                <PlayCircle className="h-3.5 w-3.5" />
                                Start Work
                              </button>
                            )}
                            {canHold && (
                              <button
                                disabled={busy}
                                onClick={() => handleStatusUpdate(wo.id, 'on_hold')}
                                className="inline-flex items-center gap-1.5 rounded-lg border border-[#E5EAE8] bg-white px-3 py-1.5 text-[12px] font-medium text-[#475569] hover:bg-[#F4F7F6] disabled:opacity-40"
                              >
                                <PauseCircle className="h-3.5 w-3.5" />
                                Place On Hold
                              </button>
                            )}
                            {canComplete && (
                              <button
                                disabled={busy}
                                onClick={() => setCompletingId(wo.id)}
                                className="inline-flex items-center gap-1.5 rounded-lg bg-[#10B981] px-3.5 py-1.5 text-[12px] font-medium text-white hover:bg-[#059669] disabled:opacity-40"
                              >
                                <CheckCircle2 className="h-3.5 w-3.5" />
                                Confirm Completion
                              </button>
                            )}
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                )}
              </article>
            );
          })}
        </div>
      )}
    </div>
  );
}
