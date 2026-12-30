import { useState } from 'react';
import { Check, Lock, LogOut, Pencil, Plus, RotateCcw, Search, ShieldCheck, X } from 'lucide-react';
import type { ApprovalItem, ManagerAuthStatus, TechnicianProfile } from '../types/guardian';
import { guardianApi } from '../services/guardianApi';
import { resolveRoleCapabilities } from '../utils/rbac';

interface ApprovalCenterViewProps {
  approvals: ApprovalItem[];
  technicians: TechnicianProfile[];
  authStatus: ManagerAuthStatus;
  authToken: string | null;
  onAuthChange: (token: string | null, status: ManagerAuthStatus) => void;
  onRefresh: () => void;
}

export function ApprovalCenterView({
  approvals,
  technicians,
  authStatus,
  authToken,
  onAuthChange,
  onRefresh,
}: ApprovalCenterViewProps) {
  const [filter, setFilter] = useState<'pending' | 'reviewed' | 'all'>('pending');
  const [searchQuery, setSearchQuery] = useState('');
  const [operatorName, setOperatorName] = useState('Operations Manager');
  const [passcode, setPasscode] = useState('');
  const [authError, setAuthError] = useState<string | null>(null);
  const [authBusy, setAuthBusy] = useState(false);
  const passcodeAllowed = authStatus.passcodeAuthAllowed !== false;

  const [reviewNotes, setReviewNotes] = useState<Record<string, string>>({});
  const [assigneeOverrides, setAssigneeOverrides] = useState<Record<string, string>>({});
  const [techIdOverrides, setTechIdOverrides] = useState<Record<string, string>>({});
  const [dueDateOverrides, setDueDateOverrides] = useState<Record<string, string>>({});
  const [actionBusyId, setActionBusyId] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [editingDraftId, setEditingDraftId] = useState<string | null>(null);
  const [editTitle, setEditTitle] = useState('');
  const [editMachine, setEditMachine] = useState('');
  const [editPriority, setEditPriority] = useState<ApprovalItem['priority']>('P2');
  const [editRisk, setEditRisk] = useState<ApprovalItem['riskLevel']>('medium');
  const [editSummary, setEditSummary] = useState('');
  const [editReason, setEditReason] = useState('');
  const [editStepsText, setEditStepsText] = useState('');
  const permissions = authStatus.authenticated
    ? authStatus.permissions ??
      resolveRoleCapabilities(authStatus.ragRole, authStatus.authSource, authStatus.factoryScope)
    : resolveRoleCapabilities(null, null, null);
  const isManagerAuthed = authStatus.authenticated && permissions.canApproveDrafts;
  const canCreateDrafts = authStatus.authenticated && permissions.canCreateDrafts;
  const isTechSession = authStatus.authenticated && !permissions.canApproveDrafts;

  const [showNewDraft, setShowNewDraft] = useState(false);
  const [draftType, setDraftType] = useState<ApprovalItem['actionType']>('work_order');
  const [draftTitle, setDraftTitle] = useState('');
  const [draftMachine, setDraftMachine] = useState('');
  const [draftPriority, setDraftPriority] = useState<ApprovalItem['priority']>('P2');
  const [draftRisk, setDraftRisk] = useState<ApprovalItem['riskLevel']>('medium');
  const [draftAssignee, setDraftAssignee] = useState('');
  const [draftSummary, setDraftSummary] = useState('');
  const [draftReason, setDraftReason] = useState('');
  const [draftStepsText, setDraftStepsText] = useState('');
  const [creatingDraft, setCreatingDraft] = useState(false);

  const normalizedSearch = searchQuery.trim().toLowerCase();
  const filtered = approvals.filter((item) => {
    const matchesTab =
      filter === 'pending'
        ? item.status === 'pending' || item.status === 'revision_requested'
        : filter === 'reviewed'
          ? item.status === 'approved' || item.status === 'rejected'
          : true;
    if (!matchesTab) return false;
    if (!normalizedSearch) return true;
    return [item.id, item.title, item.targetMachine ?? '', item.summary, item.reason]
      .join(' ')
      .toLowerCase()
      .includes(normalizedSearch);
  });

  async function handleAuthSubmit(e: React.FormEvent) {
    e.preventDefault();
    setAuthError(null);
    setAuthBusy(true);
    try {
      const res =
        authStatus.mode === 'needs_setup'
          ? await guardianApi.claimManagerPasscode(passcode, operatorName)
          : await guardianApi.loginManager(passcode, operatorName);
      onAuthChange(res.token, {
        ...authStatus,
        authenticated: true,
        role: 'manager',
        operatorName: res.operatorName,
        userId: res.userId ?? null,
        ragRole: res.ragRole ?? null,
        factoryId: res.factoryId ?? null,
        factoryScope: res.factoryScope ?? null,
        authSource: res.authSource ?? null,
        mode: res.mode,
      });
      setPasscode('');
    } catch (err: unknown) {
      setAuthError(err instanceof Error ? err.message : 'Authorization failed');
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

  function startEditingDraft(item: ApprovalItem) {
    setActionError(null);
    setEditingDraftId(item.id);
    setEditTitle(item.title);
    setEditMachine(item.targetMachine ?? '');
    setEditPriority(item.priority);
    setEditRisk(item.riskLevel);
    setEditSummary(item.summary);
    setEditReason(item.reason);
    setEditStepsText(item.steps.join('\n'));
  }

  async function handleSaveDraftEdit(e: React.FormEvent, itemId: string) {
    e.preventDefault();
    setActionError(null);
    setActionBusyId(itemId);
    try {
      const steps = editStepsText
        .split('\n')
        .map((s) => s.trim())
        .filter(Boolean);
      await guardianApi.updateApprovalDraft(
        itemId,
        {
          title: editTitle.trim(),
          targetMachine: editMachine.trim() || null,
          priority: editPriority,
          riskLevel: editRisk,
          summary: editSummary.trim(),
          reason: editReason.trim(),
          steps: steps.length > 0 ? steps : ['Perform inspection and log findings in FactoryOps'],
        },
        authToken
      );
      setEditingDraftId(null);
      onRefresh();
    } catch (err: unknown) {
      setActionError(err instanceof Error ? err.message : 'Failed to update draft');
    } finally {
      setActionBusyId(null);
    }
  }

  async function handleDecision(id: string, decision: 'approve' | 'reject' | 'revise') {
    setActionError(null);
    setActionBusyId(id);
    try {
      const selectedTechId = techIdOverrides[id]?.trim() || undefined;
      await guardianApi.decideApproval(
        id,
        {
          decision,
          notes: reviewNotes[id],
          assignedTechnicianId: selectedTechId,
          assignedTechnician: selectedTechId ? undefined : assigneeOverrides[id],
          expectedCompletionDate: dueDateOverrides[id] || undefined,
        },
        authToken
      );
      onRefresh();
    } catch (err: unknown) {
      setActionError(err instanceof Error ? err.message : 'Approval action failed');
    } finally {
      setActionBusyId(null);
    }
  }

  async function handleCreateManualDraft(e: React.FormEvent) {
    e.preventDefault();
    setActionError(null);
    setCreatingDraft(true);
    try {
      const steps = draftStepsText
        .split('\n')
        .map((s) => s.trim())
        .filter(Boolean);
      await guardianApi.createDraftAction(
        {
          actionType: draftType,
          title: draftTitle,
          targetMachine: draftMachine.trim() || null,
          priority: draftPriority,
          riskLevel: draftRisk,
          suggestedAssignee: draftAssignee.trim() || null,
          summary: draftSummary,
          reason: draftReason,
          steps: steps.length > 0 ? steps : ['Perform inspection and log findings in FactoryOps'],
        },
        authToken
      );
      setShowNewDraft(false);
      setDraftTitle('');
      setDraftMachine('');
      setDraftAssignee('');
      setDraftSummary('');
      setDraftReason('');
      setDraftStepsText('');
      onRefresh();
    } catch (err: unknown) {
      setActionError(err instanceof Error ? err.message : 'Failed to create operational draft');
    } finally {
      setCreatingDraft(false);
    }
  }

  const inputCls =
    'w-full rounded-lg border border-[#E5EAE8] bg-[#F4F7F6] px-3 py-2 text-[13px] text-[#17212B] placeholder:text-[#94A3B8] focus:bg-white focus:border-[#087EAF] focus:outline-none focus:ring-2 focus:ring-[#087EAF]/15';

  return (
    <div className="space-y-5">
      {/* Page Header Card */}
      <div className="rounded-xl border border-[#E5EAE8] bg-white px-6 py-4 shadow-[0_1px_2px_rgba(23,33,43,0.04)] flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h1 className="text-[20px] font-semibold text-[#17212B]">Approval Center</h1>
          <p className="text-[13px] text-[#64748B]">
            Human-in-the-loop governance queue for staged work orders, incidents, and maintenance plans
          </p>
        </div>
        {canCreateDrafts && (
          <button
            onClick={() => setShowNewDraft((v) => !v)}
            className="inline-flex items-center gap-1.5 rounded-lg bg-[#087EAF] px-3.5 py-2 text-[13px] font-medium text-white shadow-xs hover:bg-[#086B96] transition-colors whitespace-nowrap shrink-0"
          >
            <Plus className="h-4 w-4" />
            {showNewDraft ? 'Cancel Draft' : 'Draft Work Order / Incident'}
          </button>
        )}
      </div>

      {/* Manager Authorization Bar */}
      <section
        className={`rounded-xl border p-5 shadow-[0_1px_2px_rgba(23,33,43,0.04)] ${
          isManagerAuthed
            ? 'border-[#A7F3D0] bg-[#ECFDF5]/60'
            : isTechSession
              ? 'border-[#FECDD3] bg-[#FFF1F2]/70'
              : 'border-[#FDE68A] bg-[#FFFBEB]/60'
        }`}
      >
        {isManagerAuthed ? (
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div className="flex items-center gap-3">
              <span className="inline-flex h-9 w-9 items-center justify-center rounded-lg bg-[#10B981]/15 text-[#059669] shrink-0">
                <ShieldCheck className="h-5 w-5" />
              </span>
              <div>
                <p className="text-[14px] font-semibold text-[#17212B]">
                  Manager Approval Session Active · {authStatus.operatorName}
                </p>
                <p className="text-[12px] text-[#475569]">
                  Authorized to approve, revise, or reject operational drafts and update resolution
                  verification · Mode:{' '}
                  <span className="font-semibold text-[#059669]">
                    {authStatus.authSource === 'factoryops_bridge'
                      ? 'FactoryOps SSO Bridge'
                      : authStatus.mode === 'env_passcode'
                        ? 'Environment Secret (GUARDIAN_APPROVAL_PASSCODE)'
                        : 'Server-Claimed Passcode (scrypt hash)'}
                  </span>
                  {' · Scope: '}
                  <span className="font-semibold text-[#17212B]">
                    {authStatus.factoryScope === 'GLOBAL' && authStatus.authSource === 'factoryops_bridge'
                      ? 'Global'
                      : authStatus.factoryId
                        ? `Factory ${authStatus.factoryId}`
                        : 'Single / Unlinked'}
                  </span>
                </p>
              </div>
            </div>
            <button
              onClick={handleLogout}
              className="inline-flex items-center gap-1.5 rounded-lg border border-[#E5EAE8] bg-white px-3 py-1.5 text-[12px] font-medium text-[#17212B] hover:bg-[#F4F7F6] transition-colors whitespace-nowrap shrink-0"
            >
              <LogOut className="h-3.5 w-3.5 text-[#64748B]" />
              Sign Out
            </button>
          </div>
        ) : !passcodeAllowed ? (
          <div className="flex items-start gap-3">
            <span className="inline-flex h-9 w-9 items-center justify-center rounded-lg bg-[#F59E0B]/15 text-[#B45309] shrink-0">
              <Lock className="h-5 w-5" />
            </span>
            <div>
              <h2 className="text-[14px] font-semibold text-[#17212B]">
                {isTechSession
                  ? 'Technician Session Active — Manager SSO Required (403)'
                  : 'Verified FactoryOps Manager Session Required'}
              </h2>
              <p className="mt-0.5 text-[12px] text-[#78350F]">
                {isTechSession
                  ? `Signed in as ${authStatus.operatorName} (Technician). Technicians cannot approve recommendations or create official work orders. Open Guardian from FactoryOps as a Manager or Admin to authorize drafts.`
                  : 'Shared passcode login is disabled in production. Open Guardian from the main FactoryOps application using a Manager, Admin, or Super Admin account.'}
              </p>
            </div>
          </div>
        ) : (
          <form onSubmit={handleAuthSubmit} className="space-y-4">
            <div className="flex items-start gap-3">
              <span className="inline-flex h-9 w-9 items-center justify-center rounded-lg bg-[#F59E0B]/15 text-[#B45309] shrink-0">
                <Lock className="h-5 w-5" />
              </span>
              <div>
                <h2 className="text-[14px] font-semibold text-[#17212B]">
                  {isTechSession
                    ? 'Technician Session Active — Manager Authorization Required (403)'
                    : authStatus.mode === 'needs_setup'
                      ? 'Initialize Manager Approval Authorization (Dev Only)'
                      : 'Manager Sign-In Required for Operational Approvals (Dev Only)'}
                </h2>
                <p className="mt-0.5 text-[12px] text-[#78350F]">
                  {isTechSession
                    ? `Signed in as ${authStatus.operatorName} (Technician). Technicians cannot approve recommendations or create official work orders.`
                    : authStatus.mode === 'needs_setup'
                      ? 'Development only: claim a server passcode to test approval flows. Production requires FactoryOps SSO.'
                      : 'Development only: individual user identity and factory-scoped access require FactoryOps SSO.'}
                </p>
              </div>
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-3 sm:items-end">
              <div>
                <label className="block text-[12px] font-medium text-[#475569] mb-1">
                  Reviewer Label
                </label>
                <input
                  type="text"
                  value={operatorName}
                  onChange={(e) => setOperatorName(e.target.value)}
                  required
                  className="w-full rounded-lg border border-[#E5EAE8] bg-white px-3 py-2 text-[13px] text-[#17212B] focus:border-[#087EAF] focus:outline-none focus:ring-2 focus:ring-[#087EAF]/15"
                />
              </div>
              <div>
                <label className="block text-[12px] font-medium text-[#475569] mb-1">
                  {authStatus.mode === 'needs_setup'
                    ? 'Set Manager Passcode (min 6 chars)'
                    : 'Manager Passcode'}
                </label>
                <input
                  type="password"
                  value={passcode}
                  onChange={(e) => setPasscode(e.target.value)}
                  required
                  minLength={6}
                  placeholder="Enter passcode"
                  className="w-full rounded-lg border border-[#E5EAE8] bg-white px-3 py-2 text-[13px] text-[#17212B] placeholder:text-[#94A3B8] focus:border-[#087EAF] focus:outline-none focus:ring-2 focus:ring-[#087EAF]/15"
                />
              </div>
              <button
                type="submit"
                disabled={authBusy}
                className="rounded-lg bg-[#087EAF] px-4 py-2 text-[13px] font-medium text-white hover:bg-[#086B96] disabled:opacity-50 transition-colors whitespace-nowrap shrink-0"
              >
                {authBusy
                  ? 'Verifying...'
                  : authStatus.mode === 'needs_setup'
                    ? 'Claim Passcode'
                    : 'Unlock Approvals'}
              </button>
            </div>
            {authError && <p className="text-[12px] font-medium text-[#E11D48]">{authError}</p>}
          </form>
        )}
      </section>

      {/* Filter & Search Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-3">
          <div className="flex items-center gap-1 rounded-lg border border-[#E5EAE8] bg-[#F4F7F6] p-1">
            {(
              [
                { key: 'pending', label: 'Awaiting Review' },
                { key: 'reviewed', label: 'Reviewed' },
                { key: 'all', label: 'All Drafts' },
              ] as const
            ).map((tab) => (
              <button
                key={tab.key}
                onClick={() => setFilter(tab.key)}
                className={`rounded-md px-3 py-1.5 text-[12px] font-medium transition-colors whitespace-nowrap shrink-0 ${
                  filter === tab.key
                    ? 'bg-white text-[#087EAF] shadow-xs'
                    : 'text-[#64748B] hover:text-[#17212B]'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>
          <div className="relative">
            <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#94A3B8]" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search drafts, machine, ID..."
              className="w-56 rounded-lg border border-[#E5EAE8] bg-white pl-8 pr-3 py-1.5 text-[12px] text-[#17212B] placeholder:text-[#94A3B8] focus:border-[#087EAF] focus:outline-none"
            />
          </div>
        </div>
        <span className="font-mono text-[12px] text-[#64748B] tabular-nums">
          {filtered.length} draft{filtered.length === 1 ? '' : 's'}
        </span>
      </div>

      {/* Manual Operational Draft Form */}
      {showNewDraft && (
        <form
          onSubmit={handleCreateManualDraft}
          className="rounded-xl border border-[#BAE6FD] bg-white p-6 space-y-4 shadow-[0_2px_6px_rgba(8,126,175,0.06)]"
        >
          <h3 className="text-[15px] font-semibold text-[#17212B]">
            Create Operational Draft for Human Approval
          </h3>
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
            <div>
              <label className="block text-[12px] font-medium text-[#64748B] mb-1">
                Action Type
              </label>
              <select
                value={draftType}
                onChange={(e) => setDraftType(e.target.value as ApprovalItem['actionType'])}
                className={inputCls}
              >
                <option value="work_order">Work Order</option>
                <option value="incident_report">Incident Report</option>
                <option value="maintenance_schedule">Maintenance Schedule</option>
                <option value="technician_assignment">Technician Assignment</option>
                <option value="notification">Operational Notification</option>
              </select>
            </div>
            <div>
              <label className="block text-[12px] font-medium text-[#64748B] mb-1">
                Target Machine
              </label>
              <input
                type="text"
                value={draftMachine}
                onChange={(e) => setDraftMachine(e.target.value)}
                placeholder="e.g. M001"
                className={inputCls}
              />
            </div>
            <div>
              <label className="block text-[12px] font-medium text-[#64748B] mb-1">
                Suggested Assignee
              </label>
              <input
                type="text"
                value={draftAssignee}
                onChange={(e) => setDraftAssignee(e.target.value)}
                placeholder="e.g. Maintenance Lead"
                className={inputCls}
              />
            </div>
          </div>

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
            <div className="sm:col-span-1">
              <label className="block text-[12px] font-medium text-[#64748B] mb-1">Title</label>
              <input
                type="text"
                required
                value={draftTitle}
                onChange={(e) => setDraftTitle(e.target.value)}
                placeholder="Inspect spindle vibration on M001"
                className={inputCls}
              />
            </div>
            <div>
              <label className="block text-[12px] font-medium text-[#64748B] mb-1">Priority</label>
              <select
                value={draftPriority}
                onChange={(e) => setDraftPriority(e.target.value as ApprovalItem['priority'])}
                className={inputCls}
              >
                <option value="P1">P1 — Critical</option>
                <option value="P2">P2 — High</option>
                <option value="P3">P3 — Medium</option>
                <option value="P4">P4 — Low</option>
              </select>
            </div>
            <div>
              <label className="block text-[12px] font-medium text-[#64748B] mb-1">
                Risk Level
              </label>
              <select
                value={draftRisk}
                onChange={(e) => setDraftRisk(e.target.value as ApprovalItem['riskLevel'])}
                className={inputCls}
              >
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </select>
            </div>
          </div>

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div>
              <label className="block text-[12px] font-medium text-[#64748B] mb-1">
                Operational Summary
              </label>
              <textarea
                rows={3}
                required
                value={draftSummary}
                onChange={(e) => setDraftSummary(e.target.value)}
                className={inputCls}
              />
            </div>
            <div>
              <label className="block text-[12px] font-medium text-[#64748B] mb-1">
                Justification / Evidence Reason
              </label>
              <textarea
                rows={3}
                required
                value={draftReason}
                onChange={(e) => setDraftReason(e.target.value)}
                className={inputCls}
              />
            </div>
          </div>

          <div>
            <label className="block text-[12px] font-medium text-[#64748B] mb-1">
              Action Steps (one per line)
            </label>
            <textarea
              rows={2}
              value={draftStepsText}
              onChange={(e) => setDraftStepsText(e.target.value)}
              placeholder="Lock out / tag out equipment&#10;Inspect bearing temperature and vibration telemetry"
              className={inputCls}
            />
          </div>

          <div className="flex justify-end gap-2">
            <button
              type="button"
              onClick={() => setShowNewDraft(false)}
              className="rounded-lg border border-[#E5EAE8] bg-white px-4 py-2 text-[13px] font-medium text-[#64748B] hover:bg-[#F4F7F6]"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={creatingDraft}
              className="rounded-lg bg-[#087EAF] px-4 py-2 text-[13px] font-medium text-white hover:bg-[#086B96] disabled:opacity-50"
            >
              {creatingDraft ? 'Submitting...' : 'Submit Draft to Approval Queue'}
            </button>
          </div>
        </form>
      )}

      {actionError && (
        <div className="rounded-xl border border-[#FECDD3] bg-[#FFF1F2] px-4 py-3 text-[13px] text-[#BE123C]">
          {actionError}
        </div>
      )}

      {/* Queue List */}
      {filtered.length === 0 ? (
        <div className="rounded-xl border border-[#E5EAE8] bg-white p-12 text-center space-y-2 shadow-[0_1px_2px_rgba(23,33,43,0.04)]">
          <p className="text-[14px] font-semibold text-[#17212B]">
            No items in this approval queue
          </p>
          <p className="text-[13px] text-[#64748B]">
            Guardian stages draft work orders, incident reports, and maintenance actions here for
            human sign-off before any operational dispatch occurs.
          </p>
        </div>
      ) : (
        <div className="space-y-4">
          {filtered.map((item) => {
            const isActionable =
              item.status === 'pending' || item.status === 'revision_requested';
            const busy = actionBusyId === item.id;

            const statusBadge =
              item.status === 'approved'
                ? 'bg-[#ECFDF5] text-[#059669] border-[#A7F3D0]'
                : item.status === 'rejected'
                  ? 'bg-[#FFF1F2] text-[#E11D48] border-[#FECDD3]'
                  : 'bg-[#FFFBEB] text-[#B45309] border-[#FDE68A]';

            return (
              <article
                key={item.id}
                className="rounded-xl border border-[#E5EAE8] bg-white p-6 space-y-4 shadow-[0_1px_2px_rgba(23,33,43,0.04)]"
              >
                <div className="flex flex-col gap-2 sm:flex-row sm:items-start sm:justify-between">
                  <div className="space-y-1.5">
                    <div className="flex flex-wrap items-center gap-2 text-[12px] text-[#64748B]">
                      <span className="rounded bg-[#EAF5FA] border border-[#BAE6FD] px-2 py-0.5 font-mono font-semibold text-[#087EAF]">
                        {item.id}
                      </span>
                      <span className="capitalize font-medium text-[#17212B]">
                        {item.actionType.replace(/_/g, ' ')}
                      </span>
                      <span aria-hidden="true">·</span>
                      <span className="rounded bg-[#F4F7F6] border border-[#E5EAE8] px-1.5 py-0.5 font-mono font-semibold text-[#17212B]">
                        {item.priority}
                      </span>
                      <span className="capitalize">{item.riskLevel} Risk</span>
                      <span aria-hidden="true">·</span>
                      <span>Machine: {item.targetMachine ?? 'Plant-wide'}</span>
                    </div>
                    <h3 className="text-[16px] font-semibold text-[#17212B]">{item.title}</h3>
                  </div>

                  <div className="sm:text-right shrink-0 space-y-1">
                    <span
                      className={`inline-flex rounded-full border px-2.5 py-0.5 text-[11px] font-semibold capitalize ${statusBadge}`}
                    >
                      {item.status.replace(/_/g, ' ')}
                    </span>
                    <p className="font-mono text-[11px] text-[#94A3B8] tabular-nums">
                      {new Date(item.createdAt).toLocaleString([], {
                        month: 'short',
                        day: '2-digit',
                        hour: '2-digit',
                        minute: '2-digit',
                      })}
                    </p>
                  </div>
                </div>

                <div className="grid grid-cols-1 gap-4 border-t border-[#E5EAE8] pt-4 md:grid-cols-2 text-[13px]">
                  <div>
                    <p className="text-[11px] font-semibold uppercase tracking-wider text-[#64748B]">
                      Draft Scope
                    </p>
                    <p className="mt-1 text-[#17212B] leading-relaxed">{item.summary}</p>
                    {item.steps.length > 0 && (
                      <ol className="mt-2 space-y-1 text-[12px] text-[#475569] list-decimal list-inside">
                        {item.steps.map((s, i) => (
                          <li key={i}>{s}</li>
                        ))}
                      </ol>
                    )}
                  </div>
                  <div className="space-y-3">
                    <div>
                      <p className="text-[11px] font-semibold uppercase tracking-wider text-[#64748B]">
                        Decision Reason
                      </p>
                      <p className="mt-1 text-[12px] text-[#17212B] leading-relaxed">
                        {item.reason}
                      </p>
                    </div>
                    <div className="rounded-lg border border-[#E5EAE8] bg-[#FAFCF9] p-3">
                      <p className="text-[11px] font-semibold uppercase tracking-wider text-[#64748B]">
                        Controlled Database Dispatch Target
                      </p>
                      <p className="mt-1 font-mono text-[12px] text-[#087EAF]">
                        {item.targetTable
                          ? `Supabase table: ${item.targetTable} (schema-validated insert on approval)`
                          : 'No write table mapped — approving records operational draft in Resolution Tracking'}
                      </p>
                    </div>
                  </div>
                </div>

                {isActionable ? (
                  <div className="border-t border-[#E5EAE8] pt-4 space-y-3">
                    {editingDraftId === item.id ? (
                      <form
                        onSubmit={(e) => handleSaveDraftEdit(e, item.id)}
                        className="rounded-lg border border-[#BAE6FD] bg-[#EAF5FA]/40 p-4 space-y-3"
                      >
                        <div className="flex items-center justify-between">
                          <p className="text-[13px] font-semibold text-[#17212B]">
                            Edit &amp; Resubmit Draft {item.id}
                          </p>
                          <button
                            type="button"
                            onClick={() => setEditingDraftId(null)}
                            className="text-[12px] text-[#64748B] hover:text-[#17212B]"
                          >
                            Cancel
                          </button>
                        </div>
                        <div className="grid grid-cols-1 gap-3 sm:grid-cols-4">
                          <div className="sm:col-span-2">
                            <label className="block text-[11px] font-medium text-[#475569] mb-1">Title</label>
                            <input
                              type="text"
                              required
                              minLength={3}
                              value={editTitle}
                              onChange={(e) => setEditTitle(e.target.value)}
                              className="w-full rounded-lg border border-[#E5EAE8] bg-white px-3 py-1.5 text-[12px] text-[#17212B] focus:border-[#087EAF] focus:outline-none"
                            />
                          </div>
                          <div>
                            <label className="block text-[11px] font-medium text-[#475569] mb-1">Machine</label>
                            <input
                              type="text"
                              value={editMachine}
                              onChange={(e) => setEditMachine(e.target.value)}
                              className="w-full rounded-lg border border-[#E5EAE8] bg-white px-3 py-1.5 text-[12px] text-[#17212B] focus:border-[#087EAF] focus:outline-none"
                            />
                          </div>
                          <div className="grid grid-cols-2 gap-2">
                            <div>
                              <label className="block text-[11px] font-medium text-[#475569] mb-1">Priority</label>
                              <select
                                value={editPriority}
                                onChange={(e) => setEditPriority(e.target.value as ApprovalItem['priority'])}
                                className="w-full rounded-lg border border-[#E5EAE8] bg-white px-2 py-1.5 text-[12px]"
                              >
                                <option value="P1">P1</option>
                                <option value="P2">P2</option>
                                <option value="P3">P3</option>
                                <option value="P4">P4</option>
                              </select>
                            </div>
                            <div>
                              <label className="block text-[11px] font-medium text-[#475569] mb-1">Risk</label>
                              <select
                                value={editRisk}
                                onChange={(e) => setEditRisk(e.target.value as ApprovalItem['riskLevel'])}
                                className="w-full rounded-lg border border-[#E5EAE8] bg-white px-2 py-1.5 text-[12px]"
                              >
                                <option value="critical">Critical</option>
                                <option value="high">High</option>
                                <option value="medium">Medium</option>
                                <option value="low">Low</option>
                              </select>
                            </div>
                          </div>
                        </div>
                        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                          <div>
                            <label className="block text-[11px] font-medium text-[#475569] mb-1">Summary</label>
                            <textarea
                              rows={2}
                              required
                              minLength={5}
                              value={editSummary}
                              onChange={(e) => setEditSummary(e.target.value)}
                              className="w-full rounded-lg border border-[#E5EAE8] bg-white px-3 py-1.5 text-[12px] text-[#17212B] focus:border-[#087EAF] focus:outline-none"
                            />
                          </div>
                          <div>
                            <label className="block text-[11px] font-medium text-[#475569] mb-1">Reason</label>
                            <textarea
                              rows={2}
                              required
                              minLength={5}
                              value={editReason}
                              onChange={(e) => setEditReason(e.target.value)}
                              className="w-full rounded-lg border border-[#E5EAE8] bg-white px-3 py-1.5 text-[12px] text-[#17212B] focus:border-[#087EAF] focus:outline-none"
                            />
                          </div>
                        </div>
                        <div>
                          <label className="block text-[11px] font-medium text-[#475569] mb-1">Steps (one per line)</label>
                          <textarea
                            rows={2}
                            value={editStepsText}
                            onChange={(e) => setEditStepsText(e.target.value)}
                            className="w-full rounded-lg border border-[#E5EAE8] bg-white px-3 py-1.5 text-[12px] text-[#17212B] focus:border-[#087EAF] focus:outline-none"
                          />
                        </div>
                        <div className="flex justify-end gap-2">
                          <button
                            type="button"
                            onClick={() => setEditingDraftId(null)}
                            className="rounded-lg border border-[#E5EAE8] bg-white px-3 py-1.5 text-[12px] font-medium text-[#64748B]"
                          >
                            Cancel
                          </button>
                          <button
                            type="submit"
                            disabled={!isManagerAuthed || busy}
                            className="rounded-lg bg-[#087EAF] px-3.5 py-1.5 text-[12px] font-medium text-white hover:bg-[#086B96] disabled:opacity-40"
                          >
                            {busy ? 'Saving...' : item.status === 'revision_requested' ? 'Save & Resubmit' : 'Save Draft'}
                          </button>
                        </div>
                      </form>
                    ) : null}

                    <div className="grid grid-cols-1 gap-3 sm:grid-cols-4">
                      <div>
                        <label className="block text-[11px] font-medium text-[#64748B] mb-1">
                          Assign FactoryOps Staff
                        </label>
                        <select
                          value={techIdOverrides[item.id] ?? ''}
                          onChange={(e) => {
                            const id = e.target.value;
                            setTechIdOverrides((prev) => ({ ...prev, [item.id]: id }));
                            const match = technicians.find((t) => t.id === id);
                            if (match) {
                              setAssigneeOverrides((prev) => ({ ...prev, [item.id]: match.name }));
                            }
                          }}
                          className="w-full rounded-lg border border-[#E5EAE8] bg-[#F4F7F6] px-3 py-2 text-[12px] text-[#17212B] focus:bg-white focus:border-[#087EAF] focus:outline-none"
                        >
                          <option value="">Select real staff / manual</option>
                          {technicians
                            .filter((t) => !item.factoryId || !t.factoryId || t.factoryId === item.factoryId)
                            .sort((a, b) => {
                              const aTech = a.role.toUpperCase() === 'TECHNICIAN' ? 0 : 1;
                              const bTech = b.role.toUpperCase() === 'TECHNICIAN' ? 0 : 1;
                              return aTech - bTech || a.name.localeCompare(b.name);
                            })
                            .map((t) => (
                              <option key={t.id} value={t.id}>
                                {t.name} ({t.role}{t.factoryId ? ` · ${t.factoryId}` : ''})
                              </option>
                            ))}
                        </select>
                      </div>
                      <div>
                        <label className="block text-[11px] font-medium text-[#64748B] mb-1">
                          Manual Assignee (Fallback)
                        </label>
                        <input
                          type="text"
                          disabled={Boolean(techIdOverrides[item.id])}
                          value={assigneeOverrides[item.id] ?? item.suggestedAssignee ?? ''}
                          onChange={(e) =>
                            setAssigneeOverrides((prev) => ({ ...prev, [item.id]: e.target.value }))
                          }
                          placeholder="Leave blank if unassigned"
                          className="w-full rounded-lg border border-[#E5EAE8] bg-[#F4F7F6] px-3 py-2 text-[12px] text-[#17212B] placeholder:text-[#94A3B8] disabled:opacity-60 focus:bg-white focus:border-[#087EAF] focus:outline-none"
                        />
                      </div>
                      <div>
                        <label className="block text-[11px] font-medium text-[#64748B] mb-1">
                          Expected Completion Date
                        </label>
                        <input
                          type="date"
                          value={dueDateOverrides[item.id] ?? ''}
                          onChange={(e) =>
                            setDueDateOverrides((prev) => ({ ...prev, [item.id]: e.target.value }))
                          }
                          className="w-full rounded-lg border border-[#E5EAE8] bg-[#F4F7F6] px-3 py-2 text-[12px] text-[#17212B] focus:bg-white focus:border-[#087EAF] focus:outline-none"
                        />
                      </div>
                      <div>
                        <label className="block text-[11px] font-medium text-[#64748B] mb-1">
                          Manager Review Notes
                        </label>
                        <input
                          type="text"
                          value={reviewNotes[item.id] ?? ''}
                          onChange={(e) =>
                            setReviewNotes((prev) => ({ ...prev, [item.id]: e.target.value }))
                          }
                          placeholder="Recorded in audit log"
                          className="w-full rounded-lg border border-[#E5EAE8] bg-[#F4F7F6] px-3 py-2 text-[12px] text-[#17212B] placeholder:text-[#94A3B8] focus:bg-white focus:border-[#087EAF] focus:outline-none"
                        />
                      </div>
                    </div>
                    <div className="flex flex-wrap items-center justify-between gap-3">
                      <span className="text-[12px] text-[#64748B]">
                        {isManagerAuthed
                          ? `Reviewing as ${authStatus.operatorName} (Manager)`
                          : isTechSession
                            ? 'Technician role cannot approve recommendations — Manager sign-in required.'
                            : 'Sign in as Manager above to authorize this action.'}
                      </span>
                      <div className="flex flex-wrap items-center gap-2">
                        <button
                          type="button"
                          disabled={!isManagerAuthed || busy}
                          onClick={() => startEditingDraft(item)}
                          className="inline-flex items-center gap-1.5 rounded-lg border border-[#BAE6FD] bg-[#EAF5FA] px-3 py-2 text-[12px] font-medium text-[#087EAF] hover:bg-[#d8eef7] disabled:opacity-40 transition-colors whitespace-nowrap"
                        >
                          <Pencil className="h-3.5 w-3.5" />
                          {item.status === 'revision_requested' ? 'Revise & Resubmit' : 'Edit Draft'}
                        </button>
                        <button
                          disabled={!isManagerAuthed || busy}
                          onClick={() => handleDecision(item.id, 'reject')}
                          className="inline-flex items-center gap-1.5 rounded-lg border border-[#FECDD3] bg-white px-3.5 py-2 text-[12px] font-medium text-[#E11D48] hover:bg-[#FFF1F2] disabled:opacity-40 transition-colors whitespace-nowrap"
                        >
                          <X className="h-3.5 w-3.5" />
                          Reject
                        </button>
                        <button
                          disabled={!isManagerAuthed || busy}
                          onClick={() => handleDecision(item.id, 'revise')}
                          className="inline-flex items-center gap-1.5 rounded-lg border border-[#E5EAE8] bg-white px-3.5 py-2 text-[12px] font-medium text-[#17212B] hover:bg-[#F4F7F6] disabled:opacity-40 transition-colors whitespace-nowrap"
                        >
                          <RotateCcw className="h-3.5 w-3.5 text-[#64748B]" />
                          Request Revision
                        </button>
                        <button
                          disabled={!isManagerAuthed || busy}
                          onClick={() => handleDecision(item.id, 'approve')}
                          className="inline-flex items-center gap-1.5 rounded-lg bg-[#10B981] px-4 py-2 text-[12px] font-medium text-white hover:bg-[#059669] disabled:opacity-40 transition-colors whitespace-nowrap"
                        >
                          <Check className="h-3.5 w-3.5" />
                          {busy ? 'Executing...' : 'Approve & Execute'}
                        </button>
                      </div>
                    </div>
                  </div>
                ) : (
                  <div className="border-t border-[#E5EAE8] pt-3 text-[12px] text-[#64748B] space-y-1">
                    <p>
                      Reviewed by <strong className="text-[#17212B]">{item.reviewedBy}</strong>
                      {item.reviewedAt && (
                        <span> · {new Date(item.reviewedAt).toLocaleString()}</span>
                      )}
                      {item.reviewNotes && <span> · Note: {item.reviewNotes}</span>}
                    </p>
                    {item.executionResult && (
                      <p className="text-[#17212B]">{item.executionResult.message}</p>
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
