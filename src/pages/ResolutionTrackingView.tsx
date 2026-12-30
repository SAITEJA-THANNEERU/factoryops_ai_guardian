import { useEffect, useState } from 'react';
import {
  Activity,
  ArrowRight,
  ChevronDown,
  ChevronUp,
  Clock,
  FileText,
  Play,
  Radar,
  RefreshCw,
  RotateCcw,
  UserCheck,
} from 'lucide-react';
import type {
  ManagerAuthStatus,
  MonitoringAlert,
  MonitoringConfig,
  ResolutionRecord,
  ScheduledJobRecord,
  TechnicianProfile,
} from '../types/guardian';
import { guardianApi } from '../services/guardianApi';
import { resolveRoleCapabilities } from '../utils/rbac';

interface ResolutionTrackingViewProps {
  resolutions: ResolutionRecord[];
  technicians: TechnicianProfile[];
  authStatus: ManagerAuthStatus;
  authToken: string | null;
  onRefresh: () => void;
  onNavigate: (tab: string) => void;
  onFollowUp?: (machineId: string | null, prompt: string) => void;
}

export function ResolutionTrackingView({
  resolutions,
  technicians,
  authStatus,
  authToken,
  onRefresh,
  onNavigate,
  onFollowUp,
}: ResolutionTrackingViewProps) {
  const [busyId, setBusyId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [openReportId, setOpenReportId] = useState<string | null>(null);
  const [assignTechMap, setAssignTechMap] = useState<Record<string, string>>({});

  // Periodic Monitoring & Scheduler Panel State
  const [showMonitoring, setShowMonitoring] = useState(false);
  const [monConfig, setMonConfig] = useState<MonitoringConfig | null>(null);
  const [monHealth, setMonHealth] = useState<{
    lastMonitoringError?: string | null;
    lastSchedulerError?: string | null;
    consecutiveFailures?: number;
    lastError?: string | null;
  } | null>(null);
  const [monIntervalDraft, setMonIntervalDraft] = useState<string>('15');
  const [schedIntervalDraft, setSchedIntervalDraft] = useState<string>('30');
  const [monAlerts, setMonAlerts] = useState<MonitoringAlert[]>([]);
  const [monJobs, setMonJobs] = useState<ScheduledJobRecord[]>([]);
  const [monBusy, setMonBusy] = useState(false);
  const [monNote, setMonNote] = useState<string | null>(null);
  const [reworkOpenId, setReworkOpenId] = useState<string | null>(null);
  const [reworkReasonMap, setReworkReasonMap] = useState<Record<string, string>>({});

  const permissions = authStatus.authenticated
    ? authStatus.permissions ??
      resolveRoleCapabilities(authStatus.ragRole, authStatus.authSource, authStatus.factoryScope)
    : resolveRoleCapabilities(null, null, null);
  const isManagerAuthed = authStatus.authenticated && permissions.canVerifyWorkOrders;
  const canAssign = authStatus.authenticated && permissions.canAssignTechnicians;
  const canRework = authStatus.authenticated && permissions.canReturnForRework;
  const canManageMonitoring = authStatus.authenticated && permissions.canManageMonitoring;
  const canViewApprovals = authStatus.authenticated && permissions.canViewApprovals;

  async function loadMonitoring() {
    try {
      const data = await guardianApi.getMonitoringStatus(authToken);
      setMonConfig(data.config);
      setMonHealth(data.health ?? null);
      setMonIntervalDraft(String(data.config.monitoringIntervalMinutes));
      setSchedIntervalDraft(String(data.config.schedulerIntervalMinutes));
      setMonAlerts(data.alerts);
      setMonJobs(data.scheduledJobs);
    } catch {
      // ignore initial load errors gracefully
    }
  }

  useEffect(() => {
    void loadMonitoring();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [authToken]);

  async function handleVerify(id: string) {
    setError(null);
    setBusyId(id);
    try {
      await guardianApi.verifyResolution(id, authToken);
      onRefresh();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Verification failed');
    } finally {
      setBusyId(null);
    }
  }

  async function handleAssign(id: string) {
    const techId = assignTechMap[id];
    if (!techId) return;
    setError(null);
    setBusyId(id);
    try {
      await guardianApi.assignTechnician(id, { technicianId: techId }, authToken);
      onRefresh();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Technician assignment failed');
    } finally {
      setBusyId(null);
    }
  }

  async function handleRework(id: string) {
    const reason = (reworkReasonMap[id] ?? '').trim();
    if (reason.length < 3) {
      setError('Please enter a rework reason (at least 3 characters).');
      return;
    }
    setError(null);
    setBusyId(id);
    try {
      await guardianApi.reworkResolution(id, reason, authToken);
      setReworkOpenId(null);
      setReworkReasonMap((prev) => ({ ...prev, [id]: '' }));
      onRefresh();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Failed to return work order for rework');
    } finally {
      setBusyId(null);
    }
  }

  async function handleToggleMonitoring(enabled: boolean) {
    setError(null);
    setMonBusy(true);
    try {
      const updated = await guardianApi.updateMonitoringConfig({ enabled }, authToken);
      setMonConfig(updated);
      setMonNote(`Periodic DB polling ${updated.enabled ? 'enabled' : 'paused'}.`);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Failed to update monitoring config');
    } finally {
      setMonBusy(false);
    }
  }

  async function handleSaveIntervals() {
    const monMin = Number(monIntervalDraft);
    const schedMin = Number(schedIntervalDraft);
    if (!Number.isInteger(monMin) || monMin < 1 || monMin > 1440 || !Number.isInteger(schedMin) || schedMin < 1 || schedMin > 1440) {
      setError('Intervals must be whole numbers between 1 and 1440 minutes.');
      return;
    }
    setError(null);
    setMonBusy(true);
    try {
      const updated = await guardianApi.updateMonitoringConfig(
        { monitoringIntervalMinutes: monMin, schedulerIntervalMinutes: schedMin },
        authToken
      );
      setMonConfig(updated);
      setMonNote(`Updated intervals: poll every ${updated.monitoringIntervalMinutes} min, scheduler every ${updated.schedulerIntervalMinutes} min.`);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Failed to update monitoring intervals');
    } finally {
      setMonBusy(false);
    }
  }

  async function handleRunMonitoringNow() {
    setError(null);
    setMonNote(null);
    setMonBusy(true);
    try {
      const res = await guardianApi.runMonitoringNow(authToken);
      setMonNote(res.monitoring.note);
      await loadMonitoring();
      onRefresh();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Monitoring sweep failed');
    } finally {
      setMonBusy(false);
    }
  }

  async function handleResolveAlert(alertId: string) {
    try {
      await guardianApi.resolveMonitoringAlert(alertId, authToken);
      await loadMonitoring();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Failed to resolve alert');
    }
  }

  const healthyVerifiedCount = resolutions.filter(
    (r) =>
      r.verificationStatus === 'verified_healthy' ||
      r.verificationStatus === 'telemetry_checked_healthy'
  ).length;
  const reopenedCount = resolutions.filter((r) => r.workflowStatus === 'reopened').length;
  const pendingVerifyCount = resolutions.filter(
    (r) =>
      r.verificationStatus === 'verification_pending' ||
      r.verificationStatus === 'insufficient_telemetry' ||
      r.verificationStatus === 'telemetry_unavailable'
  ).length;
  const activeAlertsCount = monAlerts.filter((a) => a.status === 'active').length;

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-[#E5EAE8] bg-white px-6 py-4 shadow-[0_1px_2px_rgba(23,33,43,0.04)]">
        <div>
          <h1 className="text-[20px] font-semibold text-[#17212B]">Resolution Tracking</h1>
          <p className="mt-0.5 text-[13px] text-[#64748B]">
            Full approval-to-verification lifecycle, before/after telemetry comparisons, Final
            Resolution Reports, and periodic DB monitoring
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            onClick={() => setShowMonitoring((v) => !v)}
            className="inline-flex items-center gap-1.5 rounded-lg border border-[#E5EAE8] bg-white px-3.5 py-2 text-[12px] font-medium text-[#17212B] hover:bg-[#F4F7F6] transition-colors whitespace-nowrap"
          >
            <Radar className="h-3.5 w-3.5 text-[#087EAF]" />
            Periodic Monitoring ({activeAlertsCount})
            {showMonitoring ? <ChevronUp className="h-3.5 w-3.5" /> : <ChevronDown className="h-3.5 w-3.5" />}
          </button>
          {!isManagerAuthed && (!authStatus.authenticated || canViewApprovals) && (
            <button
              onClick={() => onNavigate('approvals')}
              className="inline-flex items-center gap-1.5 rounded-lg border border-[#BAE6FD] bg-[#EAF5FA] px-3.5 py-2 text-[12px] font-semibold text-[#087EAF] hover:bg-[#d8eef7] transition-colors whitespace-nowrap"
            >
              Unlock Manager Controls
              <ArrowRight className="h-3.5 w-3.5" />
            </button>
          )}
        </div>
      </div>

      {/* Collapsible Periodic Monitoring & Scheduler Panel */}
      {showMonitoring && (
        <section className="rounded-xl border border-[#BAE6FD] bg-white p-5 space-y-4 shadow-[0_2px_6px_rgba(8,126,175,0.06)]">
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="text-[15px] font-semibold text-[#17212B]">
                  Periodic Monitoring &amp; Follow-Up Scheduler
                </h2>
                <span className="rounded-full border border-[#BAE6FD] bg-[#EAF5FA] px-2.5 py-0.5 text-[11px] font-semibold text-[#087EAF]">
                  Periodic DB Polling (Not Real-Time Streaming)
                </span>
              </div>
              <p className="mt-1 text-[12px] text-[#64748B]">
                Scans machines, incidents, production shortfalls, overdue work orders, and
                verification reminders. New issues stage pending drafts for human approval — never
                auto-approved.
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              {monConfig && (
                <button
                  disabled={!canManageMonitoring || monBusy}
                  onClick={() => handleToggleMonitoring(!monConfig.enabled)}
                  className={`rounded-lg border px-3 py-1.5 text-[12px] font-medium disabled:opacity-40 ${
                    monConfig.enabled
                      ? 'border-[#A7F3D0] bg-[#ECFDF5] text-[#059669]'
                      : 'border-[#E5EAE8] bg-[#F4F7F6] text-[#475569]'
                  }`}
                >
                  {monConfig.enabled ? 'Polling Enabled' : 'Polling Paused'}
                </button>
              )}
              <button
                disabled={!canManageMonitoring || monBusy}
                onClick={handleRunMonitoringNow}
                className="inline-flex items-center gap-1.5 rounded-lg bg-[#087EAF] px-3.5 py-1.5 text-[12px] font-medium text-white hover:bg-[#086B96] disabled:opacity-40"
              >
                <Play className="h-3.5 w-3.5" />
                {monBusy ? 'Scanning...' : 'Run Monitoring Check Now'}
              </button>
            </div>
          </div>

          {monConfig && (
            <div className="flex flex-wrap items-center justify-between gap-4 text-[12px] text-[#64748B] border-t border-[#E5EAE8] pt-3">
              <div className="flex flex-wrap items-center gap-3">
                <label className="inline-flex items-center gap-1.5">
                  <span>Poll (min):</span>
                  <input
                    type="number"
                    min={1}
                    max={1440}
                    disabled={!canManageMonitoring || monBusy}
                    value={monIntervalDraft}
                    onChange={(e) => setMonIntervalDraft(e.target.value)}
                    className="w-16 rounded border border-[#E5EAE8] bg-white px-2 py-1 font-mono text-[12px] text-[#17212B] disabled:opacity-50"
                  />
                </label>
                <label className="inline-flex items-center gap-1.5">
                  <span>Scheduler (min):</span>
                  <input
                    type="number"
                    min={1}
                    max={1440}
                    disabled={!canManageMonitoring || monBusy}
                    value={schedIntervalDraft}
                    onChange={(e) => setSchedIntervalDraft(e.target.value)}
                    className="w-16 rounded border border-[#E5EAE8] bg-white px-2 py-1 font-mono text-[12px] text-[#17212B] disabled:opacity-50"
                  />
                </label>
                <button
                  type="button"
                  disabled={!canManageMonitoring || monBusy}
                  onClick={handleSaveIntervals}
                  className="rounded border border-[#E5EAE8] bg-white px-2.5 py-1 text-[11px] font-medium text-[#17212B] hover:bg-[#F4F7F6] disabled:opacity-40"
                >
                  Save Intervals
                </button>
              </div>
              <span>
                Last check:{' '}
                <strong className="text-[#17212B]">
                  {monConfig.lastMonitoringRunAt
                    ? new Date(monConfig.lastMonitoringRunAt).toLocaleString()
                    : 'Not run yet'}
                </strong>
              </span>
            </div>
          )}

          {monHealth && ((monHealth.consecutiveFailures ?? 0) > 0 || monHealth.lastError || monHealth.lastMonitoringError || monHealth.lastSchedulerError) && (
            <div className="rounded-lg border border-[#FECDD3] bg-[#FFF1F2] px-3 py-2 text-[12px] text-[#BE123C]">
              Monitoring warning ({monHealth.consecutiveFailures ?? 0} consecutive failure(s)):
              {' '}
              {monHealth.lastError || monHealth.lastMonitoringError || monHealth.lastSchedulerError}
            </div>
          )}

          {monNote && (
            <div className="rounded-lg border border-[#A7F3D0] bg-[#ECFDF5] px-3 py-2 text-[12px] text-[#059669]">
              {monNote}
            </div>
          )}

          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <div className="rounded-lg border border-[#E5EAE8] bg-[#FAFCF9] p-3.5 space-y-2">
              <p className="text-[11px] font-semibold uppercase tracking-wider text-[#64748B]">
                Deduplicated Monitoring Alerts ({monAlerts.length})
              </p>
              {monAlerts.length === 0 ? (
                <p className="text-[12px] text-[#64748B]">No alerts recorded yet.</p>
              ) : (
                <div className="max-h-56 overflow-y-auto space-y-2">
                  {monAlerts.slice(0, 10).map((a) => (
                    <div key={a.id} className="rounded-lg border border-[#E5EAE8] bg-white p-2.5 text-[12px]">
                      <div className="flex items-start justify-between gap-2">
                        <p className="font-semibold text-[#17212B]">{a.title}</p>
                        <span
                          className={`rounded-full border px-1.5 py-0.5 text-[10px] font-semibold shrink-0 ${
                            a.status === 'resolved'
                              ? 'border-[#A7F3D0] bg-[#ECFDF5] text-[#059669]'
                              : a.severity === 'critical'
                                ? 'border-[#FECDD3] bg-[#FFF1F2] text-[#E11D48]'
                                : 'border-[#FDE68A] bg-[#FFFBEB] text-[#B45309]'
                          }`}
                        >
                          {a.status} · x{a.occurrences}
                        </span>
                      </div>
                      <p className="mt-0.5 text-[#475569]">{a.details}</p>
                      {a.status === 'active' && canManageMonitoring && (
                        <button
                          onClick={() => handleResolveAlert(a.id)}
                          className="mt-1.5 text-[11px] font-semibold text-[#087EAF] hover:underline"
                        >
                          Mark Alert Resolved
                        </button>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div className="rounded-lg border border-[#E5EAE8] bg-[#FAFCF9] p-3.5 space-y-2">
              <p className="text-[11px] font-semibold uppercase tracking-wider text-[#64748B]">
                Recent Scheduled Job Runs ({monJobs.length})
              </p>
              {monJobs.length === 0 ? (
                <p className="text-[12px] text-[#64748B]">No scheduler runs logged yet.</p>
              ) : (
                <div className="max-h-56 overflow-y-auto space-y-1.5">
                  {monJobs.slice(0, 10).map((j) => (
                    <div key={j.id} className="rounded border border-[#E5EAE8] bg-white px-3 py-2 text-[12px]">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono text-[11px] font-semibold text-[#087EAF]">
                          {j.jobType}
                        </span>
                        <span className="font-mono text-[10px] text-[#94A3B8]">
                          {new Date(j.ranAt).toLocaleTimeString()}
                        </span>
                      </div>
                      <p className="text-[#475569]">{j.summary}</p>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </section>
      )}

      {/* KPI Strip */}
      <div className="grid grid-cols-2 gap-4 sm:grid-cols-4">
        <div className="rounded-xl border border-[#E5EAE8] bg-white p-5 shadow-[0_1px_2px_rgba(23,33,43,0.04)]">
          <p className="text-[11px] font-semibold uppercase tracking-wider text-[#64748B]">Tracked Actions</p>
          <p className="mt-2 text-[28px] font-bold leading-none tabular-nums text-[#17212B]">{resolutions.length}</p>
        </div>
        <div className="rounded-xl border border-[#E5EAE8] bg-white p-5 shadow-[0_1px_2px_rgba(23,33,43,0.04)]">
          <p className="text-[11px] font-semibold uppercase tracking-wider text-[#64748B]">Pending Verification</p>
          <p className="mt-2 text-[28px] font-bold leading-none tabular-nums text-[#D97706]">{pendingVerifyCount}</p>
        </div>
        <div className="rounded-xl border border-[#E5EAE8] bg-white p-5 shadow-[0_1px_2px_rgba(23,33,43,0.04)]">
          <p className="text-[11px] font-semibold uppercase tracking-wider text-[#64748B]">Reopened</p>
          <p className={`mt-2 text-[28px] font-bold leading-none tabular-nums ${reopenedCount > 0 ? 'text-[#F43F5E]' : 'text-[#17212B]'}`}>
            {reopenedCount}
          </p>
        </div>
        <div className="rounded-xl border border-[#E5EAE8] bg-white p-5 shadow-[0_1px_2px_rgba(23,33,43,0.04)]">
          <p className="text-[11px] font-semibold uppercase tracking-wider text-[#64748B]">Verified Healthy</p>
          <p className="mt-2 text-[28px] font-bold leading-none tabular-nums text-[#10B981]">{healthyVerifiedCount}</p>
        </div>
      </div>

      {error && (
        <div className="rounded-xl border border-[#FECDD3] bg-[#FFF1F2] px-4 py-3 text-[13px] text-[#BE123C]">
          {error}
        </div>
      )}

      {resolutions.length === 0 ? (
        <div className="rounded-xl border border-[#E5EAE8] bg-white p-12 text-center space-y-2 shadow-[0_1px_2px_rgba(23,33,43,0.04)]">
          <p className="text-[14px] font-semibold text-[#17212B]">No approved actions being tracked yet</p>
          <p className="text-[13px] text-[#64748B] max-w-md mx-auto">
            Approved work orders from Approval Center appear here with their full lifecycle timeline,
            before/after telemetry comparison, and Final Resolution Report.
          </p>
        </div>
      ) : (
        <div className="space-y-4">
          {resolutions.map((res) => {
            const verifyBadge =
              res.verificationStatus === 'verified_healthy' ||
              res.verificationStatus === 'telemetry_checked_healthy'
                ? 'bg-[#ECFDF5] text-[#059669] border-[#A7F3D0]'
                : res.verificationStatus === 'verification_failed' ||
                    res.verificationStatus === 'anomaly_persists'
                  ? 'bg-[#FFF1F2] text-[#E11D48] border-[#FECDD3]'
                  : 'bg-[#FFFBEB] text-[#B45309] border-[#FDE68A]';

            const verifyLabel = res.verificationStatus.replace(/_/g, ' ');
            const wfLabel = (res.workflowStatus ?? 'assigned').replace(/_/g, ' ');
            const busy = busyId === res.id;
            const reportOpen = openReportId === res.id;

            return (
              <article
                key={res.id}
                className="rounded-xl border border-[#E5EAE8] bg-white p-6 space-y-4 shadow-[0_1px_2px_rgba(23,33,43,0.04)]"
              >
                <div className="flex flex-col gap-2 sm:flex-row sm:items-start sm:justify-between">
                  <div className="space-y-1.5">
                    <div className="flex flex-wrap items-center gap-2 text-[12px] text-[#64748B]">
                      <span className="rounded bg-[#EAF5FA] border border-[#BAE6FD] px-2 py-0.5 font-mono font-semibold text-[#087EAF]">
                        {res.workOrderRef ?? res.id}
                      </span>
                      <span className="rounded-full border border-[#E5EAE8] bg-[#F4F7F6] px-2 py-0.5 text-[11px] font-semibold capitalize text-[#17212B]">
                        {wfLabel}
                      </span>
                      <span>Machine: <strong className="text-[#17212B]">{res.targetMachine ?? 'Plant-wide'}</strong></span>
                      <span aria-hidden="true">·</span>
                      <span>Technician: <strong className="text-[#17212B]">{res.assignedTechnician ?? 'Unassigned'}</strong></span>
                      {res.expectedCompletionDate && (
                        <>
                          <span aria-hidden="true">·</span>
                          <span className="inline-flex items-center gap-1">
                            <Clock className="h-3.5 w-3.5 text-[#94A3B8]" />
                            Due {res.expectedCompletionDate}
                          </span>
                        </>
                      )}
                    </div>
                    <h3 className="text-[16px] font-semibold text-[#17212B]">{res.title}</h3>
                  </div>

                  <span className={`inline-flex rounded-full border px-2.5 py-0.5 text-[11px] font-semibold capitalize shrink-0 ${verifyBadge}`}>
                    {verifyLabel}
                  </span>
                </div>

                {/* Before vs After Telemetry Comparison */}
                {(res.beforeSnapshot || res.afterSnapshot) && (
                  <div className="grid grid-cols-1 gap-3 border-t border-[#E5EAE8] pt-4 md:grid-cols-2 text-[12px]">
                    <div className="rounded-lg border border-[#E5EAE8] bg-[#FAFCF9] p-3.5 space-y-1">
                      <p className="text-[11px] font-semibold uppercase tracking-wider text-[#64748B]">
                        Before Maintenance Snapshot
                      </p>
                      {res.beforeSnapshot?.dataAvailable ? (
                        <p className="font-mono text-[#17212B]">
                          status={res.beforeSnapshot.status} · health={res.beforeSnapshot.healthScore ?? 'N/A'}% · OEE={res.beforeSnapshot.oee ?? 'N/A'}% · temp={res.beforeSnapshot.temperatureC ?? 'N/A'}°C · vib={res.beforeSnapshot.vibrationMms ?? 'N/A'}mm/s
                        </p>
                      ) : (
                        <p className="text-[#64748B]">Telemetry unavailable at approval time.</p>
                      )}
                      {res.beforeSnapshot?.flaggedReasons && res.beforeSnapshot.flaggedReasons.length > 0 && (
                        <p className="text-[#E11D48]">Flags: {res.beforeSnapshot.flaggedReasons.join('; ')}</p>
                      )}
                    </div>

                    <div className="rounded-lg border border-[#E5EAE8] bg-[#FAFCF9] p-3.5 space-y-1">
                      <p className="text-[11px] font-semibold uppercase tracking-wider text-[#64748B]">
                        After Maintenance Snapshot
                      </p>
                      {res.afterSnapshot?.dataAvailable ? (
                        <p className="font-mono text-[#17212B]">
                          status={res.afterSnapshot.status} · health={res.afterSnapshot.healthScore ?? 'N/A'}% · OEE={res.afterSnapshot.oee ?? 'N/A'}% · temp={res.afterSnapshot.temperatureC ?? 'N/A'}°C · vib={res.afterSnapshot.vibrationMms ?? 'N/A'}mm/s
                        </p>
                      ) : (
                        <p className="text-[#64748B]">
                          {res.afterSnapshot ? 'Insufficient telemetry after maintenance.' : 'Awaiting completion & verification.'}
                        </p>
                      )}
                      {res.afterSnapshot?.flaggedReasons && res.afterSnapshot.flaggedReasons.length > 0 && (
                        <p className="text-[#E11D48]">Flags: {res.afterSnapshot.flaggedReasons.join('; ')}</p>
                      )}
                    </div>
                  </div>
                )}

                <div className="grid grid-cols-1 gap-4 md:grid-cols-2 text-[13px]">
                  <div className="rounded-lg border border-[#E5EAE8] bg-[#FAFCF9] p-3.5">
                    <p className="text-[11px] font-semibold uppercase tracking-wider text-[#64748B]">
                      Verification Summary
                    </p>
                    <p className="mt-1 text-[#17212B] leading-relaxed">{res.verificationDetails}</p>
                  </div>
                  <div className="rounded-lg border border-[#E5EAE8] bg-[#FAFCF9] p-3.5">
                    <p className="text-[11px] font-semibold uppercase tracking-wider text-[#64748B]">
                      Follow-Up Recommendation
                    </p>
                    <p className="mt-1 text-[#17212B] leading-relaxed">
                      {res.followUpRecommendation ?? 'No follow-up action required.'}
                    </p>
                  </div>
                </div>

                {/* Full Lifecycle Timeline */}
                {res.timeline && res.timeline.length > 0 && (
                  <div className="border-t border-[#E5EAE8] pt-3">
                    <p className="text-[11px] font-semibold uppercase tracking-wider text-[#64748B] mb-2">
                      Approval-to-Resolution Timeline
                    </p>
                    <div className="space-y-1.5 border-l-2 border-[#BAE6FD] pl-3">
                      {res.timeline.map((ev) => (
                        <div key={ev.id} className="text-[12px]">
                          <span className="font-mono text-[11px] text-[#94A3B8] mr-2">
                            {new Date(ev.timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
                          </span>
                          <span className="font-semibold text-[#17212B]">{ev.stage}</span>
                          <span className="text-[#64748B]"> · {ev.actor} ({ev.role}): {ev.summary}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {/* Final Resolution Report (13 Required Fields) */}
                {res.finalReport && (
                  <div className="rounded-lg border border-[#A7F3D0] bg-[#ECFDF5]/40">
                    <button
                      onClick={() => setOpenReportId(reportOpen ? null : res.id)}
                      className="flex w-full items-center justify-between px-4 py-2.5 text-[12px] font-semibold text-[#059669]"
                    >
                      <span className="inline-flex items-center gap-1.5">
                        <FileText className="h-4 w-4" />
                        Final Resolution Report · {res.finalReport.id} ({res.finalReport.finalResolutionStatus})
                      </span>
                      {reportOpen ? <ChevronUp className="h-4 w-4" /> : <ChevronDown className="h-4 w-4" />}
                    </button>
                    {reportOpen && (
                      <div className="border-t border-[#A7F3D0] bg-white p-4 grid grid-cols-1 gap-3 sm:grid-cols-2 text-[12px]">
                        <div><strong className="text-[#64748B]">Original Problem:</strong> <span className="text-[#17212B]">{res.finalReport.originalProblem}</span></div>
                        <div><strong className="text-[#64748B]">Affected Machine:</strong> <span className="text-[#17212B]">{res.finalReport.affectedMachine ?? 'Plant-wide'}</span></div>
                        <div><strong className="text-[#64748B]">Investigation ID:</strong> <span className="font-mono text-[#087EAF]">{res.finalReport.investigationId}</span></div>
                        <div><strong className="text-[#64748B]">Official Work Order:</strong> <span className="font-mono text-[#087EAF]">{res.finalReport.workOrderId ?? '—'}</span></div>
                        <div><strong className="text-[#64748B]">Assigned Technician:</strong> <span className="text-[#17212B]">{res.finalReport.assignedTechnician ?? 'Unassigned'}</span></div>
                        <div><strong className="text-[#64748B]">Verification Result:</strong> <span className="font-semibold capitalize text-[#17212B]">{res.finalReport.verificationResult.replace(/_/g, ' ')}</span></div>
                        <div className="sm:col-span-2"><strong className="text-[#64748B]">Approved Recommendation:</strong> <span className="text-[#17212B]">{res.finalReport.approvedRecommendation}</span></div>
                        <div className="sm:col-span-2"><strong className="text-[#64748B]">Maintenance Performed:</strong> <span className="text-[#17212B]">{res.finalReport.maintenancePerformed}</span></div>
                        <div className="sm:col-span-2"><strong className="text-[#64748B]">Completion Notes:</strong> <span className="text-[#17212B]">{res.finalReport.technicianCompletionNotes || 'None recorded'}</span></div>
                        <div className="sm:col-span-2"><strong className="text-[#64748B]">Remaining Risks:</strong> <span className="text-[#17212B]">{res.finalReport.remainingRisks.join('; ')}</span></div>
                      </div>
                    )}
                  </div>
                )}

                {/* Controls: Reassign + Follow-up + Return for Rework + Verify */}
                <div className="space-y-3 border-t border-[#E5EAE8] pt-4">
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    {canAssign ? (
                      <div className="flex flex-wrap items-center gap-2">
                        <select
                          disabled={busy}
                          value={assignTechMap[res.id] ?? ''}
                          onChange={(e) => setAssignTechMap((prev) => ({ ...prev, [res.id]: e.target.value }))}
                          className="rounded-lg border border-[#E5EAE8] bg-[#F4F7F6] px-2.5 py-1.5 text-[12px] text-[#17212B] disabled:opacity-50"
                        >
                          <option value="">Assign / Reassign Technician...</option>
                          {technicians.map((t) => (
                            <option key={t.id} value={t.id}>
                              {t.name} ({t.role})
                            </option>
                          ))}
                        </select>
                        <button
                          disabled={!assignTechMap[res.id] || busy}
                          onClick={() => handleAssign(res.id)}
                          className="inline-flex items-center gap-1 rounded-lg border border-[#E5EAE8] bg-white px-3 py-1.5 text-[12px] font-medium text-[#17212B] hover:bg-[#F4F7F6] disabled:opacity-40"
                        >
                          <UserCheck className="h-3.5 w-3.5 text-[#087EAF]" />
                          Assign &amp; Notify
                        </button>
                      </div>
                    ) : (
                      <span className="text-[12px] text-[#64748B]">
                        Read-only tracking view for your role.
                      </span>
                    )}

                    <div className="flex flex-wrap items-center gap-2">
                      {onFollowUp && (
                        <button
                          onClick={() =>
                            onFollowUp(
                              res.targetMachine,
                              `Run a follow-up check on ${res.targetMachine ?? 'this issue'} after resolution ${res.id} (${res.verificationStatus}).`
                            )
                          }
                          className="rounded-lg border border-[#E5EAE8] bg-white px-3 py-2 text-[12px] font-medium text-[#17212B] hover:bg-[#F4F7F6]"
                        >
                          Follow-Up in Chat
                        </button>
                      )}
                      {canRework && res.workflowStatus !== 'verified' && (
                        <button
                          disabled={busy}
                          onClick={() => setReworkOpenId(reworkOpenId === res.id ? null : res.id)}
                          className="inline-flex items-center gap-1.5 rounded-lg border border-[#FECDD3] bg-[#FFF1F2] px-3 py-2 text-[12px] font-medium text-[#BE123C] hover:bg-[#FFE4E6] disabled:opacity-40"
                        >
                          <RotateCcw className="h-3.5 w-3.5" />
                          Return for Rework
                        </button>
                      )}
                      {isManagerAuthed && (
                        <button
                          disabled={busy}
                          onClick={() => handleVerify(res.id)}
                          className="inline-flex items-center gap-1.5 rounded-lg bg-[#087EAF] px-3.5 py-2 text-[12px] font-medium text-white hover:bg-[#086B96] disabled:opacity-40"
                        >
                          {busy ? <RefreshCw className="h-3.5 w-3.5 animate-spin" /> : <Activity className="h-3.5 w-3.5" />}
                          {res.workflowStatus === 'completed_awaiting_verification'
                            ? 'Verify Completion'
                            : 'Verify Live Machine Recovery'}
                        </button>
                      )}
                    </div>
                  </div>

                  {reworkOpenId === res.id && canRework && (
                    <div className="rounded-lg border border-[#FECDD3] bg-[#FFF1F2]/60 p-4 space-y-2.5">
                      <label className="block text-[12px] font-semibold text-[#BE123C]">
                        Reason for Returning Work Order for Rework
                      </label>
                      <textarea
                        rows={2}
                        value={reworkReasonMap[res.id] ?? ''}
                        onChange={(e) =>
                          setReworkReasonMap((prev) => ({ ...prev, [res.id]: e.target.value }))
                        }
                        placeholder="Describe what failed inspection, missing safety checks, or remaining fault..."
                        className="w-full rounded-lg border border-[#FECDD3] bg-white px-3 py-2 text-[12px] text-[#17212B] focus:border-[#BE123C] focus:outline-none"
                      />
                      <div className="flex justify-end gap-2">
                        <button
                          type="button"
                          onClick={() => setReworkOpenId(null)}
                          className="rounded-lg border border-[#E5EAE8] bg-white px-3 py-1.5 text-[12px] font-medium text-[#64748B]"
                        >
                          Cancel
                        </button>
                        <button
                          type="button"
                          disabled={busy || (reworkReasonMap[res.id] ?? '').trim().length < 3}
                          onClick={() => handleRework(res.id)}
                          className="inline-flex items-center gap-1.5 rounded-lg bg-[#BE123C] px-3.5 py-1.5 text-[12px] font-medium text-white hover:bg-[#9F1239] disabled:opacity-40"
                        >
                          <RotateCcw className="h-3.5 w-3.5" />
                          Confirm Return for Rework
                        </button>
                      </div>
                    </div>
                  )}
                </div>
              </article>
            );
          })}
        </div>
      )}
    </div>
  );
}
