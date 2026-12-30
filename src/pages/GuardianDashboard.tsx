import { useState } from 'react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  ClipboardCheck,
  Cpu,
  Database,
  FileText,
  MessageSquare,
  Package,
  RefreshCw,
  ShieldCheck,
  Wrench,
} from 'lucide-react';
import type { FactoryOverviewData, ManagerAuthStatus } from '../types/guardian';
import { isNavTabAllowed } from '../utils/rbac';

interface GuardianDashboardProps {
  overview: FactoryOverviewData | null;
  loading: boolean;
  authStatus?: ManagerAuthStatus;
  onRefresh: () => void;
  onNavigate: (tab: string) => void;
}

type ChartView = 'production' | 'oee_defects' | 'incidents';

const INCIDENT_BAR_COLORS: Record<string, string> = {
  critical: '#F43F5E',
  high: '#F59E0B',
  medium: '#087EAF',
  low: '#10B981',
  resolved: '#10B981',
  open: '#0EA5E9',
  closed: '#94A3B8',
};

function getIncidentBarColor(label: string, idx: number): string {
  const normalized = label.toLowerCase();
  for (const [key, color] of Object.entries(INCIDENT_BAR_COLORS)) {
    if (normalized.includes(key)) return color;
  }
  const palette = ['#087EAF', '#10B981', '#F59E0B', '#F43F5E', '#0EA5E9', '#64748B'];
  return palette[idx % palette.length];
}

function formatMetric(value: number | null): string {
  return value === null ? '—' : value.toLocaleString();
}

export function GuardianDashboard({
  overview,
  loading,
  authStatus,
  onRefresh,
  onNavigate,
}: GuardianDashboardProps) {
  const effectiveRagRole = authStatus?.authenticated ? authStatus.ragRole : null;
  const effectiveFallbackRole = authStatus?.authenticated ? authStatus.role : null;
  const canOpenApprovals = isNavTabAllowed('approvals', effectiveRagRole, effectiveFallbackRole);
  const canOpenSchema = isNavTabAllowed('schema', effectiveRagRole, effectiveFallbackRole);
  const [chartView, setChartView] = useState<ChartView>('production');

  if (loading && !overview) {
    return (
      <div className="space-y-5">
        <div className="h-24 rounded-xl border border-[#E5EAE8] bg-white animate-pulse" />
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-5">
          {Array.from({ length: 5 }).map((_, i) => (
            <div
              key={i}
              className="h-32 rounded-xl border border-[#E5EAE8] bg-white p-5 animate-pulse"
            />
          ))}
        </div>
        <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
          <div className="lg:col-span-5 h-72 rounded-xl border border-[#E5EAE8] bg-white animate-pulse" />
          <div className="lg:col-span-7 h-72 rounded-xl border border-[#E5EAE8] bg-white animate-pulse" />
        </div>
      </div>
    );
  }

  if (!overview) {
    return (
      <div className="rounded-xl border border-[#E5EAE8] bg-white p-10 text-center shadow-[0_1px_2px_rgba(23,33,43,0.04)]">
        <p className="text-[14px] font-medium text-[#17212B]">
          Unable to load FactoryOps Guardian overview.
        </p>
        <p className="mt-1 text-[13px] text-[#64748B]">
          Check backend availability and retry syncing live telemetry.
        </p>
        <button
          onClick={onRefresh}
          className="mt-4 inline-flex items-center gap-2 rounded-lg bg-[#087EAF] px-4 py-2 text-[13px] font-medium text-white hover:bg-[#086B96] transition-colors"
        >
          <RefreshCw className="h-4 w-4" />
          Retry Overview
        </button>
      </div>
    );
  }

  const dbConnected = overview.supabase.status === 'connected';
  const hasProdData = overview.productionTrend.length > 0;
  const hasIncidentData = overview.incidentBreakdown.length > 0;

  const effectiveChartView: ChartView =
    chartView === 'production' && !hasProdData && hasIncidentData
      ? 'incidents'
      : chartView === 'oee_defects' && !hasProdData && hasIncidentData
        ? 'incidents'
        : chartView;

  const factoryKpis = [
    {
      label: 'Monitored Machines',
      value: formatMetric(overview.metrics.monitoredMachines),
      context: dbConnected
        ? overview.supabase.domainMapping.machines
          ? `Table: ${overview.supabase.domainMapping.machines}`
          : 'No table mapped'
        : 'Awaiting DB',
      badge: dbConnected ? `${overview.supabase.tables.length} tables` : 'Offline',
      badgeClass: 'bg-[#ECFDF5] text-[#059669]',
      icon: Cpu,
      iconWrapClass: 'bg-[#EAF5FA] text-[#087EAF]',
    },
    {
      label: 'Active Alerts',
      value: formatMetric(overview.metrics.activeAlerts),
      context: dbConnected ? 'Open factory incidents' : 'Awaiting DB',
      badge: (overview.metrics.activeAlerts ?? 0) > 0 ? 'Needs review' : 'Clear',
      badgeClass:
        (overview.metrics.activeAlerts ?? 0) > 0
          ? 'bg-[#FFFBEB] text-[#B45309]'
          : 'bg-[#ECFDF5] text-[#059669]',
      icon: AlertTriangle,
      iconWrapClass: 'bg-[#FFFBEB] text-[#D97706]',
    },
    {
      label: 'Critical Incidents',
      value: formatMetric(overview.metrics.criticalIncidents),
      context: dbConnected ? 'High-severity unresolved' : 'Awaiting DB',
      badge: (overview.metrics.criticalIncidents ?? 0) > 0 ? 'High priority' : 'None active',
      badgeClass:
        (overview.metrics.criticalIncidents ?? 0) > 0
          ? 'bg-[#FFF1F2] text-[#E11D48]'
          : 'bg-[#ECFDF5] text-[#059669]',
      icon: Activity,
      iconWrapClass: 'bg-[#FFF1F2] text-[#F43F5E]',
    },
    {
      label: 'Attention Needed',
      value: formatMetric(overview.metrics.machinesRequiringAttention),
      context: dbConnected ? 'Health <70%, OEE <65%, PM due' : 'Awaiting DB',
      badge: (overview.metrics.machinesRequiringAttention ?? 0) > 0 ? 'Flagged' : 'All nominal',
      badgeClass:
        (overview.metrics.machinesRequiringAttention ?? 0) > 0
          ? 'bg-[#FFFBEB] text-[#B45309]'
          : 'bg-[#ECFDF5] text-[#059669]',
      icon: Wrench,
      iconWrapClass: 'bg-[#ECFDF5] text-[#10B981]',
    },
    {
      label: 'Awaiting Approval',
      value: overview.metrics.actionsAwaitingApproval.toLocaleString(),
      context: `${overview.metrics.openResolutions} open resolution(s)`,
      badge:
        overview.metrics.actionsAwaitingApproval > 0 ? 'Manager review' : 'Queue clear',
      badgeClass:
        overview.metrics.actionsAwaitingApproval > 0
          ? 'bg-[#EAF5FA] text-[#087EAF]'
          : 'bg-[#F4F7F6] text-[#64748B]',
      icon: ClipboardCheck,
      iconWrapClass: 'bg-[#F0F9FF] text-[#0EA5E9]',
      onClick: canOpenApprovals ? () => onNavigate('approvals') : undefined,
    },
  ];

  const pipelineChips = [
    {
      label: 'Active Investigations',
      value: overview.metrics.activeInvestigations.toLocaleString(),
      sub: `${overview.metrics.pendingRecommendations} pending recommendation(s)`,
      icon: ShieldCheck,
      action: () => onNavigate('investigations'),
      actionLabel: 'Inspect',
    },
    {
      label: 'Low-Stock Spare Parts',
      value: formatMetric(overview.metrics.sparePartsLowStock),
      sub: dbConnected ? `Table: ${overview.supabase.domainMapping.spare_parts ?? '—'}` : 'Awaiting DB',
      icon: Package,
      action: canOpenSchema ? () => onNavigate('schema') : () => onNavigate('chat'),
      actionLabel: canOpenSchema ? 'Schema' : 'Ask Guardian',
    },
    {
      label: 'Confirmed SOP Records',
      value: formatMetric(overview.metrics.sopCount),
      sub:
        overview.rag.state === 'connected'
          ? 'External RAG active'
          : 'Read-only Supabase fallback',
      icon: FileText,
      action: () => onNavigate('chat'),
      actionLabel: 'Query SOPs',
    },
    {
      label: 'Sensor Anomalies',
      value: formatMetric(overview.metrics.sensorAnomalies),
      sub: overview.supabase.domainMapping.quality_defects
        ? `Logged in ${overview.supabase.domainMapping.quality_defects}`
        : 'No quality table mapped',
      icon: CheckCircle2,
      action: () => onNavigate('activity'),
      actionLabel: 'History',
    },
  ];

  return (
    <div className="space-y-5">
      {/* Page Title Header Card — Matching FactoryOps Admin Operations Dashboard */}
      <section className="rounded-xl border border-[#E5EAE8] bg-white px-6 py-4 shadow-[0_1px_2px_rgba(23,33,43,0.04)]">
        <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
          <div className="space-y-1 min-w-0">
            <div className="flex flex-wrap items-center gap-2.5">
              <h1 className="text-[22px] font-semibold tracking-tight text-[#17212B]">
                Guardian Operations Dashboard
              </h1>
              <span
                className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-[11px] font-semibold ${
                  overview.guardianStatus === 'operational'
                    ? 'bg-[#ECFDF5] text-[#059669]'
                    : overview.guardianStatus === 'degraded'
                      ? 'bg-[#FFF1F2] text-[#E11D48]'
                      : 'bg-[#FFFBEB] text-[#B45309]'
                }`}
              >
                <span
                  className={`h-1.5 w-1.5 rounded-full ${
                    overview.guardianStatus === 'operational'
                      ? 'bg-[#10B981]'
                      : overview.guardianStatus === 'degraded'
                        ? 'bg-[#F43F5E]'
                        : 'bg-[#F59E0B]'
                  }`}
                />
                {overview.guardianStatus === 'operational'
                  ? 'Operational'
                  : overview.guardianStatus === 'degraded_no_llm'
                    ? 'AI Key Required'
                    : overview.guardianStatus === 'degraded_no_database'
                      ? 'DB Pending'
                      : 'Degraded'}
              </span>
            </div>
            <p className="text-[13px] text-[#64748B]">
              {dbConnected
                ? `Global Machine Telemetry, Multi-Agent Investigations & Governance connected to ${overview.supabase.supabaseHost}`
                : 'LangGraph master orchestration active. Connect existing FactoryOps Supabase credentials to stream live plant telemetry.'}
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2.5 shrink-0">
            {canOpenSchema && (
              <button
                onClick={() => onNavigate('schema')}
                className="inline-flex items-center gap-2 rounded-lg border border-[#E5EAE8] bg-white px-3.5 py-2 text-[13px] font-medium text-[#17212B] hover:bg-[#F4F7F6] transition-colors whitespace-nowrap"
              >
                <Database className="h-4 w-4 text-[#087EAF]" />
                Schema & Integrations
              </button>
            )}
            <button
              onClick={() => onNavigate('chat')}
              className="inline-flex items-center gap-2 rounded-lg bg-[#087EAF] px-4 py-2 text-[13px] font-medium text-white shadow-xs hover:bg-[#086B96] transition-colors whitespace-nowrap"
            >
              <MessageSquare className="h-4 w-4" />
              + Ask Guardian
            </button>
          </div>
        </div>
      </section>

      {/* Primary 5-Column KPI Strip — Matching FactoryOps Reference */}
      <section aria-label="Factory database metrics">
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-5">
          {factoryKpis.map((kpi) => {
            const Icon = kpi.icon;
            const Wrapper = kpi.onClick ? 'button' : 'div';
            return (
              <Wrapper
                key={kpi.label}
                onClick={kpi.onClick}
                className={`rounded-xl border border-[#E5EAE8] bg-white p-5 text-left shadow-[0_1px_2px_rgba(23,33,43,0.04)] flex flex-col justify-between gap-4 ${
                  kpi.onClick ? 'hover:border-[#BAE6FD] transition-colors cursor-pointer' : ''
                }`}
              >
                <div className="flex items-center gap-2.5">
                  <span
                    className={`inline-flex h-8 w-8 items-center justify-center rounded-lg shrink-0 ${kpi.iconWrapClass}`}
                  >
                    <Icon className="h-4 w-4" />
                  </span>
                  <span className="text-[11px] font-semibold uppercase tracking-wider text-[#64748B] truncate">
                    {kpi.label}
                  </span>
                </div>

                <p className="text-[28px] font-bold leading-none tracking-tight text-[#17212B] tabular-nums">
                  {kpi.value}
                </p>

                <div className="flex items-center justify-between gap-2 pt-0.5">
                  <span className="text-[11px] text-[#64748B] truncate">{kpi.context}</span>
                  <span
                    className={`rounded-md px-2 py-0.5 text-[10px] font-semibold whitespace-nowrap shrink-0 ${kpi.badgeClass}`}
                  >
                    {kpi.badge}
                  </span>
                </div>
              </Wrapper>
            );
          })}
        </div>
      </section>

      {/* Secondary Pipeline Status Strip (Echoes FactoryOps Active Filter Bar) */}
      <section className="rounded-xl border border-[#E5EAE8] bg-white px-5 py-3.5 shadow-[0_1px_2px_rgba(23,33,43,0.04)]">
        <div className="flex flex-col gap-3 xl:flex-row xl:items-center xl:justify-between">
          <div className="flex flex-wrap items-center gap-x-4 gap-y-2 text-[12px] text-[#64748B]">
            <span className="font-semibold text-[#17212B]">System Status:</span>
            <span className="inline-flex items-center gap-1.5 rounded-md border border-[#BAE6FD] bg-[#EAF5FA] px-2.5 py-1 text-[11px] font-medium text-[#087EAF]">
              Guardian LLM: {overview.llmStatus === 'connected' ? 'Operational' : 'Key Missing'}
            </span>
            <span className="inline-flex items-center gap-1.5 rounded-md border border-[#E5EAE8] bg-[#FAFCF9] px-2.5 py-1 text-[11px] font-medium text-[#17212B]">
              External RAG:{' '}
              {overview.rag.healthStage === 'authenticated' || overview.rag.authenticatedVerified
                ? 'Authenticated'
                : overview.rag.healthStage === 'healthy'
                  ? 'Healthy (/chat unverified)'
                  : overview.rag.state === 'error'
                    ? 'Degraded (DB SOPs Active)'
                    : 'Standby'}
            </span>
            <span className="inline-flex items-center gap-1.5 rounded-md border border-[#E5EAE8] bg-[#FAFCF9] px-2.5 py-1 text-[11px] font-medium text-[#64748B]">
              ML Service: {overview.ml.state === 'connected' ? 'Connected' : 'Optional (Unset)'}
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-4 text-[12px]">
            {pipelineChips.map((item) => {
              const Icon = item.icon;
              return (
                <button
                  key={item.label}
                  onClick={item.action}
                  className="inline-flex items-center gap-1.5 text-[#64748B] hover:text-[#087EAF] transition-colors whitespace-nowrap"
                >
                  <Icon className="h-3.5 w-3.5 text-[#94A3B8]" />
                  <span>{item.label}:</span>
                  <strong className="font-mono font-semibold text-[#17212B] tabular-nums">
                    {item.value}
                  </strong>
                  <ArrowRight className="h-3 w-3 text-[#087EAF]" />
                </button>
              );
            })}
          </div>
        </div>
      </section>

      {/* Main 2-Column Workspace: Specialized Agents + Charts */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12 items-stretch">
        {/* Left: Specialized Agents List */}
        <section className="lg:col-span-5 rounded-xl border border-[#E5EAE8] bg-white p-6 shadow-[0_1px_2px_rgba(23,33,43,0.04)] flex flex-col">
          <div className="flex items-start justify-between gap-3 pb-4 border-b border-[#E5EAE8]">
            <div>
              <h2 className="text-[15px] font-semibold text-[#17212B]">
                LangGraph Specialized Agents
              </h2>
              <p className="mt-0.5 text-[12px] text-[#64748B]">
                Activated selectively per query via conditional routing
              </p>
            </div>
            <span className="inline-flex h-8 w-8 items-center justify-center rounded-lg bg-[#EAF5FA] text-[#087EAF] shrink-0">
              <ShieldCheck className="h-4 w-4" />
            </span>
          </div>

          <div className="divide-y divide-[#E5EAE8] mt-1 flex-1">
            {overview.agentReadiness.map((agent) => {
              const badgeStyle =
                agent.status === 'ready'
                  ? 'bg-[#ECFDF5] text-[#059669] border-[#A7F3D0]'
                  : agent.status === 'awaiting_data'
                    ? 'bg-[#FFFBEB] text-[#B45309] border-[#FDE68A]'
                    : 'bg-[#EAF5FA] text-[#087EAF] border-[#BAE6FD]';
              const statusLabel =
                agent.status === 'ready'
                  ? 'Ready'
                  : agent.status === 'awaiting_data'
                    ? 'Awaiting DB'
                    : 'Interface Ready';

              return (
                <div key={agent.agent} className="py-3.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[13px] font-semibold text-[#17212B]">{agent.label}</span>
                    <span
                      className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold whitespace-nowrap ${badgeStyle}`}
                    >
                      {statusLabel}
                    </span>
                  </div>
                  <p className="mt-1 text-[12px] leading-relaxed text-[#64748B]">{agent.detail}</p>
                </div>
              );
            })}
          </div>
        </section>

        {/* Right: Clean White Charts Matching FactoryOps Palette */}
        <section className="lg:col-span-7 rounded-xl border border-[#E5EAE8] bg-white p-6 shadow-[0_1px_2px_rgba(23,33,43,0.04)] flex flex-col">
          <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between pb-4 border-b border-[#E5EAE8]">
            <div>
              <h2 className="text-[15px] font-semibold text-[#17212B]">
                {effectiveChartView === 'production'
                  ? 'Daily Planned vs. Actual Production'
                  : effectiveChartView === 'oee_defects'
                    ? 'Daily Average OEE (%) & Defect Units'
                    : 'Incident Severity Distribution'}
              </h2>
              <p className="mt-0.5 text-[12px] text-[#64748B]">
                {dbConnected
                  ? 'Aggregated directly from live FactoryOps Supabase records'
                  : 'Waiting for shared FactoryOps Supabase credentials'}
              </p>
            </div>

            {dbConnected && (hasProdData || hasIncidentData) && (
              <div className="flex items-center gap-1 rounded-lg border border-[#E5EAE8] bg-[#F4F7F6] p-1 shrink-0">
                {hasProdData && (
                  <>
                    <button
                      onClick={() => setChartView('production')}
                      className={`rounded-md px-3 py-1 text-[12px] font-medium transition-colors whitespace-nowrap ${
                        effectiveChartView === 'production'
                          ? 'bg-white text-[#087EAF] shadow-xs'
                          : 'text-[#64748B] hover:text-[#17212B]'
                      }`}
                    >
                      Output
                    </button>
                    <button
                      onClick={() => setChartView('oee_defects')}
                      className={`rounded-md px-3 py-1 text-[12px] font-medium transition-colors whitespace-nowrap ${
                        effectiveChartView === 'oee_defects'
                          ? 'bg-white text-[#087EAF] shadow-xs'
                          : 'text-[#64748B] hover:text-[#17212B]'
                      }`}
                    >
                      OEE & Defects
                    </button>
                  </>
                )}
                {hasIncidentData && (
                  <button
                    onClick={() => setChartView('incidents')}
                    className={`rounded-md px-3 py-1 text-[12px] font-medium transition-colors whitespace-nowrap ${
                      effectiveChartView === 'incidents'
                        ? 'bg-white text-[#087EAF] shadow-xs'
                        : 'text-[#64748B] hover:text-[#17212B]'
                    }`}
                  >
                    Incidents
                  </button>
                )}
              </div>
            )}
          </div>

          <div className="mt-5 flex-1 flex flex-col justify-center min-h-[270px]">
            {effectiveChartView === 'production' && hasProdData ? (
              <div className="h-[270px] w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={overview.productionTrend}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#E5EAE8" vertical={false} />
                    <XAxis dataKey="period" stroke="#94A3B8" tick={{ fill: '#64748B', fontSize: 11 }} />
                    <YAxis stroke="#94A3B8" tick={{ fill: '#64748B', fontSize: 11 }} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#FFFFFF',
                        borderColor: '#E5EAE8',
                        borderRadius: '10px',
                        fontSize: '12px',
                        color: '#17212B',
                        boxShadow: '0 4px 12px rgba(23,33,43,0.08)',
                      }}
                    />
                    <Legend wrapperStyle={{ fontSize: '12px', color: '#64748B' }} />
                    <Bar dataKey="planned" name="Planned Units" fill="#CBD5E1" radius={[4, 4, 0, 0]} />
                    <Bar dataKey="actual" name="Actual Units" fill="#087EAF" radius={[4, 4, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            ) : effectiveChartView === 'oee_defects' && hasProdData ? (
              <div className="h-[270px] w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <LineChart data={overview.productionTrend}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#E5EAE8" vertical={false} />
                    <XAxis dataKey="period" stroke="#94A3B8" tick={{ fill: '#64748B', fontSize: 11 }} />
                    <YAxis yAxisId="left" stroke="#94A3B8" tick={{ fill: '#64748B', fontSize: 11 }} />
                    <YAxis yAxisId="right" orientation="right" stroke="#94A3B8" tick={{ fill: '#64748B', fontSize: 11 }} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#FFFFFF',
                        borderColor: '#E5EAE8',
                        borderRadius: '10px',
                        fontSize: '12px',
                        color: '#17212B',
                        boxShadow: '0 4px 12px rgba(23,33,43,0.08)',
                      }}
                    />
                    <Legend wrapperStyle={{ fontSize: '12px', color: '#64748B' }} />
                    <Line
                      yAxisId="left"
                      type="monotone"
                      dataKey="avgOee"
                      name="Avg OEE (%)"
                      stroke="#10B981"
                      strokeWidth={2.5}
                      dot={{ r: 3, fill: '#10B981' }}
                    />
                    <Line
                      yAxisId="right"
                      type="monotone"
                      dataKey="defects"
                      name="Defect Units"
                      stroke="#F59E0B"
                      strokeWidth={2.5}
                      dot={{ r: 3, fill: '#F59E0B' }}
                    />
                  </LineChart>
                </ResponsiveContainer>
              </div>
            ) : effectiveChartView === 'incidents' && hasIncidentData ? (
              <div className="h-[270px] w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart
                    data={overview.incidentBreakdown}
                    layout="vertical"
                    margin={{ left: 16, right: 20 }}
                  >
                    <CartesianGrid strokeDasharray="3 3" stroke="#E5EAE8" horizontal={false} />
                    <XAxis type="number" stroke="#94A3B8" tick={{ fill: '#64748B', fontSize: 11 }} />
                    <YAxis
                      type="category"
                      dataKey="label"
                      width={92}
                      stroke="#94A3B8"
                      tick={{ fill: '#475569', fontSize: 12 }}
                    />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#FFFFFF',
                        borderColor: '#E5EAE8',
                        borderRadius: '10px',
                        fontSize: '12px',
                        color: '#17212B',
                        boxShadow: '0 4px 12px rgba(23,33,43,0.08)',
                      }}
                    />
                    <Bar dataKey="count" name="Incidents" radius={[0, 4, 4, 0]}>
                      {overview.incidentBreakdown.map((entry, idx) => (
                        <Cell
                          key={entry.label}
                          fill={getIncidentBarColor(entry.label, idx)}
                        />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            ) : (
              <div className="rounded-lg border border-dashed border-[#E5EAE8] bg-[#FAFCF9] p-6 text-center">
                <p className="text-[13px] text-[#64748B] leading-relaxed max-w-lg mx-auto">
                  {dbConnected
                    ? 'Connected to Supabase, but no numeric production or incident rows were returned yet.'
                    : 'FactoryOps Guardian will not fabricate factory metrics or invent database schemas. Configure your existing FactoryOps Supabase environment variables in Settings > Secrets to stream live records.'}
                </p>
              </div>
            )}
          </div>
        </section>
      </div>

      {/* Live Machines Snapshot Table */}
      {overview.machinesSnapshot.length > 0 && (
        <section className="rounded-xl border border-[#E5EAE8] bg-white overflow-hidden shadow-[0_1px_2px_rgba(23,33,43,0.04)]">
          <div className="flex flex-wrap items-center justify-between gap-2 px-6 py-4 border-b border-[#E5EAE8]">
            <div>
              <h2 className="text-[15px] font-semibold text-[#17212B]">
                Monitored Equipment Snapshot
              </h2>
              <p className="text-[12px] text-[#64748B]">
                Live telemetry from FactoryOps table &apos;{overview.machinesSnapshot[0]?.sourceTable}&apos; · Priority machines sorted first
              </p>
            </div>
            <span className="rounded-full border border-[#E5EAE8] bg-[#F4F7F6] px-2.5 py-0.5 font-mono text-[11px] font-medium text-[#64748B] tabular-nums">
              Top {overview.machinesSnapshot.length} of {formatMetric(overview.metrics.monitoredMachines)}
            </span>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-[13px]">
              <thead className="border-b border-[#E5EAE8] text-[11px] uppercase tracking-wider text-[#64748B] bg-[#F8FAFC]">
                <tr>
                  <th className="px-5 py-3 font-semibold">Machine ID</th>
                  <th className="px-5 py-3 font-semibold">Equipment</th>
                  <th className="px-5 py-3 font-semibold">Line</th>
                  <th className="px-5 py-3 font-semibold">Status</th>
                  <th className="px-5 py-3 font-semibold text-right">Health</th>
                  <th className="px-5 py-3 font-semibold text-right">OEE</th>
                  <th className="px-5 py-3 font-semibold text-right">Temp / Vib</th>
                  <th className="px-5 py-3 font-semibold">Attention Notes</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#E5EAE8]">
                {overview.machinesSnapshot.map((machine) => {
                  const hasFlag = (machine.attentionReasons?.length ?? 0) > 0;
                  return (
                    <tr key={machine.id} className="hover:bg-[#F8FAFC] transition-colors">
                      <td className="px-5 py-3 font-mono text-[12px] font-semibold text-[#087EAF] tabular-nums whitespace-nowrap">
                        {machine.id}
                      </td>
                      <td className="px-5 py-3 text-[#17212B] font-medium whitespace-nowrap">
                        {machine.name}
                      </td>
                      <td className="px-5 py-3 text-[12px] text-[#64748B] whitespace-nowrap">
                        {machine.lineName ?? '—'}
                      </td>
                      <td className="px-5 py-3 whitespace-nowrap">
                        <span className="inline-flex rounded-full border border-[#E5EAE8] bg-[#F4F7F6] px-2 py-0.5 text-[11px] font-medium text-[#17212B] capitalize">
                          {machine.status}
                        </span>
                      </td>
                      <td
                        className={`px-5 py-3 font-mono text-[12px] tabular-nums text-right whitespace-nowrap ${
                          machine.healthScore !== null &&
                          machine.healthScore !== undefined &&
                          machine.healthScore < 70
                            ? 'text-[#D97706] font-semibold'
                            : 'text-[#17212B]'
                        }`}
                      >
                        {machine.healthScore !== null && machine.healthScore !== undefined
                          ? `${machine.healthScore.toFixed(1)}%`
                          : '—'}
                      </td>
                      <td className="px-5 py-3 font-mono text-[12px] tabular-nums text-right text-[#17212B] whitespace-nowrap">
                        {machine.oee !== null && machine.oee !== undefined
                          ? `${machine.oee.toFixed(1)}%`
                          : '—'}
                      </td>
                      <td className="px-5 py-3 font-mono text-[12px] tabular-nums text-right text-[#64748B] whitespace-nowrap">
                        {machine.temperatureC !== null && machine.temperatureC !== undefined
                          ? `${machine.temperatureC.toFixed(1)}°C`
                          : '—'}
                        {' / '}
                        {machine.vibrationMms !== null && machine.vibrationMms !== undefined
                          ? `${machine.vibrationMms.toFixed(2)}`
                          : '—'}
                      </td>
                      <td className="px-5 py-3 text-[12px]">
                        {hasFlag ? (
                          <span className="inline-flex items-center rounded-md bg-[#FFFBEB] border border-[#FDE68A] px-2 py-0.5 text-[11px] font-medium text-[#B45309]">
                            {machine.attentionReasons!.join('; ')}
                          </span>
                        ) : (
                          <span className="inline-flex items-center rounded-md bg-[#ECFDF5] border border-[#A7F3D0] px-2 py-0.5 text-[11px] font-medium text-[#059669]">
                            Nominal
                          </span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {/* Non-blocking Optional Configuration Notices */}
      {overview.pendingConfigNotices && overview.pendingConfigNotices.length > 0 && (
        <section className="rounded-xl border border-[#FDE68A] bg-[#FFFBEB]/60 p-5 space-y-2">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-[12px] font-semibold text-[#B45309]">
              <AlertTriangle className="h-4 w-4 shrink-0 text-[#F59E0B]" />
              <span>Optional Pending Integrations & Configuration Warnings</span>
            </div>
            {canOpenSchema && (
              <button
                onClick={() => onNavigate('schema')}
                className="text-[12px] font-semibold text-[#087EAF] hover:text-[#086B96] whitespace-nowrap"
              >
                Inspect Contracts
              </button>
            )}
          </div>
          <ul className="space-y-1 text-[12px] text-[#78350F]">
            {overview.pendingConfigNotices.map((notice, idx) => (
              <li key={idx}>• {notice}</li>
            ))}
          </ul>
        </section>
      )}
    </div>
  );
}
