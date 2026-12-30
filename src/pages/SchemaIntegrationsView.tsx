import { useState } from 'react';
import { ChevronDown, ChevronRight, Database, RefreshCw } from 'lucide-react';
import type { DomainRole, FactoryOverviewData, ManagerAuthStatus } from '../types/guardian';
import { guardianApi } from '../services/guardianApi';
import { resolveRoleCapabilities } from '../utils/rbac';

interface SchemaIntegrationsViewProps {
  overview: FactoryOverviewData | null;
  refreshing: boolean;
  authStatus?: ManagerAuthStatus;
  authToken?: string | null;
  onRefreshSchema: () => void;
}

const DOMAIN_LABELS: Record<DomainRole, string> = {
  machines: 'Machines / Equipment',
  production: 'Production Output',
  maintenance: 'Maintenance History',
  incidents: 'Incidents & Alerts',
  work_orders: 'Work Orders',
  quality_defects: 'Quality & Sensor Metrics',
  predictions: 'Predictive Maintenance',
  sops: 'SOPs & Procedures',
  spare_parts: 'Spare Parts Inventory',
  factories: 'Factories / Sites',
};

export function SchemaIntegrationsView({
  overview,
  refreshing,
  authStatus,
  authToken = null,
  onRefreshSchema,
}: SchemaIntegrationsViewProps) {
  const [expandedTable, setExpandedTable] = useState<string | null>(null);
  const [probingRag, setProbingRag] = useState(false);
  const [probeResult, setProbeResult] = useState<string | null>(null);

  if (!overview) {
    return (
      <div className="rounded-xl border border-[#E5EAE8] bg-white p-8 text-[13px] text-[#64748B] shadow-[0_1px_2px_rgba(23,33,43,0.04)]">
        Loading integration and schema discovery diagnostics...
      </div>
    );
  }

  const { supabase, rag, ml, persistence } = overview;
  const permissions = authStatus?.authenticated
    ? authStatus.permissions ??
      resolveRoleCapabilities(authStatus.ragRole, authStatus.authSource, authStatus.factoryScope)
    : resolveRoleCapabilities(null, null, null);
  const canProbeRag = Boolean(authStatus?.authenticated && permissions.canProbeRag && authStatus?.userId);

  async function handleProbeRag() {
    setProbingRag(true);
    setProbeResult(null);
    try {
      const res = await guardianApi.probeRag(authToken);
      setProbeResult(
        `${res.healthStage.toUpperCase()} (HTTP ${res.httpStatus ?? 'N/A'}) · ${res.message}`
      );
      onRefreshSchema();
    } catch (err: unknown) {
      setProbeResult(err instanceof Error ? err.message : 'RAG probe failed');
    } finally {
      setProbingRag(false);
    }
  }

  const ragStageLabel =
    rag.healthStage === 'authenticated'
      ? 'Authenticated'
      : rag.healthStage === 'healthy'
        ? 'Healthy · /chat unverified'
        : rag.healthStage === 'degraded'
          ? 'Degraded'
          : rag.healthStage === 'unavailable'
            ? 'Unavailable'
            : rag.healthStage
              ? rag.healthStage.charAt(0).toUpperCase() + rag.healthStage.slice(1)
              : rag.state === 'connected'
                ? 'Healthy · /chat unverified'
                : rag.state === 'error'
                  ? 'Degraded'
                  : 'Unavailable';

  return (
    <div className="space-y-6">
      {/* Shared FactoryOps Supabase Schema Discovery */}
      <section className="rounded-xl border border-[#E5EAE8] bg-white p-6 space-y-5 shadow-[0_1px_2px_rgba(23,33,43,0.04)]">
        <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between border-b border-[#E5EAE8] pb-4">
          <div>
            <div className="flex items-center gap-2 text-[12px] font-medium text-[#087EAF]">
              <Database className="h-4 w-4" />
              <span>Shared Single Source of Truth · Zero Schema Fabrication</span>
            </div>
            <h1 className="mt-1 text-[20px] font-semibold text-[#17212B]">
              Schema & Integrations
            </h1>
            <p className="mt-1 text-[12px] text-[#64748B]">
              Supabase Status:{' '}
              <strong
                className={
                  supabase.status === 'connected'
                    ? 'text-[#059669] font-semibold'
                    : supabase.status === 'error'
                      ? 'text-[#E11D48] font-semibold'
                      : 'text-[#D97706] font-semibold'
                }
              >
                {supabase.status === 'connected'
                  ? `Connected (${supabase.supabaseHost} · ${supabase.accessMode})`
                  : supabase.status === 'error'
                    ? `Connection Error (${supabase.errorMessage})`
                    : 'Not Configured — Add SUPABASE_URL, SUPABASE_ANON_KEY, SUPABASE_SERVICE_ROLE_KEY in Settings > Secrets'}
              </strong>
            </p>
          </div>

          <button
            onClick={onRefreshSchema}
            disabled={refreshing}
            className="inline-flex items-center gap-2 rounded-lg bg-[#087EAF] px-4 py-2 text-[13px] font-medium text-white shadow-xs hover:bg-[#086B96] disabled:opacity-50 transition-colors whitespace-nowrap shrink-0"
          >
            <RefreshCw className={`h-4 w-4 ${refreshing ? 'animate-spin' : ''}`} />
            {refreshing ? 'Introspecting...' : 'Run Live Schema Discovery'}
          </button>
        </div>

        {/* Domain Role Mapping Matrix */}
        <div>
          <h2 className="text-[14px] font-semibold text-[#17212B] mb-3">
            Discovered Domain Table Mapping
          </h2>
          <div className="overflow-x-auto rounded-lg border border-[#E5EAE8]">
            <table className="w-full text-left text-[13px]">
              <thead className="border-b border-[#E5EAE8] bg-[#F8FAFC] text-[11px] uppercase tracking-wider text-[#64748B]">
                <tr>
                  <th className="px-4 py-3 font-semibold">FactoryOps Domain Role</th>
                  <th className="px-4 py-3 font-semibold">Discovered Table Name</th>
                  <th className="px-4 py-3 font-semibold text-right">Row Count</th>
                  <th className="px-4 py-3 font-semibold">Mapping Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#E5EAE8]">
                {(Object.keys(DOMAIN_LABELS) as DomainRole[]).map((role) => {
                  const mappedName = supabase.domainMapping[role];
                  const tableObj = supabase.tables.find((t) => t.name === mappedName);
                  return (
                    <tr key={role} className="hover:bg-[#F8FAFC] transition-colors">
                      <td className="px-4 py-2.5 text-[#17212B] font-medium">
                        {DOMAIN_LABELS[role]}
                      </td>
                      <td className="px-4 py-2.5 font-mono text-[12px] font-semibold text-[#087EAF]">
                        {mappedName ?? '—'}
                      </td>
                      <td className="px-4 py-2.5 font-mono text-[12px] tabular-nums text-right text-[#475569]">
                        {tableObj && tableObj.rowCount !== null
                          ? tableObj.rowCount.toLocaleString()
                          : '—'}
                      </td>
                      <td className="px-4 py-2.5">
                        <span
                          className={`inline-flex rounded-full border px-2.5 py-0.5 text-[11px] font-semibold ${
                            mappedName
                              ? 'border-[#A7F3D0] bg-[#ECFDF5] text-[#059669]'
                              : 'border-[#E5EAE8] bg-[#F4F7F6] text-[#64748B]'
                          }`}
                        >
                          {mappedName
                            ? 'Discovered & Mapped'
                            : supabase.status === 'connected'
                              ? 'Unmapped'
                              : 'Awaiting Connection'}
                        </span>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>

        {/* All Discovered Tables Inspector */}
        {supabase.tables.length > 0 && (
          <div className="space-y-2.5">
            <h2 className="text-[14px] font-semibold text-[#17212B]">
              All Exposed Public Tables ({supabase.tables.length})
            </h2>
            <div className="divide-y divide-[#E5EAE8] rounded-lg border border-[#E5EAE8] overflow-hidden">
              {supabase.tables.map((tbl) => {
                const open = expandedTable === tbl.name;
                return (
                  <div key={tbl.name}>
                    <button
                      onClick={() => setExpandedTable(open ? null : tbl.name)}
                      className={`flex w-full items-center justify-between px-4 py-3 text-left text-[13px] transition-colors ${
                        open ? 'bg-[#EAF5FA]/50' : 'bg-white hover:bg-[#F8FAFC]'
                      }`}
                    >
                      <div className="flex flex-wrap items-center gap-2">
                        {open ? (
                          <ChevronDown className="h-4 w-4 text-[#087EAF]" />
                        ) : (
                          <ChevronRight className="h-4 w-4 text-[#94A3B8]" />
                        )}
                        <span className="font-mono font-semibold text-[#17212B]">{tbl.name}</span>
                        <span className="text-[12px] text-[#64748B]">
                          · {tbl.columns.length} columns
                          {tbl.rowCount !== null ? ` · ${tbl.rowCount.toLocaleString()} rows` : ''}
                        </span>
                      </div>
                      <span className="text-[12px] font-medium text-[#087EAF]">
                        {tbl.inferredRole ? DOMAIN_LABELS[tbl.inferredRole] : 'Auxiliary Table'}
                      </span>
                    </button>
                    {open && (
                      <div className="border-t border-[#E5EAE8] bg-[#FAFCF9] px-4 py-3 overflow-x-auto">
                        <table className="w-full text-left text-[12px]">
                          <thead className="text-[#64748B] border-b border-[#E5EAE8]">
                            <tr>
                              <th className="py-1.5 pr-4 font-semibold">Column</th>
                              <th className="py-1.5 pr-4 font-semibold">Type</th>
                              <th className="py-1.5 pr-4 font-semibold">Nullable</th>
                              <th className="py-1.5 font-semibold">Keys / Relations</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-[#E5EAE8]">
                            {tbl.columns.map((col) => (
                              <tr key={col.name}>
                                <td className="py-1.5 pr-4 font-mono font-medium text-[#17212B]">
                                  {col.name}
                                </td>
                                <td className="py-1.5 pr-4 font-mono text-[#64748B]">
                                  {col.format ?? col.type}
                                </td>
                                <td className="py-1.5 pr-4 text-[#64748B]">
                                  {col.nullable ? 'Yes' : 'No'}
                                </td>
                                <td className="py-1.5 font-mono font-medium text-[#087EAF]">
                                  {[
                                    col.isPrimaryKey ? 'PK' : null,
                                    col.foreignKey ? `FK -> ${col.foreignKey}` : null,
                                  ]
                                    .filter(Boolean)
                                    .join(' · ') || '—'}
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          </div>
        )}

        {supabase.missingRequirements.length > 0 && (
          <div className="rounded-lg border border-[#FDE68A] bg-[#FFFBEB]/60 p-4 text-[12px] space-y-1">
            <p className="font-semibold text-[#B45309]">Missing Setup Requirements</p>
            <ul className="space-y-1 text-[#78350F]">
              {supabase.missingRequirements.map((req, idx) => (
                <li key={idx}>• {req}</li>
              ))}
            </ul>
          </div>
        )}
      </section>

      {/* External RAG & ML Integration Interfaces */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        <section className="rounded-xl border border-[#E5EAE8] bg-white p-6 space-y-4 shadow-[0_1px_2px_rgba(23,33,43,0.04)]">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#E5EAE8] pb-3">
            <h2 className="text-[15px] font-semibold text-[#17212B]">{rag.name}</h2>
            <span
              className={`rounded-full border px-2.5 py-0.5 text-[11px] font-semibold ${
                rag.healthStage === 'authenticated'
                  ? 'border-[#A7F3D0] bg-[#ECFDF5] text-[#059669]'
                  : rag.healthStage === 'healthy'
                    ? 'border-[#BAE6FD] bg-[#EAF5FA] text-[#087EAF]'
                    : rag.healthStage === 'degraded'
                      ? 'border-[#FDE68A] bg-[#FFFBEB] text-[#B45309]'
                      : rag.healthStage === 'unavailable'
                        ? 'border-[#FECDD3] bg-[#FFF1F2] text-[#E11D48]'
                        : 'border-[#FDE68A] bg-[#FFFBEB] text-[#B45309]'
              }`}
            >
              {ragStageLabel}
            </span>
          </div>
          <p className="text-[13px] leading-relaxed text-[#475569]">{rag.message}</p>
          {(rag.healthHttpStatus !== undefined || rag.lastChatHttpStatus !== undefined) && (
            <div className="flex flex-wrap gap-3 text-[11px] font-mono text-[#64748B]">
              <span>/health HTTP: {rag.healthHttpStatus ?? '—'}</span>
              <span>/chat HTTP: {rag.lastChatHttpStatus ?? 'not probed'}</span>
              <span>Authenticated verified: {rag.authenticatedVerified ? 'Yes' : 'No'}</span>
            </div>
          )}
          {rag.diagnosticHint && (
            <p className="text-[12px] leading-relaxed text-[#78350F] rounded-lg border border-[#FDE68A] bg-[#FFFBEB]/60 p-3">
              {rag.diagnosticHint}
            </p>
          )}
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={!canProbeRag || probingRag}
              onClick={handleProbeRag}
              className="rounded-lg border border-[#BAE6FD] bg-[#EAF5FA] px-3 py-1.5 text-[12px] font-medium text-[#087EAF] hover:bg-[#d8eef7] disabled:opacity-40 transition-colors whitespace-nowrap"
            >
              {probingRag ? 'Probing /chat...' : 'Verify Authenticated /chat'}
            </button>
            {!permissions.canProbeRag ? (
              <span className="text-[11px] text-[#64748B]">
                Sign in with an Admin or Super Admin FactoryOps SSO session to run live /chat verification.
              </span>
            ) : !authStatus?.userId ? (
              <span className="text-[11px] text-[#B45309]">
                Linked FactoryOps user identity required to mint a RAG JWT.
              </span>
            ) : null}
          </div>
          {probeResult && (
            <p className="text-[12px] rounded-lg border border-[#E5EAE8] bg-[#F8FAFC] px-3 py-2 text-[#17212B]">
              {probeResult}
            </p>
          )}
          <div className="space-y-1 text-[12px] text-[#64748B]">
            <p className="font-semibold text-[#17212B]">Required Environment Variables</p>
            <p className="font-mono text-[#087EAF]">{rag.requiredEnvVars.join(' · ')}</p>
          </div>
          <div className="space-y-2 text-[12px] text-[#64748B] border-t border-[#E5EAE8] pt-3">
            <p className="font-semibold text-[#17212B]">Verified External RAG API Contract (OpenAPI v2.1.0)</p>
            <pre className="overflow-x-auto rounded-lg border border-[#E5EAE8] bg-[#F8FAFC] p-3.5 font-mono text-[11px] text-[#1E293B]">
{`POST {RAG_API_URL}/chat
Authorization: Bearer <HS256 JWT from verified server session>
{
  "session_id": "CONV-XXXXXXXX",
  "question": "Spindle overheating troubleshooting M001"
}

Health Check: GET {RAG_API_URL}/health
Clear Thread: DELETE {RAG_API_URL}/clear-history/{session_id}`}
            </pre>
            <p className="text-[11px] text-[#64748B]">
              When the external Advanced RAG service is unconfigured or unreachable, the Knowledge
              Agent falls back transparently to read-only Supabase{' '}
              <span className="font-mono text-[#17212B]">sops</span> and{' '}
              <span className="font-mono text-[#17212B]">rag_documents</span> rows.
            </p>
          </div>
        </section>

        <section className="rounded-xl border border-[#E5EAE8] bg-white p-6 space-y-4 shadow-[0_1px_2px_rgba(23,33,43,0.04)]">
          <div className="flex items-center justify-between border-b border-[#E5EAE8] pb-3">
            <h2 className="text-[15px] font-semibold text-[#17212B]">{ml.name}</h2>
            <span
              className={`rounded-full border px-2.5 py-0.5 text-[11px] font-semibold ${
                ml.state === 'connected'
                  ? 'border-[#A7F3D0] bg-[#ECFDF5] text-[#059669]'
                  : ml.state === 'error'
                    ? 'border-[#FECDD3] bg-[#FFF1F2] text-[#E11D48]'
                    : 'border-[#FDE68A] bg-[#FFFBEB] text-[#B45309]'
              }`}
            >
              {ml.state === 'connected'
                ? 'Connected'
                : ml.state === 'error'
                  ? 'Unreachable'
                  : 'Pending Connection'}
            </span>
          </div>
          <p className="text-[13px] leading-relaxed text-[#475569]">{ml.message}</p>
          {ml.diagnosticHint && (
            <p className="text-[12px] leading-relaxed text-[#78350F] rounded-lg border border-[#FDE68A] bg-[#FFFBEB]/60 p-3">
              {ml.diagnosticHint}
            </p>
          )}
          <div className="space-y-1 text-[12px] text-[#64748B]">
            <p className="font-semibold text-[#17212B]">Required Environment Variables</p>
            <p className="font-mono text-[#087EAF]">{ml.requiredEnvVars.join(' · ')}</p>
          </div>
          <div className="space-y-2 text-[12px] text-[#64748B] border-t border-[#E5EAE8] pt-3">
            <p className="font-semibold text-[#17212B]">Expected ML Inference Contract</p>
            <pre className="overflow-x-auto rounded-lg border border-[#E5EAE8] bg-[#F8FAFC] p-3.5 font-mono text-[11px] text-[#1E293B]">
{`POST {ML_API_URL}/predict/summary
{
  "machine_id": "M-104",
  "include_anomalies": true
}

Response:
{
  "predictions": [{
    "machine_id": "M-104",
    "failure_probability": 0.82,
    "risk_level": "high",
    "confidence": 0.89,
    "rul_hours": 18,
    "evidence": "Rising spindle temp & vibration"
  }],
  "anomalies": [{ "machine_id": "M-104", "metric": "throughput", "z_score": -3.1, "severity": "high" }]
}`}
            </pre>
            <p className="text-[11px] text-[#64748B]">
              Guardian never duplicates your existing ML models or fabricates predictions. If
              predictions exist in your FactoryOps Supabase tables, Guardian reads them directly
              after schema discovery.
            </p>
          </div>
        </section>
      </div>

      {/* Guardian Persistence & Auth Bridge Readiness */}
      {persistence && (
        <section className="rounded-xl border border-[#E5EAE8] bg-white p-6 space-y-3 shadow-[0_1px_2px_rgba(23,33,43,0.04)]">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#E5EAE8] pb-3">
            <h2 className="text-[15px] font-semibold text-[#17212B]">
              Workflow Persistence &amp; Authentication Bridge
            </h2>
            <span
              className={`rounded-full border px-2.5 py-0.5 text-[11px] font-semibold ${
                persistence.backend === 'supabase' && persistence.supabaseTablesReady
                  ? 'border-[#A7F3D0] bg-[#ECFDF5] text-[#059669]'
                  : persistence.ephemeralWarning
                    ? 'border-[#FDE68A] bg-[#FFFBEB] text-[#B45309]'
                    : 'border-[#BAE6FD] bg-[#EAF5FA] text-[#087EAF]'
              }`}
            >
              {persistence.backend === 'supabase' && persistence.supabaseTablesReady
                ? 'Supabase Persistent'
                : persistence.ephemeralWarning
                  ? 'Local JSON Fallback (Ephemeral)'
                  : 'Local JSON Store'}
            </span>
          </div>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 text-[12px] text-[#475569]">
            <div className="space-y-1">
              <p>
                <strong className="text-[#17212B]">Active Backend:</strong>{' '}
                <span className="font-mono">{persistence.backend}</span>{' '}
                ({persistence.supabaseTablesReady ? 'Guardian tables ready' : 'Guardian tables not applied yet'})
              </p>
              <p>
                <strong className="text-[#17212B]">Local Mirror:</strong>{' '}
                <span className="font-mono">data/guardian-state.json</span> (
                {persistence.stateFileExists
                  ? `${persistence.stateFileBytes.toLocaleString()} bytes`
                  : 'initialized on first write'}
                ). Migration:{' '}
                <span className="font-mono text-[#087EAF]">{persistence.supabaseMigrationFile}</span>.
              </p>
              {persistence.fallbackReason && (
                <p className="text-[#B45309]">Fallback reason: {persistence.fallbackReason}</p>
              )}
              {persistence.lastSyncError && (
                <p className="text-[#E11D48]">Last sync error: {persistence.lastSyncError}</p>
              )}
              {persistence.lastSyncAt && (
                <p className="text-[#64748B]">
                  Last Supabase sync: {new Date(persistence.lastSyncAt).toLocaleString()}
                </p>
              )}
            </div>
            <p>
              <strong className="text-[#17212B]">FactoryOps SSO Bridge:</strong>{' '}
              {authStatus?.bridgeConfigured
                ? 'Configured via FACTORYOPS_BRIDGE_JWT_SECRET (POST /api/guardian/auth/bridge).'
                : 'Ready — set FACTORYOPS_BRIDGE_JWT_SECRET to enable single sign-on from the main FactoryOps backend.'}
              {authStatus?.requireAuth ? ' Auth enforcement active on read endpoints.' : ''}
            </p>
          </div>
        </section>
      )}
    </div>
  );
}
