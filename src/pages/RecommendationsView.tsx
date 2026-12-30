import { useMemo, useState } from 'react';
import { ArrowRight, MessageSquare } from 'lucide-react';
import type { ManagerAuthStatus, RecommendationRecord } from '../types/guardian';
import { isNavTabAllowed } from '../utils/rbac';

interface RecommendationsViewProps {
  recommendations: RecommendationRecord[];
  authStatus?: ManagerAuthStatus;
  onNavigate: (tab: string) => void;
}

export function RecommendationsView({
  recommendations,
  authStatus,
  onNavigate,
}: RecommendationsViewProps) {
  const canOpenApprovals = isNavTabAllowed(
    'approvals',
    authStatus?.authenticated ? authStatus.ragRole : null,
    authStatus?.authenticated ? authStatus.role : null
  );
  const [riskFilter, setRiskFilter] = useState<string>('all');

  const filtered = useMemo(() => {
    if (riskFilter === 'all') return recommendations;
    return recommendations.filter((r) => r.riskLevel === riskFilter);
  }, [recommendations, riskFilter]);

  const riskTabs = [
    { key: 'all', label: 'All Risk Levels' },
    { key: 'critical', label: 'Critical' },
    { key: 'high', label: 'High' },
    { key: 'medium', label: 'Medium' },
    { key: 'low', label: 'Low' },
  ];

  return (
    <div className="space-y-5">
      <div className="rounded-xl border border-[#E5EAE8] bg-white px-6 py-4 shadow-[0_1px_2px_rgba(23,33,43,0.04)] flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h1 className="text-[20px] font-semibold text-[#17212B]">Recommendations</h1>
          <p className="text-[13px] text-[#64748B]">
            Evidence-based operational recommendations prioritized by the Guardian Decision Engine
          </p>
        </div>
        {canOpenApprovals && (
          <button
            onClick={() => onNavigate('approvals')}
            className="inline-flex items-center gap-1.5 rounded-lg border border-[#E5EAE8] bg-white px-3.5 py-2 text-[13px] font-medium text-[#087EAF] hover:bg-[#EAF5FA] transition-colors whitespace-nowrap shrink-0"
          >
            Open Approval Center
            <ArrowRight className="h-4 w-4" />
          </button>
        )}
      </div>

      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-wrap items-center gap-1 rounded-lg border border-[#E5EAE8] bg-[#F4F7F6] p-1">
          {riskTabs.map((tab) => (
            <button
              key={tab.key}
              onClick={() => setRiskFilter(tab.key)}
              className={`rounded-md px-3 py-1.5 text-[12px] font-medium transition-colors whitespace-nowrap shrink-0 ${
                riskFilter === tab.key
                  ? 'bg-white text-[#087EAF] shadow-xs'
                  : 'text-[#64748B] hover:text-[#17212B]'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>
        <span className="text-[12px] text-[#64748B] font-mono tabular-nums">
          {filtered.length} recommendation{filtered.length === 1 ? '' : 's'}
        </span>
      </div>

      {filtered.length === 0 ? (
        <div className="rounded-xl border border-[#E5EAE8] bg-white p-12 text-center space-y-3 shadow-[0_1px_2px_rgba(23,33,43,0.04)]">
          <p className="text-[14px] font-semibold text-[#17212B]">
            No recommendations generated yet
          </p>
          <p className="text-[13px] text-[#64748B] max-w-md mx-auto">
            Run an investigation in Guardian Chat. The Decision Engine evaluates severity, machine
            criticality, production impact, failure risk, and maintenance urgency to stage
            recommendations here.
          </p>
          <button
            onClick={() => onNavigate('chat')}
            className="mt-2 inline-flex items-center gap-2 rounded-lg bg-[#087EAF] px-4 py-2 text-[13px] font-medium text-white hover:bg-[#086B96] transition-colors"
          >
            <MessageSquare className="h-4 w-4" />
            Consult Guardian
          </button>
        </div>
      ) : (
        <div className="space-y-4">
          {filtered.map((rec) => {
            const riskBadge =
              rec.riskLevel === 'critical'
                ? 'bg-[#FFF1F2] text-[#E11D48] border-[#FECDD3]'
                : rec.riskLevel === 'high'
                  ? 'bg-[#FFFBEB] text-[#B45309] border-[#FDE68A]'
                  : rec.riskLevel === 'medium'
                    ? 'bg-[#EAF5FA] text-[#087EAF] border-[#BAE6FD]'
                    : 'bg-[#ECFDF5] text-[#059669] border-[#A7F3D0]';

            const approvalBadge =
              rec.approvalStatus === 'approved'
                ? 'bg-[#ECFDF5] text-[#059669] border-[#A7F3D0]'
                : rec.approvalStatus === 'rejected'
                  ? 'bg-[#FFF1F2] text-[#E11D48] border-[#FECDD3]'
                  : 'bg-[#FFFBEB] text-[#B45309] border-[#FDE68A]';

            return (
              <article
                key={rec.id}
                className="rounded-xl border border-[#E5EAE8] bg-white p-6 space-y-4 shadow-[0_1px_2px_rgba(23,33,43,0.04)]"
              >
                <div className="flex flex-col gap-2 sm:flex-row sm:items-start sm:justify-between">
                  <div className="space-y-1.5">
                    <div className="flex flex-wrap items-center gap-2 text-[12px] text-[#64748B]">
                      <span className="rounded bg-[#EAF5FA] border border-[#BAE6FD] px-2 py-0.5 font-mono font-semibold text-[#087EAF]">
                        {rec.id}
                      </span>
                      <span className="rounded bg-[#F4F7F6] border border-[#E5EAE8] px-2 py-0.5 font-mono font-semibold text-[#17212B]">
                        {rec.priority}
                      </span>
                      <span
                        className={`rounded-full border px-2 py-0.5 text-[11px] font-semibold capitalize ${riskBadge}`}
                      >
                        {rec.riskLevel} Risk
                      </span>
                      <span>{rec.affectedMachine ?? 'Plant-wide'}</span>
                      <span aria-hidden="true">·</span>
                      <span className="capitalize">
                        {rec.draftAction.actionType.replace(/_/g, ' ')}
                      </span>
                    </div>
                    <h2 className="text-[16px] font-semibold text-[#17212B]">{rec.title}</h2>
                  </div>

                  <div className="sm:text-right shrink-0 space-y-1">
                    <span
                      className={`inline-flex rounded-full border px-2.5 py-0.5 text-[11px] font-semibold capitalize ${approvalBadge}`}
                    >
                      {rec.approvalStatus.replace(/_/g, ' ')}
                    </span>
                    <p className="font-mono text-[11px] text-[#94A3B8] tabular-nums">
                      {new Date(rec.createdAt).toLocaleString([], {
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
                      Recommended Action
                    </p>
                    <p className="mt-1 text-[#17212B] leading-relaxed">{rec.recommendedAction}</p>
                  </div>
                  <div>
                    <p className="text-[11px] font-semibold uppercase tracking-wider text-[#64748B]">
                      Reason & Priority Rationale
                    </p>
                    <p className="mt-1 text-[#17212B] leading-relaxed">{rec.reason}</p>
                    <p className="mt-1 text-[12px] text-[#64748B]">{rec.priorityRationale}</p>
                  </div>
                </div>

                {rec.supportingEvidence.length > 0 && (
                  <div className="rounded-lg border border-[#E5EAE8] bg-[#FAFCF9] p-3.5">
                    <p className="text-[11px] font-semibold uppercase tracking-wider text-[#64748B]">
                      Supporting Evidence
                    </p>
                    <ul className="mt-1.5 space-y-1 text-[12px] text-[#475569]">
                      {rec.supportingEvidence.map((ev, idx) => (
                        <li key={idx}>• {ev}</li>
                      ))}
                    </ul>
                  </div>
                )}

                {(rec.expectedBenefit || rec.sparePartsNote) && (
                  <div className="grid grid-cols-1 gap-3 border-t border-[#E5EAE8] pt-3 md:grid-cols-2 text-[12px]">
                    {rec.expectedBenefit && (
                      <div className="rounded-lg border border-[#A7F3D0] bg-[#ECFDF5]/40 p-3">
                        <p className="font-semibold text-[#059669]">Expected Operational Benefit</p>
                        <p className="mt-1 text-[#17212B]">{rec.expectedBenefit}</p>
                      </div>
                    )}
                    {rec.sparePartsNote && (
                      <div className="rounded-lg border border-[#FDE68A] bg-[#FFFBEB]/50 p-3">
                        <p className="font-semibold text-[#B45309]">Spare Parts Availability</p>
                        <p className="mt-1 text-[#78350F]">{rec.sparePartsNote}</p>
                      </div>
                    )}
                  </div>
                )}

                <div className="flex flex-wrap items-center justify-between gap-3 border-t border-[#E5EAE8] pt-3 text-[12px] text-[#64748B]">
                  <div className="flex flex-wrap items-center gap-2">
                    <span>
                      Suggested Assignee:{' '}
                      <strong className="text-[#17212B] font-semibold">
                        {rec.draftAction.suggestedAssignee ?? 'Unassigned'}
                      </strong>
                    </span>
                    <span aria-hidden="true">·</span>
                    <span>
                      Target Table:{' '}
                      <strong className="font-mono text-[#087EAF] font-medium">
                        {rec.draftAction.targetTable ?? 'Staged Draft (Unmapped)'}
                      </strong>
                    </span>
                  </div>
                  {rec.approvalStatus === 'pending_review' && canOpenApprovals && (
                    <button
                      onClick={() => onNavigate('approvals')}
                      className="inline-flex items-center gap-1 font-semibold text-[#087EAF] hover:text-[#086B96]"
                    >
                      Review in Approval Center
                      <ArrowRight className="h-3.5 w-3.5" />
                    </button>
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
