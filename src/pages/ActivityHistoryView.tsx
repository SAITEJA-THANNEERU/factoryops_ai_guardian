import { useMemo, useState } from 'react';
import { Search } from 'lucide-react';
import type { ActivityLogEntry } from '../types/guardian';

interface ActivityHistoryViewProps {
  activities: ActivityLogEntry[];
}

export function ActivityHistoryView({ activities }: ActivityHistoryViewProps) {
  const [category, setCategory] = useState<string>('all');
  const [search, setSearch] = useState('');

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return activities.filter((item) => {
      if (category !== 'all' && item.category !== category) return false;
      if (!q) return true;
      return (
        item.title.toLowerCase().includes(q) ||
        item.details.toLowerCase().includes(q) ||
        item.actor.toLowerCase().includes(q) ||
        (item.relatedId ?? '').toLowerCase().includes(q)
      );
    });
  }, [activities, category, search]);

  const categories = [
    { key: 'all', label: 'All Events' },
    { key: 'guardian_query', label: 'Queries' },
    { key: 'investigation', label: 'Investigations' },
    { key: 'approval_decision', label: 'Approvals' },
    { key: 'technician_update', label: 'Technician' },
    { key: 'notification', label: 'Notifications' },
    { key: 'monitoring_alert', label: 'Monitoring' },
    { key: 'final_report', label: 'Final Reports' },
    { key: 'resolution_update', label: 'Resolutions' },
    { key: 'schema_discovery', label: 'Schema' },
  ];

  return (
    <div className="space-y-5">
      <div className="rounded-xl border border-[#E5EAE8] bg-white px-6 py-4 shadow-[0_1px_2px_rgba(23,33,43,0.04)] flex flex-col gap-1 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h1 className="text-[20px] font-semibold text-[#17212B]">Activity History</h1>
          <p className="text-[13px] text-[#64748B]">
            Chronological audit trail of Guardian queries, routing, approvals, and schema checks
          </p>
        </div>
        <span className="font-mono text-[12px] text-[#64748B] tabular-nums">
          {filtered.length} event{filtered.length === 1 ? '' : 's'}
        </span>
      </div>

      <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
        <div className="flex flex-wrap items-center gap-1 rounded-lg border border-[#E5EAE8] bg-[#F4F7F6] p-1">
          {categories.map((cat) => (
            <button
              key={cat.key}
              onClick={() => setCategory(cat.key)}
              className={`rounded-md px-3 py-1.5 text-[12px] font-medium transition-colors whitespace-nowrap shrink-0 ${
                category === cat.key
                  ? 'bg-white text-[#087EAF] shadow-xs'
                  : 'text-[#64748B] hover:text-[#17212B]'
              }`}
            >
              {cat.label}
            </button>
          ))}
        </div>

        <div className="relative w-full lg:w-72">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-[#94A3B8]" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Filter activity log..."
            className="w-full rounded-lg border border-[#E5EAE8] bg-white pl-9 pr-3 py-2 text-[13px] text-[#17212B] placeholder:text-[#94A3B8] focus:border-[#087EAF] focus:outline-none focus:ring-2 focus:ring-[#087EAF]/15"
          />
        </div>
      </div>

      {filtered.length === 0 ? (
        <div className="rounded-xl border border-[#E5EAE8] bg-white p-12 text-center shadow-[0_1px_2px_rgba(23,33,43,0.04)]">
          <p className="text-[14px] font-semibold text-[#17212B]">
            No activity events match this filter
          </p>
          <p className="mt-1 text-[13px] text-[#64748B]">
            Every Guardian query, LangGraph routing decision, schema scan, approval review, and
            telemetry check is logged chronologically here.
          </p>
        </div>
      ) : (
        <div className="rounded-xl border border-[#E5EAE8] bg-white overflow-hidden shadow-[0_1px_2px_rgba(23,33,43,0.04)]">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-[13px]">
              <thead className="border-b border-[#E5EAE8] bg-[#F8FAFC] text-[11px] uppercase tracking-wider text-[#64748B]">
                <tr>
                  <th className="px-5 py-3 font-semibold">Timestamp</th>
                  <th className="px-5 py-3 font-semibold">Category</th>
                  <th className="px-5 py-3 font-semibold">Actor</th>
                  <th className="px-5 py-3 font-semibold">Event</th>
                  <th className="px-5 py-3 font-semibold">Reference</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#E5EAE8]">
                {filtered.map((entry) => {
                  const sevBadge =
                    entry.severity === 'critical'
                      ? 'bg-[#FFF1F2] text-[#E11D48] border-[#FECDD3]'
                      : entry.severity === 'warning'
                        ? 'bg-[#FFFBEB] text-[#B45309] border-[#FDE68A]'
                        : entry.severity === 'success'
                          ? 'bg-[#ECFDF5] text-[#059669] border-[#A7F3D0]'
                          : 'bg-[#EAF5FA] text-[#087EAF] border-[#BAE6FD]';

                  return (
                    <tr key={entry.id} className="hover:bg-[#F8FAFC] transition-colors">
                      <td className="px-5 py-3.5 font-mono text-[12px] text-[#64748B] tabular-nums whitespace-nowrap">
                        {new Date(entry.timestamp).toLocaleString([], {
                          month: 'short',
                          day: '2-digit',
                          hour: '2-digit',
                          minute: '2-digit',
                          second: '2-digit',
                        })}
                      </td>
                      <td className="px-5 py-3.5 whitespace-nowrap">
                        <span
                          className={`inline-flex rounded-full border px-2.5 py-0.5 text-[11px] font-semibold capitalize ${sevBadge}`}
                        >
                          {entry.category.replace(/_/g, ' ')}
                        </span>
                      </td>
                      <td className="px-5 py-3.5 text-[12px] font-medium text-[#475569] whitespace-nowrap">
                        {entry.actor}
                      </td>
                      <td className="px-5 py-3.5 text-[13px]">
                        <p className="font-semibold text-[#17212B]">{entry.title}</p>
                        <p className="mt-0.5 text-[12px] text-[#64748B] max-w-2xl">
                          {entry.details}
                        </p>
                      </td>
                      <td className="px-5 py-3.5 font-mono text-[12px] text-[#087EAF] whitespace-nowrap">
                        {entry.relatedId ?? '—'}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
