-- FactoryOps Guardian Persistence Hardening Migration (Additive / Non-Destructive)
-- Review carefully before applying manually to Supabase.
-- Creates ONLY new Guardian columns/indexes/tables; does NOT alter or drop any existing
-- FactoryOps operational tables (`machines`, `production_records`, `work_orders`, etc.).
-- Run AFTER `001_guardian_state.sql`.

-- 1. Add optimistic concurrency `version` and ownership columns where missing
alter table if exists public.guardian_conversations
  add column if not exists version integer not null default 1;

alter table if exists public.guardian_investigations
  add column if not exists version integer not null default 1;

alter table if exists public.guardian_recommendations
  add column if not exists owner_user_id text,
  add column if not exists version integer not null default 1;

alter table if exists public.guardian_approvals
  add column if not exists owner_user_id text,
  add column if not exists version integer not null default 1;

alter table if exists public.guardian_resolutions
  add column if not exists version integer not null default 1;

alter table if exists public.guardian_notifications
  add column if not exists version integer not null default 1;

alter table if exists public.guardian_monitoring_alerts
  add column if not exists version integer not null default 1;

alter table if exists public.guardian_activities
  add column if not exists owner_user_id text;

-- 2. Dedicated server-only credential table for claimed first-run passcodes
create table if not exists public.guardian_credentials (
  role_key text primary key check (role_key in ('manager', 'technician')),
  salt text not null,
  hash text not null,
  operator_name text not null,
  claimed_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

alter table public.guardian_credentials enable row level security;

-- 3. Additional factory-scoped and time-ordered indexes for efficient polling & isolation
create index if not exists idx_guardian_recommendations_factory
  on public.guardian_recommendations (factory_id, created_at desc);

create index if not exists idx_guardian_alerts_factory_status
  on public.guardian_monitoring_alerts (factory_id, status, last_seen_at desc);

create index if not exists idx_guardian_alerts_dedup_active
  on public.guardian_monitoring_alerts (dedup_key, status);

create index if not exists idx_guardian_activities_factory
  on public.guardian_activities (factory_id, created_at desc);

create index if not exists idx_guardian_jobs_ran_at
  on public.guardian_scheduled_jobs (ran_at desc);

create index if not exists idx_guardian_notifications_factory
  on public.guardian_notifications (factory_id, is_read, created_at desc);

-- 4. Ensure RLS is enabled and apply explicit deny-all policies for anon/authenticated roles.
--    Server-side service_role bypasses RLS in Supabase and remains fully functional.
do $$
declare
  tbl text;
  policy_name text;
begin
  foreach tbl in array array[
    'guardian_conversations',
    'guardian_investigations',
    'guardian_recommendations',
    'guardian_approvals',
    'guardian_resolutions',
    'guardian_notifications',
    'guardian_monitoring_alerts',
    'guardian_scheduled_jobs',
    'guardian_activities',
    'guardian_monitoring_config',
    'guardian_credentials'
  ] loop
    policy_name := format('%I', 'deny_direct_client_' || tbl);
    execute format('alter table public.%I enable row level security', tbl);
    execute format('drop policy if exists %s on public.%I', policy_name, tbl);
    execute format(
      'create policy %s on public.%I for all to anon, authenticated using (false) with check (false)',
      policy_name,
      tbl
    );
  end loop;
end $$;
