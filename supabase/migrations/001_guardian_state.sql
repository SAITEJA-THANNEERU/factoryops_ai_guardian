-- FactoryOps Guardian Dedicated Persistence Migration (Draft — Review Before Applying)
-- DO NOT run automatically against production. This migration creates ONLY new `guardian_*`
-- tables and leaves all existing FactoryOps operational tables untouched.

create table if not exists public.guardian_conversations (
  id text primary key,
  title text not null,
  active_machine text,
  last_investigation_id text,
  summary text not null default '',
  factory_id text,
  owner_user_id text,
  messages jsonb not null default '[]'::jsonb,
  message_count integer not null default 0,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index if not exists idx_guardian_conversations_factory
  on public.guardian_conversations (factory_id, updated_at desc);

create table if not exists public.guardian_investigations (
  id text primary key,
  conversation_id text references public.guardian_conversations(id) on delete set null,
  query text not null,
  problem_description text not null,
  affected_machine text,
  factory_id text,
  owner_user_id text,
  priority text not null check (priority in ('P1', 'P2', 'P3', 'P4')),
  risk_level text not null check (risk_level in ('low', 'medium', 'high', 'critical')),
  status text not null check (status in ('open', 'awaiting_approval', 'action_approved', 'monitoring_recovery', 'closed')),
  payload jsonb not null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index if not exists idx_guardian_investigations_factory
  on public.guardian_investigations (factory_id, created_at desc);

create table if not exists public.guardian_recommendations (
  id text primary key,
  investigation_id text not null references public.guardian_investigations(id) on delete cascade,
  title text not null,
  priority text not null check (priority in ('P1', 'P2', 'P3', 'P4')),
  risk_level text not null check (risk_level in ('low', 'medium', 'high', 'critical')),
  approval_status text not null check (approval_status in ('pending_review', 'approved', 'rejected', 'revision_requested')),
  approval_item_id text,
  factory_id text,
  payload jsonb not null,
  created_at timestamptz not null default now()
);

create table if not exists public.guardian_approvals (
  id text primary key,
  recommendation_id text,
  investigation_id text,
  action_type text not null,
  title text not null,
  target_machine text,
  factory_id text,
  priority text not null check (priority in ('P1', 'P2', 'P3', 'P4')),
  risk_level text not null check (risk_level in ('low', 'medium', 'high', 'critical')),
  status text not null check (status in ('pending', 'approved', 'rejected', 'revision_requested')),
  reviewed_by text,
  review_notes text,
  reviewed_at timestamptz,
  payload jsonb not null,
  created_at timestamptz not null default now()
);

create index if not exists idx_guardian_approvals_factory_status
  on public.guardian_approvals (factory_id, status, created_at desc);

create table if not exists public.guardian_resolutions (
  id text primary key,
  approval_item_id text,
  investigation_id text,
  work_order_ref text,
  target_machine text,
  factory_id text,
  assigned_technician_id text,
  assigned_technician text,
  workflow_status text not null,
  verification_status text not null,
  payload jsonb not null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index if not exists idx_guardian_resolutions_factory
  on public.guardian_resolutions (factory_id, workflow_status, updated_at desc);
create index if not exists idx_guardian_resolutions_technician
  on public.guardian_resolutions (assigned_technician_id, updated_at desc);

create table if not exists public.guardian_notifications (
  id text primary key,
  recipient_user_id text,
  recipient_role text not null check (recipient_role in ('technician', 'manager')),
  factory_id text,
  title text not null,
  message text not null,
  priority text not null,
  status text not null check (status in ('delivered', 'failed', 'skipped')),
  is_read boolean not null default false,
  read_at timestamptz,
  payload jsonb not null,
  created_at timestamptz not null default now()
);

create index if not exists idx_guardian_notifications_recipient
  on public.guardian_notifications (recipient_user_id, is_read, created_at desc);

create table if not exists public.guardian_monitoring_alerts (
  id text primary key,
  dedup_key text not null,
  category text not null,
  severity text not null check (severity in ('info', 'warning', 'critical')),
  machine_id text,
  factory_id text,
  status text not null check (status in ('active', 'resolved')),
  payload jsonb not null,
  detected_at timestamptz not null default now(),
  last_seen_at timestamptz not null default now()
);

create index if not exists idx_guardian_alerts_active
  on public.guardian_monitoring_alerts (status, last_seen_at desc);

create table if not exists public.guardian_scheduled_jobs (
  id text primary key,
  job_type text not null,
  status text not null check (status in ('completed', 'skipped', 'error')),
  summary text not null,
  payload jsonb not null,
  ran_at timestamptz not null default now()
);

create table if not exists public.guardian_activities (
  id text primary key,
  category text not null,
  actor text not null,
  title text not null,
  details text not null,
  related_id text,
  factory_id text,
  severity text not null check (severity in ('info', 'warning', 'critical', 'success')),
  created_at timestamptz not null default now()
);

create index if not exists idx_guardian_activities_created
  on public.guardian_activities (created_at desc);

create table if not exists public.guardian_monitoring_config (
  id text primary key default 'default',
  enabled boolean not null default false,
  monitoring_interval_minutes integer not null default 15,
  scheduler_interval_minutes integer not null default 30,
  last_monitoring_run_at timestamptz,
  last_scheduler_run_at timestamptz,
  updated_at timestamptz not null default now()
);

-- Enable Row Level Security across all Guardian tables.
-- Access is mediated server-side via the service_role key; deny direct anon access by default.
alter table public.guardian_conversations enable row level security;
alter table public.guardian_investigations enable row level security;
alter table public.guardian_recommendations enable row level security;
alter table public.guardian_approvals enable row level security;
alter table public.guardian_resolutions enable row level security;
alter table public.guardian_notifications enable row level security;
alter table public.guardian_monitoring_alerts enable row level security;
alter table public.guardian_scheduled_jobs enable row level security;
alter table public.guardian_activities enable row level security;
alter table public.guardian_monitoring_config enable row level security;
