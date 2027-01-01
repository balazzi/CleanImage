create table if not exists public.dsr_requests (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  type text not null check (type in ('export','delete','rectify','restrict')),
  status text not null default 'pending'
    check (status in ('pending','processing','completed','rejected','expired')),
  requested_at timestamptz not null default now(),
  completed_at timestamptz,
  evidence_url text,
  rejection_reason text
);
create index if not exists dsr_requests_user_idx on public.dsr_requests(user_id);
create index if not exists dsr_requests_status_idx on public.dsr_requests(status);

create table if not exists public.audit_logs (
  id uuid primary key default gen_random_uuid(),
  actor_id uuid,
  action text not null,
  resource text,
  resource_id text,
  details jsonb,
  ip text,
  user_agent text,
  created_at timestamptz not null default now()
);
create index if not exists audit_logs_actor_idx on public.audit_logs(actor_id);
create index if not exists audit_logs_created_idx on public.audit_logs(created_at desc);

create table if not exists public.users_pending_deletion (
  user_id uuid primary key references auth.users(id) on delete cascade,
  requested_at timestamptz not null default now(),
  hard_delete_at timestamptz not null
);

alter table public.dsr_requests enable row level security;
alter table public.audit_logs enable row level security;
alter table public.users_pending_deletion enable row level security;

create policy "dsr_select_own" on public.dsr_requests for select using (auth.uid() = user_id);
create policy "dsr_insert_own" on public.dsr_requests for insert with check (auth.uid() = user_id);
create policy "dsr_service_all" on public.dsr_requests for all to service_role using (true) with check (true);

create policy "audit_select_own" on public.audit_logs for select using (auth.uid() = actor_id);
create policy "audit_service_all" on public.audit_logs for all to service_role using (true) with check (true);

create policy "pending_service_all" on public.users_pending_deletion for all to service_role using (true) with check (true);
