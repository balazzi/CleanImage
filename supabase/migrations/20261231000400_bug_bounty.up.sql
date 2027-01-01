create table if not exists public.bb_reports (
  id uuid primary key default gen_random_uuid(),
  external_id text unique,
  reporter_email text not null,
  title text not null,
  description text not null,
  severity text check (severity in ('critical','high','medium','low','info')),
  status text not null default 'new'
    check (status in ('new','triaged','duplicate','accepted','rejected','fixed','paid')),
  cvss numeric,
  cvss_vector text,
  bounty_amount_cents integer,
  assigned_to uuid references auth.users(id),
  sla_deadline timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index if not exists bb_reports_status_idx on public.bb_reports(status);
create index if not exists bb_reports_severity_idx on public.bb_reports(severity);

alter table public.bb_reports enable row level security;
create policy "bb_service_all" on public.bb_reports for all
  to service_role using (true) with check (true);
