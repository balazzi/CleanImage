-- SSUOE v4.0 — Domain-Agnostic Host Attestations & Monthly Audit Receipts (PostgreSQL + RLS)
create extension if not exists pgcrypto;

-- 1. Universal Host Attestations Table (Append-Only WORM Trigger)
create table if not exists public.ssuoe_host_attestations (
  id                uuid primary key default gen_random_uuid(),
  tenant_id         text not null,
  host_app_id       text not null check (host_app_id ~ '^[a-z0-9][a-z0-9_-]{1,62}$'),
  subsystem_id      text not null check (subsystem_id ~ '^[a-z0-9][a-z0-9_-]{1,62}$'),
  node_id           text not null,
  prev_event_hash   char(64) not null,
  event_hash        char(64) not null unique,
  payload_json      jsonb not null,
  mldsa87_sig_hex   text not null check (length(mldsa87_sig_hex) = 9254),
  pubkey_sha256     char(64) not null,
  verified_at_edge  boolean not null default false,
  created_at        timestamptz not null default now()
);

create index if not exists idx_ssuoe_univ_app_tenant_time
  on public.ssuoe_host_attestations (host_app_id, tenant_id, created_at desc);

-- 2. Monthly WORM Auditor Receipts Table (Append-Only WORM Trigger)
create table if not exists public.ssuoe_worm_audit_receipts (
  id                       uuid primary key default gen_random_uuid(),
  archive_period           text not null unique check (archive_period ~ '^\d{4}-\d{2}$'),
  verdict                  text not null check (verdict in ('PASS', 'FAIL')),
  air_gapped_mode          boolean not null default true,
  pqc_algorithm            text not null default 'NIST-FIPS-204-ML-DSA-87',
  cold_root_pubkey_sha256  char(64) not null,
  archive_sha256           char(64) not null,
  tamper_rejection_suite   text not null,
  r2_archive_key           text not null,
  r2_receipt_key           text not null,
  receipt_json             jsonb not null,
  verified_at_utc          timestamptz not null,
  created_at               timestamptz not null default now()
);

-- 3. Strict Engine-Level Immutability (No UPDATE or DELETE permitted)
create or replace function public.ssuoe_reject_worm_mutation()
returns trigger language plpgsql as $$
begin
  raise exception 'SSUOE_WORM_VIOLATION: UPDATE and DELETE are forbidden on %', tg_table_name;
end;
$$;

drop trigger if exists trg_ssuoe_attestations_worm on public.ssuoe_host_attestations;
create trigger trg_ssuoe_attestations_worm
  before update or delete on public.ssuoe_host_attestations
  for each row execute function public.ssuoe_reject_worm_mutation();

drop trigger if exists trg_ssuoe_receipts_worm on public.ssuoe_worm_audit_receipts;
create trigger trg_ssuoe_receipts_worm
  before update or delete on public.ssuoe_worm_audit_receipts
  for each row execute function public.ssuoe_reject_worm_mutation();

-- 4. Row-Level Security (RLS)
alter table public.ssuoe_host_attestations enable row level security;
alter table public.ssuoe_worm_audit_receipts enable row level security;

drop policy if exists "tenant_or_owner_read_attestations" on public.ssuoe_host_attestations;
create policy "tenant_or_owner_read_attestations"
  on public.ssuoe_host_attestations
  for select
  to authenticated
  using (
    (auth.jwt() ->> 'role') = 'ssuoe_sovereign_owner'
    or tenant_id = (auth.jwt() ->> 'tenant_id')
  );

drop policy if exists "owner_read_worm_receipts" on public.ssuoe_worm_audit_receipts;
create policy "owner_read_worm_receipts"
  on public.ssuoe_worm_audit_receipts
  for select
  to authenticated
  using ((auth.jwt() ->> 'role') = 'ssuoe_sovereign_owner');

revoke insert, update, delete on public.ssuoe_host_attestations from anon, authenticated;
revoke insert, update, delete on public.ssuoe_worm_audit_receipts from anon, authenticated;
