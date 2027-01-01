create table if not exists public.feature_flags (
  key text primary key,
  enabled boolean not null default false,
  rules jsonb,
  rollout integer check (rollout between 0 and 100),
  updated_at timestamptz not null default now(),
  updated_by uuid references auth.users(id)
);

create table if not exists public.feature_flag_audit (
  id uuid primary key default gen_random_uuid(),
  flag_key text not null,
  action text not null,
  before_state jsonb,
  after_state jsonb,
  actor_id uuid references auth.users(id),
  created_at timestamptz not null default now()
);

alter table public.feature_flags enable row level security;
alter table public.feature_flag_audit enable row level security;

create policy "flags_read_all" on public.feature_flags for select using (true);
create policy "flags_service_all" on public.feature_flags for all
  to service_role using (true) with check (true);
create policy "flags_audit_service" on public.feature_flag_audit for all
  to service_role using (true) with check (true);

create or replace function public.log_flag_change() returns trigger as $$
begin
  insert into public.feature_flag_audit (flag_key, action, before_state, after_state, actor_id)
  values (
    coalesce(new.key, old.key),
    case when tg_op = 'INSERT' then 'create'
         when tg_op = 'UPDATE' then 'update'
         else 'delete' end,
    case when tg_op = 'DELETE' then to_jsonb(old) else null end,
    case when tg_op = 'INSERT' or tg_op = 'UPDATE' then to_jsonb(new) else null end,
    auth.uid()
  );
  return coalesce(new, old);
end;
$$ language plpgsql security definer;

create trigger flag_audit_trigger
after insert or update or delete on public.feature_flags
for each row execute function public.log_flag_change();
