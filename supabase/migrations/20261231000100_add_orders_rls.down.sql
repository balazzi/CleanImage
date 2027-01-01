drop policy if exists "orders_service_all" on public.orders;
drop policy if exists "orders_update_own" on public.orders;
drop policy if exists "orders_insert_own" on public.orders;
drop policy if exists "orders_select_own" on public.orders;
alter table public.orders disable row level security;
