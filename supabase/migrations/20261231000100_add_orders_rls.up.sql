alter table public.orders enable row level security;

create policy "orders_select_own" on public.orders for select
  using (auth.uid() = user_id);
create policy "orders_insert_own" on public.orders for insert
  with check (auth.uid() = user_id);
create policy "orders_update_own" on public.orders for update
  using (auth.uid() = user_id) with check (auth.uid() = user_id);
create policy "orders_service_all" on public.orders for all
  to service_role using (true) with check (true);
