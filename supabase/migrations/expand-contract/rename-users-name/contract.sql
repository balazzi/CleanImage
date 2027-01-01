drop trigger if exists user_name_sync on public.users;
drop function if exists public.sync_user_name();
alter table public.users drop column if exists name;
