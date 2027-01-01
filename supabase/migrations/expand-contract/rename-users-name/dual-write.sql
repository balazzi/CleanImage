create or replace function public.sync_user_name() returns trigger as $$
begin
  if tg_op = 'INSERT' or tg_op = 'UPDATE' then
    if new.full_name is null and new.name is not null then
      new.full_name := new.name;
    end if;
    if new.name is null and new.full_name is not null then
      new.name := new.full_name;
    end if;
  end if;
  return new;
end;
$$ language plpgsql;

drop trigger if exists user_name_sync on public.users;
create trigger user_name_sync
before insert or update on public.users
for each row execute function public.sync_user_name();
