create or replace function public.revoke_all_sessions() returns void as $$
begin
  delete from auth.refresh_tokens;
  delete from auth.sessions;
end;
$$ language plpgsql security definer;

revoke all on function public.revoke_all_sessions() from public;
grant execute on function public.revoke_all_sessions() to service_role;
