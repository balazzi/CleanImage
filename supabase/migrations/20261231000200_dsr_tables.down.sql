drop policy if exists "pending_service_all" on public.users_pending_deletion;
drop policy if exists "audit_service_all" on public.audit_logs;
drop policy if exists "audit_select_own" on public.audit_logs;
drop policy if exists "dsr_service_all" on public.dsr_requests;
drop policy if exists "dsr_insert_own" on public.dsr_requests;
drop policy if exists "dsr_select_own" on public.dsr_requests;
drop table if exists public.users_pending_deletion;
drop table if exists public.audit_logs;
drop table if exists public.dsr_requests;
