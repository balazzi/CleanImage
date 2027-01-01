drop trigger if exists flag_audit_trigger on public.feature_flags;
drop function if exists public.log_flag_change();
drop table if exists public.feature_flag_audit;
drop table if exists public.feature_flags;
