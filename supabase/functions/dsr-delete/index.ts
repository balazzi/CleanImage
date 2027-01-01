/**
 * CleanImage Zero-Dependency Supabase Edge Function: GDPR/CCPA DSR Deletion (30-Day Grace + Immediate Soft Delete)
 */
const DELETABLE_TABLES = ['orders', 'subscriptions', 'audit_logs', 'profiles'] as const;

export async function handleDsrDeleteRequest(req: Request, env: Record<string, string | undefined>): Promise<Response> {
  const auth = req.headers.get('authorization');
  if (!auth || !auth.startsWith('Bearer ')) return new Response('Unauthorized', { status: 401 });

  const supabaseUrl = env.SUPABASE_URL;
  const serviceKey = env.SUPABASE_SERVICE_ROLE_KEY;
  if (!supabaseUrl || !serviceKey) {
    return new Response(JSON.stringify({ error: 'Supabase environment not configured' }), { status: 503 });
  }

  const userRes = await fetch(`${supabaseUrl}/auth/v1/user`, {
    headers: { apikey: serviceKey, authorization: auth },
  });
  if (!userRes.ok) return new Response('Unauthorized', { status: 401 });
  const user = (await userRes.json()) as { id: string };

  const headers = {
    'content-type': 'application/json',
    apikey: serviceKey,
    authorization: `Bearer ${serviceKey}`,
    prefer: 'return=representation',
  };

  const dsrRes = await fetch(`${supabaseUrl}/rest/v1/dsr_requests`, {
    method: 'POST',
    headers,
    body: JSON.stringify({ user_id: user.id, type: 'delete', status: 'processing' }),
  });
  const dsrRows = dsrRes.ok ? ((await dsrRes.json()) as { id: string }[]) : [{ id: crypto.randomUUID() }];
  const dsrId = dsrRows[0]?.id ?? crypto.randomUUID();

  const nowIso = new Date().toISOString();
  const hardDeleteAt = new Date(Date.now() + 30 * 86_400_000).toISOString();
  await fetch(`${supabaseUrl}/rest/v1/users_pending_deletion`, {
    method: 'POST',
    headers,
    body: JSON.stringify({ user_id: user.id, requested_at: nowIso, hard_delete_at: hardDeleteAt }),
  });

  for (const table of DELETABLE_TABLES) {
    const col = table === 'audit_logs' ? 'actor_id' : 'user_id';
    await fetch(`${supabaseUrl}/rest/v1/${table}?${col}=eq.${encodeURIComponent(user.id)}`, {
      method: 'PATCH',
      headers,
      body: JSON.stringify({ deleted_at: nowIso }),
    });
  }

  await fetch(`${supabaseUrl}/rest/v1/dsr_requests?id=eq.${encodeURIComponent(dsrId)}`, {
    method: 'PATCH',
    headers,
    body: JSON.stringify({ status: 'completed', completed_at: nowIso }),
  });

  return new Response(JSON.stringify({ request_id: dsrId, grace_period_days: 30, hard_delete_at: hardDeleteAt }), {
    status: 200,
    headers: { 'content-type': 'application/json' },
  });
}
