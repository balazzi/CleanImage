/**
 * CleanImage Zero-Dependency Supabase Edge Function: GDPR/CCPA DSR Data Export
 */
const EXPORTABLE_TABLES = ['profiles', 'orders', 'subscriptions', 'audit_logs'] as const;

export async function handleDsrExportRequest(req: Request, env: Record<string, string | undefined>): Promise<Response> {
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
  const user = (await userRes.json()) as { id: string; email?: string };

  const headers = {
    'content-type': 'application/json',
    apikey: serviceKey,
    authorization: `Bearer ${serviceKey}`,
    prefer: 'return=representation',
  };

  const dsrRes = await fetch(`${supabaseUrl}/rest/v1/dsr_requests`, {
    method: 'POST',
    headers,
    body: JSON.stringify({ user_id: user.id, type: 'export', status: 'processing' }),
  });
  const dsrRows = dsrRes.ok ? ((await dsrRes.json()) as { id: string }[]) : [{ id: crypto.randomUUID() }];
  const dsrId = dsrRows[0]?.id ?? crypto.randomUUID();

  const exportData: Record<string, unknown> = {
    exported_at: new Date().toISOString(),
    user_id: user.id,
    email: user.email ?? null,
  };

  for (const table of EXPORTABLE_TABLES) {
    const col = table === 'audit_logs' ? 'actor_id' : 'user_id';
    const r = await fetch(`${supabaseUrl}/rest/v1/${table}?${col}=eq.${encodeURIComponent(user.id)}&select=*`, { headers });
    exportData[table] = r.ok ? await r.json() : [];
  }

  const objectPath = `dsr/${user.id}/${dsrId}.json`;
  await fetch(`${supabaseUrl}/rest/v1/dsr_requests?id=eq.${encodeURIComponent(dsrId)}`, {
    method: 'PATCH',
    headers,
    body: JSON.stringify({ status: 'completed', completed_at: new Date().toISOString(), evidence_url: objectPath }),
  });

  return new Response(JSON.stringify({ request_id: dsrId, path: objectPath, bundle: exportData }), {
    status: 200,
    headers: { 'content-type': 'application/json' },
  });
}
