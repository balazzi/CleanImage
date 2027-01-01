/**
 * CleanImage Zero-Dependency Supabase Edge Function: Feature Flags Reader
 */
export async function handleFeatureFlagsRequest(env: Record<string, string | undefined>): Promise<Response> {
  const supabaseUrl = env.SUPABASE_URL;
  const serviceKey = env.SUPABASE_SERVICE_ROLE_KEY;
  if (!supabaseUrl || !serviceKey) {
    return new Response(JSON.stringify({}), {
      status: 200,
      headers: { 'content-type': 'application/json', 'cache-control': 'public, max-age=60' },
    });
  }

  const res = await fetch(`${supabaseUrl}/rest/v1/feature_flags?select=key,enabled,rules,rollout`, {
    headers: { apikey: serviceKey, authorization: `Bearer ${serviceKey}` },
  });
  if (!res.ok) {
    return new Response(JSON.stringify({ error: `Upstream HTTP ${res.status}` }), { status: 502 });
  }
  const rows = (await res.json()) as { key: string; enabled: boolean; rules?: unknown; rollout?: number }[];
  const flags: Record<string, unknown> = {};
  for (const f of rows) flags[f.key] = f;

  return new Response(JSON.stringify(flags), {
    status: 200,
    headers: { 'content-type': 'application/json', 'cache-control': 'public, max-age=60' },
  });
}
