/**
 * CleanImage Zero-Dependency Supabase Edge Function: Stripe Webhook Handler
 * Uses WebCrypto HMAC-SHA256 verification (300s anti-replay window) + idempotency check.
 */

function hexToBytes(hex: string): Uint8Array | null {
  if (!hex || hex.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(hex)) return null;
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export async function verifyStripeHeader(rawBody: string, sigHeader: string, webhookSecret: string): Promise<boolean> {
  if (!sigHeader || !webhookSecret) return false;
  const parts = sigHeader.split(',').map((p) => p.trim());
  const tsPart = parts.find((p) => p.startsWith('t='));
  const v1Parts = parts.filter((p) => p.startsWith('v1=')).map((p) => p.slice(3));
  if (!tsPart || v1Parts.length === 0) return false;

  const tsSec = Number(tsPart.slice(2));
  const nowSec = Math.floor(Date.now() / 1000);
  if (!Number.isFinite(tsSec) || Math.abs(nowSec - tsSec) > 300) return false;

  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(webhookSecret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['verify'],
  );
  const signedPayload = new TextEncoder().encode(`${tsSec}.${rawBody}`);
  for (const cand of v1Parts) {
    const bytes = hexToBytes(cand);
    if (bytes && (await crypto.subtle.verify('HMAC', key, bytes, signedPayload))) return true;
  }
  return false;
}

export async function handleStripeWebhookRequest(req: Request, env: Record<string, string | undefined>): Promise<Response> {
  const sig = req.headers.get('stripe-signature') ?? '';
  const secret = env.STRIPE_WEBHOOK_SECRET ?? '';
  if (!sig) return new Response('Missing signature', { status: 400 });

  const raw = await req.text();
  if (!(await verifyStripeHeader(raw, sig, secret))) {
    return new Response('Signature verification failed', { status: 400 });
  }

  let event: { id?: string; type?: string; created?: number; data?: { object?: Record<string, unknown> } };
  try {
    event = JSON.parse(raw);
  } catch {
    return new Response('Malformed JSON', { status: 400 });
  }

  const age = Math.floor(Date.now() / 1000) - Number(event.created ?? 0);
  if (!Number.isFinite(age) || age > 300) {
    return new Response('Stale event', { status: 400 });
  }

  const supabaseUrl = env.SUPABASE_URL;
  const serviceKey = env.SUPABASE_SERVICE_ROLE_KEY;
  if (supabaseUrl && serviceKey && event.id) {
    const headers = {
      'content-type': 'application/json',
      apikey: serviceKey,
      authorization: `Bearer ${serviceKey}`,
    };
    const seenRes = await fetch(`${supabaseUrl}/rest/v1/stripe_events?id=eq.${encodeURIComponent(event.id)}&select=id`, { headers });
    if (seenRes.ok) {
      const rows = (await seenRes.json()) as unknown[];
      if (rows.length > 0) return new Response('duplicate', { status: 200 });
    }
    await fetch(`${supabaseUrl}/rest/v1/stripe_events`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ id: event.id, type: event.type ?? 'unknown', processed: true }),
    });
  }

  return new Response('ok', { status: 200 });
}
