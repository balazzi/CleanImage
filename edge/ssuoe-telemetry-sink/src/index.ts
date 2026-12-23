export interface Env {
  COMPLIANCE_WORM: R2Bucket;
  SUPABASE_URL: string;
  SUPABASE_SERVICE_ROLE_KEY: string;
  SSUOE_INGEST_HMAC_SECRET: string;
  SSUOE_OWNER_API_TOKEN: string;
  SSUOE_ALLOWED_ORIGINS: string;
}

interface UniversalAttestationEnvelope {
  tenant_id: string;
  host_app_id: string;
  subsystem_id: string;
  node_id: string;
  prev_event_hash: string;
  event_hash: string;
  payload_json: Record<string, unknown>;
  mldsa87_sig_hex: string;
  pubkey_sha256: string;
}

const SLUG_RE = /^[a-z0-9][a-z0-9_-]{1,62}$/;
const HEX64_RE = /^[0-9a-fA-F]{64}$/;
const MLDSA87_HEX_RE = /^[0-9a-fA-F]{9254}$/;

function buildCors(request: Request, env: Env): Record<string, string> {
  const origin = request.headers.get("Origin") ?? "";
  const allowed = (env.SSUOE_ALLOWED_ORIGINS ?? "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  const matched = allowed.includes(origin) ? origin : allowed[0] ?? "null";
  return {
    "Access-Control-Allow-Origin": matched,
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers":
      "Content-Type, Authorization, X-SSUOE-Host-App, X-SSUOE-Node-ID, X-SSUOE-Timestamp, X-SSUOE-Signature",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
  };
}

function jsonRes(body: unknown, status: number, headers: Record<string, string>): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...headers, "Content-Type": "application/json" },
  });
}

function hexToBytesStrict(hex: string): Uint8Array<ArrayBuffer> | null {
  if (hex.length === 0 || hex.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(hex)) {
    return null;
  }
  const buf = new ArrayBuffer(hex.length / 2);
  const out = new Uint8Array(buf);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const cors = buildCors(request, env);
    const url = new URL(request.url);

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: cors });
    }

    // ------------------------------------------------------------------------
    // ROUTE 0: GET /api/v1/health — Unauthenticated Liveness Probe
    // ------------------------------------------------------------------------
    if (request.method === "GET" && url.pathname === "/api/v1/health") {
      return jsonRes(
        {
          engine: "SSUOE-v4.0",
          mode: "domain-agnostic-universal-orchestrator",
          pqc_standard: "NIST-FIPS-204-ML-DSA-87",
          status: "NOMINAL",
          utc: new Date().toISOString(),
        },
        200,
        cors
      );
    }

    // ------------------------------------------------------------------------
    // ROUTE 1: POST /api/v1/telemetry/ingest — Universal Host Attestation Sink
    // ------------------------------------------------------------------------
    if (request.method === "POST" && url.pathname === "/api/v1/telemetry/ingest") {
      const rawBody = await request.text();
      const ts = request.headers.get("X-SSUOE-Timestamp") ?? "";
      const sig = request.headers.get("X-SSUOE-Signature") ?? "";

      const nowSec = Math.floor(Date.now() / 1000);
      const parsedTs = Number(ts);
      if (!ts || !Number.isFinite(parsedTs) || Math.abs(nowSec - parsedTs) > 300) {
        return jsonRes({ error: "STALE_TIMESTAMP_WINDOW_EXCEEDED" }, 401, cors);
      }

      const sigBytes = hexToBytesStrict(sig);
      if (!sigBytes) {
        return jsonRes({ error: "MALFORMED_HMAC_SIGNATURE_HEX" }, 401, cors);
      }

      const key = await crypto.subtle.importKey(
        "raw",
        new TextEncoder().encode(env.SSUOE_INGEST_HMAC_SECRET),
        { name: "HMAC", hash: "SHA-256" },
        false,
        ["verify"]
      );
      const verified = await crypto.subtle.verify(
        "HMAC",
        key,
        sigBytes,
        new TextEncoder().encode(`${ts}.${rawBody}`)
      );
      if (!verified) {
        return jsonRes({ error: "INVALID_HMAC_TRANSPORT_SIGNATURE" }, 401, cors);
      }

      let envl: UniversalAttestationEnvelope;
      try {
        envl = JSON.parse(rawBody) as UniversalAttestationEnvelope;
      } catch {
        return jsonRes({ error: "INVALID_JSON_BODY" }, 400, cors);
      }

      if (
        !SLUG_RE.test(envl.host_app_id) ||
        !SLUG_RE.test(envl.subsystem_id) ||
        !HEX64_RE.test(envl.event_hash) ||
        !HEX64_RE.test(envl.prev_event_hash) ||
        !HEX64_RE.test(envl.pubkey_sha256) ||
        !MLDSA87_HEX_RE.test(envl.mldsa87_sig_hex)
      ) {
        return jsonRes({ error: "INVALID_UNIVERSAL_PQC_ENVELOPE" }, 400, cors);
      }

      const dayPrefix = new Date().toISOString().slice(0, 10);
      const r2Key = `telemetry/${envl.host_app_id}/${dayPrefix}/${envl.event_hash}.json`;
      await env.COMPLIANCE_WORM.put(r2Key, rawBody, {
        httpMetadata: { contentType: "application/json" },
      });

      const sbRes = await fetch(`${env.SUPABASE_URL}/rest/v1/ssuoe_host_attestations`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          apikey: env.SUPABASE_SERVICE_ROLE_KEY,
          Authorization: `Bearer ${env.SUPABASE_SERVICE_ROLE_KEY}`,
          Prefer: "return=minimal",
        },
        body: JSON.stringify({ ...envl, verified_at_edge: true }),
      });

      if (!sbRes.ok) {
        return jsonRes({ error: "SUPABASE_COMMIT_FAILED", detail: await sbRes.text() }, 502, cors);
      }

      return jsonRes({ status: "ACCEPTED", r2_key: r2Key, event_hash: envl.event_hash }, 202, cors);
    }

    // ------------------------------------------------------------------------
    // ROUTE 2: GET /api/v1/compliance/overview — Sovereign Owner Console Feed
    // ------------------------------------------------------------------------
    if (request.method === "GET" && url.pathname === "/api/v1/compliance/overview") {
      const authHeader = request.headers.get("Authorization") ?? "";
      if (!env.SSUOE_OWNER_API_TOKEN || authHeader !== `Bearer ${env.SSUOE_OWNER_API_TOKEN}`) {
        return jsonRes({ error: "OWNER_CONSOLE_UNAUTHORIZED" }, 403, cors);
      }

      const hostFilter = url.searchParams.get("host_app_id");
      const attQuery =
        hostFilter && SLUG_RE.test(hostFilter)
          ? `host_app_id=eq.${encodeURIComponent(hostFilter)}&order=created_at.desc&limit=50`
          : `order=created_at.desc&limit=50`;

      const [receiptsRes, attestationsRes, r2List] = await Promise.all([
        fetch(`${env.SUPABASE_URL}/rest/v1/ssuoe_worm_audit_receipts?order=archive_period.desc&limit=12`, {
          headers: {
            apikey: env.SUPABASE_SERVICE_ROLE_KEY,
            Authorization: `Bearer ${env.SUPABASE_SERVICE_ROLE_KEY}`,
          },
        }),
        fetch(`${env.SUPABASE_URL}/rest/v1/ssuoe_host_attestations?${attQuery}`, {
          headers: {
            apikey: env.SUPABASE_SERVICE_ROLE_KEY,
            Authorization: `Bearer ${env.SUPABASE_SERVICE_ROLE_KEY}`,
          },
        }),
        env.COMPLIANCE_WORM.list({ prefix: "receipts/", limit: 24 }),
      ]);

      return jsonRes(
        {
          receipts: receiptsRes.ok ? await receiptsRes.json() : [],
          attestations: attestationsRes.ok ? await attestationsRes.json() : [],
          r2_receipt_objects: r2List.objects.map((o) => ({
            key: o.key,
            size: o.size,
            uploaded: o.uploaded,
            etag: o.etag,
          })),
        },
        200,
        cors
      );
    }

    return jsonRes({ error: "NOT_FOUND" }, 404, cors);
  },
};
