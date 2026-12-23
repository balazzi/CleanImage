/**
 * SSUOE v4.0 — Domain-Agnostic Universal Host Telemetry Client
 * Integrates into any Web/PWA, Tauri v2, or Capacitor host application.
 */

export interface SsuoeHostConfig {
  sinkUrl: string;
  hostAppId: string; // Lowercase slug matching ^[a-z0-9][a-z0-9_-]{1,62}$
  tenantId: string;
  transportHmacSecret: string;
  maxOfflineBuffer?: number;
  tauriInvoke?: <T>(cmd: string, args: Record<string, unknown>) => Promise<T>;
}

export interface UniversalTelemetryEvent {
  subsystemId: string;
  metrics: Record<string, unknown>;
}

export interface TelemetryDispatchResult {
  status: "ACCEPTED" | "BUFFERED_OFFLINE";
  eventHash?: string;
  r2Key?: string;
}

interface BufferedFrame {
  rawBody: string;
  nodeId: string;
}

const DEFAULT_MAX_BUFFER = 250;
const SLUG_RE = /^[a-z0-9][a-z0-9_-]{1,62}$/;

async function hmacSha256Hex(secret: string, message: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(message));
  return Array.from(new Uint8Array(sig))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export class SsuoeUniversalClient {
  private readonly cfg: SsuoeHostConfig & { maxOfflineBuffer: number };
  private readonly storageKey: string;
  private memoryFallbackQueue: BufferedFrame[] = [];

  constructor(config: SsuoeHostConfig) {
    if (!SLUG_RE.test(config.hostAppId)) {
      throw new Error(`Invalid hostAppId "${config.hostAppId}": must match ^[a-z0-9][a-z0-9_-]{1,62}$`);
    }
    if (!config.tenantId.trim()) {
      throw new Error("Invalid tenantId: must be non-empty.");
    }
    this.cfg = {
      ...config,
      maxOfflineBuffer: config.maxOfflineBuffer ?? DEFAULT_MAX_BUFFER,
    };
    this.storageKey = `ssuoe_v4_ring_buffer_${config.hostAppId}`;
  }

  private readQueue(): BufferedFrame[] {
    if (typeof globalThis.localStorage !== "undefined") {
      try {
        return JSON.parse(globalThis.localStorage.getItem(this.storageKey) ?? "[]") as BufferedFrame[];
      } catch {
        return [];
      }
    }
    return [...this.memoryFallbackQueue];
  }

  private writeQueue(frames: BufferedFrame[]): void {
    const bounded = frames.slice(-this.cfg.maxOfflineBuffer);
    if (typeof globalThis.localStorage !== "undefined") {
      globalThis.localStorage.setItem(this.storageKey, JSON.stringify(bounded));
    } else {
      this.memoryFallbackQueue = bounded;
    }
  }

  private async transmitRawEnvelope(rawBody: string, nodeId: string): Promise<Response> {
    const ts = Math.floor(Date.now() / 1000).toString();
    const sig = await hmacSha256Hex(this.cfg.transportHmacSecret, `${ts}.${rawBody}`);
    return fetch(`${this.cfg.sinkUrl.replace(/\/$/, "")}/api/v1/telemetry/ingest`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-SSUOE-Host-App": this.cfg.hostAppId,
        "X-SSUOE-Node-ID": nodeId,
        "X-SSUOE-Timestamp": ts,
        "X-SSUOE-Signature": sig,
      },
      body: rawBody,
    });
  }

  public async emitAttestation(event: UniversalTelemetryEvent): Promise<TelemetryDispatchResult> {
    if (!SLUG_RE.test(event.subsystemId)) {
      throw new Error(`Invalid subsystemId "${event.subsystemId}": must match ^[a-z0-9][a-z0-9_-]{1,62}$`);
    }
    if (!this.cfg.tauriInvoke) {
      throw new Error("SSUOE_NATIVE_SIGNER_REQUIRED: pass tauriInvoke bound to ssuoe_sign_host_attestation");
    }

    const envelope = await this.cfg.tauriInvoke<Record<string, unknown>>("ssuoe_sign_host_attestation", {
      input: {
        tenant_id: this.cfg.tenantId,
        host_app_id: this.cfg.hostAppId,
        subsystem_id: event.subsystemId,
        timestamp_unix: Math.floor(Date.now() / 1000),
        metrics: event.metrics,
      },
    });

    const rawBody = JSON.stringify(envelope);
    const nodeId = String(envelope.node_id ?? "unknown-node");

    try {
      const res = await this.transmitRawEnvelope(rawBody, nodeId);
      if (!res.ok) throw new Error(`EDGE_SINK_HTTP_${res.status}`);
      const json = (await res.json()) as { event_hash?: string; r2_key?: string };
      return { status: "ACCEPTED", eventHash: json.event_hash, r2Key: json.r2_key };
    } catch {
      const queue = this.readQueue();
      queue.push({ rawBody, nodeId });
      this.writeQueue(queue);
      return { status: "BUFFERED_OFFLINE", eventHash: String(envelope.event_hash ?? "") };
    }
  }

  public async flushOfflineBuffer(): Promise<{ flushed: number; remaining: number }> {
    const queue = this.readQueue();
    const remaining: BufferedFrame[] = [];
    let flushed = 0;

    for (const item of queue) {
      try {
        const res = await this.transmitRawEnvelope(item.rawBody, item.nodeId);
        if (res.ok) {
          flushed += 1;
        } else {
          remaining.push(item);
        }
      } catch {
        remaining.push(item);
      }
    }

    this.writeQueue(remaining);
    return { flushed, remaining: remaining.length };
  }
}
