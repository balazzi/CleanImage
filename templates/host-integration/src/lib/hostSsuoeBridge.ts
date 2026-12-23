Copy this file into any React/Vite host frontend at src/lib/hostSsuoeBridge.ts after adding "@ssuoe/client-sdk": "file:../../ssuoe-v4/packages/ssuoe-client-sdk" to the host app's package.json:
import { invoke } from "@tauri-apps/api/core";
import {
  SsuoeUniversalClient,
  type TelemetryDispatchResult,
  type UniversalTelemetryEvent,
} from "@ssuoe/client-sdk";

export interface HostBridgeBootstrap {
  sinkUrl: string;
  hostAppId: string;
  tenantId: string;
  transportHmacSecret: string;
  maxOfflineBuffer?: number;
}

let singletonClient: SsuoeUniversalClient | null = null;
let reconnectListenerBound = false;

export function initHostSsuoeBridge(config: HostBridgeBootstrap): SsuoeUniversalClient {
  singletonClient = new SsuoeUniversalClient({
    sinkUrl: config.sinkUrl,
    hostAppId: config.hostAppId,
    tenantId: config.tenantId,
    transportHmacSecret: config.transportHmacSecret,
    maxOfflineBuffer: config.maxOfflineBuffer ?? 250,
    tauriInvoke: <T>(cmd: string, args: Record<string, unknown>) => invoke<T>(cmd, args),
  });

  if (typeof window !== "undefined" && !reconnectListenerBound) {
    window.addEventListener("online", () => {
      void singletonClient?.flushOfflineBuffer();
    });
    reconnectListenerBound = true;
  }

  return singletonClient;
}

export async function emitHostTelemetry(
  event: UniversalTelemetryEvent
): Promise<TelemetryDispatchResult> {
  if (!singletonClient) {
    throw new Error("SSUOE_BRIDGE_UNINITIALIZED: call initHostSsuoeBridge() at app startup.");
  }
  return singletonClient.emitAttestation(event);
}

export async function flushHostTelemetryQueue(): Promise<{ flushed: number; remaining: number }> {
  if (!singletonClient) {
    throw new Error("SSUOE_BRIDGE_UNINITIALIZED: call initHostSsuoeBridge() at app startup.");
  }
  return singletonClient.flushOfflineBuffer();
}
