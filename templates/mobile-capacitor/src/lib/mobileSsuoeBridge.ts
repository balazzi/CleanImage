import { registerPlugin } from "@capacitor/core";
import { Network } from "@capacitor/network";
import {
  SsuoeUniversalClient,
  type TelemetryDispatchResult,
  type UniversalTelemetryEvent,
} from "@ssuoe/client-sdk";

interface SsuoeNativeSignerPlugin {
  provisionNodeSeed(options: { seedHex: string; nodeId: string }): Promise<{ pubkeySha256: string }>;
  signHostAttestation(options: { input: Record<string, unknown> }): Promise<Record<string, unknown>>;
}

const SsuoeNativeSigner = registerPlugin<SsuoeNativeSignerPlugin>("SsuoeNativeSigner");

export interface MobileHostBridgeConfig {
  sinkUrl: string;
  hostAppId: string;
  tenantId: string;
  transportHmacSecret: string;
  maxOfflineBuffer?: number;
}

let mobileClient: SsuoeUniversalClient | null = null;
let networkListenerRegistered = false;

/**
 * Initializes SsuoeUniversalClient on Capacitor Android/iOS by routing its native signing
 * callback directly into the hardware-keystore-backed SsuoeNativeSigner Capacitor plugin.
 */
export async function initMobileSsuoeBridge(
  config: MobileHostBridgeConfig
): Promise<SsuoeUniversalClient> {
  mobileClient = new SsuoeUniversalClient({
    sinkUrl: config.sinkUrl,
    hostAppId: config.hostAppId,
    tenantId: config.tenantId,
    transportHmacSecret: config.transportHmacSecret,
    maxOfflineBuffer: config.maxOfflineBuffer ?? 250,
    tauriInvoke: async <T>(cmd: string, args: Record<string, unknown>): Promise<T> => {
      if (cmd !== "ssuoe_sign_host_attestation") {
        throw new Error(`UNSUPPORTED_MOBILE_SSUOE_CMD: ${cmd}`);
      }
      const input = (args.input ?? {}) as Record<string, unknown>;
      return (await SsuoeNativeSigner.signHostAttestation({ input })) as T;
    },
  });

  if (!networkListenerRegistered) {
    await Network.addListener("networkStatusChange", (status) => {
      if (status.connected) {
        void mobileClient?.flushOfflineBuffer();
      }
    });
    networkListenerRegistered = true;
  }

  return mobileClient;
}

export async function provisionMobileNodeSeed(
  seedHex: string,
  nodeId: string
): Promise<{ pubkeySha256: string }> {
  return SsuoeNativeSigner.provisionNodeSeed({ seedHex, nodeId });
}

export async function emitMobileHostTelemetry(
  event: UniversalTelemetryEvent
): Promise<TelemetryDispatchResult> {
  if (!mobileClient) {
    throw new Error("SSUOE_MOBILE_BRIDGE_UNINITIALIZED: call initMobileSsuoeBridge() first.");
  }
  return mobileClient.emitAttestation(event);
}

export async function flushMobileTelemetryQueue(): Promise<{ flushed: number; remaining: number }> {
  if (!mobileClient) {
    throw new Error("SSUOE_MOBILE_BRIDGE_UNINITIALIZED: call initMobileSsuoeBridge() first.");
  }
  return mobileClient.flushOfflineBuffer();
}
