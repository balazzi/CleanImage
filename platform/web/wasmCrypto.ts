/**
 * CleanImage Web & WebAssembly Cryptographic Capability Descriptor
 */
export interface WebCryptoPosture {
  readonly subtleCryptoSupported: boolean;
  readonly wasmSupported: boolean;
  readonly preferredClientAead: 'AES-GCM-256';
  readonly preferredClientHash: 'SHA-256' | 'SHA-384';
  readonly cspStrictNonces: boolean;
}

export function getWebCryptoPosture(): WebCryptoPosture {
  return {
    subtleCryptoSupported: typeof globalThis.crypto?.subtle !== 'undefined',
    wasmSupported: typeof WebAssembly !== 'undefined',
    preferredClientAead: 'AES-GCM-256',
    preferredClientHash: 'SHA-384',
    cspStrictNonces: true,
  };
}
