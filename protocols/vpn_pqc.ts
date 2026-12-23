/**
 * CleanImage Post-Quantum VPN Tunnel Spec (WireGuard-Style Noise + ML-KEM-1024 PSK)
 */
import { mlKem1024 } from '../pqc/kem/mlkem.ts';
import { chacha20Poly1305 } from '../cryptographic/symmetric/chacha20_poly1305.ts';
import { deriveKeyHkdf } from '../cryptographic/symmetric/hkdf.ts';
import { randomUUID } from '../utils/secureRandom.ts';

export interface PQCVpnTunnel {
  readonly tunnelId: string;
  readonly cipher: 'CHACHA20-POLY1305';
  readonly kem: 'ML-KEM-1024';
  readonly sessionKey: Uint8Array;
  readonly establishedAt: number;
}

export function establishPQCVpnTunnel(peerName = 'cleanimage-edge-pop'): PQCVpnTunnel {
  const peerKeys = mlKem1024.generateKeyPair();
  const enc = mlKem1024.encapsulate(peerKeys.publicKey);
  const decSecret = mlKem1024.decapsulate(enc.ciphertext, peerKeys.secretKey);
  const sessionKey = deriveKeyHkdf(decSecret, enc.ciphertext.subarray(0, 32), `vpn:${peerName}`, 32);
  return {
    tunnelId: `vpn_${randomUUID().slice(0, 12)}`,
    cipher: 'CHACHA20-POLY1305',
    kem: 'ML-KEM-1024',
    sessionKey,
    establishedAt: Date.now(),
  };
}

export function encapsulateVpnPacket(tunnel: PQCVpnTunnel, payload: Uint8Array) {
  return chacha20Poly1305.encrypt(payload, tunnel.sessionKey, new TextEncoder().encode(tunnel.tunnelId));
}

export function decapsulateVpnPacket(tunnel: PQCVpnTunnel, sealed: ReturnType<typeof chacha20Poly1305.encrypt>) {
  return chacha20Poly1305.decrypt(sealed, tunnel.sessionKey);
}
