/**
 * CleanImage End-to-End Post-Quantum Encrypted Channel
 * Establishes X25519-ML-KEM-768 + ML-DSA-65 authenticated session keys and protects frames via AES-256-GCM with sequence anti-replay.
 */
import { performAuthenticatedHybridHandshake } from '../pqc/hybrid/hybridHandshake.ts';
import { aes256Gcm } from '../cryptographic/symmetric/aes_gcm.ts';
import { deriveKeyHkdf } from '../cryptographic/symmetric/hkdf.ts';
import type { AEADSealedPayload } from '../cryptographic/interfaces.ts';
import { CleanImageError } from '../core/errors.ts';

export interface SealedChannelFrame {
  readonly channelId: string;
  readonly sequence: number;
  readonly payload: AEADSealedPayload;
}

export class PQCSecureChannel {
  public readonly channelId: string;
  public readonly transcriptHashHex: string;
  private readonly sessionKey: Uint8Array;
  private sendSeq = 0;
  private lastRecvSeq = -1;

  constructor(label = 'cleanimage-e2e-channel') {
    const hs = performAuthenticatedHybridHandshake(label);
    this.channelId = hs.clientTranscript.handshakeId;
    this.transcriptHashHex = hs.clientTranscript.transcriptHashHex;
    this.sessionKey = deriveKeyHkdf(
      hs.clientTranscript.sharedSecret,
      new TextEncoder().encode(this.channelId),
      `${label}:aead-key`,
      32,
    );
  }

  public seal(plaintext: Uint8Array | string): SealedChannelFrame {
    const seq = this.sendSeq++;
    const data = typeof plaintext === 'string' ? new TextEncoder().encode(plaintext) : plaintext;
    const aad = new TextEncoder().encode(`${this.channelId}:${seq}`);
    const payload = aes256Gcm.encrypt(data, this.sessionKey, aad);
    return { channelId: this.channelId, sequence: seq, payload };
  }

  public open(frame: SealedChannelFrame): Uint8Array {
    if (frame.channelId !== this.channelId) {
      throw new CleanImageError('CHANNEL_MISMATCH', 'Frame belongs to a different PQC channel.', 'critical');
    }
    if (frame.sequence <= this.lastRecvSeq) {
      throw new CleanImageError('REPLAY_DETECTED', `Replay attack rejected (seq=${frame.sequence} <= ${this.lastRecvSeq}).`, 'critical');
    }
    const decrypted = aes256Gcm.decrypt(frame.payload, this.sessionKey);
    this.lastRecvSeq = frame.sequence;
    return decrypted;
  }
}
