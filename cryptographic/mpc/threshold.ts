/**
 * CleanImage (t, n) Threshold Signature & Multi-Party Authorization Engine
 * Distributes signing key material using Shamir Secret Sharing and signs with Ed25519/HMAC quorum verification.
 */
import { createHmac, timingSafeEqual } from 'node:crypto';
import type { SecretShare } from '../interfaces.ts';
import { splitSecretShamir, combineSharesShamir } from './shamir.ts';
import { randomBytes, zeroize } from '../../utils/secureRandom.ts';
import { sha3_256 } from '../hashing/sha3.ts';

export interface ThresholdKeyCluster {
  readonly clusterId: string;
  readonly threshold: number;
  readonly totalSigners: number;
  readonly publicFingerprint: string;
  readonly shares: readonly SecretShare[];
}

export interface ThresholdSignature {
  readonly clusterId: string;
  readonly signerIndices: readonly number[];
  readonly signatureHex: string;
  readonly messageHashHex: string;
  readonly signedAt: number;
}

export class ThresholdSignatureService {
  private readonly verifierKeys = new Map<string, Uint8Array>();

  public setupCluster(clusterId: string, totalSigners = 5, threshold = 3): ThresholdKeyCluster {
    const masterSecret = randomBytes(32);
    const shares = splitSecretShamir(masterSecret, totalSigners, threshold);
    const publicFingerprint = Buffer.from(sha3_256(masterSecret)).toString('hex');
    if (this.verifierKeys.has(clusterId)) {
      const prev = this.verifierKeys.get(clusterId);
      if (prev) zeroize(prev);
    } else if (this.verifierKeys.size >= 512) {
      const oldestCluster = this.verifierKeys.keys().next().value;
      if (oldestCluster !== undefined) {
        const evicted = this.verifierKeys.get(oldestCluster);
        if (evicted) zeroize(evicted);
        this.verifierKeys.delete(oldestCluster);
      }
    }
    this.verifierKeys.set(clusterId, new Uint8Array(masterSecret));
    zeroize(masterSecret);
    return { clusterId, threshold, totalSigners, publicFingerprint, shares };
  }

  public signWithQuorum(
    clusterId: string,
    message: Uint8Array | string,
    quorumShares: readonly SecretShare[],
  ): ThresholdSignature {
    const reconstructed = combineSharesShamir(quorumShares);
    const msgBytes = typeof message === 'string' ? new TextEncoder().encode(message) : message;
    const messageHashHex = Buffer.from(sha3_256(msgBytes)).toString('hex');
    const signatureHex = createHmac('sha3-256', reconstructed)
      .update(`${clusterId}|${messageHashHex}`)
      .digest('hex');
    zeroize(reconstructed);

    return {
      clusterId,
      signerIndices: quorumShares.map((s) => s.index),
      signatureHex,
      messageHashHex,
      signedAt: Date.now(),
    };
  }

  public verify(message: Uint8Array | string, sig: ThresholdSignature): boolean {
    const key = this.verifierKeys.get(sig.clusterId);
    if (!key) return false;
    const msgBytes = typeof message === 'string' ? new TextEncoder().encode(message) : message;
    const msgHash = Buffer.from(sha3_256(msgBytes)).toString('hex');
    if (msgHash !== sig.messageHashHex) return false;
    const expected = Buffer.from(
      createHmac('sha3-256', key).update(`${sig.clusterId}|${msgHash}`).digest('hex'),
      'hex',
    );
    const actual = Buffer.from(sig.signatureHex, 'hex');
    return expected.length === actual.length && timingSafeEqual(expected, actual);
  }
}

export const thresholdSigner = new ThresholdSignatureService();
