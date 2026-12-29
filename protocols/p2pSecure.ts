/**
 * CleanImage P2P Post-Quantum Peer Mesh (libp2p-Style Authenticated Peer Adapter)
 */
import { PQCSecureChannel } from './secureChannel.ts';
import { sha3Hex } from '../cryptographic/hashing/sha3.ts';
import { mlDsa65 } from '../pqc/signatures/mldsa.ts';

export interface P2PPeerIdentity {
  readonly peerId: string;
  readonly publicKey: Uint8Array;
  readonly secretKey: Uint8Array;
}

export class P2PSecureNode {
  public readonly identity: P2PPeerIdentity;
  private readonly peers = new Map<string, PQCSecureChannel>();

  constructor() {
    const kp = mlDsa65.generateKeyPair();
    this.identity = {
      peerId: `12D3KooW${sha3Hex(kp.publicKey).slice(0, 36)}`,
      publicKey: kp.publicKey,
      secretKey: kp.secretKey,
    };
  }

  public connectPeer(remotePeerId: string): PQCSecureChannel {
    if (!this.peers.has(remotePeerId) && this.peers.size >= 1024) {
      const oldestPeer = this.peers.keys().next().value;
      if (oldestPeer !== undefined) this.peers.delete(oldestPeer);
    }
    const ch = new PQCSecureChannel(`p2p:${this.identity.peerId}->${remotePeerId}`);
    this.peers.set(remotePeerId, ch);
    return ch;
  }

  public listConnectedPeers(): readonly string[] {
    return Array.from(this.peers.keys());
  }
}
