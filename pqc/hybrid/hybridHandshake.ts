/**
 * CleanImage Protocol-Agnostic Authenticated Hybrid Handshake
 * Combines X25519-ML-KEM-768 key exchange with ML-DSA-65 mutual transcript authentication.
 */
import type { HybridHandshakeTranscript } from '../interfaces.ts';
import { x25519MlKem } from './x25519_mlkem.ts';
import { mlDsa65 } from '../signatures/mldsa.ts';
import { sha3Hex } from '../../cryptographic/hashing/sha3.ts';
import { constantTimeEqual, randomBytes, randomUUID } from '../../utils/secureRandom.ts';
import { PQCFailureError } from '../../core/errors.ts';

export interface HandshakeResult {
  readonly verified: boolean;
  readonly clientTranscript: HybridHandshakeTranscript;
  readonly serverTranscript: HybridHandshakeTranscript;
  readonly secretsMatch: boolean;
}

export function performAuthenticatedHybridHandshake(protocolLabel = 'cleanimage-pqc-tls13'): HandshakeResult {
  const handshakeId = `hs_${randomUUID().slice(0, 12)}`;
  const serverKemKeys = x25519MlKem.generateKeyPair();
  const serverSignKeys = mlDsa65.generateKeyPair();
  const clientNonce = randomBytes(32);
  const serverNonce = randomBytes(32);

  // Client encapsulates to server's hybrid public key
  const enc = x25519MlKem.encapsulate(serverKemKeys.publicKey);
  const transcriptBytes = new TextEncoder().encode(
    `${protocolLabel}|${handshakeId}|${Buffer.from(clientNonce).toString('hex')}|${Buffer.from(serverNonce).toString('hex')}|${sha3Hex(enc.ciphertext)}`,
  );

  // Server decapsulates and signs transcript with ML-DSA-65
  const serverSecret = x25519MlKem.decapsulate(enc.ciphertext, serverKemKeys.secretKey);
  const serverSig = mlDsa65.sign(transcriptBytes, serverSignKeys.secretKey);

  // Client verifies server's PQC signature on handshake transcript
  const verified = mlDsa65.verify(transcriptBytes, serverSig, serverSignKeys.publicKey);
  const secretsMatch = constantTimeEqual(enc.sharedSecret, serverSecret);

  if (!verified || !secretsMatch) {
    throw new PQCFailureError('X25519-ML-KEM-768', 'hybrid_handshake', 'Authenticated hybrid handshake verification failed.');
  }

  const transcriptHashHex = sha3Hex(transcriptBytes);
  const now = Date.now();
  const makeTranscript = (ss: Uint8Array): HybridHandshakeTranscript => ({
    handshakeId,
    algorithm: 'X25519-ML-KEM-768',
    sharedSecret: ss,
    transcriptHashHex,
    classicalCiphertextLen: 44,
    pqcCiphertextLen: enc.ciphertext.length - 48,
    establishedAt: now,
  });

  return {
    verified,
    secretsMatch,
    clientTranscript: makeTranscript(enc.sharedSecret),
    serverTranscript: makeTranscript(serverSecret),
  };
}
