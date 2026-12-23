/**
 * CleanImage Hybrid X25519 + ML-KEM-768 Key Encapsulation Mechanism
 * Follows IETF draft-ietf-tls-ecdhe-mlkem / X25519MLKEM768 combiner:
 *   SS = HKDF-SHA3-256(SS_X25519 || SS_MLKEM, context = ct_classical || ct_pqc || pk)
 * Remains secure as long as EITHER X25519 OR ML-KEM-768 remains unbroken.
 */
import { createPrivateKey, createPublicKey, diffieHellman, generateKeyPairSync } from 'node:crypto';
import type { KEMInterface } from '../interfaces.ts';
import type { KEMEncapsulationResult, QuantumResistantKeyPair } from '../../core/types.ts';
import { mlKem768 } from '../kem/mlkem.ts';
import { deriveKeyHkdf } from '../../cryptographic/symmetric/hkdf.ts';
import { sha3_256 } from '../../cryptographic/hashing/sha3.ts';
import { randomUUID } from '../../utils/secureRandom.ts';
import { PQCFailureError } from '../../core/errors.ts';

function packTwo(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(4 + a.length + b.length);
  const view = new DataView(out.buffer);
  view.setUint32(0, a.length, true);
  out.set(a, 4);
  out.set(b, 4 + a.length);
  return out;
}

function unpackTwo(packed: Uint8Array): [Uint8Array, Uint8Array] {
  if (packed.length < 4) throw new PQCFailureError('X25519-ML-KEM-768', 'unpack', 'Truncated hybrid buffer.');
  const view = new DataView(packed.buffer, packed.byteOffset, 4);
  const lenA = view.getUint32(0, true);
  if (4 + lenA > packed.length) throw new PQCFailureError('X25519-ML-KEM-768', 'unpack', 'Corrupted hybrid framing.');
  return [packed.subarray(4, 4 + lenA), packed.subarray(4 + lenA)];
}

export class HybridX25519MLKEM implements KEMInterface {
  public readonly algorithm = 'X25519-ML-KEM-768' as const;
  public readonly nistLevel = 3 as const;
  public readonly standard = 'IETF X25519MLKEM768 Hybrid (X25519 + NIST FIPS 203)';

  public generateKeyPair(): QuantumResistantKeyPair {
    const x25519 = generateKeyPairSync('x25519');
    const xPub = new Uint8Array(x25519.publicKey.export({ type: 'spki', format: 'der' }));
    const xPriv = new Uint8Array(x25519.privateKey.export({ type: 'pkcs8', format: 'der' }));
    const pq = mlKem768.generateKeyPair();

    return {
      algorithm: this.algorithm,
      keyId: `hyb_x25519_mlkem_${randomUUID().slice(0, 10)}`,
      publicKey: packTwo(xPub, pq.publicKey),
      secretKey: packTwo(xPriv, pq.secretKey),
      createdAt: Date.now(),
      securityLevel: 3,
      implementationMode: 'hybrid-ecdh-lattice',
    };
  }

  public encapsulate(publicKey: Uint8Array): KEMEncapsulationResult {
    const [peerXPubDer, peerPqPk] = unpackTwo(publicKey);
    const eph = generateKeyPairSync('x25519');
    const ephPubDer = new Uint8Array(eph.publicKey.export({ type: 'spki', format: 'der' }));
    const peerXPub = createPublicKey({ key: Buffer.from(peerXPubDer), format: 'der', type: 'spki' });
    const ssClassical = new Uint8Array(diffieHellman({ privateKey: eph.privateKey, publicKey: peerXPub }));

    const pqEnc = mlKem768.encapsulate(peerPqPk);
    const ciphertext = packTwo(ephPubDer, pqEnc.ciphertext);

    const ikm = new Uint8Array(ssClassical.length + pqEnc.sharedSecret.length);
    ikm.set(ssClassical, 0);
    ikm.set(pqEnc.sharedSecret, ssClassical.length);
    const salt = sha3_256(new Uint8Array([...ephPubDer, ...peerXPubDer]));
    const sharedSecret = deriveKeyHkdf(ikm, salt, 'CleanImage-X25519MLKEM768-v1', 32);

    return { algorithm: this.algorithm, ciphertext, sharedSecret };
  }

  public decapsulate(ciphertext: Uint8Array, secretKey: Uint8Array): Uint8Array {
    const [ephPubDer, pqCt] = unpackTwo(ciphertext);
    const [myXPrivDer, myPqSk] = unpackTwo(secretKey);

    const myXPriv = createPrivateKey({ key: Buffer.from(myXPrivDer), format: 'der', type: 'pkcs8' });
    const myXPubDer = new Uint8Array(createPublicKey(myXPriv).export({ type: 'spki', format: 'der' }));
    const ephPub = createPublicKey({ key: Buffer.from(ephPubDer), format: 'der', type: 'spki' });
    const ssClassical = new Uint8Array(diffieHellman({ privateKey: myXPriv, publicKey: ephPub }));

    const ssPq = mlKem768.decapsulate(pqCt, myPqSk);

    const ikm = new Uint8Array(ssClassical.length + ssPq.length);
    ikm.set(ssClassical, 0);
    ikm.set(ssPq, ssClassical.length);
    const salt = sha3_256(new Uint8Array([...ephPubDer, ...myXPubDer]));
    return deriveKeyHkdf(ikm, salt, 'CleanImage-X25519MLKEM768-v1', 32);
  }
}

export const x25519MlKem = new HybridX25519MLKEM();
