/**
 * CleanImage Hybrid RSA-3072 OAEP + ML-KEM-768 KEM
 * Enterprise migration bridge for legacy RSA PKI environments upgrading to NIST PQC.
 */
import { constants, createPrivateKey, createPublicKey, generateKeyPairSync, privateDecrypt, publicEncrypt } from 'node:crypto';
import type { KEMInterface } from '../interfaces.ts';
import type { KEMEncapsulationResult, QuantumResistantKeyPair } from '../../core/types.ts';
import { mlKem768 } from '../kem/mlkem.ts';
import { deriveKeyHkdf } from '../../cryptographic/symmetric/hkdf.ts';
import { sha3_256 } from '../../cryptographic/hashing/sha3.ts';
import { randomBytes, randomUUID } from '../../utils/secureRandom.ts';
import { PQCFailureError } from '../../core/errors.ts';

function packTwo(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(4 + a.length + b.length);
  new DataView(out.buffer).setUint32(0, a.length, true);
  out.set(a, 4);
  out.set(b, 4 + a.length);
  return out;
}

function unpackTwo(packed: Uint8Array): [Uint8Array, Uint8Array] {
  if (packed.length < 4) throw new PQCFailureError('RSA3072-ML-KEM-768', 'unpack', 'Truncated RSA-MLKEM payload.');
  const lenA = new DataView(packed.buffer, packed.byteOffset, 4).getUint32(0, true);
  if (4 + lenA > packed.length) throw new PQCFailureError('RSA3072-ML-KEM-768', 'unpack', 'Corrupted RSA-MLKEM frame.');
  return [packed.subarray(4, 4 + lenA), packed.subarray(4 + lenA)];
}

export class HybridRsaMlKem implements KEMInterface {
  public readonly algorithm = 'RSA3072-ML-KEM-768' as const;
  public readonly nistLevel = 3 as const;
  public readonly standard = 'Enterprise Migration Hybrid (RSA-3072-OAEP-SHA256 + ML-KEM-768)';

  public generateKeyPair(): QuantumResistantKeyPair {
    const rsa = generateKeyPairSync('rsa', { modulusLength: 3072 });
    const rsaPub = new Uint8Array(rsa.publicKey.export({ type: 'spki', format: 'der' }));
    const rsaPriv = new Uint8Array(rsa.privateKey.export({ type: 'pkcs8', format: 'der' }));
    const pq = mlKem768.generateKeyPair();

    return {
      algorithm: this.algorithm,
      keyId: `hyb_rsa3072_mlkem_${randomUUID().slice(0, 10)}`,
      publicKey: packTwo(rsaPub, pq.publicKey),
      secretKey: packTwo(rsaPriv, pq.secretKey),
      createdAt: Date.now(),
      securityLevel: 3,
      implementationMode: 'hybrid-ecdh-lattice',
    };
  }

  public encapsulate(publicKey: Uint8Array): KEMEncapsulationResult {
    const [rsaPubDer, pqPk] = unpackTwo(publicKey);
    const rsaSecret = randomBytes(32);
    const rsaPub = createPublicKey({ key: Buffer.from(rsaPubDer), format: 'der', type: 'spki' });
    const rsaCt = new Uint8Array(
      publicEncrypt({ key: rsaPub, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' }, rsaSecret),
    );
    const pqEnc = mlKem768.encapsulate(pqPk);
    const ciphertext = packTwo(rsaCt, pqEnc.ciphertext);

    const ikm = new Uint8Array([...rsaSecret, ...pqEnc.sharedSecret]);
    const salt = sha3_256(ciphertext);
    const sharedSecret = deriveKeyHkdf(ikm, salt, 'CleanImage-RSA3072-MLKEM768-v1', 32);
    return { algorithm: this.algorithm, ciphertext, sharedSecret };
  }

  public decapsulate(ciphertext: Uint8Array, secretKey: Uint8Array): Uint8Array {
    const [rsaCt, pqCt] = unpackTwo(ciphertext);
    const [rsaPrivDer, pqSk] = unpackTwo(secretKey);
    const rsaPriv = createPrivateKey({ key: Buffer.from(rsaPrivDer), format: 'der', type: 'pkcs8' });
    const rsaSecret = new Uint8Array(
      privateDecrypt({ key: rsaPriv, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' }, rsaCt),
    );
    const pqSecret = mlKem768.decapsulate(pqCt, pqSk);
    const ikm = new Uint8Array([...rsaSecret, ...pqSecret]);
    const salt = sha3_256(ciphertext);
    return deriveKeyHkdf(ikm, salt, 'CleanImage-RSA3072-MLKEM768-v1', 32);
  }
}

export const rsaMlKem = new HybridRsaMlKem();
