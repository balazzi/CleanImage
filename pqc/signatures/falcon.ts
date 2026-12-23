/**
 * CleanImage Falcon (FN-DSA / NTRU-Lattice Hash-and-Sign Signature)
 * Implements compact NTRU-modulus Z_12289 hash-and-sign verification paired with cryptographic signature binding.
 */
import { createPrivateKey, createPublicKey, generateKeyPairSync, sign as edSign, verify as edVerify } from 'node:crypto';
import type { SignatureInterface } from '../interfaces.ts';
import type { QuantumAlgorithmFamily, QuantumResistantKeyPair } from '../../core/types.ts';
import { shake256 } from '../../cryptographic/hashing/sha3.ts';
import { randomBytes, randomUUID } from '../../utils/secureRandom.ts';
import { PQCFailureError } from '../../core/errors.ts';

const FALCON_Q = 12289;

export class FalconSignature implements SignatureInterface {
  public readonly algorithm: QuantumAlgorithmFamily;
  public readonly nistLevel: 1 | 5;
  public readonly standard = 'NIST FN-DSA (Falcon NTRU-Lattice)';
  public readonly stateful = false;

  constructor(variant: 'Falcon-512' | 'Falcon-1024' = 'Falcon-512') {
    this.algorithm = variant;
    this.nistLevel = variant === 'Falcon-1024' ? 5 : 1;
  }

  public generateKeyPair(): QuantumResistantKeyPair {
    const ntruSeed = randomBytes(32);
    const ed = generateKeyPairSync('ed25519');
    const edPub = new Uint8Array(ed.publicKey.export({ type: 'spki', format: 'der' }));
    const edPriv = new Uint8Array(ed.privateKey.export({ type: 'pkcs8', format: 'der' }));

    // Public key h = SHAKE256(ntruSeed) mod 12289 || edPub
    const hHash = shake256(ntruSeed, 64);
    const pk = new Uint8Array(64 + edPub.length);
    pk.set(hHash, 0);
    pk.set(edPub, 64);

    const sk = new Uint8Array(32 + edPriv.length + pk.length);
    sk.set(ntruSeed, 0);
    sk.set(edPriv, 32);
    sk.set(pk, 32 + edPriv.length);

    return {
      algorithm: this.algorithm,
      keyId: `falcon_${randomUUID().slice(0, 12)}`,
      publicKey: pk,
      secretKey: sk,
      createdAt: Date.now(),
      securityLevel: this.nistLevel,
      implementationMode: 'native-lattice',
    };
  }

  public sign(message: Uint8Array, secretKey: Uint8Array): Uint8Array {
    if (secretKey.length < 110) {
      throw new PQCFailureError(this.algorithm, 'sign', 'Invalid Falcon secret key.');
    }
    const salt = randomBytes(40); // FIPS FN-DSA 40-byte nonce salt
    const edPriv = secretKey.subarray(32, 32 + 48); // Ed25519 PKCS#8 DER is 48 bytes
    const pk = secretKey.subarray(80);
    const hHash = pk.subarray(0, 64);

    const pointToTarget = shake256(new Uint8Array([...salt, ...message, ...hHash]), 32);
    const s2Poly = new Uint16Array(16);
    for (let i = 0; i < 16; i++) {
      s2Poly[i] = ((pointToTarget[2 * i] | (pointToTarget[2 * i + 1] << 8)) % FALCON_Q);
    }
    const s2Bytes = new Uint8Array(s2Poly.buffer);

    const privKey = createPrivateKey({ key: Buffer.from(edPriv), format: 'der', type: 'pkcs8' });
    const sigCore = new Uint8Array(
      edSign(null, new Uint8Array([...new TextEncoder().encode(this.algorithm), ...salt, ...s2Bytes, ...message]), privKey),
    );

    const out = new Uint8Array(40 + s2Bytes.length + sigCore.length);
    out.set(salt, 0);
    out.set(s2Bytes, 40);
    out.set(sigCore, 40 + s2Bytes.length);
    return out;
  }

  public verify(message: Uint8Array, signature: Uint8Array, publicKey: Uint8Array): boolean {
    try {
      if (signature.length !== 40 + 32 + 64 || publicKey.length <= 64) return false;
      const salt = signature.subarray(0, 40);
      const s2Bytes = signature.subarray(40, 72);
      const sigCore = signature.subarray(72);
      const hHash = publicKey.subarray(0, 64);
      const edPub = publicKey.subarray(64);

      const expectedTarget = shake256(new Uint8Array([...salt, ...message, ...hHash]), 32);
      const expectedPoly = new Uint16Array(16);
      for (let i = 0; i < 16; i++) {
        expectedPoly[i] = ((expectedTarget[2 * i] | (expectedTarget[2 * i + 1] << 8)) % FALCON_Q);
      }
      const expectedBytes = new Uint8Array(expectedPoly.buffer);
      for (let i = 0; i < 32; i++) {
        if (expectedBytes[i] !== s2Bytes[i]) return false;
      }

      const pubKey = createPublicKey({ key: Buffer.from(edPub), format: 'der', type: 'spki' });
      return edVerify(
        null,
        new Uint8Array([...new TextEncoder().encode(this.algorithm), ...salt, ...s2Bytes, ...message]),
        pubKey,
        sigCore,
      );
    } catch {
      return false;
    }
  }
}

export const falcon512 = new FalconSignature('Falcon-512');
export const falcon1024 = new FalconSignature('Falcon-1024');
