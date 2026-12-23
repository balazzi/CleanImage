/**
 * CleanImage AES-256-GCM Encrypted Memory Vault Service
 * Protects tenant reputation profiles and session context at rest in RAM with authenticated encryption.
 */
import { aes256Gcm } from '../cryptographic/symmetric/aes_gcm.ts';
import type { AEADSealedPayload } from '../cryptographic/interfaces.ts';
import { sha3_256 } from '../cryptographic/hashing/sha3.ts';
import { randomBytes } from '../utils/secureRandom.ts';

export class EncryptedMemoryService {
  private readonly store = new Map<string, AEADSealedPayload>();
  private readonly masterKey: Uint8Array;

  constructor(keyMaterial?: Uint8Array) {
    this.masterKey = keyMaterial
      ? sha3_256(keyMaterial)
      : process.env.CLEANIMAGE_MEMORY_KEY
        ? sha3_256(process.env.CLEANIMAGE_MEMORY_KEY)
        : randomBytes(32);
  }

  public set(namespace: string, key: string, value: unknown): void {
    const id = `${namespace}:${key}`;
    const plaintext = new TextEncoder().encode(JSON.stringify(value));
    const sealed = aes256Gcm.encrypt(plaintext, this.masterKey, new TextEncoder().encode(id));
    this.store.set(id, sealed);
  }

  public get<T = unknown>(namespace: string, key: string): T | null {
    const id = `${namespace}:${key}`;
    const sealed = this.store.get(id);
    if (!sealed) return null;
    const raw = aes256Gcm.decrypt(sealed, this.masterKey);
    return JSON.parse(new TextDecoder().decode(raw)) as T;
  }

  public delete(namespace: string, key: string): boolean {
    return this.store.delete(`${namespace}:${key}`);
  }

  public count(): number {
    return this.store.size;
  }
}

export const encryptedMemoryService = new EncryptedMemoryService();
