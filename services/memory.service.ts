/**
 * CleanImage AES-256-GCM Encrypted Memory Vault Service
 * Protects tenant reputation profiles and session context at rest in RAM with authenticated encryption.
 */
import { aes256Gcm } from '../cryptographic/symmetric/aes_gcm.ts';
import type { AEADSealedPayload } from '../cryptographic/interfaces.ts';
import { sha3_256 } from '../cryptographic/hashing/sha3.ts';
import { randomBytes, zeroize } from '../utils/secureRandom.ts';

const MAX_ENCRYPTED_MEMORY_ENTRIES = 2048;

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

  private zeroizeSealed(payload: AEADSealedPayload | undefined): void {
    if (!payload) return;
    zeroize(payload.ciphertext);
    zeroize(payload.iv);
    zeroize(payload.tag);
  }

  public set(namespace: string, key: string, value: unknown): void {
    const id = `${namespace}:${key}`;
    if (!this.store.has(id) && this.store.size >= MAX_ENCRYPTED_MEMORY_ENTRIES) {
      const oldestKey = this.store.keys().next().value;
      if (oldestKey !== undefined) {
        this.zeroizeSealed(this.store.get(oldestKey));
        this.store.delete(oldestKey);
      }
    } else if (this.store.has(id)) {
      this.zeroizeSealed(this.store.get(id));
    }
    const plaintext = new TextEncoder().encode(JSON.stringify(value));
    const sealed = aes256Gcm.encrypt(plaintext, this.masterKey, new TextEncoder().encode(id));
    zeroize(plaintext);
    this.store.set(id, sealed);
  }

  public get<T = unknown>(namespace: string, key: string): T | null {
    const id = `${namespace}:${key}`;
    const sealed = this.store.get(id);
    if (!sealed) return null;
    const raw = aes256Gcm.decrypt(sealed, this.masterKey);
    const decoded = JSON.parse(new TextDecoder().decode(raw)) as T;
    zeroize(raw);
    return decoded;
  }

  public delete(namespace: string, key: string): boolean {
    const id = `${namespace}:${key}`;
    this.zeroizeSealed(this.store.get(id));
    return this.store.delete(id);
  }

  public count(): number {
    return this.store.size;
  }
}

export const encryptedMemoryService = new EncryptedMemoryService();
