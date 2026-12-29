/**
 * CleanImage Key Lifecycle State Machine (Create -> Active -> Rotating -> Retired -> Destroyed)
 * Zeroizes key material in memory upon destruction.
 */
import { randomBytes, randomUUID, zeroize } from '../../utils/secureRandom.ts';
import { sha3Hex } from '../hashing/sha3.ts';
import { CleanImageError } from '../../core/errors.ts';

export type KeyState = 'pending' | 'active' | 'rotating' | 'retired' | 'destroyed';

export interface ManagedKeyRecord {
  readonly keyId: string;
  readonly purpose: string;
  readonly algorithm: string;
  readonly fingerprint: string;
  state: KeyState;
  readonly createdAt: number;
  expiresAt: number;
  destroyedAt?: number;
}

export class KeyLifecycleManager {
  private readonly records = new Map<string, ManagedKeyRecord>();
  private readonly rawKeys = new Map<string, Uint8Array>();

  public createKey(purpose: string, algorithm = 'AES-256-GCM', byteLength = 32, ttlHours = 24): ManagedKeyRecord {
    const material = randomBytes(byteLength);
    const keyId = `key_${randomUUID().slice(0, 12)}`;
    const now = Date.now();
    const record: ManagedKeyRecord = {
      keyId,
      purpose,
      algorithm,
      fingerprint: sha3Hex(material).slice(0, 32),
      state: 'active',
      createdAt: now,
      expiresAt: now + ttlHours * 3600_000,
    };
    if (this.records.size >= 500) {
      for (const [oldId, oldRec] of this.records) {
        if (oldRec.state === 'retired' || oldRec.state === 'destroyed') {
          const oldMat = this.rawKeys.get(oldId);
          if (oldMat) zeroize(oldMat);
          this.rawKeys.delete(oldId);
          this.records.delete(oldId);
          break;
        }
      }
      if (this.records.size >= 500) {
        const firstId = this.records.keys().next().value;
        if (firstId) {
          const oldMat = this.rawKeys.get(firstId);
          if (oldMat) zeroize(oldMat);
          this.rawKeys.delete(firstId);
          this.records.delete(firstId);
        }
      }
    }
    this.records.set(keyId, record);
    this.rawKeys.set(keyId, material);
    return { ...record };
  }

  public getActiveMaterial(keyId: string): Uint8Array {
    const rec = this.records.get(keyId);
    const mat = this.rawKeys.get(keyId);
    if (!rec || !mat || (rec.state !== 'active' && rec.state !== 'rotating')) {
      throw new CleanImageError('KEY_UNAVAILABLE', `Key ${keyId} is not active or has been destroyed.`, 'critical');
    }
    return new Uint8Array(mat);
  }

  public retireKey(keyId: string): void {
    const rec = this.records.get(keyId);
    if (rec && rec.state !== 'destroyed') {
      rec.state = 'retired';
    }
  }

  public destroyKey(keyId: string): boolean {
    const rec = this.records.get(keyId);
    const mat = this.rawKeys.get(keyId);
    if (!rec) return false;
    if (mat) {
      zeroize(mat);
      this.rawKeys.delete(keyId);
    }
    rec.state = 'destroyed';
    rec.destroyedAt = Date.now();
    return true;
  }

  public listKeys(): readonly ManagedKeyRecord[] {
    return Array.from(this.records.values()).map((r) => ({ ...r }));
  }
}

export const keyLifecycle = new KeyLifecycleManager();
