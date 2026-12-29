/**
 * CleanImage Automated Key Rotation Controller
 */
import { KeyLifecycleManager, keyLifecycle, type ManagedKeyRecord } from './lifecycle.ts';

export interface RotationEvent {
  readonly previousKeyId: string;
  readonly nextKeyId: string;
  readonly purpose: string;
  readonly rotatedAt: number;
}

export class KeyRotationManager {
  private readonly lifecycle: KeyLifecycleManager;
  private readonly history: RotationEvent[] = [];

  constructor(lifecycle: KeyLifecycleManager = keyLifecycle) {
    this.lifecycle = lifecycle;
  }

  public rotate(previousKeyId: string, purpose: string, algorithm = 'AES-256-GCM'): ManagedKeyRecord {
    const next = this.lifecycle.createKey(purpose, algorithm);
    this.lifecycle.retireKey(previousKeyId);
    this.history.push({
      previousKeyId,
      nextKeyId: next.keyId,
      purpose,
      rotatedAt: Date.now(),
    });
    if (this.history.length > 500) this.history.shift();
    return next;
  }

  public rotateExpiredKeys(): readonly RotationEvent[] {
    const now = Date.now();
    const performed: RotationEvent[] = [];
    for (const rec of this.lifecycle.listKeys()) {
      if (rec.state === 'active' && rec.expiresAt <= now) {
        const next = this.rotate(rec.keyId, rec.purpose, rec.algorithm);
        performed.push({
          previousKeyId: rec.keyId,
          nextKeyId: next.keyId,
          purpose: rec.purpose,
          rotatedAt: now,
        });
      }
    }
    return performed;
  }

  public getHistory(): readonly RotationEvent[] {
    return [...this.history];
  }
}

export const keyRotation = new KeyRotationManager();
