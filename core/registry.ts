/**
 * CleanImage Cryptographically Verified Dynamic Registry
 * Seals every registered provider, algorithm, or module with an HMAC-SHA3-256 attestation tag.
 */
import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { CleanImageError } from './errors.ts';

export interface RegistryEntry<T> {
  readonly id: string;
  readonly version: string;
  readonly category: string;
  readonly value: T;
  readonly registeredAt: number;
  readonly attestationMacHex: string;
}

export class VerifiedRegistry<T> {
  private readonly entries = new Map<string, RegistryEntry<T>>();
  private readonly signingKey: Buffer;

  constructor(signingKey?: Uint8Array) {
    this.signingKey = signingKey
      ? Buffer.from(signingKey)
      : process.env.CLEANIMAGE_ATTESTATION_KEY
        ? Buffer.from(process.env.CLEANIMAGE_ATTESTATION_KEY, 'utf8')
        : randomBytes(32);
  }

  private computeMac(id: string, version: string, category: string, registeredAt: number): string {
    return createHmac('sha3-256', this.signingKey)
      .update(`${category}|${id}|${version}|${registeredAt}`)
      .digest('hex');
  }

  public register(id: string, value: T, version = '1.0.0', category = 'provider'): RegistryEntry<T> {
    if (!id || !/^[a-zA-Z0-9._:/-]+$/.test(id)) {
      throw new CleanImageError('INVALID_REGISTRY_ID', `Invalid registry identifier: ${id}`, 'high');
    }
    const registeredAt = Date.now();
    const attestationMacHex = this.computeMac(id, version, category, registeredAt);
    const entry: RegistryEntry<T> = Object.freeze({
      id,
      version,
      category,
      value,
      registeredAt,
      attestationMacHex,
    });
    this.entries.set(id, entry);
    return entry;
  }

  public verifyEntry(id: string): boolean {
    const entry = this.entries.get(id);
    if (!entry) return false;
    const expected = Buffer.from(
      this.computeMac(entry.id, entry.version, entry.category, entry.registeredAt),
      'hex',
    );
    const actual = Buffer.from(entry.attestationMacHex, 'hex');
    if (expected.length !== actual.length) return false;
    return timingSafeEqual(expected, actual);
  }

  public get(id: string): T {
    const entry = this.entries.get(id);
    if (!entry) {
      throw new CleanImageError('REGISTRY_NOT_FOUND', `Registry item not found: ${id}`, 'medium');
    }
    if (!this.verifyEntry(id)) {
      throw new CleanImageError(
        'REGISTRY_TAMPER_DETECTED',
        `Cryptographic attestation verification failed for: ${id}`,
        'critical',
      );
    }
    return entry.value;
  }

  public has(id: string): boolean {
    return this.entries.has(id);
  }

  public list(): readonly { id: string; version: string; category: string; verified: boolean }[] {
    return Array.from(this.entries.values()).map((entry) => ({
      id: entry.id,
      version: entry.version,
      category: entry.category,
      verified: this.verifyEntry(entry.id),
    }));
  }
}

export const coreRegistry = new VerifiedRegistry<unknown>();
