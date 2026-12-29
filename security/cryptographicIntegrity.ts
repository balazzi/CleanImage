/**
 * CleanImage Runtime Cryptographic Integrity Monitor
 * Tracks dual-hash (SHA3-256 + BLAKE3) baselines of critical files and detects any unauthorized mutation.
 */
import { computeDualIntegrity, computeFileIntegrity, verifyDualIntegrity, type IntegrityDigest } from '../cryptographic/hashing/integrity.ts';

export class CryptographicIntegrityMonitor {
  private readonly baselines = new Map<string, IntegrityDigest>();

  private evictIfFull(targetId: string): void {
    if (!this.baselines.has(targetId) && this.baselines.size >= 2048) {
      const oldestId = this.baselines.keys().next().value;
      if (oldestId !== undefined) this.baselines.delete(oldestId);
    }
  }

  public registerBaseline(id: string, content: Uint8Array | string): IntegrityDigest {
    const digest = computeDualIntegrity(content);
    this.evictIfFull(id);
    this.baselines.set(id, digest);
    return digest;
  }

  public registerFileBaseline(filePath: string): IntegrityDigest {
    const digest = computeFileIntegrity(filePath);
    this.evictIfFull(filePath);
    this.baselines.set(filePath, digest);
    return digest;
  }

  public verify(id: string, content: Uint8Array | string): boolean {
    const expected = this.baselines.get(id);
    if (!expected) return false;
    return verifyDualIntegrity(content, expected);
  }

  public listBaselines(): readonly { id: string; sha3_256: string; blake3: string }[] {
    return Array.from(this.baselines.entries()).map(([id, d]) => ({
      id,
      sha3_256: d.sha3_256,
      blake3: d.blake3,
    }));
  }
}

export const integrityMonitor = new CryptographicIntegrityMonitor();
