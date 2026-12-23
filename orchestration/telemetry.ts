/**
 * CleanImage SIEM Security Telemetry Collector
 * Emits tamper-evident chained security events (hash-linked ledger) for SIEM ingestion.
 */
import { sha3Hex } from '../cryptographic/hashing/sha3.ts';
import { randomUUID } from '../utils/secureRandom.ts';
import type { ThreatSeverity } from '../core/types.ts';

export interface SIEMEvent {
  readonly eventId: string;
  readonly timestamp: string;
  readonly category: string;
  readonly severity: ThreatSeverity;
  readonly summary: string;
  readonly previousHash: string;
  readonly eventHash: string;
}

export class SecurityTelemetrySIEM {
  private readonly ledger: SIEMEvent[] = [];
  private lastHash = '0'.repeat(64);

  public emit(category: string, severity: ThreatSeverity, summary: string): SIEMEvent {
    const eventId = `evt_${randomUUID().slice(0, 12)}`;
    const timestamp = new Date().toISOString();
    const previousHash = this.lastHash;
    const eventHash = sha3Hex(`${eventId}|${timestamp}|${category}|${severity}|${summary}|${previousHash}`);
    const evt: SIEMEvent = Object.freeze({
      eventId,
      timestamp,
      category,
      severity,
      summary,
      previousHash,
      eventHash,
    });
    this.lastHash = eventHash;
    this.ledger.push(evt);
    if (this.ledger.length > 500) this.ledger.shift();
    return evt;
  }

  public verifyLedgerChain(): boolean {
    for (let i = 0; i < this.ledger.length; i++) {
      const e = this.ledger[i];
      const expectedHash = sha3Hex(`${e.eventId}|${e.timestamp}|${e.category}|${e.severity}|${e.summary}|${e.previousHash}`);
      if (e.eventHash !== expectedHash) return false;
      if (i > 0 && e.previousHash !== this.ledger[i - 1].eventHash) return false;
    }
    return true;
  }

  public getEvents(limit = 40): readonly SIEMEvent[] {
    return this.ledger.slice(-limit);
  }
}

export const siemTelemetry = new SecurityTelemetrySIEM();
