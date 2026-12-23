/**
 * CleanImage Secure Structured Logger
 * Automatically scrubs PII and secrets before emitting structured JSON events.
 */
import { redactPII } from '../core/guardrails.ts';

export type LogLevel = 'debug' | 'info' | 'warn' | 'error' | 'security';

export interface StructuredLogEntry {
  readonly timestamp: string;
  readonly level: LogLevel;
  readonly component: string;
  readonly message: string;
  readonly meta?: Record<string, unknown>;
}

export class SecureLogger {
  private readonly component: string;
  private readonly buffer: StructuredLogEntry[] = [];
  private readonly silent: boolean;

  constructor(component: string, silent = process.env.CLEANIMAGE_ENV === 'test') {
    this.component = component;
    this.silent = silent;
  }

  private sanitizeMeta(meta?: Record<string, unknown>): Record<string, unknown> | undefined {
    if (!meta) return undefined;
    const cleaned: Record<string, unknown> = {};
    for (const [key, val] of Object.entries(meta)) {
      if (/(secret|token|password|apikey|api_key|private|authorization)/i.test(key)) {
        cleaned[key] = '[REDACTED]';
      } else if (typeof val === 'string') {
        cleaned[key] = redactPII(val).text;
      } else {
        cleaned[key] = val;
      }
    }
    return cleaned;
  }

  public log(level: LogLevel, message: string, meta?: Record<string, unknown>): StructuredLogEntry {
    const entry: StructuredLogEntry = {
      timestamp: new Date().toISOString(),
      level,
      component: this.component,
      message: redactPII(message).text,
      meta: this.sanitizeMeta(meta),
    };
    this.buffer.push(entry);
    if (this.buffer.length > 500) this.buffer.shift();
    if (!this.silent) {
      const line = JSON.stringify(entry);
      if (level === 'error' || level === 'security') {
        process.stderr.write(`${line}\n`);
      } else {
        process.stdout.write(`${line}\n`);
      }
    }
    return entry;
  }

  public info(message: string, meta?: Record<string, unknown>): StructuredLogEntry {
    return this.log('info', message, meta);
  }

  public warn(message: string, meta?: Record<string, unknown>): StructuredLogEntry {
    return this.log('warn', message, meta);
  }

  public error(message: string, meta?: Record<string, unknown>): StructuredLogEntry {
    return this.log('error', message, meta);
  }

  public security(message: string, meta?: Record<string, unknown>): StructuredLogEntry {
    return this.log('security', message, meta);
  }

  public getRecentLogs(limit = 50): readonly StructuredLogEntry[] {
    return this.buffer.slice(-limit);
  }
}

export const securityLogger = new SecureLogger('CleanImage');
