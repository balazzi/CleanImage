/**
 * CleanImage Zero-Dependency Supabase PostgREST & Auth Adapter
 * Enforces strict table-name validation, HTTPS-only remote endpoints, AbortSignal timeouts,
 * and automatic secret/PII scrubbing via SecretLeakGuard before persisting rows.
 */
import { encryptedMemoryService } from './memory.service.ts';
import { scrubDeepObject } from '../security/secretLeakGuard.ts';

const VALID_TABLE_RE = /^[a-z][a-z0-9_]{1,62}$/;

function assertValidTable(table: string): void {
  if (!VALID_TABLE_RE.test(table)) {
    throw new Error(`Invalid Supabase table identifier rejected: ${table}`);
  }
}

function validateSupabaseUrl(rawUrl?: string): string | undefined {
  if (!rawUrl) return undefined;
  const trimmed = rawUrl.trim().replace(/\/$/, '');
  try {
    const u = new URL(trimmed);
    const isLocal = u.hostname === '127.0.0.1' || u.hostname === 'localhost';
    if (u.protocol !== 'https:' && !isLocal) {
      throw new Error('SUPABASE_URL must use https:// for non-local hosts.');
    }
    return u.origin;
  } catch {
    return undefined;
  }
}

export class ZeroDepSupabaseService {
  private readonly url: string | undefined;
  private readonly apiKey: string | undefined;

  constructor(
    url = process.env.SUPABASE_URL,
    apiKey = process.env.SUPABASE_SERVICE_ROLE_KEY || process.env.SUPABASE_ANON_KEY,
  ) {
    this.url = validateSupabaseUrl(url);
    this.apiKey = apiKey;
  }

  public get mode(): 'supabase-live-postgrest' | 'local-aead-encrypted-store' {
    return this.url && this.apiKey ? 'supabase-live-postgrest' : 'local-aead-encrypted-store';
  }

  public async insertRow<T extends Record<string, unknown>>(table: string, row: T): Promise<{ ok: boolean; mode: string; data: T }> {
    assertValidTable(table);
    const scrubbedRow = scrubDeepObject(row) as T;

    if (this.url && this.apiKey) {
      const res = await fetch(`${this.url}/rest/v1/${encodeURIComponent(table)}`, {
        method: 'POST',
        headers: {
          apikey: this.apiKey,
          Authorization: `Bearer ${this.apiKey}`,
          'Content-Type': 'application/json',
          Prefer: 'return=representation',
        },
        body: JSON.stringify(scrubbedRow),
        signal: AbortSignal.timeout(10_000),
      });
      if (res.ok) {
        const json = (await res.json()) as T[];
        return { ok: true, mode: 'supabase-live-postgrest', data: json[0] ?? scrubbedRow };
      }
    }

    const existing = encryptedMemoryService.get<T[]>('supabase_local', table) ?? [];
    existing.unshift(scrubbedRow);
    encryptedMemoryService.set('supabase_local', table, existing.slice(0, 200));
    return { ok: true, mode: 'local-aead-encrypted-store', data: scrubbedRow };
  }

  public async selectRows<T = Record<string, unknown>>(table: string, limit = 50): Promise<T[]> {
    assertValidTable(table);
    const safeLimit = Math.max(1, Math.min(200, Math.floor(limit)));
    if (this.url && this.apiKey) {
      const res = await fetch(`${this.url}/rest/v1/${encodeURIComponent(table)}?limit=${safeLimit}`, {
        headers: {
          apikey: this.apiKey,
          Authorization: `Bearer ${this.apiKey}`,
        },
        signal: AbortSignal.timeout(10_000),
      });
      if (res.ok) {
        return (await res.json()) as T[];
      }
    }
    const existing = encryptedMemoryService.get<T[]>('supabase_local', table) ?? [];
    return existing.slice(0, safeLimit);
  }
}

export const supabaseService = new ZeroDepSupabaseService();
