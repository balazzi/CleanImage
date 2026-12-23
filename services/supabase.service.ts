/**
 * CleanImage Zero-Dependency Supabase PostgREST & Auth Adapter
 * Talks directly to Supabase REST API via native fetch() when SUPABASE_URL & SUPABASE_ANON_KEY are configured,
 * and seamlessly uses CleanImage's AES-256-GCM EncryptedMemoryService locally when offline/unconfigured.
 */
import { encryptedMemoryService } from './memory.service.ts';

export class ZeroDepSupabaseService {
  private readonly url: string | undefined;
  private readonly apiKey: string | undefined;

  constructor(
    url = process.env.SUPABASE_URL,
    apiKey = process.env.SUPABASE_SERVICE_ROLE_KEY || process.env.SUPABASE_ANON_KEY,
  ) {
    this.url = url?.replace(/\/$/, '');
    this.apiKey = apiKey;
  }

  public get mode(): 'supabase-live-postgrest' | 'local-aead-encrypted-store' {
    return this.url && this.apiKey ? 'supabase-live-postgrest' : 'local-aead-encrypted-store';
  }

  public async insertRow<T extends Record<string, unknown>>(table: string, row: T): Promise<{ ok: boolean; mode: string; data: T }> {
    if (this.url && this.apiKey) {
      const res = await fetch(`${this.url}/rest/v1/${encodeURIComponent(table)}`, {
        method: 'POST',
        headers: {
          apikey: this.apiKey,
          Authorization: `Bearer ${this.apiKey}`,
          'Content-Type': 'application/json',
          Prefer: 'return=representation',
        },
        body: JSON.stringify(row),
      });
      if (res.ok) {
        const json = (await res.json()) as T[];
        return { ok: true, mode: 'supabase-live-postgrest', data: json[0] ?? row };
      }
    }

    const existing = encryptedMemoryService.get<T[]>('supabase_local', table) ?? [];
    existing.unshift(row);
    encryptedMemoryService.set('supabase_local', table, existing.slice(0, 200));
    return { ok: true, mode: 'local-aead-encrypted-store', data: row };
  }

  public async selectRows<T = Record<string, unknown>>(table: string, limit = 50): Promise<T[]> {
    if (this.url && this.apiKey) {
      const res = await fetch(`${this.url}/rest/v1/${encodeURIComponent(table)}?limit=${limit}`, {
        headers: {
          apikey: this.apiKey,
          Authorization: `Bearer ${this.apiKey}`,
        },
      });
      if (res.ok) {
        return (await res.json()) as T[];
      }
    }
    const existing = encryptedMemoryService.get<T[]>('supabase_local', table) ?? [];
    return existing.slice(0, limit);
  }
}

export const supabaseService = new ZeroDepSupabaseService();
