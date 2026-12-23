/**
 * CleanImage HashiCorp Vault Zero-Dependency HTTP Adapter
 * Uses native fetch() when VAULT_ADDR & VAULT_TOKEN are set, or falls back to an AES-256-GCM encrypted local vault.
 */
import { aes256Gcm } from '../symmetric/aes_gcm.ts';
import type { AEADSealedPayload } from '../interfaces.ts';
import { randomBytes } from '../../utils/secureRandom.ts';

export class VaultAdapter {
  private readonly vaultAddr: string | undefined;
  private readonly vaultToken: string | undefined;
  private readonly localSealedStore = new Map<string, AEADSealedPayload>();
  private readonly localWrapKey: Uint8Array;

  constructor(vaultAddr = process.env.VAULT_ADDR, vaultToken = process.env.VAULT_TOKEN) {
    this.vaultAddr = vaultAddr;
    this.vaultToken = vaultToken;
    this.localWrapKey = randomBytes(32);
  }

  public get mode(): 'hashicorp-vault' | 'local-aead-vault' {
    return this.vaultAddr && this.vaultToken ? 'hashicorp-vault' : 'local-aead-vault';
  }

  public async putSecret(path: string, data: Record<string, string>): Promise<{ stored: boolean; mode: string }> {
    if (this.vaultAddr && this.vaultToken) {
      const res = await fetch(`${this.vaultAddr.replace(/\/$/, '')}/v1/secret/data/${path}`, {
        method: 'POST',
        headers: {
          'X-Vault-Token': this.vaultToken,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ data }),
      });
      return { stored: res.ok, mode: 'hashicorp-vault' };
    }
    const encoded = new TextEncoder().encode(JSON.stringify(data));
    const sealed = aes256Gcm.encrypt(encoded, this.localWrapKey, new TextEncoder().encode(path));
    this.localSealedStore.set(path, sealed);
    return { stored: true, mode: 'local-aead-vault' };
  }

  public async getSecret(path: string): Promise<Record<string, string> | null> {
    if (this.vaultAddr && this.vaultToken) {
      const res = await fetch(`${this.vaultAddr.replace(/\/$/, '')}/v1/secret/data/${path}`, {
        headers: { 'X-Vault-Token': this.vaultToken },
      });
      if (!res.ok) return null;
      const body = (await res.json()) as { data?: { data?: Record<string, string> } };
      return body.data?.data ?? null;
    }
    const sealed = this.localSealedStore.get(path);
    if (!sealed) return null;
    const raw = aes256Gcm.decrypt(sealed, this.localWrapKey);
    return JSON.parse(new TextDecoder().decode(raw)) as Record<string, string>;
  }
}

export const vaultAdapter = new VaultAdapter();
