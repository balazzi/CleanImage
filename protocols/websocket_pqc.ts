/**
 * CleanImage Post-Quantum WebSocket Security Guard & Envelope Framer
 * Enforces strict Origin allowlist against Cross-Site WebSocket Hijacking (CSWSH) + PQC frame encryption.
 */
import { PQCSecureChannel, type SealedChannelFrame } from './secureChannel.ts';
import { CleanImageError } from '../core/errors.ts';

export class WebSocketPQCManager {
  private readonly allowedOrigins: ReadonlySet<string>;
  private readonly channels = new Map<string, PQCSecureChannel>();

  constructor(allowedOrigins: readonly string[] = ['http://127.0.0.1:8787', 'http://localhost:8787']) {
    this.allowedOrigins = new Set(allowedOrigins);
  }

  public validateUpgradeOrigin(originHeader: string | undefined): boolean {
    if (!originHeader) return false;
    return this.allowedOrigins.has(originHeader);
  }

  public openSession(originHeader: string | undefined): PQCSecureChannel {
    if (!this.validateUpgradeOrigin(originHeader)) {
      throw new CleanImageError(
        'CSWSH_BLOCKED',
        `WebSocket upgrade rejected for untrusted origin: ${originHeader ?? 'missing'}`,
        'critical',
      );
    }
    const ch = new PQCSecureChannel('cleanimage-wss-pqc');
    if (this.channels.size >= 1024) {
      const oldestId = this.channels.keys().next().value;
      if (oldestId !== undefined) this.channels.delete(oldestId);
    }
    this.channels.set(ch.channelId, ch);
    return ch;
  }

  public encryptMessage(channelId: string, message: string): SealedChannelFrame {
    const ch = this.channels.get(channelId);
    if (!ch) throw new CleanImageError('WS_CHANNEL_NOT_FOUND', `Unknown WS channel ${channelId}`, 'high');
    return ch.seal(message);
  }

  public decryptMessage(frame: SealedChannelFrame): string {
    const ch = this.channels.get(frame.channelId);
    if (!ch) throw new CleanImageError('WS_CHANNEL_NOT_FOUND', `Unknown WS channel ${frame.channelId}`, 'high');
    return new TextDecoder().decode(ch.open(frame));
  }
}

export const webSocketPqc = new WebSocketPQCManager();
