import assert from 'node:assert/strict';
import { runPqcTlsHandshakeSelfTest } from '../../pqc/tls/tls13_pqc.ts';
import { PQCSecureChannel } from '../../protocols/secureChannel.ts';
import { webSocketPqc } from '../../protocols/websocket_pqc.ts';
import { establishPQCVpnTunnel, encapsulateVpnPacket, decapsulateVpnPacket } from '../../protocols/vpn_pqc.ts';
import { secureMessageQueue } from '../../protocols/messageQueueSecure.ts';

export async function runPqcTlsHandshakeIntegrationTest(): Promise<void> {
  const tls = runPqcTlsHandshakeSelfTest();
  assert.equal(tls.handshakeVerified, true);
  assert.equal(tls.secretsMatch, true);
  assert.equal(tls.policy.minVersion, 'TLSv1.3');

  // E2E PQC channel with anti-replay verification
  const ch = new PQCSecureChannel('integration-e2e');
  const frame = ch.seal('CleanImage Top-Secret Reputation Brief');
  const opened = new TextDecoder().decode(ch.open(frame));
  assert.equal(opened, 'CleanImage Top-Secret Reputation Brief');
  assert.throws(() => ch.open(frame), /Replay attack rejected/);

  // CSWSH protection on WebSocket PQC
  assert.throws(() => webSocketPqc.openSession('https://evil-attacker.example'), /CSWSH|untrusted origin/i);
  const wsCh = webSocketPqc.openSession('http://127.0.0.1:8787');
  const wsFrame = webSocketPqc.encryptMessage(wsCh.channelId, 'live-alert');
  assert.equal(webSocketPqc.decryptMessage(wsFrame), 'live-alert');

  // PQC VPN + Secure MQ
  const vpn = establishPQCVpnTunnel('us-west-pop');
  const pkt = new TextEncoder().encode('vpn-packet-data');
  assert.equal(Buffer.from(decapsulateVpnPacket(vpn, encapsulateVpnPacket(vpn, pkt))).toString(), 'vpn-packet-data');

  secureMessageQueue.publish('reputation-events', { entity: 'CleanImage', ok: true });
  const consumed = secureMessageQueue.consume<{ entity: string; ok: boolean }>('reputation-events');
  assert.equal(consumed?.ok, true);
}
