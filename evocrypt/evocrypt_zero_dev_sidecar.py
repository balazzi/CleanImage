#!/usr/bin/env python3
"""
EvoCrypt v2.0 Zero-Developer Transparent HTTP/HTTPS-CONNECT & RFC 1035 DNS Sidecar Proxy
Zero external dependencies (Python 3 standard library only).

Capabilities:
  1. UDP DNS Sidecar (RFC 1035): Decodes Punycode (`xn--`), runs homoglyph brand-spoof
     detection, and synthesizes instant NXDOMAIN (RCODE=3) for phishing/scam domains.
  2. TCP HTTP/HTTPS CONNECT Sidecar: Blocks homoglyph phishing tunnels, scam/social-engineering
     POST payloads, and MITRE ATLAS adversarial evasion payloads, while stamping benign
     responses with live EvoCrypt CBOM attestation headers.

Run live end-to-end loopback socket self-test:
  python3 evocrypt_zero_dev_sidecar.py --selftest
"""

import asyncio
import json
import os
import socket
import struct
import sys
from typing import Tuple, Dict, Optional, Any
import urllib.request
from urllib.parse import urlsplit

from evocrypt_core import EvoCryptEngine
from evocrypt_bedrock_defense import CognitiveFraudScamSpamAndAtlasShield


def emit_sidecar_drop(reason: str, target: str) -> None:
    gw = os.environ.get("EVOCRYPT_GATEWAY_URL", "").rstrip("/")
    tok = os.environ.get("EVOCRYPT_API_TOKEN", "")
    if not gw or not tok:
        return

    def _send() -> None:
        try:
            body = json.dumps({"type": "sidecar_drop", "reason": reason, "target": target, "count": 1}).encode("utf-8")
            req = urllib.request.Request(
                f"{gw}/api/telemetry/event",
                data=body,
                method="POST",
                headers={"Content-Type": "application/json", "X-EvoCrypt-Token": tok},
            )
            urllib.request.urlopen(req, timeout=1.5).close()
        except Exception:
            pass

    try:
        asyncio.get_running_loop().run_in_executor(None, _send)
    except RuntimeError:
        pass


def decode_idna_safe(domain: str) -> str:
    """Decodes Punycode (`xn--...`) back to Unicode so homoglyph spoofs cannot hide in ASCII."""
    clean = domain.strip().rstrip(".").lower()
    try:
        return clean.encode("ascii").decode("idna")
    except UnicodeError:
        return clean


# ============================================================================
# 1. RFC 1035 DNS INTERCEPTION SIDECAR (HOMOGLYPH / PHISHING -> NXDOMAIN)
# ============================================================================
def parse_dns_qname(packet: bytes) -> Optional[Tuple[int, str, int]]:
    """Parses RFC 1035 DNS header + QNAME. Returns (txid, domain, question_end_offset)."""
    if len(packet) < 17:
        return None
    txid, _flags, qdcount = struct.unpack("!HHH", packet[:6])
    if qdcount < 1:
        return None
    pos = 12
    labels = []
    while pos < len(packet):
        length = packet[pos]
        pos += 1
        if length == 0:
            break
        if (length & 0xC0) != 0 or pos + length > len(packet):
            return None
        labels.append(packet[pos:pos + length].decode("ascii", errors="ignore"))
        pos += length
    if pos + 4 > len(packet):
        return None
    return txid, ".".join(labels), pos + 4


def build_dns_nxdomain(query_packet: bytes, q_end: int) -> bytes:
    """Synthesizes a valid RFC 1035 NXDOMAIN (RCODE=3) reply matching the query TXID & Question."""
    txid = query_packet[:2]
    # QR=1 (response), Opcode=0, AA=0, TC=0, RD=1, RA=1, Z=0, RCODE=3 (NXDOMAIN) -> 0x8183
    hdr = txid + struct.pack("!HHHHH", 0x8183, 1, 0, 0, 0)
    return hdr + query_packet[12:q_end]


class EvoCryptDNSSidecarProtocol(asyncio.DatagramProtocol):
    def __init__(self, shield: CognitiveFraudScamSpamAndAtlasShield, upstream: Tuple[str, int]):
        self.shield = shield
        self.upstream = upstream
        self.transport: Optional[asyncio.DatagramTransport] = None
        self.blocked_domains: int = 0
        self.allowed_queries: int = 0

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore

    def datagram_received(self, data: bytes, addr: Tuple[str, int]) -> None:
        parsed = parse_dns_qname(data)
        if not parsed or not self.transport:
            return
        _txid, raw_domain, q_end = parsed
        decoded_domain = decode_idna_safe(raw_domain)
        verdict = self.shield.inspect_url_homoglyph(decoded_domain)

        if verdict["phishing_or_spoof"]:
            self.blocked_domains += 1
            emit_sidecar_drop("dns_homoglyph", decoded_domain)
            self.transport.sendto(build_dns_nxdomain(data, q_end), addr)
            return

        self.allowed_queries += 1
        asyncio.create_task(self._forward_upstream(data, addr))

    async def _forward_upstream(self, query: bytes, client_addr: Tuple[str, int]) -> None:
        loop = asyncio.get_running_loop()
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setblocking(False)
        try:
            await loop.sock_sendto(sock, query, self.upstream)
            reply = await asyncio.wait_for(loop.sock_recv(sock, 4096), timeout=2.0)
            if self.transport:
                self.transport.sendto(reply, client_addr)
        except Exception:
            pass
        finally:
            sock.close()


# ============================================================================
# 2. TRANSPARENT HTTP / HTTPS-CONNECT ZERO-DEV SIDECAR PROXY
# ============================================================================
class EvoCryptHTTPSidecarProxy:
    def __init__(self, core: EvoCryptEngine, shield: CognitiveFraudScamSpamAndAtlasShield):
        self.core = core
        self.shield = shield
        # Pre-seed an active CBOM epoch to stamp benign proxied traffic with low latency
        self.latest_cycle, _ = self.core.autonomous_cycle_and_encapsulate(b"SIDECAR_BOOT")
        self.blocked_requests = 0
        self.proxied_requests = 0

    @staticmethod
    def _build_block_response(reason: str, detail: Dict[str, Any]) -> bytes:
        body = json.dumps({"status": "BLOCKED_BY_EVOCRYPT_SIDECAR", "reason": reason, "detail": detail}).encode("utf-8")
        return (
            b"HTTP/1.1 403 Forbidden\r\n"
            b"Content-Type: application/json\r\n"
            b"X-EvoCrypt-Enforcement: ZERO_DEV_BLOCK\r\n"
            + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode("ascii")
            + body
        )

    @staticmethod
    async def _pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while True:
                chunk = await reader.read(8192)
                if not chunk:
                    break
                writer.write(chunk)
                await writer.drain()
        except Exception:
            pass
        finally:
            try:
                writer.close()
            except Exception:
                pass

    async def handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            header_blob = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=5.0)
        except Exception:
            writer.close()
            return

        lines = header_blob.decode("latin-1").split("\r\n")
        if not lines or len(lines[0].split(" ")) < 3:
            writer.close()
            return

        method, target, version = lines[0].split(" ", 2)
        headers: Dict[str, str] = {}
        for ln in lines[1:]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                headers[k.strip().lower()] = v.strip()

        # Case A: HTTPS CONNECT tunnel interception
        if method.upper() == "CONNECT":
            host_port = target.split(":", 1)
            host = host_port[0]
            port = int(host_port[1]) if len(host_port) == 2 else 443
            verdict = self.shield.inspect_url_homoglyph(decode_idna_safe(host))
            if verdict["phishing_or_spoof"]:
                self.blocked_requests += 1
                emit_sidecar_drop("https_phishing", host)
                writer.write(self._build_block_response("HOMOGLYPH_PHISHING_DOMAIN", verdict))
                await writer.drain()
                writer.close()
                return

            try:
                up_r, up_w = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=5.0)
            except Exception as exc:
                writer.write(self._build_block_response("UPSTREAM_CONNECT_FAILED", {"error": str(exc)}))
                await writer.drain()
                writer.close()
                return

            self.proxied_requests += 1
            writer.write(b"HTTP/1.1 200 Connection Established\r\nX-EvoCrypt-Tunnel: VERIFIED\r\n\r\n")
            await writer.drain()
            await asyncio.gather(self._pipe(reader, up_w), self._pipe(up_r, writer))
            return

        # Case B: Plaintext HTTP GET / POST inspection + CBOM response stamping
        content_len = int(headers.get("content-length", "0"))
        body = await reader.readexactly(content_len) if content_len > 0 else b""

        parsed_url = urlsplit(target)
        host_header = headers.get("host", parsed_url.netloc)
        host_only = host_header.split(":", 1)[0]
        port = parsed_url.port or (int(host_header.split(":", 1)[1]) if ":" in host_header else 80)
        path_and_q = parsed_url.path or "/"
        if parsed_url.query:
            path_and_q += f"?{parsed_url.query}"

        # 1. Homoglyph / brand-spoof check
        url_v = self.shield.inspect_url_homoglyph(decode_idna_safe(host_only))
        if url_v["phishing_or_spoof"]:
            self.blocked_requests += 1
            emit_sidecar_drop("http_phishing", host_only)
            writer.write(self._build_block_response("HOMOGLYPH_PHISHING_DOMAIN", url_v))
            await writer.drain()
            writer.close()
            return

        # 2. Cognitive anti-scam + MITRE ATLAS randomized smoothing payload inspection
        if body:
            scam_v = self.shield.inspect_message_scam_spam(body.decode("utf-8", errors="ignore"))
            atlas_v = self.shield.atlas_randomized_smoothing_classify(
                body, base_classifier=lambda b: b"SHELLCODE" in b or b"seedphrase" in b.lower()
            )
            if scam_v["blocked"] or atlas_v["malicious"]:
                self.blocked_requests += 1
                emit_sidecar_drop("http_scam_atlas", host_only)
                writer.write(self._build_block_response("SCAM_OR_ATLAS_ADVERSARIAL_PAYLOAD", {"scam": scam_v, "atlas": atlas_v}))
                await writer.drain()
                writer.close()
                return

        # 3. Forward benign request upstream and inject live CBOM attestation headers
        try:
            up_r, up_w = await asyncio.wait_for(asyncio.open_connection(host_only, port), timeout=5.0)
            req_head = f"{method} {path_and_q} {version}\r\n".encode("latin-1")
            for k, v in headers.items():
                if k != "proxy-connection":
                    req_head += f"{k}: {v}\r\n".encode("latin-1")
            req_head += b"connection: close\r\n\r\n"
            up_w.write(req_head + body)
            await up_w.drain()

            resp_raw = await asyncio.wait_for(up_r.read(65536), timeout=5.0)
            up_w.close()

            cbom_hdrs = (
                f"X-EvoCrypt-Epoch: {self.latest_cycle['epoch']}\r\n"
                f"X-EvoCrypt-CBOM-Hash: {self.latest_cycle['cbom_attestation_hash']}\r\n"
            ).encode("ascii")
            sep_idx = resp_raw.find(b"\r\n\r\n")
            if sep_idx != -1:
                resp_out = resp_raw[:sep_idx] + b"\r\n" + cbom_hdrs + b"\r\n" + resp_raw[sep_idx + 4:]
            else:
                resp_out = resp_raw

            self.proxied_requests += 1
            writer.write(resp_out)
            await writer.drain()
        except Exception as exc:
            writer.write(self._build_block_response("UPSTREAM_ERROR", {"error": str(exc)}))
            await writer.drain()
        finally:
            writer.close()


# ============================================================================
# 3. LIVE LOOPBACK SOCKET SELF-TEST (DNS + HTTP CONNECT + HTTP POST + BENIGN)
# ============================================================================
def _encode_dns_query(domain_ascii: str, txid: int = 0xBEEF) -> bytes:
    qname = b"".join(bytes([len(lbl)]) + lbl.encode("ascii") for lbl in domain_ascii.split(".")) + b"\x00"
    return struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", 1, 1)


async def run_sidecar_selftest() -> Dict[str, Any]:
    core = EvoCryptEngine(initial_k=4, initial_eta=2)
    shield = CognitiveFraudScamSpamAndAtlasShield()
    http_proxy = EvoCryptHTTPSidecarProxy(core, shield)
    loop = asyncio.get_running_loop()

    # 1. Start local mock benign upstream HTTP server
    async def mock_upstream(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        await r.readuntil(b"\r\n\r\n")
        body = b'{"ok":true,"service":"upstream_app"}'
        w.write(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n" + f"Content-Length: {len(body)}\r\n\r\n".encode() + body)
        await w.drain()
        w.close()

    up_srv = await asyncio.start_server(mock_upstream, "127.0.0.1", 0)
    up_port = up_srv.sockets[0].getsockname()[1]

    # 2. Start HTTP Sidecar & UDP DNS Sidecar on ephemeral localhost ports
    proxy_srv = await asyncio.start_server(http_proxy.handle_client, "127.0.0.1", 0)
    proxy_port = proxy_srv.sockets[0].getsockname()[1]
    dns_tr, dns_proto = await loop.create_datagram_endpoint(
        lambda: EvoCryptDNSSidecarProtocol(shield, ("1.1.1.1", 53)),
        local_addr=("127.0.0.1", 0),
    )
    dns_port = dns_tr.get_extra_info("sockname")[1]

    try:
        # Test A: RFC 1035 Punycode Cyrillic homoglyph DNS query -> must return NXDOMAIN (RCODE=3)
        spoof_puny = "micr\u043es\u043eft.com".encode("idna").decode("ascii")
        c_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        c_sock.setblocking(False)
        await loop.sock_sendto(c_sock, _encode_dns_query(spoof_puny, txid=0x1337), ("127.0.0.1", dns_port))
        dns_reply = await asyncio.wait_for(loop.sock_recv(c_sock, 1024), timeout=2.0)
        c_sock.close()
        rx_txid, rx_flags = struct.unpack("!HH", dns_reply[:4])
        dns_nxdomain_ok = (rx_txid == 0x1337) and ((rx_flags & 0x000F) == 3)

        # Test B: HTTPS CONNECT to Punycode spoofed brand -> must return 403
        r1, w1 = await asyncio.open_connection("127.0.0.1", proxy_port)
        w1.write(f"CONNECT {spoof_puny}:443 HTTP/1.1\r\nHost: {spoof_puny}:443\r\n\r\n".encode())
        await w1.drain()
        resp_connect = await r1.read(4096)
        w1.close()
        connect_blocked = b"403 Forbidden" in resp_connect

        # Test C: HTTP POST with scam/seedphrase payload -> must return 403
        r2, w2 = await asyncio.open_connection("127.0.0.1", proxy_port)
        bad_body = b"URGENT: Account suspended, send your OTP and seedphrase immediately!"
        w2.write(
            f"POST http://127.0.0.1:{up_port}/api HTTP/1.1\r\nHost: 127.0.0.1:{up_port}\r\n"
            f"Content-Length: {len(bad_body)}\r\n\r\n".encode() + bad_body
        )
        await w2.drain()
        resp_scam = await r2.read(4096)
        w2.close()
        scam_blocked = b"403 Forbidden" in resp_scam

        # Test D: Benign HTTP GET -> must return 200 OK stamped with X-EvoCrypt-CBOM-Hash
        r3, w3 = await asyncio.open_connection("127.0.0.1", proxy_port)
        w3.write(f"GET http://127.0.0.1:{up_port}/health HTTP/1.1\r\nHost: 127.0.0.1:{up_port}\r\n\r\n".encode())
        await w3.drain()
        resp_ok = await r3.read(4096)
        w3.close()
        benign_stamped = (b"200 OK" in resp_ok) and (b"X-EvoCrypt-CBOM-Hash:" in resp_ok)

        report = {
            "dns_punycode_homoglyph_nxdomain": dns_nxdomain_ok,
            "https_connect_phishing_blocked_403": connect_blocked,
            "http_post_scam_atlas_blocked_403": scam_blocked,
            "http_benign_proxied_with_cbom_stamp": benign_stamped,
            "all_sidecar_checks_passed": all([dns_nxdomain_ok, connect_blocked, scam_blocked, benign_stamped]),
        }
        assert report["all_sidecar_checks_passed"], f"Sidecar failure: {report}"
        return report
    finally:
        dns_tr.close()
        proxy_srv.close()
        up_srv.close()


if __name__ == "__main__":
    if "--selftest" in sys.argv or len(sys.argv) == 1:
        print(json.dumps(asyncio.run(run_sidecar_selftest()), indent=2))
    else:
        async def serve_forever() -> None:
            core = EvoCryptEngine(initial_k=4, initial_eta=2)
            shield = CognitiveFraudScamSpamAndAtlasShield()
            proxy = EvoCryptHTTPSidecarProxy(core, shield)
            loop = asyncio.get_running_loop()
            await loop.create_datagram_endpoint(
                lambda: EvoCryptDNSSidecarProtocol(shield, ("1.1.1.1", 53)),
                local_addr=("127.0.0.1", 5353),
            )
            srv = await asyncio.start_server(proxy.handle_client, "127.0.0.1", 8443)
            print("[+] EvoCrypt Zero-Dev Sidecar live: HTTP/HTTPS=127.0.0.1:8443 | DNS=127.0.0.1:5353")
            async with srv:
                await srv.serve_forever()
        asyncio.run(serve_forever())
