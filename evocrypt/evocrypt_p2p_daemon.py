#!/usr/bin/env python3
"""
EvoCrypt v2.0 Zero-Dependency AsyncIO UDP P2P Gossip & Asymmetric ML-DSA BFT Daemon.
Wire-compatible with `evocrypt_ebpf_xdp.c` (24-byte header + SipHash-2-4 64-bit MAC).
Run live 4-node OS-socket cluster self-test: python3 evocrypt_p2p_daemon.py --selftest
"""

import asyncio
import base64
import hashlib
import hmac
import json
import secrets
import struct
import sys
import time
from typing import Dict, Any, List, Tuple, Set, Optional

from evocrypt_core import YoshidaSymplecticOscillator
from evocrypt_signatures import EvoCryptMLDSA, Q_DSA, N_DSA, L_DSA

MASK64 = 0xFFFFFFFFFFFFFFFF
WIRE_HDR_FMT = "!QQII"  # epoch_id (u64), wire_mac_64 (u64), nonce_salt (u32), flags (u32)
WIRE_HDR_SIZE = struct.calcsize(WIRE_HDR_FMT)  # 24 bytes
FLAG_BFT_VOTE = 0x0001
FLAG_EPOCH_COMMIT = 0x0002


# ==================== EXACT C-MATCHING SIPHASH-2-4 (eBPF/XDP COMPAT) ====================
def _rotl64(x: int, b: int) -> int:
    return ((x << b) | (x >> (64 - b))) & MASK64


def _sipround(v0: int, v1: int, v2: int, v3: int) -> Tuple[int, int, int, int]:
    v0 = (v0 + v1) & MASK64
    v1 = _rotl64(v1, 13) ^ v0
    v0 = _rotl64(v0, 32)
    v2 = (v2 + v3) & MASK64
    v3 = _rotl64(v3, 16) ^ v2
    v0 = (v0 + v3) & MASK64
    v3 = _rotl64(v3, 21) ^ v0
    v2 = (v2 + v1) & MASK64
    v1 = _rotl64(v1, 17) ^ v2
    v2 = _rotl64(v2, 32)
    return v0, v1, v2, v3


def siphash24_16bytes(k0: int, k1: int, m0: int, m1: int) -> int:
    """Bit-identical to `siphash24_16bytes()` in `evocrypt_ebpf_xdp.c`."""
    v0 = (0x736F6D6570736575 ^ k0) & MASK64
    v1 = (0x646F72616E646F6D ^ k1) & MASK64
    v2 = (0x6C7967656E657261 ^ k0) & MASK64
    v3 = (0x7465646279746573 ^ k1) & MASK64

    v3 ^= m0
    v0, v1, v2, v3 = _sipround(v0, v1, v2, v3)
    v0, v1, v2, v3 = _sipround(v0, v1, v2, v3)
    v0 ^= m0

    v3 ^= m1
    v0, v1, v2, v3 = _sipround(v0, v1, v2, v3)
    v0, v1, v2, v3 = _sipround(v0, v1, v2, v3)
    v0 ^= m1

    b = (16 << 56) & MASK64
    v3 ^= b
    v0, v1, v2, v3 = _sipround(v0, v1, v2, v3)
    v0, v1, v2, v3 = _sipround(v0, v1, v2, v3)
    v0 ^= b

    v2 ^= 0xFF
    for _ in range(4):
        v0, v1, v2, v3 = _sipround(v0, v1, v2, v3)
    return (v0 ^ v1 ^ v2 ^ v3) & MASK64


def pack_xdp_frame(epoch_id: int, sip_k0: int, sip_k1: int, flags: int, body: bytes) -> bytes:
    """Wraps payload in the 24-byte eBPF/XDP SipHash-2-4 header + 32-byte SHA3-256 body MAC."""
    nonce_salt = secrets.randbits(32)
    m1 = ((nonce_salt & 0xFFFFFFFF) << 32) | (flags & 0xFFFFFFFF)
    wire_mac = siphash24_16bytes(sip_k0, sip_k1, epoch_id & MASK64, m1)
    hdr = struct.pack(WIRE_HDR_FMT, epoch_id, wire_mac, nonce_salt, flags)
    key_bytes = struct.pack("!QQ", sip_k0, sip_k1)
    body_mac = hmac.new(key_bytes, hdr + body, hashlib.sha3_256).digest()
    return hdr + body + body_mac


def unpack_and_verify_xdp_frame(
    datagram: bytes, min_epoch: int, sip_k0: int, sip_k1: int
) -> Optional[Tuple[int, int, int, bytes]]:
    """Enforces exact eBPF/XDP wire-level filtering + full SHA3-256 body integrity."""
    if len(datagram) < WIRE_HDR_SIZE + 32:
        return None
    hdr = datagram[:WIRE_HDR_SIZE]
    body = datagram[WIRE_HDR_SIZE:-32]
    got_body_mac = datagram[-32:]

    epoch_id, got_wire_mac, nonce_salt, flags = struct.unpack(WIRE_HDR_FMT, hdr)
    if epoch_id == 0 or epoch_id < min_epoch:
        return None

    m1 = ((nonce_salt & 0xFFFFFFFF) << 32) | (flags & 0xFFFFFFFF)
    exp_wire_mac = siphash24_16bytes(sip_k0, sip_k1, epoch_id, m1)
    if (exp_wire_mac ^ got_wire_mac) != 0:
        return None

    key_bytes = struct.pack("!QQ", sip_k0, sip_k1)
    exp_body_mac = hmac.new(key_bytes, hdr + body, hashlib.sha3_256).digest()
    if not hmac.compare_digest(got_body_mac, exp_body_mac):
        return None
    return epoch_id, nonce_salt, flags, body


# ==================== COMPACT ML-DSA BINARY PACKING (3,104 BYTES) ====================
def pack_mldsa_sig_b64(sig: Dict[str, Any]) -> str:
    """Packs (c_tilde, z) into 32 + 4*256*3 = 3104 bytes so votes fit cleanly inside 1 UDP datagram."""
    out = bytearray(bytes.fromhex(sig["c_tilde_hex"]))
    for poly in sig["z"]:
        for c in poly:
            v = c % Q_DSA
            out.extend((v & 0xFF, (v >> 8) & 0xFF, (v >> 16) & 0xFF))
    return base64.b64encode(bytes(out)).decode("ascii")


def unpack_mldsa_sig_b64(b64_str: str) -> Dict[str, Any]:
    raw = base64.b64decode(b64_str.encode("ascii"))
    if len(raw) != 32 + L_DSA * N_DSA * 3:
        raise ValueError("Invalid packed ML-DSA signature size.")
    c_tilde_hex = raw[:32].hex()
    z: List[List[int]] = []
    pos = 32
    for _ in range(L_DSA):
        poly = []
        for _ in range(N_DSA):
            v = raw[pos] | (raw[pos + 1] << 8) | (raw[pos + 2] << 16)
            poly.append(v)
            pos += 3
        z.append(poly)
    return {"c_tilde_hex": c_tilde_hex, "z": z}


# ==================== ASYNCIO UDP P2P MESH NODE ====================
class EvoCryptUDPProtocol(asyncio.DatagramProtocol):
    def __init__(self, daemon: "EvoCryptP2PDaemon"):
        self.daemon = daemon
        self.transport: Optional[asyncio.DatagramTransport] = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore

    def datagram_received(self, data: bytes, addr: Tuple[str, int]) -> None:
        self.daemon.handle_datagram(data, addr)


class EvoCryptP2PDaemon:
    """Live Multi-Process / Multi-Socket UDP P2P Gossip & Asymmetric ML-DSA BFT Node."""

    def __init__(
        self,
        node_id: int,
        bind_port: int,
        peer_addrs: Dict[int, Tuple[str, int]],
        peer_verifiers: Dict[int, EvoCryptMLDSA],
        genesis_seed: bytes,
        quorum_size: int,
        is_byzantine: bool = False,
    ):
        self.node_id = node_id
        self.bind_port = bind_port
        self.peer_addrs = peer_addrs
        self.peer_verifiers = peer_verifiers
        self.signer = peer_verifiers[node_id]
        self.quorum_size = quorum_size
        self.is_byzantine = is_byzantine

        self.oscillator = YoshidaSymplecticOscillator(dim=16, dt=0.05, alpha=0.25, seed=genesis_seed)
        self.epoch = 1
        self.phase_digest = hashlib.sha3_256(genesis_seed + b"P2P_GENESIS_EPOCH_1").hexdigest()
        self.sip_k0, self.sip_k1 = self._derive_wire_keys(genesis_seed, self.epoch)
        self.epoch_wire_keys: Dict[int, Tuple[int, int]] = {self.epoch: (self.sip_k0, self.sip_k1)}
        self.committed_digest_by_epoch: Dict[int, str] = {}

        self.seen_nonces: Set[Tuple[int, int]] = set()
        self.votes_by_epoch: Dict[int, Dict[int, str]] = {}
        self.evicted_peers: Set[int] = set()
        self.dropped_wire_packets = 0
        self.dropped_replays = 0
        self.protocol: Optional[EvoCryptUDPProtocol] = None
        self.epoch_committed = asyncio.Event()

    @staticmethod
    def _derive_wire_keys(seed_material: bytes, epoch: int) -> Tuple[int, int]:
        raw = hashlib.shake_256(seed_material + struct.pack("!Q", epoch) + b"XDP_SIPHASH").digest(16)
        return struct.unpack("!QQ", raw)

    async def start(self) -> None:
        loop = asyncio.get_running_loop()
        _, proto = await loop.create_datagram_endpoint(
            lambda: EvoCryptUDPProtocol(self), local_addr=("127.0.0.1", self.bind_port)
        )
        self.protocol = proto  # type: ignore

    def stop(self) -> None:
        if self.protocol and self.protocol.transport:
            self.protocol.transport.close()

    def broadcast_signed_vote(self) -> bytes:
        """Broadcasts an ML-DSA signed BFT vote wrapped in an XDP SipHash-2-4 UDP datagram."""
        proposed = (
            hashlib.sha3_256(f"BYZANTINE_POISON_{self.node_id}_{self.epoch}".encode()).hexdigest()
            if self.is_byzantine else self.phase_digest
        )
        vote_body = json.dumps({
            "node_id": self.node_id,
            "epoch": self.epoch,
            "phase_digest": proposed,
            "ts": int(time.time()),
        }, sort_keys=True).encode("utf-8")

        sig_b64 = pack_mldsa_sig_b64(self.signer.sign_cbom_record(vote_body))
        wire_payload = json.dumps({"body": vote_body.decode("utf-8"), "sig": sig_b64}).encode("utf-8")
        frame = pack_xdp_frame(self.epoch, self.sip_k0, self.sip_k1, FLAG_BFT_VOTE, wire_payload)

        if self.protocol and self.protocol.transport:
            for pid, addr in self.peer_addrs.items():
                if pid not in self.evicted_peers:
                    self.protocol.transport.sendto(frame, addr)
        return frame

    def handle_datagram(self, data: bytes, _addr: Tuple[str, int]) -> None:
        if len(data) < WIRE_HDR_SIZE + 32:
            self.dropped_wire_packets += 1
            return
        pkt_epoch = struct.unpack(WIRE_HDR_FMT, data[:WIRE_HDR_SIZE])[0]
        wire_keys = self.epoch_wire_keys.get(pkt_epoch)
        min_ep = max(1, self.epoch - 4)
        parsed = (
            unpack_and_verify_xdp_frame(data, min_ep, wire_keys[0], wire_keys[1])
            if wire_keys is not None else None
        )
        if parsed is None:
            self.dropped_wire_packets += 1
            return

        epoch_id, nonce_salt, flags, body = parsed
        replay_key = (epoch_id, nonce_salt)
        if replay_key in self.seen_nonces:
            self.dropped_replays += 1
            return
        if len(self.seen_nonces) >= 4096:
            self.seen_nonces.clear()
        self.seen_nonces.add(replay_key)
        if flags != FLAG_BFT_VOTE:
            return

        try:
            env = json.loads(body.decode("utf-8"))
            vote_bytes = env["body"].encode("utf-8")
            vote = json.loads(env["body"])
            sender_id = int(vote["node_id"])
            if sender_id in self.evicted_peers or sender_id not in self.peer_verifiers:
                return
            sig = unpack_mldsa_sig_b64(env["sig"])
        except (ValueError, KeyError, TypeError):
            self.dropped_wire_packets += 1
            return

        # Asymmetric ML-DSA verification against sender's registered public identity
        if not self.peer_verifiers[sender_id].verify_cbom_signature(vote_bytes, sig):
            self.evicted_peers.add(sender_id)
            return

        # Late-arriving conflicting vote for an already-committed epoch -> immediate Byzantine eviction
        committed_digest = self.committed_digest_by_epoch.get(epoch_id)
        if committed_digest is not None:
            if vote["phase_digest"] != committed_digest:
                self.evicted_peers.add(sender_id)
            return

        ep_votes = self.votes_by_epoch.setdefault(epoch_id, {})
        if sender_id in ep_votes and ep_votes[sender_id] != vote["phase_digest"]:
            # Equivocation detected: same peer signed two conflicting digests for same epoch
            self.evicted_peers.add(sender_id)
            del ep_votes[sender_id]
            return

        ep_votes[sender_id] = vote["phase_digest"]
        self._check_quorum_and_advance(epoch_id)

    def _check_quorum_and_advance(self, epoch_id: int) -> None:
        if epoch_id != self.epoch:
            return
        ep_votes = self.votes_by_epoch.get(epoch_id, {})
        tally: Dict[str, List[int]] = {}
        for nid, digest in ep_votes.items():
            tally.setdefault(digest, []).append(nid)

        for winning_digest, voters in tally.items():
            if len(voters) >= self.quorum_size:
                # Evict any peer that voted for a conflicting poisoned digest
                for nid, d in ep_votes.items():
                    if d != winning_digest:
                        self.evicted_peers.add(nid)
                self.committed_digest_by_epoch[epoch_id] = winning_digest
                if len(self.committed_digest_by_epoch) > 32:
                    oldest_ep = min(self.committed_digest_by_epoch)
                    del self.committed_digest_by_epoch[oldest_ep]
                # Advance Yoshida Symplectic Oscillator & rotate XDP SipHash wire keys
                next_osc, _ = self.oscillator.step(steps=1)
                self.epoch += 1
                self.phase_digest = hashlib.sha3_256(
                    bytes.fromhex(winning_digest) + next_osc + struct.pack("!Q", self.epoch)
                ).hexdigest()
                self.sip_k0, self.sip_k1 = self._derive_wire_keys(bytes.fromhex(self.phase_digest), self.epoch)
                self.epoch_wire_keys[self.epoch] = (self.sip_k0, self.sip_k1)
                if len(self.epoch_wire_keys) > 8:
                    oldest_wk = min(self.epoch_wire_keys)
                    del self.epoch_wire_keys[oldest_wk]
                self.epoch_committed.set()
                break


async def run_live_udp_selftest() -> Dict[str, Any]:
    """Spins up 4 real UDP sockets (3 honest + 1 Byzantine) and tests spoof/replay/Byzantine defense."""
    genesis = hashlib.sha3_256(b"EVOCRYPT_V2_LIVE_UDP_MESH_SELFTEST").digest()
    base_port = 19329
    peer_addrs = {nid: ("127.0.0.1", base_port + nid - 1) for nid in range(1, 5)}
    verifiers = {
        nid: EvoCryptMLDSA(hashlib.sha3_256(genesis + f"UDP_NODE_{nid}".encode()).digest())
        for nid in range(1, 5)
    }

    nodes = [
        EvoCryptP2PDaemon(nid, base_port + nid - 1, peer_addrs, verifiers, genesis, quorum_size=3, is_byzantine=(nid == 4))
        for nid in range(1, 5)
    ]
    for n in nodes:
        await n.start()

    try:
        # 1. Inject spoofed SipHash-2-4 wire frame directly to Node 1 -> must be dropped
        spoofed = struct.pack(WIRE_HDR_FMT, 1, 0xDEADBEEFCAFEBABE, 12345, FLAG_BFT_VOTE) + b"SPOOF" + (b"\x00" * 32)
        nodes[0].protocol.transport.sendto(spoofed, peer_addrs[1])  # type: ignore

        # 2. All 4 nodes broadcast ML-DSA signed UDP votes; replay Node 1's frame to verify anti-replay
        frame_n1 = nodes[0].broadcast_signed_vote()
        nodes[0].protocol.transport.sendto(frame_n1, peer_addrs[2])  # type: ignore  # replay test
        for n in nodes[1:]:
            n.broadcast_signed_vote()

        await asyncio.wait_for(asyncio.gather(*(n.epoch_committed.wait() for n in nodes[:3])), timeout=5.0)
        await asyncio.sleep(0.05)

        honest_hashes = {n.phase_digest for n in nodes[:3]}
        report = {
            "transport": "REAL_OS_UDP_SOCKETS_127.0.0.1:19329-19332",
            "xdp_siphash_wire_header_bytes": WIRE_HDR_SIZE,
            "spoofed_packet_dropped_by_n1": nodes[0].dropped_wire_packets >= 1,
            "replayed_packet_dropped_by_n2": nodes[1].dropped_replays >= 1,
            "byzantine_node4_evicted": all(4 in n.evicted_peers for n in nodes[:3]),
            "honest_zero_drift_phase_lock": len(honest_hashes) == 1,
            "synchronized_epoch": nodes[0].epoch,
            "synchronized_phase_hash": next(iter(honest_hashes)),
        }
        assert report["spoofed_packet_dropped_by_n1"], "Spoofed wire frame was not dropped!"
        assert report["replayed_packet_dropped_by_n2"], "Replay frame was not dropped!"
        assert report["byzantine_node4_evicted"], "Byzantine node 4 was not evicted!"
        assert report["honest_zero_drift_phase_lock"], "Honest nodes drifted!"
        return report
    finally:
        for n in nodes:
            n.stop()


if __name__ == "__main__":
    if "--selftest" in sys.argv or len(sys.argv) == 1:
        res = asyncio.run(run_live_udp_selftest())
        print(json.dumps(res, indent=2))
