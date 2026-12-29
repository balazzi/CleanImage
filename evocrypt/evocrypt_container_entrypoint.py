#!/usr/bin/env python3
"""
EvoCrypt v2.0 Container Entrypoint for Live Multi-Container UDP P2P BFT Mesh Nodes.
Binds 0.0.0.0:9329 (UDP) + 0.0.0.0:9330 (HTTP /health probe). Zero external dependencies.
"""

import asyncio
import hashlib
import json
import os
import socket
from typing import Dict, Tuple

from evocrypt_signatures import EvoCryptMLDSA
from evocrypt_p2p_daemon import EvoCryptP2PDaemon, EvoCryptUDPProtocol


def resolve_peer_map(peers_env: str, udp_port: int) -> Dict[int, Tuple[str, int]]:
    """Parses `1:evocrypt-p2p-node-1,2:evocrypt-p2p-node-2,3:evocrypt-p2p-node-3`."""
    out: Dict[int, Tuple[str, int]] = {}
    for entry in peers_env.split(","):
        if ":" not in entry:
            continue
        nid_s, host = entry.strip().split(":", 1)
        try:
            ip = socket.gethostbyname(host)
        except OSError:
            ip = host
        out[int(nid_s)] = (ip, udp_port)
    return out


async def start_health_server(daemon: EvoCryptP2PDaemon, port: int = 9330) -> asyncio.AbstractServer:
    async def handle_health(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            await asyncio.wait_for(reader.read(1024), timeout=2.0)
        except Exception:
            pass
        body = json.dumps({
            "node_id": daemon.node_id,
            "epoch": daemon.epoch,
            "phase_hash": daemon.phase_digest[:24],
            "evicted_peers": sorted(daemon.evicted_peers),
            "dropped_wire_packets": daemon.dropped_wire_packets,
        }).encode("utf-8")
        writer.write(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
            + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode("ascii")
            + body
        )
        await writer.drain()
        writer.close()

    return await asyncio.start_server(handle_health, "0.0.0.0", port)


async def main() -> None:
    node_id = int(os.environ.get("EVOCRYPT_NODE_ID", "1"))
    udp_port = int(os.environ.get("EVOCRYPT_UDP_PORT", "9329"))
    health_port = int(os.environ.get("EVOCRYPT_HEALTH_PORT", "9330"))
    quorum = int(os.environ.get("EVOCRYPT_QUORUM", "2"))
    peers_env = os.environ.get("EVOCRYPT_PEERS", "1:evocrypt-p2p-node-1,2:evocrypt-p2p-node-2,3:evocrypt-p2p-node-3")
    genesis = hashlib.sha3_256(os.environ.get("EVOCRYPT_CLUSTER_GENESIS", "EVOCRYPT_V2_DOCKER_MESH").encode()).digest()

    # Wait briefly for Docker internal DNS registration across all peers
    await asyncio.sleep(2.0)
    peer_addrs = resolve_peer_map(peers_env, udp_port)
    verifiers = {
        nid: EvoCryptMLDSA(hashlib.sha3_256(genesis + f"DOCKER_NODE_{nid}".encode()).digest())
        for nid in peer_addrs
    }

    daemon = EvoCryptP2PDaemon(
        node_id=node_id,
        bind_port=udp_port,
        peer_addrs=peer_addrs,
        peer_verifiers=verifiers,
        genesis_seed=genesis,
        quorum_size=quorum,
        is_byzantine=False,
    )

    loop = asyncio.get_running_loop()
    _, proto = await loop.create_datagram_endpoint(
        lambda: EvoCryptUDPProtocol(daemon), local_addr=("0.0.0.0", udp_port)
    )
    daemon.protocol = proto  # type: ignore
    health_srv = await start_health_server(daemon, health_port)

    print(f"[+] EvoCrypt P2P Node {node_id} listening on UDP 0.0.0.0:{udp_port} (health :{health_port})", flush=True)
    try:
        while True:
            daemon.peer_addrs = resolve_peer_map(peers_env, udp_port)
            daemon.epoch_committed.clear()
            daemon.broadcast_signed_vote()
            try:
                await asyncio.wait_for(daemon.epoch_committed.wait(), timeout=6.0)
                print(f"[Node {node_id}] Committed Epoch {daemon.epoch} | Phase={daemon.phase_digest[:20]}...", flush=True)
            except asyncio.TimeoutError:
                pass
            await asyncio.sleep(3.0)
    finally:
        health_srv.close()
        daemon.stop()


if __name__ == "__main__":
    asyncio.run(main())
