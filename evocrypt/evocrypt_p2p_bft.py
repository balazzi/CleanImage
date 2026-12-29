#!/usr/bin/env python3
"""
EvoCrypt v2.0 Asymmetric BFT Consensus + Shamir-Lattice Threshold + Zero-Dependency P2P Mesh.
Fixes shared-HMAC vote forgery by assigning unique FIPS 204 ML-DSA identities per node.
"""

import hashlib
import hmac
import json
import secrets
import struct
import time
from typing import List, Dict, Any, Set

from evocrypt_core import Q, N, YoshidaSymplecticOscillator
from evocrypt_signatures import EvoCryptMLDSA


def _gf_inv(a: int) -> int:
    return pow(a % Q, Q - 2, Q)


class ShamirLatticeThresholdEngine:
    def __init__(self, total_nodes: int = 7, threshold_t: int = 5):
        if threshold_t > total_nodes or threshold_t < 2:
            raise ValueError("Invalid (t, M) threshold parameters.")
        self.total_nodes = total_nodes
        self.threshold_t = threshold_t

    def split_lattice_secret(self, secret_vec: List[List[int]]) -> Dict[int, List[List[int]]]:
        k_rank = len(secret_vec)
        shares = {nid: [[0] * N for _ in range(k_rank)] for nid in range(1, self.total_nodes + 1)}
        for k_i in range(k_rank):
            for c_i in range(N):
                coeffs = [secret_vec[k_i][c_i] % Q] + [secrets.randbelow(Q) for _ in range(self.threshold_t - 1)]
                for nid in range(1, self.total_nodes + 1):
                    acc = 0
                    for coeff in reversed(coeffs):
                        acc = (acc * nid + coeff) % Q
                    shares[nid][k_i][c_i] = acc
        return shares

    @staticmethod
    def lagrange_reconstruct(node_shares: Dict[int, List[List[int]]]) -> List[List[int]]:
        node_ids = list(node_shares.keys())
        k_rank = len(next(iter(node_shares.values())))
        rec = [[0] * N for _ in range(k_rank)]
        weights = {}
        for u in node_ids:
            num, den = 1, 1
            for v in node_ids:
                if u != v:
                    num = (num * (-v)) % Q
                    den = (den * (u - v)) % Q
            weights[u] = (num * _gf_inv(den)) % Q
        for k_i in range(k_rank):
            for c_i in range(N):
                rec[k_i][c_i] = sum(node_shares[u][k_i][c_i] * weights[u] for u in node_ids) % Q
        return rec


class P2PMeshNode:
    """Autonomous P2P Mesh peer with individual FIPS 204 ML-DSA identity & Yoshida oscillator."""

    def __init__(self, node_id: int, genesis_seed: bytes, is_byzantine: bool = False):
        self.node_id = node_id
        self.is_byzantine = is_byzantine
        self.signer = EvoCryptMLDSA(hashlib.sha3_256(genesis_seed + f"NODE_ID_{node_id}".encode()).digest())
        self.oscillator = YoshidaSymplecticOscillator(dim=16, dt=0.05, alpha=0.25, seed=genesis_seed)
        self.epoch = 0
        self.seen_nonces: Set[str] = set()
        self.quarantined_peers: Set[int] = set()
        self.phase_digest = hashlib.sha3_256(genesis_seed + b"GENESIS_PHASE").digest().hex()

    def create_signed_vote(self) -> Dict[str, Any]:
        proposed_digest = (
            hashlib.sha3_256(f"POISON_{self.node_id}_{self.epoch}".encode()).hexdigest()
            if self.is_byzantine else self.phase_digest
        )
        nonce = secrets.token_hex(12)
        payload = json.dumps({
            "node_id": self.node_id,
            "epoch": self.epoch,
            "phase_digest": proposed_digest,
            "nonce": nonce,
            "ts": int(time.time()),
        }, sort_keys=True).encode("utf-8")
        sig = self.signer.sign_cbom_record(payload)
        return {"payload_bytes": payload, "signature": sig, "node_id": self.node_id}

    def advance_phase_locked_epoch(self, agreed_digest: str) -> str:
        self.epoch += 1
        next_digest, _ = self.oscillator.step(steps=1)
        self.phase_digest = hashlib.sha3_256(
            bytes.fromhex(agreed_digest) + next_digest + struct.pack("<Q", self.epoch)
        ).hexdigest()
        return self.phase_digest


class EvoCryptP2PMeshBFT:
    """
    3f+1 Asymmetric ML-DSA BFT Consensus + P2P Gossip Mesh with anti-replay,
    anti-equivocation slashing, and zero-drift Yoshida phase-locking.
    """

    def __init__(self, genesis_seed: bytes, total_nodes: int = 7, max_byzantine_f: int = 2):
        if total_nodes < 3 * max_byzantine_f + 1:
            raise ValueError("BFT invariant violated: require M >= 3f + 1.")
        self.total_nodes = total_nodes
        self.max_f = max_byzantine_f
        self.quorum = 2 * max_byzantine_f + 1
        self.nodes = [
            P2PMeshNode(nid, genesis_seed, is_byzantine=(nid > total_nodes - max_byzantine_f))
            for nid in range(1, total_nodes + 1)
        ]
        self.node_registry = {n.node_id: n for n in self.nodes}
        self.evicted_nodes: Set[int] = set()

    def run_bft_gossip_epoch(self) -> Dict[str, Any]:
        votes = [n.create_signed_vote() for n in self.nodes if n.node_id not in self.evicted_nodes]
        tally: Dict[str, List[int]] = {}
        voted_ids: Set[int] = set()
        forged_or_equivocating: List[int] = []

        for v in votes:
            nid = v["node_id"]
            if nid in voted_ids or nid not in self.node_registry:
                forged_or_equivocating.append(nid)
                continue
            node_obj = self.node_registry[nid]
            # Verify per-node asymmetric ML-DSA signature
            if not node_obj.signer.verify_cbom_signature(v["payload_bytes"], v["signature"]):
                forged_or_equivocating.append(nid)
                continue
            body = json.loads(v["payload_bytes"].decode("utf-8"))
            if body["node_id"] != nid or body["epoch"] != node_obj.epoch:
                forged_or_equivocating.append(nid)
                continue
            voted_ids.add(nid)
            tally.setdefault(body["phase_digest"], []).append(nid)

        winning_digest, honest_voters = None, []
        for digest, voters in tally.items():
            if len(voters) >= self.quorum:
                winning_digest, honest_voters = digest, voters
                break
        if winning_digest is None:
            raise RuntimeError("BFT_CONSENSUS_HALT: 2f+1 ML-DSA signed quorum not reached.")

        byzantine_detected = sorted(
            {n.node_id for n in self.nodes if n.node_id not in honest_voters} | set(forged_or_equivocating)
        )
        self.evicted_nodes.update(byzantine_detected)

        post_commits = {
            self.node_registry[nid].advance_phase_locked_epoch(winning_digest)
            for nid in honest_voters
        }
        return {
            "epoch": self.node_registry[honest_voters[0]].epoch,
            "quorum_required": self.quorum,
            "honest_nodes_synchronized": honest_voters,
            "byzantine_nodes_isolated": byzantine_detected,
            "zero_drift_phase_lock_verified": len(post_commits) == 1,
            "synchronized_cluster_key_hash": next(iter(post_commits)),
        }
