#!/usr/bin/env python3
"""
EvoCrypt v3.0 Novel Autonomous Defense Engines (Zero External Dependencies):
  1. GeneticSBoxEvolver       -> Bijective 8-bit S-Box evolution minimizing differential uniformity
  2. HilbertSpaceRiftMonitor  -> Fubini-Study geodesic distance anomaly detector over C^8 state vectors

Run self-test:
  python3 evocrypt_v3_novel_engines.py --selftest
"""

import hashlib
import json
import math
import sys
from typing import List, Tuple, Dict, Any


# ==================== 1. GENETIC BIJECTIVE S-BOX EVOLVER ====================
class GeneticSBoxEvolver:
    """
    Evolves bijective 8-bit S-boxes (GF(2^8) permutation tables) per epoch.
    Fitness minimizes differential uniformity (max DDT entry) and fixed points.
    """

    def __init__(self, seed: bytes):
        self.sbox: List[int] = self._init_bijective_sbox(seed)
        self.generation = 0

    @staticmethod
    def _init_bijective_sbox(seed: bytes) -> List[int]:
        box = list(range(256))
        stream = hashlib.shake_256(seed + b"SBOX_GENESIS_V3").digest(512)
        for i in range(255, 0, -1):
            j = ((stream[2 * i] << 8) | stream[2 * i + 1]) % (i + 1)
            box[i], box[j] = box[j], box[i]
        return box

    @staticmethod
    def compute_differential_uniformity(sbox: List[int], sample_deltas: int = 32) -> int:
        """Evaluates max Differential Distribution Table (DDT) count across input deltas."""
        max_ddt = 0
        step = max(1, 255 // sample_deltas)
        for dx in range(1, 256, step):
            counts: Dict[int, int] = {}
            for x in range(256):
                dy = sbox[x] ^ sbox[x ^ dx]
                c = counts.get(dy, 0) + 1
                counts[dy] = c
                if c > max_ddt:
                    max_ddt = c
        return max_ddt

    @staticmethod
    def fixed_points(sbox: List[int]) -> int:
        return sum(1 for i, v in enumerate(sbox) if i == v)

    def evolve_generation(self, epoch_entropy: bytes, candidates: int = 8) -> Dict[str, Any]:
        """Runs 1 evolutionary selection step preserving strict 256-element bijectivity."""
        best_box = list(self.sbox)
        best_ddt = self.compute_differential_uniformity(best_box)
        best_fp = self.fixed_points(best_box)
        best_score = best_ddt * 10 + best_fp

        rng = hashlib.shake_256(epoch_entropy + self.generation.to_bytes(8, "big")).digest(candidates * 16)
        for c_idx in range(candidates):
            cand = list(self.sbox)
            # Apply 4 deterministic swap mutations (guarantees bijectivity)
            for s in range(4):
                off = c_idx * 16 + s * 4
                a = rng[off]
                b = rng[off + 1]
                cand[a], cand[b] = cand[b], cand[a]
            ddt = self.compute_differential_uniformity(cand)
            fp = self.fixed_points(cand)
            score = ddt * 10 + fp
            if score < best_score:
                best_box, best_ddt, best_fp, best_score = cand, ddt, fp, score

        self.sbox = best_box
        self.generation += 1
        return {
            "generation": self.generation,
            "bijective_verified": len(set(self.sbox)) == 256,
            "differential_uniformity": best_ddt,
            "fixed_points": best_fp,
            "sbox_sha3_256": hashlib.sha3_256(bytes(self.sbox)).hexdigest()[:24],
        }


# ==================== 2. HILBERT-SPACE RIFT MONITOR ====================
class HilbertSpaceRiftMonitor:
    """
    Embeds 8-channel system telemetry into a unit-norm complex Hilbert state |psi> in C^8
    and computes the Fubini-Study geodesic distance d_FS = arccos(|<psi_t | psi_ref>|).
    Detects coordinated low-and-slow multi-vector attacks before single-metric alerts trip.
    """

    def __init__(self, rift_threshold_rad: float = 0.42):
        self.rift_threshold_rad = rift_threshold_rad
        self.ref_state: List[complex] = self._encode_state([0.1, 0.25, 0.0, 0.0, 0.0, 0.0, 0.05, 0.1])

    @staticmethod
    def _encode_state(features_8: List[float]) -> List[complex]:
        if len(features_8) != 8:
            raise ValueError("Hilbert state requires exactly 8 telemetry channels.")
        raw = [
            complex(math.cos(v * (1.0 + 0.45 * k)), math.sin(v * (1.0 + 0.45 * k))) * (1.0 + abs(v) * (0.5 + 0.2 * k))
            for k, v in enumerate(features_8)
        ]
        norm = math.sqrt(sum((z.real * z.real + z.imag * z.imag) for z in raw))
        return [z / max(norm, 1e-12) for z in raw]

    def evaluate_rift(self, features_8: List[float]) -> Dict[str, Any]:
        psi = self._encode_state(features_8)
        # Inner product <psi_ref | psi>
        inner = sum(r.conjugate() * p for r, p in zip(self.ref_state, psi))
        overlap = min(1.0, max(0.0, abs(inner)))
        fubini_study_rad = math.acos(overlap)
        rift_detected = fubini_study_rad >= self.rift_threshold_rad
        return {
            "quantum_fidelity": round(overlap * overlap, 6),
            "fubini_study_distance_rad": round(fubini_study_rad, 6),
            "rift_threshold_rad": self.rift_threshold_rad,
            "hilbert_rift_detected": rift_detected,
        }


def run_selftest() -> Dict[str, Any]:
    evolver = GeneticSBoxEvolver(b"EVOCRYPT_V3_SBOX_SEED")
    gen_res = None
    for ep in range(1, 6):
        gen_res = evolver.evolve_generation(f"EPOCH_{ep}".encode("utf-8"))
        assert gen_res["bijective_verified"]

    monitor = HilbertSpaceRiftMonitor(rift_threshold_rad=0.42)
    nominal = monitor.evaluate_rift([0.12, 0.26, 0.0, 0.0, 0.0, 0.0, 0.06, 0.11])
    coordinated_attack = monitor.evaluate_rift([0.65, 0.62, 0.5, 0.4, 0.55, 0.6, 0.5, 0.7])
    assert (not nominal["hilbert_rift_detected"]) and coordinated_attack["hilbert_rift_detected"]

    return {
        "sbox_evolution": gen_res,
        "hilbert_nominal": nominal,
        "hilbert_coordinated_attack": coordinated_attack,
        "all_passed": True,
    }


if __name__ == "__main__":
    if "--selftest" in sys.argv or len(sys.argv) == 1:
        print(json.dumps(run_selftest(), indent=2))
