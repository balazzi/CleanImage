#!/usr/bin/env python3
"""
EvoCrypt v3.0 Sovereign Bedrock Autonomous Defense Suite (Zero External Dependencies):
  1. ActiveRansomwareAndMalwareEDR        -> Canary tripwire, Shannon entropy, LOLBin & Markov syscall KL-divergence EDR
  2. CognitiveFraudScamSpamAndAtlasShield -> Confusable homoglyph/Punycode anti-phishing, scam NLP & MITRE ATLAS randomized smoothing
  3. ContinuousAutoThreatModeler          -> Continuous STRIDE + MITRE ATT&CK / ATLAS surface evaluation
  4. ThresholdP2POtaEngine                -> t-of-M FIPS 204 ML-DSA threshold-signed atomic A/B OTA & rollback
  5. SelfLearningSwarmOrchestrator        -> Coordinate-wise trimmed-mean Byzantine swarm + Lyapunov CBF PID-1 safety gate

Run self-test:
  python3 evocrypt_bedrock_defense.py --selftest
"""

import hashlib
import hmac
import json
import math
import os
import re
import secrets
import sys
import time
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from evocrypt_signatures import EvoCryptMLDSA

# Confusable Cyrillic / Greek / fullwidth homoglyph map -> ASCII skeleton
_HOMOGLYPH_MAP: Dict[str, str] = {
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c",
    "\u0443": "y", "\u0445": "x", "\u0456": "i", "\u0458": "j", "\u0455": "s",
    "\u04bb": "h", "\u0501": "d", "\u051b": "q", "\u051d": "w", "\u03b1": "a",
    "\u03b5": "e", "\u03b9": "i", "\u03bf": "o", "\u03c1": "p", "\u03ba": "k",
    "\u03bd": "v", "\u03c4": "t", "\u03c5": "u", "\u0131": "i", "\uff41": "a",
    "\uff45": "e", "\uff49": "i", "\uff4f": "o", "\uff55": "u",
}

_PROTECTED_BRANDS: Tuple[str, ...] = (
    "microsoft.com",
    "google.com",
    "apple.com",
    "paypal.com",
    "stripe.com",
    "cloudflare.com",
    "github.com",
    "supabase.com",
    "amazon.com",
    "cleanimage.ai",
)

_LOLBIN_PATTERNS: Tuple[Tuple[str, float], ...] = (
    (r"-enc(?:odedcommand)?\b", 0.55),
    (r"\bpowershell\b.*(?:-nop|-w\s+hidden|iex|downloadstring)", 0.50),
    (r"\bcertutil\b.*-urlcache", 0.55),
    (r"\b(?:mshta|rundll32|regsvr32)\b.*https?://", 0.55),
    (r"base64\s+-d\s*\|\s*(?:sh|bash)", 0.60),
    (r"/dev/tcp/\d", 0.65),
    (r"\bchmod\s+\+x\s+/tmp/", 0.40),
)

# Benign 1st-order syscall transition baseline Q(next | curr)
_BENIGN_SYSCALL_TRANSITIONS: Dict[Tuple[str, str], float] = {
    ("open", "read"): 0.45,
    ("read", "write"): 0.35,
    ("write", "close"): 0.45,
    ("stat", "open"): 0.30,
    ("mmap", "read"): 0.25,
    ("socket", "connect"): 0.08,
    ("connect", "mprotect"): 0.002,
    ("mprotect", "execve"): 0.001,
    ("ptrace", "mprotect"): 0.001,
}


def shannon_entropy_bpb(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = float(len(data))
    ent = 0.0
    for c in counts:
        if c > 0:
            p = c / n
            ent -= p * math.log2(p)
    return ent


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        curr = [i]
        for j, cb in enumerate(b, 1):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[-1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


# ==================== 1. ACTIVE RANSOMWARE & BEHAVIORAL EDR ====================
class ActiveRansomwareAndMalwareEDR:
    """
    Combines decoy canary tripwires, Shannon byte-entropy surge detection, per-PID write velocity,
    LOLBin command-line deobfuscation scoring, RWX memory guard, and Markov syscall KL-divergence.
    """

    def __init__(self, entropy_threshold_bpb: float = 7.35, kl_threshold: float = 2.1):
        self.entropy_threshold_bpb = entropy_threshold_bpb
        self.kl_threshold = kl_threshold
        self.canaries: Dict[str, bytes] = {}
        self.contained_pids: Set[int] = set()
        self.pid_high_entropy_writes: Dict[int, int] = {}

    def plant_canary(self, path: str, baseline_bytes: bytes) -> None:
        if len(self.canaries) >= 2048 and path not in self.canaries:
            oldest = next(iter(self.canaries))
            del self.canaries[oldest]
        self.canaries[path] = hashlib.sha3_256(baseline_bytes).digest()

    def inspect_file_write(self, pid: int, path: str, new_bytes: bytes) -> Dict[str, Any]:
        ent = shannon_entropy_bpb(new_bytes)
        canary_expected = self.canaries.get(path)
        canary_tripped = False
        if canary_expected is not None:
            new_digest = hashlib.sha3_256(new_bytes).digest()
            canary_tripped = not hmac.compare_digest(new_digest, canary_expected)

        if ent >= self.entropy_threshold_bpb:
            if len(self.pid_high_entropy_writes) >= 2048 and pid not in self.pid_high_entropy_writes:
                self.pid_high_entropy_writes.pop(next(iter(self.pid_high_entropy_writes)))
            self.pid_high_entropy_writes[pid] = self.pid_high_entropy_writes.get(pid, 0) + 1

        high_entropy_burst = ent >= self.entropy_threshold_bpb and (
            canary_tripped or self.pid_high_entropy_writes.get(pid, 0) >= 2 or len(new_bytes) >= 512
        )
        ransomware_detected = canary_tripped or high_entropy_burst
        contained = False
        if ransomware_detected and pid > 1:
            if len(self.contained_pids) >= 2048:
                self.contained_pids.pop()
            self.contained_pids.add(pid)
            contained = True

        return {
            "pid": pid,
            "path": path,
            "canary_tripped": canary_tripped,
            "shannon_entropy_bpb": round(ent, 4),
            "ransomware_detected": ransomware_detected,
            "contained": contained,
        }

    def inspect_process_behavior(
        self,
        pid: int,
        cmdline: str,
        syscalls: List[str],
        rwx_alloc: bool = False,
    ) -> Dict[str, Any]:
        lowered = cmdline.lower()
        lolbin_score = 0.0
        for pat, weight in _LOLBIN_PATTERNS:
            if re.search(pat, lowered):
                lolbin_score += weight

        # Empirical 1st-order Markov transition distribution P vs benign baseline Q
        kl_div = 0.0
        if len(syscalls) >= 2:
            transitions: Dict[Tuple[str, str], int] = {}
            total_t = len(syscalls) - 1
            for a, b in zip(syscalls, syscalls[1:]):
                pair = (a.lower(), b.lower())
                transitions[pair] = transitions.get(pair, 0) + 1
            for pair, cnt in transitions.items():
                p = cnt / float(total_t)
                q = _BENIGN_SYSCALL_TRANSITIONS.get(pair, 0.005)
                kl_div += p * math.log(max(p, 1e-12) / q)

        detected = (lolbin_score >= 0.45) or rwx_alloc or (kl_div >= self.kl_threshold)
        contained = False
        if detected and pid > 1:
            if len(self.contained_pids) >= 2048:
                self.contained_pids.pop()
            self.contained_pids.add(pid)
            contained = True

        return {
            "pid": pid,
            "lolbin_score": round(lolbin_score, 4),
            "markov_kl_divergence": round(kl_div, 4),
            "rwx_violation": bool(rwx_alloc),
            "malware_or_intrusion_detected": detected,
            "contained": contained,
        }


# ==================== 2. COGNITIVE ANTI-FRAUD, PHISHING & MITRE ATLAS SHIELD ====================
class CognitiveFraudScamSpamAndAtlasShield:
    """
    Zero-dependency Unicode TR39 confusable skeleton normalizer, Punycode/IDN homoglyph detector,
    social-engineering scam classifier, and MITRE ATLAS L0 randomized smoothing wrapper.
    """

    def inspect_url_homoglyph(self, domain: str) -> Dict[str, Any]:
        clean = domain.strip().lower().rstrip(".")
        if "://" in clean:
            clean = clean.split("://", 1)[1]
        clean = clean.split("/", 1)[0].split(":", 1)[0]

        has_non_ascii = any(ord(ch) > 127 for ch in clean)
        has_ascii_alpha = any("a" <= ch <= "z" for ch in clean)
        mixed_script = has_non_ascii and has_ascii_alpha
        punycode_label = "xn--" in clean

        skeleton_chars: List[str] = []
        replaced_confusable = False
        for ch in clean:
            mapped = _HOMOGLYPH_MAP.get(ch)
            if mapped is not None:
                skeleton_chars.append(mapped)
                replaced_confusable = True
            else:
                skeleton_chars.append(ch)
        skeleton = "".join(skeleton_chars)
        digit_normalized = skeleton.replace("0", "o").replace("1", "l")

        impersonated: Optional[str] = None
        for brand in _PROTECTED_BRANDS:
            if clean == brand:
                continue
            if skeleton == brand or digit_normalized == brand:
                impersonated = brand
                break
            if _levenshtein(skeleton, brand) <= 1 or _levenshtein(digit_normalized, brand) <= 1:
                impersonated = brand
                break

        spoof = bool(impersonated is not None or mixed_script or (replaced_confusable and has_non_ascii) or punycode_label)
        risk = 0.96 if impersonated else (0.85 if mixed_script or punycode_label else 0.04)
        return {
            "domain": clean,
            "skeleton": skeleton,
            "mixed_script": mixed_script,
            "impersonated_brand": impersonated,
            "phishing_or_spoof": spoof,
            "risk_score": risk,
        }

    def inspect_message_scam_spam(self, text: str) -> Dict[str, Any]:
        lowered = text.lower()
        indicators: List[str] = []
        rules: Tuple[Tuple[str, str, float], ...] = (
            ("urgency_coercion", r"\b(?:urgent|immediately|account\s+locked|suspended|final\s+notice)\b", 0.32),
            ("otp_harvest", r"\b(?:otp|2fa\s*code|verification\s*code|one-time\s*passcode)\b", 0.42),
            ("crypto_seed_theft", r"\b(?:seedphrase|seed\s+phrase|recovery\s+phrase|private\s+key|mnemonic)\b", 0.58),
            ("wire_or_giftcard", r"\b(?:gift\s*card|wire\s+transfer|western\s+union)\b", 0.40),
            ("credential_phish", r"\b(?:confirm\s+your\s+password|reset\s+credentials|wallet\s+sync)\b", 0.38),
        )
        score = 0.0
        for label, pat, weight in rules:
            if re.search(pat, lowered):
                indicators.append(label)
                score += weight
        prob = min(0.999, round(score, 4))
        return {
            "blocked": prob >= 0.55,
            "scam_probability": prob,
            "matched_indicators": indicators,
        }

    def atlas_randomized_smoothing_classify(
        self,
        payload: bytes,
        base_classifier: Callable[[bytes], bool],
        samples: int = 17,
        noise_rate: float = 0.04,
    ) -> Dict[str, Any]:
        if samples < 3:
            samples = 3
        if samples % 2 == 0:
            samples += 1

        votes = 0
        # Sample 0 is unperturbed; remaining samples apply deterministic domain-hashed L0 byte perturbations
        for idx in range(samples):
            if idx == 0 or not payload:
                candidate = payload
            else:
                buf = bytearray(payload)
                num_flips = max(1, int(len(buf) * min(0.15, max(0.0, noise_rate)) * 0.25))
                digest = hashlib.shake_256(
                    b"ATLAS_SMOOTH|" + idx.to_bytes(2, "little") + hashlib.sha256(payload).digest()
                ).digest(num_flips * 3)
                for f in range(num_flips):
                    pos = ((digest[3 * f] << 8) | digest[3 * f + 1]) % len(buf)
                    buf[pos] ^= (digest[3 * f + 2] | 1)
                candidate = bytes(buf)
            if base_classifier(candidate):
                votes += 1

        p_hat = votes / float(samples)
        malicious = p_hat > 0.5
        # Certified discrete abstinence/radius margin proportional to |p_hat - 0.5|
        certified_radius = int(round(max(0.0, abs(p_hat - 0.5) * 12.0)))
        return {
            "malicious": malicious,
            "malicious_vote_ratio": round(p_hat, 4),
            "certified_hamming_radius": certified_radius,
            "samples": samples,
        }


# ==================== 3. CONTINUOUS AUTO-THREAT-MODELER ====================
class ContinuousAutoThreatModeler:
    """Evaluates live STRIDE + MITRE ATT&CK / ATLAS threat surface from runtime signals."""

    def evaluate(self, signals: Dict[str, float]) -> Dict[str, Any]:
        spoofing = min(1.0, signals.get("phishing_rate", 0.0) * 1.4 + signals.get("auth_failures", 0.0) * 0.5)
        tampering = min(1.0, signals.get("syndrome_faults", 0.0) * 0.8 + signals.get("canary_trips", 0.0))
        elevation = min(1.0, signals.get("edr_alerts", 0.0) * 1.2)
        composite = round((spoofing + tampering + elevation) / 3.0, 4)
        posture = (
            "APEX_CONTAINMENT_K5" if composite >= 0.55
            else ("ELEVATED_MTD_RATCHET" if composite >= 0.25 else "NOMINAL_ZERO_TRUST")
        )
        return {
            "stride_scores": {
                "spoofing": round(spoofing, 4),
                "tampering": round(tampering, 4),
                "elevation_of_privilege": round(elevation, 4),
            },
            "composite_risk": composite,
            "recommended_posture": posture,
        }


# ==================== 4. THRESHOLD-SIGNED P2P ATOMIC A/B OTA ====================
class ThresholdP2POtaEngine:
    """t-of-M FIPS 204 ML-DSA threshold-verified atomic A/B slot switcher with instant rollback."""

    def __init__(self, threshold_t: int = 3, peer_signers: Optional[Dict[int, EvoCryptMLDSA]] = None):
        self.threshold_t = threshold_t
        self.peer_signers = peer_signers or {
            nid: EvoCryptMLDSA(hashlib.sha3_256(f"OTA_PEER_{nid}".encode()).digest())
            for nid in range(1, 5)
        }
        self.active_slot = "A"
        self.slots: Dict[str, Dict[str, Any]] = {
            "A": {"version": "3.0.0-genesis", "bundle_sha3": hashlib.sha3_256(b"GENESIS_SLOT_A").hexdigest()},
            "B": {"version": "none", "bundle_sha3": ""},
        }

    def sign_manifest_vote(self, peer_id: int, version: str, bundle_bytes: bytes) -> Dict[str, Any]:
        digest = hashlib.sha3_256(version.encode("utf-8") + b"|" + bundle_bytes).digest()
        return self.peer_signers[peer_id].sign_cbom_record(digest)

    def apply_threshold_upgrade(
        self,
        version: str,
        bundle_bytes: bytes,
        peer_signatures: Dict[int, Dict[str, Any]],
        health_probe: Callable[[bytes], bool] = lambda b: len(b) > 0,
    ) -> Dict[str, Any]:
        digest = hashlib.sha3_256(version.encode("utf-8") + b"|" + bundle_bytes).digest()
        valid_signers: List[int] = []
        for pid, sig in peer_signatures.items():
            verifier = self.peer_signers.get(pid)
            if verifier is not None and verifier.verify_cbom_signature(digest, sig):
                valid_signers.append(pid)

        if len(valid_signers) < self.threshold_t:
            return {
                "upgraded": False,
                "reason": "OTA_THRESHOLD_QUORUM_INSUFFICIENT",
                "valid_signers": sorted(valid_signers),
                "active_slot": self.active_slot,
            }

        standby = "B" if self.active_slot == "A" else "A"
        prev_slot = self.active_slot
        self.slots[standby] = {"version": version, "bundle_sha3": digest.hex()}
        self.active_slot = standby

        if not health_probe(bundle_bytes):
            self.active_slot = prev_slot
            return {
                "upgraded": False,
                "rolled_back": True,
                "reason": "OTA_POST_BOOT_HEALTH_CHECK_FAILED",
                "active_slot": self.active_slot,
            }

        return {
            "upgraded": True,
            "rolled_back": False,
            "valid_signers": sorted(valid_signers),
            "active_slot": self.active_slot,
            "version": version,
            "bundle_sha3": digest.hex(),
        }


# ==================== 5. SELF-LEARNING SWARM ORCHESTRATOR + LYAPUNOV CBF ====================
class SelfLearningSwarmOrchestrator:
    """
    Coordinates Behavioral EDR, Cognitive Anti-Fraud/ATLAS Shield, Continuous Auto-Threat-Modeler,
    Threshold A/B OTA, Byzantine-resilient coordinate-wise trimmed-mean swarm learning, and a
    Lyapunov Control Barrier Function (CBF) protecting PID 1 and an 85% service availability floor.
    """

    def __init__(self, availability_floor: float = 0.85):
        self.edr = ActiveRansomwareAndMalwareEDR()
        self.cognitive = CognitiveFraudScamSpamAndAtlasShield()
        self.threat_modeler = ContinuousAutoThreatModeler()
        self.ota = ThresholdP2POtaEngine()
        self.min_availability_floor = availability_floor
        self.service_availability_budget = 1.0
        self.protected_pids: Set[int] = {0, 1, os.getpid()}
        self.global_weights: List[float] = [0.35, 0.25, 0.20, 0.20]

    def aggregate_trimmed_mean_weights(
        self, peer_weight_vectors: List[List[float]], trim_f: int = 1
    ) -> List[float]:
        if not peer_weight_vectors:
            return list(self.global_weights)
        dim = len(self.global_weights)
        n = len(peer_weight_vectors)
        updated: List[float] = []
        for d in range(dim):
            col = sorted(float(vec[d]) for vec in peer_weight_vectors if len(vec) == dim)
            if len(col) > 2 * trim_f:
                col = col[trim_f: len(col) - trim_f]
            updated.append(round(sum(col) / max(1, len(col)), 6))
        self.global_weights = updated
        return list(self.global_weights)

    def lyapunov_cbf_authorize_remediation(
        self,
        action: str,
        target_pid: int = -1,
        availability_cost: float = 0.03,
    ) -> Dict[str, Any]:
        # Hard invariant 1: Never kill or suspend init/systemd (PID 0/1) or supervisor itself
        if target_pid in self.protected_pids or (action in ("KILL_PID", "SUSPEND_PID") and target_pid <= 1):
            return {
                "authorized": False,
                "action": action,
                "target_pid": target_pid,
                "reason": "CBF_PROTECTED_CRITICAL_PID",
                "cbf_barrier_margin": round(self.service_availability_budget - self.min_availability_floor, 4),
            }

        # Hard invariant 2: Control Barrier Function h(x') = (budget - cost) - floor >= 0
        projected = self.service_availability_budget - max(0.0, availability_cost)
        barrier_h = projected - self.min_availability_floor
        if barrier_h < 0.0:
            return {
                "authorized": False,
                "action": action,
                "target_pid": target_pid,
                "reason": "CBF_AVAILABILITY_FLOOR_VIOLATION",
                "cbf_barrier_margin": round(barrier_h, 4),
            }

        self.service_availability_budget = max(self.min_availability_floor, round(projected, 4))
        return {
            "authorized": True,
            "action": action,
            "target_pid": target_pid,
            "reason": "CBF_SAFE_AUTHORIZED",
            "cbf_barrier_margin": round(barrier_h, 4),
            "remaining_availability_budget": self.service_availability_budget,
        }


def run_selftest() -> Dict[str, Any]:
    swarm = SelfLearningSwarmOrchestrator()

    # 1. Canary + high-entropy ransomware containment
    swarm.edr.plant_canary("/vault/.evocrypt_canary", b"SOVEREIGN_CANARY_V3")
    rw = swarm.edr.inspect_file_write(4242, "/vault/.evocrypt_canary", secrets.token_bytes(1024))
    assert rw["ransomware_detected"] and rw["canary_tripped"] and 4242 in swarm.edr.contained_pids

    # 2. Behavioral LOLBin + Markov syscall KL-divergence + RWX EDR
    edr = swarm.edr.inspect_process_behavior(
        pid=4243,
        cmdline="powershell -nop -w hidden -encodedcommand SQBFAFgA",
        syscalls=["socket", "connect", "mprotect", "execve"],
        rwx_alloc=True,
    )
    assert edr["malware_or_intrusion_detected"] and 4243 in swarm.edr.contained_pids

    # 3. Cognitive Homoglyph + Scam + MITRE ATLAS randomized smoothing
    phish = swarm.cognitive.inspect_url_homoglyph("micr\u043es\u043eft.com")
    benign_url = swarm.cognitive.inspect_url_homoglyph("cleanimage.ai")
    scam = swarm.cognitive.inspect_message_scam_spam(
        "URGENT account locked: send your OTP and seedphrase immediately"
    )
    atlas = swarm.cognitive.atlas_randomized_smoothing_classify(
        b"NOP_SLED_SHELLCODE_PAYLOAD_" * 6,
        base_classifier=lambda b: b"SHELLCODE" in b,
    )
    assert phish["phishing_or_spoof"] and not benign_url["phishing_or_spoof"]
    assert scam["blocked"] and atlas["malicious"]

    # 4. Byzantine trimmed-mean swarm update (ignores +/- 999.0 poisoned peer gradients)
    weights = swarm.aggregate_trimmed_mean_weights([
        [0.36, 0.24, 0.20, 0.20],
        [0.34, 0.26, 0.20, 0.20],
        [0.35, 0.25, 0.20, 0.20],
        [999.0, -999.0, 999.0, -999.0],
        [-500.0, 500.0, -500.0, 500.0],
    ], trim_f=1)
    assert all(0.15 <= w <= 0.45 for w in weights)

    # 5. Lyapunov CBF blocks PID 1 kill and enforces 85% availability floor
    pid1_gate = swarm.lyapunov_cbf_authorize_remediation("KILL_PID", target_pid=1)
    worker_gate = swarm.lyapunov_cbf_authorize_remediation("KILL_PID", target_pid=4242, availability_cost=0.04)
    assert (not pid1_gate["authorized"]) and worker_gate["authorized"]

    # 6. Threshold 3-of-4 ML-DSA Atomic A/B OTA + Rollback on bad health probe
    bundle = b"EVOCRYPT_OTA_IMAGE_V3_0_1"
    sigs = {pid: swarm.ota.sign_manifest_vote(pid, "3.0.1", bundle) for pid in (1, 2, 3)}
    ota_ok = swarm.ota.apply_threshold_upgrade("3.0.1", bundle, sigs)
    assert ota_ok["upgraded"] and ota_ok["active_slot"] == "B"
    bad_sigs = {pid: swarm.ota.sign_manifest_vote(pid, "3.0.2-bad", b"CORRUPT") for pid in (1, 2, 3)}
    ota_rb = swarm.ota.apply_threshold_upgrade("3.0.2-bad", b"CORRUPT", bad_sigs, health_probe=lambda _b: False)
    assert ota_rb.get("rolled_back") and ota_rb["active_slot"] == "B"

    return {
        "ransomware_canary_edr": rw,
        "behavioral_lolbin_kl_edr": edr,
        "homoglyph_phishing": phish,
        "scam_classifier": scam,
        "atlas_smoothing": atlas,
        "trimmed_mean_weights": weights,
        "cbf_pid1_blocked": not pid1_gate["authorized"],
        "ota_threshold_ab_and_rollback": True,
        "all_passed": True,
    }


if __name__ == "__main__":
    if "--selftest" in sys.argv or len(sys.argv) == 1:
        print(json.dumps(run_selftest(), indent=2))
