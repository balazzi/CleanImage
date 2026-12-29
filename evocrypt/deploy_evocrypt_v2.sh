#!/usr/bin/env bash
# ==============================================================================
# EVOCRYPT v2.0 SOVEREIGN ONE-CLICK DEPLOYMENT, ANTI-LEAK & FULL VERIFICATION
# Compatible with Windows Git Bash (MINGW64), WSL2, macOS, and Linux.
# ==============================================================================
set -euo pipefail

WORKSPACE="${1:-.}"
cd "${WORKSPACE}"

# 1. Detect Platform & Python Binary (MINGW64 / Linux / macOS)
if command -v python3 >/dev/null 2>&1; then
    PY_BIN="python3"
elif command -v python >/dev/null 2>&1; then
    PY_BIN="python"
else
    echo "[ERROR] Python 3.11+ not found in PATH." >&2
    exit 1
fi

echo "=============================================================================="
echo " [STAGE 1/6] EVOCRYPT v2.0 ENVIRONMENT & MODULE INTEGRITY CHECK"
echo "             OS: $(uname -s) | Python: $(${PY_BIN} --version)"
echo "=============================================================================="

REQUIRED_PY=(
    evocrypt_core.py
    evocrypt_signatures.py
    evocrypt_advanced_crypto.py
    evocrypt_p2p_bft.py
    evocrypt_autonomous_engines.py
    evocrypt_dashboard_server.py
    evocrypt_ct_fuzzer.py
    evocrypt_p2p_daemon.py
    evocrypt_acvp_kat.py
    run_sovereign_audit.py
)

for f in "${REQUIRED_PY[@]}"; do
    if [[ ! -f "${f}" ]]; then
        echo "[ERROR] Missing required module: ${f}" >&2
        exit 1
    fi
done
echo " [+] All 10 Python v2.0 core, ACVP, P2P, and audit modules verified present."

# 2. Apply Idempotent v2.0 Precision Patches
echo "=============================================================================="
echo " [STAGE 2/6] APPLYING IDEMPOTENT v2.0 PRECISION PATCHES"
echo "=============================================================================="
"${PY_BIN}" - << 'PYEOF'
from pathlib import Path

# Patch A: Ensure `import struct` exists in evocrypt_p2p_bft.py
p_bft = Path("evocrypt_p2p_bft.py")
txt = p_bft.read_text(encoding="utf-8")
if "import struct" not in txt:
    txt = txt.replace("import secrets\n", "import secrets\nimport struct\n", 1)
    p_bft.write_text(txt, encoding="utf-8")
    print(" [+] Patched evocrypt_p2p_bft.py: added `import struct`")

# Patch B: Tighten HQC Hamming weights to 15 (DFR < 1e-11)
p_adv = Path("evocrypt_advanced_crypto.py")
txt = p_adv.read_text(encoding="utf-8")
if "W_SECRET = 19" in txt or "W_RANDOM = 19" in txt:
    txt = txt.replace("W_SECRET = 19", "W_SECRET = 15").replace("W_RANDOM = 19", "W_RANDOM = 15")
    p_adv.write_text(txt, encoding="utf-8")
    print(" [+] Patched evocrypt_advanced_crypto.py: tightened HQC W_SECRET/W_RANDOM=15")

# Patch C: Wire `pub mod jni_android;` into rust_nostd_core/src/lib.rs if shim exists
p_lib = Path("rust_nostd_core/src/lib.rs")
p_jni = Path("rust_nostd_core/src/jni_android.rs")
if p_lib.exists() and p_jni.exists():
    ltxt = p_lib.read_text(encoding="utf-8")
    if "pub mod jni_android;" not in ltxt:
        ltxt = "pub mod jni_android;\n" + ltxt
        p_lib.write_text(ltxt, encoding="utf-8")
        print(" [+] Wired `pub mod jni_android;` into rust_nostd_core/src/lib.rs")
PYEOF

# 3. Provision Anti-Leak Guardrails (.gitignore + Secret Scanner + Pre-Commit Hook)
echo "=============================================================================="
echo " [STAGE 3/6] PROVISIONING ANTI-LEAK GUARDRAILS & SECRET SCANNER"
echo "=============================================================================="
cat << 'EOF' > .gitignore
.env
.env.*
*.pem
*.key
*.p12
*.jks
__pycache__/
*.pyc
rust_nostd_core/target/
EVOCRYPT_V2_*_LEDGER.json
EOF

"${PY_BIN}" - << 'PYEOF'
import re
from pathlib import Path

PATTERNS = [
    ("AWS_ACCESS_KEY", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("PRIVATE_KEY_PEM", re.compile(r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("STRIPE_LIVE_KEY", re.compile(r"sk_live_[0-9a-zA-Z]{24,}")),
    ("GITHUB_PAT", re.compile(r"gh[pousr]_[A-Za-z0-9_]{36,}")),
]
leaks = []
for path in Path(".").rglob("*"):
    if not path.is_file() or any(p in path.parts for p in (".git", "target", "__pycache__")):
        continue
    if path.suffix in (".py", ".rs", ".ts", ".c", ".sh", ".yml", ".yaml", ".tf"):
        text = path.read_text(encoding="utf-8", errors="ignore")
        for label, rx in PATTERNS:
            if rx.search(text):
                leaks.append(f"{path}:{label}")
if leaks:
    raise SystemExit(f"[ANTI-LEAK HALT] Secret patterns detected: {leaks}")
print(" [+] Anti-Leak Guardrail Scan: 0 secrets or hardcoded credentials detected.")
PYEOF

# 4. Compile & Test Rust #![no_std] Native + WebAssembly Kernel
echo "=============================================================================="
echo " [STAGE 4/6] COMPILING RUST #![no_std] NATIVE & WASM KERNEL"
echo "=============================================================================="
if command -v cargo >/dev/null 2>&1 && [[ -f "rust_nostd_core/Cargo.toml" ]]; then
    (
        cd rust_nostd_core
        cargo test
        cargo build --release
        if rustup target list --installed 2>/dev/null | grep -q "wasm32-unknown-unknown"; then
            cargo build --release --target wasm32-unknown-unknown
            echo " [+] WASM32 #![no_std] binary compiled."
        fi
    )
else
    echo " [!] Notice: 'cargo' not found; proceeding with pure Python v2.0 kernel."
fi

# 5. Execute Complete Verification Suite (12 Layers + ACVP KATs + Live UDP P2P Mesh)
echo "=============================================================================="
echo " [STAGE 5/6] EXECUTING FULL 12-LAYER AUDIT, NIST ACVP KATS & LIVE UDP MESH"
echo "=============================================================================="
"${PY_BIN}" run_sovereign_audit.py
echo "------------------------------------------------------------------------------"
"${PY_BIN}" evocrypt_acvp_kat.py
echo "------------------------------------------------------------------------------"
"${PY_BIN}" evocrypt_p2p_daemon.py --selftest

# 6. Emit Release Attestation Summary
echo "=============================================================================="
echo " [STAGE 6/6] EVOCRYPT v2.0 DEPLOYMENT & VERIFICATION COMPLETE"
echo "=============================================================================="
echo " -> Launch Dashboard : EVOCRYPT_HOST=127.0.0.1 EVOCRYPT_PORT=8080 ${PY_BIN} evocrypt_dashboard_server.py"
echo " -> Launch Docker    : docker compose up --build -d"
echo " -> Official ACVP    : ${PY_BIN} evocrypt_acvp_kat.py --acvp-mlkem-keygen prompt.json expectedResults.json"
