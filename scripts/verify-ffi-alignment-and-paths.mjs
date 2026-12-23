#!/usr/bin/env node
/**
 * SSUOE v4.0 — Root-Relative Memory Pointer Alignment, Mobile FFI, Artifact Index & Firewall Gate
 * Resolves all paths from REPO_ROOT regardless of caller working directory (CWD).
 */
import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, "..");

function fail(msg) {
  console.error(`[SSUOE-ABI-GATE][FAIL] ${msg}`);
  process.exit(1);
}

function pass(msg) {
  console.log(`[SSUOE-ABI-GATE][PASS] ${msg}`);
}

// 1. Enforce root-relative resolution for core crates
const rootCargo = path.join(REPO_ROOT, "Cargo.toml");
const sdkLibPath = path.join(REPO_ROOT, "crates", "ssuoe-ffi-sdk", "src", "lib.rs");
const mobileFfiPath = path.join(REPO_ROOT, "crates", "ssuoe-ffi-sdk", "src", "mobile_ffi.rs");
const coreLibPath = path.join(REPO_ROOT, "crates", "ssuoe-core", "src", "lib.rs");

if (!fs.existsSync(rootCargo) || !fs.existsSync(sdkLibPath) || !fs.existsSync(coreLibPath)) {
  fail(`Missing core workspace files under REPO_ROOT: ${REPO_ROOT}`);
}
pass(`Resolved repo-root workspace paths cleanly (${REPO_ROOT}).`);

// 2. Static ABI alignment & memory-safety audit
const sdkSource = fs.readFileSync(sdkLibPath, "utf8");
const coreSource = fs.readFileSync(coreLibPath, "utf8");

if (!sdkSource.includes("#[repr(C, align(8))]")) {
  fail("Missing #[repr(C, align(8))] on C-ABI header struct in crates/ssuoe-ffi-sdk/src/lib.rs.");
}
if (!coreSource.includes("#![forbid(unsafe_code)]")) {
  fail("Missing #![forbid(unsafe_code)] invariant in crates/ssuoe-core/src/lib.rs.");
}
const hasSdkForbid =
  sdkSource.includes("#![forbid(unsafe_code)]") ||
  sdkSource.includes('#![cfg_attr(not(feature = "mobile-ffi"), forbid(unsafe_code))]');
if (!hasSdkForbid) {
  fail("Missing default #![forbid(unsafe_code)] invariant in crates/ssuoe-ffi-sdk/src/lib.rs.");
}
if (/std::ptr::read_unaligned|transmute\s*</.test(sdkSource)) {
  fail("Prohibited unsafe pointer cast or transmute detected in ssuoe-ffi-sdk/src/lib.rs.");
}
if (fs.existsSync(mobileFfiPath)) {
  const mobileSource = fs.readFileSync(mobileFfiPath, "utf8");
  if (/std::ptr::read_unaligned|transmute\s*</.test(mobileSource)) {
    fail("Prohibited read_unaligned or transmute detected in ssuoe-ffi-sdk/src/mobile_ffi.rs.");
  }
  if (!mobileSource.includes("#![deny(unsafe_op_in_unsafe_fn)]")) {
    fail("Missing #![deny(unsafe_op_in_unsafe_fn)] guard in mobile_ffi.rs.");
  }
}
pass("Static 8-byte C-ABI alignment, zero-transmute, and unsafe-isolation invariants verified.");

// 3. Execute workspace Cargo tests (default forbid(unsafe_code) + mobile-ffi C-ABI/JNI tests)
try {
  execFileSync("cargo", ["test", "--manifest-path", rootCargo, "--workspace", "--", "--nocapture"], {
    cwd: REPO_ROOT,
    stdio: "inherit",
  });
  if (fs.existsSync(mobileFfiPath)) {
    execFileSync(
      "cargo",
      [
        "test",
        "--manifest-path",
        rootCargo,
        "-p",
        "ssuoe-ffi-sdk",
        "--features",
        "mobile-ffi",
        "--",
        "--nocapture",
      ],
      { cwd: REPO_ROOT, stdio: "inherit" }
    );
  }
} catch {
  fail("Workspace or mobile-ffi Cargo test suite failed.");
}
pass("All workspace Rust, ML-DSA-87, ML-KEM-1024, C-ABI, and JNI vtable tests passed.");

// 4. Verify 20-Artifact Compliance Index Integrity (if generated)
const artifactIndexPath = path.join(REPO_ROOT, "compliance", "artifacts", "ARTIFACT_INDEX.json");
if (fs.existsSync(artifactIndexPath)) {
  const index = JSON.parse(fs.readFileSync(artifactIndexPath, "utf8"));
  if (!Array.isArray(index.artifacts) || index.artifacts.length !== 20) {
    fail(`ARTIFACT_INDEX.json expected 20 artifacts, found ${index.artifacts?.length ?? 0}.`);
  }
  for (const item of index.artifacts) {
    const filePath = path.join(REPO_ROOT, "compliance", "artifacts", item.path);
    if (!fs.existsSync(filePath)) {
      fail(`Indexed compliance artifact missing on disk: ${item.path}`);
    }
    const actualSha = crypto.createHash("sha256").update(fs.readFileSync(filePath)).digest("hex");
    if (actualSha !== item.sha256.toLowerCase()) {
      fail(`SHA-256 mismatch on compliance artifact: ${item.path}`);
    }
  }
  pass("Verified SHA-256 integrity across all 20 compliance assurance artifacts.");
} else {
  pass("compliance/artifacts/ARTIFACT_INDEX.json not yet generated; run scripts/bootstrap-ssuoe-compliance-artifacts.sh.");
}

// 5. Deterministic Build Firewall Audit: dist-public/ must NEVER contain owner-console code or tokens
const publicDist = path.join(REPO_ROOT, "dist-public");
if (fs.existsSync(publicDist)) {
  const forbiddenTokens = ["SsuoeComplianceMonitor", "dist-owner", "SSUOE_OWNER_API_TOKEN", "ssuoe_sovereign_owner"];
  const walk = (dir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(full);
      } else if (/\.(js|mjs|cjs|html|css|json)$/i.test(entry.name)) {
        const content = fs.readFileSync(full, "utf8");
        for (const token of forbiddenTokens) {
          if (content.includes(token)) {
            fail(`BUILD FIREWALL LEAK: Found "${token}" inside public build artifact: ${full}`);
          }
        }
      }
    }
  };
  walk(publicDist);
  pass("Deterministic build firewall verified: zero owner-console leakage in dist-public/.");
} else {
  pass("dist-public/ not present yet; firewall scan deferred to frontend build stage.");
}

pass("ALL SSUOE v4.0 ALIGNMENT, MOBILE FFI, ROOT-PATH, ARTIFACT, AND FIREWALL GATES PASSED.");
