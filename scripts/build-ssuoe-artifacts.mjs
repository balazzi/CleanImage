#!/usr/bin/env node
/**
 * CleanImage + SSUOE v4.0 — Zero-Dependency Artifact & Dual-Build Compiler
 *
 * Uses Node.js 22+ built-in `module.stripTypeScriptTypes()` (zero npm dependencies!) to build:
 *   1. packages/ssuoe-client-sdk/dist/{ssuoeTelemetryClient.js,index.js,index.d.ts}
 *   2. dist/sbom-cyclonedx-1.5.json (CycloneDX 1.5 SBOM)
 *   3. dist-public/ (Firewall-isolated Public CleanImageOS PWA + COOP/COEP _headers)
 *   4. dist-owner/  (Sovereign Owner Compliance & SSUOE Console + COOP/COEP _headers)
 *   5. dist/native/ (Compiled Rust pqc_compliance_cli, libssuoe_ffi_sdk.so/.a, C header, SHA256SUMS)
 */
import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import { stripTypeScriptTypes } from "node:module";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, "..");

const args = new Set(process.argv.slice(2));
const sdkOnly = args.has("--sdk-only");

function sha256File(filePath) {
  return crypto.createHash("sha256").update(fs.readFileSync(filePath)).digest("hex");
}

function copyDirRecursive(srcDir, dstDir) {
  fs.mkdirSync(dstDir, { recursive: true });
  for (const entry of fs.readdirSync(srcDir, { withFileTypes: true })) {
    const src = path.join(srcDir, entry.name);
    const dst = path.join(dstDir, entry.name);
    if (entry.isDirectory()) {
      copyDirRecursive(src, dst);
    } else {
      fs.copyFileSync(src, dst);
    }
  }
}

function buildClientSdk() {
  const sdkSrcDir = path.join(REPO_ROOT, "packages", "ssuoe-client-sdk", "src");
  const sdkDistDir = path.join(REPO_ROOT, "packages", "ssuoe-client-sdk", "dist");
  fs.mkdirSync(sdkDistDir, { recursive: true });

  const tsFiles = ["ssuoeTelemetryClient.ts", "index.ts"];
  for (const file of tsFiles) {
    const tsSource = fs.readFileSync(path.join(sdkSrcDir, file), "utf8");
    const jsOut = stripTypeScriptTypes(tsSource, { mode: "strip" });
    const outName = file.replace(/\.ts$/, ".js");
    fs.writeFileSync(path.join(sdkDistDir, outName), jsOut, "utf8");
  }

  // Emit clean TypeScript declarations for downstream TS/Vite consumers
  const dts = [
    "export interface SsuoeHostConfig {",
    "  sinkUrl: string;",
    "  hostAppId: string;",
    "  tenantId: string;",
    "  transportHmacSecret: string;",
    "  maxOfflineBuffer?: number;",
    "  tauriInvoke?: <T>(cmd: string, args: Record<string, unknown>) => Promise<T>;",
    "}",
    "export interface UniversalTelemetryEvent {",
    "  subsystemId: string;",
    "  metrics: Record<string, unknown>;",
    "}",
    "export interface TelemetryDispatchResult {",
    '  status: "ACCEPTED" | "BUFFERED_OFFLINE";',
    "  eventHash?: string;",
    "  r2Key?: string;",
    "}",
    "export declare class SsuoeUniversalClient {",
    "  constructor(config: SsuoeHostConfig);",
    "  emitAttestation(event: UniversalTelemetryEvent): Promise<TelemetryDispatchResult>;",
    "  flushOfflineBuffer(): Promise<{ flushed: number; remaining: number }>;",
    "}",
    "",
  ].join("\n");
  fs.writeFileSync(path.join(sdkDistDir, "index.d.ts"), dts, "utf8");
  console.log("[BUILD-SSUOE][PASS] Built @ssuoe/client-sdk -> packages/ssuoe-client-sdk/dist/ (zero npm deps)");
}

function buildSbom() {
  const sbomOut = path.join(REPO_ROOT, "dist", "sbom-cyclonedx-1.5.json");
  fs.mkdirSync(path.dirname(sbomOut), { recursive: true });
  execFileSync(process.execPath, [path.join(REPO_ROOT, "scripts", "generate-cyclonedx-sbom.mjs"), "--out", sbomOut], {
    cwd: REPO_ROOT,
    stdio: "inherit",
  });
}

function buildDualTargets() {
  const headersSrc = path.join(REPO_ROOT, "apps", "owner-console", "public", "_headers");
  const headersContent = fs.readFileSync(headersSrc, "utf8");

  // 1) dist-public/: Strictly firewall-isolated public CleanImageOS PWA bundle
  const distPublic = path.join(REPO_ROOT, "dist-public");
  fs.rmSync(distPublic, { recursive: true, force: true });
  copyDirRecursive(path.join(REPO_ROOT, "public"), distPublic);
  fs.writeFileSync(path.join(distPublic, "_headers"), headersContent, "utf8");

  // Verify firewall invariant immediately
  const forbidden = ["SsuoeComplianceMonitor", "dist-owner", "SSUOE_OWNER_API_TOKEN", "ssuoe_sovereign_owner"];
  const scan = (dir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) scan(full);
      else if (/\.(js|mjs|cjs|html|css|json)$/i.test(entry.name)) {
        const txt = fs.readFileSync(full, "utf8");
        for (const tok of forbidden) {
          if (txt.includes(tok)) {
            throw new Error(`FIREWALL_VIOLATION: Found forbidden token "${tok}" in ${full}`);
          }
        }
      }
    }
  };
  scan(distPublic);
  console.log("[BUILD-SSUOE][PASS] Built firewall-isolated dist-public/ + COOP/COEP _headers");

  // 2) dist-owner/: Sovereign Owner Console bundle (includes SSUOE compliance index + COOP/COEP _headers)
  const distOwner = path.join(REPO_ROOT, "dist-owner");
  fs.rmSync(distOwner, { recursive: true, force: true });
  fs.mkdirSync(distOwner, { recursive: true });
  fs.writeFileSync(path.join(distOwner, "_headers"), headersContent, "utf8");

  const artifactIndexPath = path.join(REPO_ROOT, "compliance", "artifacts", "ARTIFACT_INDEX.json");
  if (fs.existsSync(artifactIndexPath)) {
    fs.copyFileSync(artifactIndexPath, path.join(distOwner, "compliance-artifact-index.json"));
  }
  const sbomPath = path.join(REPO_ROOT, "dist", "sbom-cyclonedx-1.5.json");
  if (fs.existsSync(sbomPath)) {
    fs.copyFileSync(sbomPath, path.join(distOwner, "sbom-cyclonedx-1.5.json"));
  }

  const ownerHtml = `<!doctype html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>CleanImage + SSUOE v4.0 Sovereign Owner Console</title>
  <style>
    body { margin: 0; background: #040814; color: #e2e8f0; font-family: system-ui, -apple-system, sans-serif; padding: 28px; }
    .card { max-width: 960px; margin: 0 auto 18px; background: #0c1428; border: 1px solid #1e3a5f; border-radius: 14px; padding: 20px; }
    h1 { margin: 0 0 8px; font-size: 1.5rem; color: #38bdf8; }
    code { background: #020617; padding: 2px 6px; border-radius: 6px; color: #34d399; }
    pre { background: #020617; border: 1px solid #1e293b; border-radius: 10px; padding: 14px; overflow: auto; font-size: 12px; color: #a5f3fc; }
    button { background: #0ea5e9; color: #020617; border: 0; border-radius: 8px; padding: 10px 14px; font-weight: 700; cursor: pointer; margin-right: 8px; }
  </style>
</head>
<body>
  <div class="card">
    <h1>CleanImage + SSUOE v4.0 — Sovereign Owner Compliance Console</h1>
    <p>Isolated <code>dist-owner/</code> target with strict COOP/COEP headers. Never bundled into <code>dist-public/</code>.</p>
    <div>
      <button onclick="loadEndpoint('/api/ssuoe/status')">Inspect Native Rust SSUOE Status</button>
      <button onclick="loadEndpoint('/api/ssuoe/compliance')">Inspect 20 Compliance Artifacts &amp; SBOM</button>
      <button onclick="runPost('/api/ssuoe/attest')">Run ML-DSA-87 + Shamir Proof</button>
      <button onclick="runPost('/api/ssuoe/kem')">Run ML-KEM-1024 + FO Rejection</button>
      <button onclick="runPost('/api/ssuoe/var')">Run Monte Carlo 99% VaR/CVaR</button>
    </div>
    <pre id="out">Ready. Connect to CleanImage server API to execute live native Rust proofs.</pre>
  </div>
  <script>
    async function loadEndpoint(url) {
      const r = await fetch(url);
      document.getElementById('out').textContent = JSON.stringify(await r.json(), null, 2);
    }
    async function runPost(url) {
      const r = await fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
      document.getElementById('out').textContent = JSON.stringify(await r.json(), null, 2);
    }
  </script>
</body>
</html>
`;
  fs.writeFileSync(path.join(distOwner, "index.html"), ownerHtml, "utf8");
  console.log("[BUILD-SSUOE][PASS] Built Sovereign Owner target dist-owner/ + COOP/COEP _headers");
}

function stageNativeArtifacts() {
  const nativeDist = path.join(REPO_ROOT, "dist", "native");
  const incDist = path.join(nativeDist, "include");
  fs.mkdirSync(incDist, { recursive: true });

  const candidates = [
    path.join(REPO_ROOT, "target", "release", "pqc_compliance_cli"),
    path.join(REPO_ROOT, "target", "release", "pqc_compliance_cli.exe"),
    path.join(REPO_ROOT, "target", "release", "oshe_cli"),
    path.join(REPO_ROOT, "target", "release", "oshe_cli.exe"),
    path.join(REPO_ROOT, "target", "release", "oshe_bench"),
    path.join(REPO_ROOT, "target", "release", "oshe_bench.exe"),
    path.join(REPO_ROOT, "target", "release", "liboshe_core.so"),
    path.join(REPO_ROOT, "target", "release", "liboshe_core.dylib"),
    path.join(REPO_ROOT, "target", "release", "oshe_core.dll"),
    path.join(REPO_ROOT, "target", "release", "liboshe_core.a"),
    path.join(REPO_ROOT, "target", "release", "libssuoe_ffi_sdk.so"),
    path.join(REPO_ROOT, "target", "release", "libssuoe_ffi_sdk.dylib"),
    path.join(REPO_ROOT, "target", "release", "ssuoe_ffi_sdk.dll"),
    path.join(REPO_ROOT, "target", "release", "libssuoe_ffi_sdk.a"),
    path.join(REPO_ROOT, "target", "release", "ssuoe_ffi_sdk.lib"),
    path.join(REPO_ROOT, "target", "release", "libssuoe_core.rlib"),
    path.join(REPO_ROOT, "target", "release", "ssuoe_c_abi_smoke"),
  ];

  const checksumLines = [];
  for (const src of candidates) {
    if (fs.existsSync(src)) {
      const name = path.basename(src);
      const dst = path.join(nativeDist, name);
      fs.copyFileSync(src, dst);
      checksumLines.push(`${sha256File(dst)}  ${name}`);
    }
  }

  for (const hName of ["ssuoe_ffi_sdk.h", "module.modulemap"]) {
    const src = path.join(REPO_ROOT, "crates", "ssuoe-ffi-sdk", "include", hName);
    if (fs.existsSync(src)) {
      const dst = path.join(incDist, hName);
      fs.copyFileSync(src, dst);
      checksumLines.push(`${sha256File(dst)}  include/${hName}`);
    }
  }

  fs.writeFileSync(path.join(nativeDist, "SHA256SUMS"), `${checksumLines.join("\n")}\n`, "utf8");
  console.log(`[BUILD-SSUOE][PASS] Staged ${checksumLines.length} native Rust/C-ABI artifacts + SHA256SUMS -> dist/native/`);
}

buildClientSdk();
if (!sdkOnly) {
  buildSbom();
  buildDualTargets();
  stageNativeArtifacts();
}
