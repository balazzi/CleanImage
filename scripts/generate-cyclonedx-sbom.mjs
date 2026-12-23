#!/usr/bin/env node
/**
 * SSUOE v4.0 — Deterministic Zero-Dependency CycloneDX 1.5 SBOM Generator
 * Reads Cargo workspace metadata from REPO_ROOT and emits a compliant CycloneDX 1.5 JSON BOM.
 */
import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, "..");

const args = process.argv.slice(2);
let outPath = "";
let timestamp = new Date().toISOString().replace(/\.\d{3}Z$/, "Z");

for (let i = 0; i < args.length; i += 1) {
  if (args[i] === "--out" && args[i + 1]) {
    outPath = args[i + 1];
    i += 1;
  } else if (args[i] === "--timestamp" && args[i + 1]) {
    timestamp = args[i + 1];
    i += 1;
  }
}

if (!outPath) {
  console.error("Usage: node scripts/generate-cyclonedx-sbom.mjs --out <PATH> [--timestamp <ISO8601>]");
  process.exit(2);
}

const rawMeta = execFileSync(
  "cargo",
  ["metadata", "--format-version", "1", "--manifest-path", path.join(REPO_ROOT, "Cargo.toml")],
  { cwd: REPO_ROOT, encoding: "utf8", maxBuffer: 32 * 1024 * 1024 }
);

const metadata = JSON.parse(rawMeta);
const packages = [...metadata.packages].sort((a, b) =>
  `${a.name}@${a.version}`.localeCompare(`${b.name}@${b.version}`)
);

const components = packages.map((pkg) => {
  const isWorkspaceMember = metadata.workspace_members.includes(pkg.id);
  const comp = {
    type: pkg.targets.some((t) => t.kind.includes("bin")) ? "application" : "library",
    "bom-ref": `pkg:cargo/${pkg.name}@${pkg.version}`,
    name: pkg.name,
    version: pkg.version,
    purl: `pkg:cargo/${pkg.name}@${pkg.version}`,
    scope: "required",
    properties: [
      { name: "ssuoe:workspace_member", value: String(isWorkspaceMember) },
      { name: "ssuoe:edition", value: String(pkg.edition ?? "2021") },
    ],
  };
  if (pkg.license) {
    comp.licenses = [{ expression: pkg.license }];
  }
  return comp;
});

const serialSeed = crypto
  .createHash("sha256")
  .update(`ssuoe-v4-sbom:${timestamp}:${components.map((c) => c["bom-ref"]).join(",")}`)
  .digest("hex");
const uuid = [
  serialSeed.slice(0, 8),
  serialSeed.slice(8, 12),
  `4${serialSeed.slice(13, 16)}`,
  `a${serialSeed.slice(17, 20)}`,
  serialSeed.slice(20, 32),
].join("-");

const bom = {
  bomFormat: "CycloneDX",
  specVersion: "1.5",
  serialNumber: `urn:uuid:${uuid}`,
  version: 1,
  metadata: {
    timestamp,
    component: {
      type: "framework",
      "bom-ref": "pkg:cargo/ssuoe-v4-workspace@4.0.0",
      name: "ssuoe-v4-universal-orchestrator",
      version: "4.0.0",
      description: "SSUOE v4.0 Domain-Agnostic Universal Orchestrator Engine",
    },
  },
  components,
};

const resolvedOut = path.isAbsolute(outPath) ? outPath : path.resolve(REPO_ROOT, outPath);
fs.mkdirSync(path.dirname(resolvedOut), { recursive: true });
fs.writeFileSync(resolvedOut, `${JSON.stringify(bom, null, 2)}\n`, "utf8");
console.log(`[SBOM][PASS] Wrote CycloneDX 1.5 SBOM (${components.length} components) -> ${resolvedOut}`);
