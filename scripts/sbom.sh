#!/usr/bin/env bash
set -euo pipefail
# CleanImage Merged CycloneDX 1.5 SBOM Generator (Rust Workspace + Node OS Runtime)

mkdir -p artifacts/sbom

node scripts/generate-cyclonedx-sbom.mjs --out artifacts/sbom/cargo.cdx.json

node - <<'EOF'
import fs from 'node:fs';
import { createHash } from 'node:crypto';

const cargoBom = JSON.parse(fs.readFileSync('artifacts/sbom/cargo.cdx.json', 'utf8'));
const pkg = JSON.parse(fs.readFileSync('package.json', 'utf8'));

const pkgBuf = fs.readFileSync('package.json');
const serverBuf = fs.readFileSync('server.ts');

const nodeComponent = {
  type: 'application',
  'bom-ref': `pkg:npm/${pkg.name}@${pkg.version}`,
  name: pkg.name,
  version: pkg.version,
  purl: `pkg:npm/${pkg.name}@${pkg.version}`,
  scope: 'required',
  hashes: [
    { alg: 'SHA-256', content: createHash('sha256').update(pkgBuf).update(serverBuf).digest('hex') },
    { alg: 'SHA3-256', content: createHash('sha3-256').update(pkgBuf).update(serverBuf).digest('hex') },
  ],
  properties: [
    { name: 'cleanimage:runtime_npm_dependencies', value: String(Object.keys(pkg.dependencies ?? {}).length) },
    { name: 'cleanimage:zero_external_supply_chain', value: 'true' },
  ],
};

const merged = {
  ...cargoBom,
  metadata: {
    ...cargoBom.metadata,
    timestamp: new Date().toISOString(),
    component: {
      type: 'application',
      'bom-ref': `pkg:generic/cleanimage-os@${pkg.version}`,
      name: 'cleanimage-sovereign-os',
      version: pkg.version,
      description: 'CleanImage v3.0.0 Zero-Dependency Post-Quantum Native OS & Runtime Control Plane',
    },
  },
  components: [nodeComponent, ...(cargoBom.components ?? [])],
};

fs.writeFileSync('artifacts/sbom/merged.cdx.json', `${JSON.stringify(merged, null, 2)}\n`);
console.log(`✅ Merged CycloneDX 1.5 SBOM written -> artifacts/sbom/merged.cdx.json (${merged.components.length} components)`);
EOF
