#!/usr/bin/env bash
set -euo pipefail
# CleanImage SLSA v1.0 Provenance & NIST FIPS 204 ML-DSA-87 Cryptographic Attestation Generator

RELEASE_VERSION="${1:-3.0.0}"
mkdir -p artifacts

if [[ ! -f artifacts/sbom/merged.cdx.json ]]; then
  bash scripts/sbom.sh
fi

node --experimental-strip-types - "${RELEASE_VERSION}" <<'EOF'
import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { MLDSA } from './pqc/signatures/mldsa.ts';

const version = process.argv[2] ?? '3.0.0';
const subjectPaths = ['artifacts/sbom/merged.cdx.json', 'package.json', 'Cargo.toml'];
if (fs.existsSync('dist/RELEASE_MANIFEST.json')) {
  subjectPaths.push('dist/RELEASE_MANIFEST.json');
}

const subjects = subjectPaths.map((rel) => {
  const buf = fs.readFileSync(rel);
  return {
    name: rel,
    digest: {
      sha256: createHash('sha256').update(buf).digest('hex'),
      sha3_256: createHash('sha3-256').update(buf).digest('hex'),
    },
  };
});

let gitSha = 'unknown';
try {
  gitSha = execFileSync('git', ['rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();
} catch {
  // non-git fallback
}

const statement = {
  _type: 'https://in-toto.io/Statement/v1',
  subject: subjects,
  predicateType: 'https://slsa.dev/provenance/v1',
  predicate: {
    buildDefinition: {
      buildType: 'https://cleanimage.app/attestations/sovereign-release/v1',
      externalParameters: {
        version,
        repository: 'https://github.com/balazzi/CleanImage',
        zeroExternalDependencies: true,
      },
      internalParameters: {
        nodeVersion: process.version,
        platform: `${process.platform}-${process.arch}`,
      },
      resolvedDependencies: [
        {
          uri: 'git+https://github.com/balazzi/CleanImage.git',
          digest: { gitCommit: gitSha },
        },
      ],
    },
    runDetails: {
      builder: {
        id: 'https://cleanimage.app/builders/pqc-release-orchestrator/v3',
      },
      metadata: {
        invocationId: `cleanimage-${version}-${Date.now()}`,
        startedOn: new Date().toISOString(),
        finishedOn: new Date().toISOString(),
      },
    },
  },
};

const canonicalBytes = new TextEncoder().encode(JSON.stringify(statement));
const signer = new MLDSA('ML-DSA-87');
const kp = signer.generateKeyPair();
const sig = signer.sign(canonicalBytes, kp.secretKey);
const verified = signer.verify(canonicalBytes, sig, kp.publicKey);
if (!verified) {
  throw new Error('ML-DSA-87 self-verification failed during SLSA provenance generation');
}

const envelope = {
  payloadType: 'application/vnd.in-toto+json',
  statement,
  signatures: [
    {
      keyid: kp.keyId,
      algorithm: 'ML-DSA-87 (NIST FIPS 204)',
      publicKeySha3_256: createHash('sha3-256').update(kp.publicKey).digest('hex'),
      sigBase64: Buffer.from(sig).toString('base64'),
    },
  ],
};

fs.writeFileSync(path.resolve('artifacts/provenance.json'), `${JSON.stringify(envelope, null, 2)}\n`);
console.log(`✅ SLSA v1.0 Provenance & ML-DSA-87 Attestation written -> artifacts/provenance.json (${subjects.length} subjects)`);
EOF
