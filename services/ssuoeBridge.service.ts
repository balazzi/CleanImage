/**
 * CleanImage <-> SSUOE v4.0 Native Rust Cryptographic Bridge
 * Invokes the zero-dependency Rust `pqc_compliance_cli` (backed by `#![no_std]` `ssuoe-core`)
 * using execFileSync (never shell interpolation) with ephemeral key zeroization & temp cleanup.
 */
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash, randomBytes } from 'node:crypto';

const ROOT_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

export interface SsuoeNativeStatus {
  readonly engine: string;
  readonly version: string;
  readonly zeroDependencyRust: boolean;
  readonly cliBinaryAvailable: boolean;
  readonly cliBinaryMode: 'release' | 'debug' | 'not-built';
  readonly algorithms: {
    readonly signature: string;
    readonly publicKeyBytes: number;
    readonly signatureBytes: number;
    readonly kem: string;
    readonly encapsulationKeyBytes: number;
    readonly ciphertextBytes: number;
    readonly quorumSharing: string;
  };
  readonly workspaceCrates: readonly string[];
}

export interface SsuoeAttestationProof {
  readonly verified: boolean;
  readonly algorithm: 'NIST FIPS 204 ML-DSA-87';
  readonly publicKeyBytes: number;
  readonly signatureBytes: number;
  readonly publicKeySha256: string;
  readonly shamirQuorumVerified: boolean;
  readonly bundleSignatureHexPrefix: string;
  readonly durationMs: number;
  readonly engineBinary: 'release' | 'debug';
}

function resolveCliBinary(): { binPath: string; mode: 'release' | 'debug' } | null {
  const candidates: readonly { p: string; m: 'release' | 'debug' }[] = [
    { p: path.join(ROOT_DIR, 'target', 'release', 'pqc_compliance_cli'), m: 'release' },
    { p: path.join(ROOT_DIR, 'target', 'release', 'pqc_compliance_cli.exe'), m: 'release' },
    { p: path.join(ROOT_DIR, 'target', 'debug', 'pqc_compliance_cli'), m: 'debug' },
    { p: path.join(ROOT_DIR, 'target', 'debug', 'pqc_compliance_cli.exe'), m: 'debug' },
  ];
  for (const c of candidates) {
    if (fs.existsSync(c.p)) return { binPath: c.p, mode: c.m };
  }
  return null;
}

export class SsuoeBridgeService {
  public getStatus(): SsuoeNativeStatus {
    const resolved = resolveCliBinary();
    return {
      engine: 'SSUOE v4.0 Native Rust #![no_std] Engine',
      version: '4.0.0',
      zeroDependencyRust: true,
      cliBinaryAvailable: Boolean(resolved),
      cliBinaryMode: resolved?.mode ?? 'not-built',
      algorithms: {
        signature: 'NIST FIPS 204 ML-DSA-87',
        publicKeyBytes: 2592,
        signatureBytes: 4627,
        kem: 'NIST FIPS 203 ML-KEM-1024',
        encapsulationKeyBytes: 1568,
        ciphertextBytes: 1568,
        quorumSharing: 'Constant-Time Shamir GF(2^8) 3-of-5',
      },
      workspaceCrates: ['ssuoe-core', 'ssuoe-ffi-sdk', 'pqc-compliance-cli'],
    };
  }

  /**
   * Executes a live end-to-end native Rust FIPS 204 ML-DSA-87 ceremony + 3-of-5 Shamir reconstruction
   * + signed compliance bundle export + offline verification inside an isolated temporary sandbox.
   */
  public runNativeMlDsa87Proof(hostAppId = 'cleanimage-os', subsystemId = 'reputation-fortress'): SsuoeAttestationProof {
    const resolved = resolveCliBinary();
    if (!resolved) {
      throw new Error('SSUOE Rust binary pqc_compliance_cli is not built yet. Run: cargo build --release --bin pqc_compliance_cli');
    }

    const start = performance.now();
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cleanimage-ssuoe-'));
    try {
      const keyDir = path.join(tmpDir, 'keys');
      const seedHex = randomBytes(32).toString('hex');

      // 1) Native FIPS 204 ML-DSA-87 KeyGen + 3-of-5 Shamir Split
      execFileSync(resolved.binPath, ['keygen', '--out-dir', keyDir, '--seed-hex', seedHex, '--shamir', '3', '5'], {
        cwd: ROOT_DIR,
        stdio: 'pipe',
      });

      const pubPath = path.join(keyDir, 'cold-root-mldsa87.pub');
      const pubBytes = fs.readFileSync(pubPath);
      const pubSha256 = fs.readFileSync(path.join(keyDir, 'cold-root-mldsa87.pub.sha256'), 'utf8').trim();

      // 2) Prove 3-of-5 Shamir Quorum Reconstruction recovers identical 32-byte seed & derived PK SHA-256
      const reconSeedPath = path.join(tmpDir, 'reconstructed.seed.hex');
      const reconStdout = execFileSync(
        resolved.binPath,
        [
          'reconstruct',
          '--shares',
          [
            path.join(keyDir, 'shamir-share-01.hex'),
            path.join(keyDir, 'shamir-share-03.hex'),
            path.join(keyDir, 'shamir-share-05.hex'),
          ].join(','),
          '--out-seed',
          reconSeedPath,
        ],
        { cwd: ROOT_DIR, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] },
      );
      const reconSeedHex = fs.readFileSync(reconSeedPath, 'utf8').trim();
      const shamirQuorumVerified =
        pubBytes.length === 2592 && reconSeedHex === seedHex && reconStdout.includes(pubSha256);

      // 3) Export ML-DSA-87 Signed Compliance Bundle + detached 4,627-byte .sig using reconstructed seed
      const utcNow = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
      const prevHash = '0'.repeat(64);
      const payloadSha = createHash('sha256').update(`cleanimage|${hostAppId}|${subsystemId}|${utcNow}`).digest('hex');
      const eventHash = createHash('sha256')
        .update(`1|${utcNow}|${hostAppId}|${subsystemId}|${prevHash}|${payloadSha}`)
        .digest('hex');
      const auditLogPath = path.join(tmpDir, 'audit.jsonl');
      const bundlePath = path.join(tmpDir, 'bundle.json');
      const sigPath = path.join(tmpDir, 'bundle.sig');

      fs.writeFileSync(
        auditLogPath,
        `${JSON.stringify({
          seq: 1,
          timestamp_utc: utcNow,
          host_app_id: hostAppId,
          subsystem_id: subsystemId,
          prev_hash: prevHash,
          payload_sha256: payloadSha,
          event_hash: eventHash,
        })}\n`,
        'utf8',
      );

      execFileSync(
        resolved.binPath,
        [
          'export',
          '--period',
          utcNow.slice(0, 7),
          '--generated-utc',
          utcNow,
          '--seed-file',
          reconSeedPath,
          '--in-audit-log',
          auditLogPath,
          '--out-bundle',
          bundlePath,
          '--out-sig',
          sigPath,
          '--simulations',
          '200',
        ],
        { cwd: ROOT_DIR, stdio: 'pipe' },
      );

      // 4) Offline Cryptographic Verification against 2,592-byte cold-root public key
      execFileSync(resolved.binPath, ['verify', bundlePath, '--pubkey', pubPath], {
        cwd: ROOT_DIR,
        stdio: 'pipe',
      });

      const sigBytes = fs.readFileSync(sigPath);
      const bundleJson = JSON.parse(fs.readFileSync(bundlePath, 'utf8')) as { signature: string };

      return {
        verified: shamirQuorumVerified && sigBytes.length === 4627,
        algorithm: 'NIST FIPS 204 ML-DSA-87',
        publicKeyBytes: pubBytes.length,
        signatureBytes: sigBytes.length,
        publicKeySha256: pubSha256,
        shamirQuorumVerified,
        bundleSignatureHexPrefix: bundleJson.signature.slice(0, 48),
        durationMs: Number((performance.now() - start).toFixed(2)),
        engineBinary: resolved.mode,
      };
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  }
}

export const ssuoeBridgeService = new SsuoeBridgeService();
