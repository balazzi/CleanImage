/**
 * CleanImage <-> SSUOE v4.0 Complete Native Rust & C-ABI Cryptographic Bridge
 *
 * Bridges CleanImage directly to:
 *  - Zero-dependency Rust `#![no_std]` `pqc_compliance_cli` (FIPS 204 ML-DSA-87, FIPS 203 ML-KEM-1024,
 *    Constant-Time Shamir GF(256), `#![no_std]` Hash-Chained Ring Buffer, Deterministic Monte Carlo VaR/CVaR)
 *  - Compiled C-ABI & Android JNI native library (`libssuoe_ffi_sdk.so` / `.a`) + C11 harness (`ssuoe_c_abi_smoke`)
 *  - 20 SHA-256-indexed SSUOE compliance assurance artifacts + CycloneDX 1.5 SBOM
 *  - In-process hash-chained SSUOE Universal Attestation telemetry ring buffer
 *
 * All native invocations use execFileSync (never shell interpolation) with automatic temp cleanup.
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
  readonly artifacts: {
    readonly cAbiSharedLibAvailable: boolean;
    readonly cAbiStaticLibAvailable: boolean;
    readonly coreRlibAvailable: boolean;
    readonly cAbiSmokeHarnessAvailable: boolean;
    readonly clientSdkCompiled: boolean;
    readonly complianceArtifactsIndexed: number;
    readonly sbomAvailable: boolean;
  };
  readonly algorithms: {
    readonly signature: string;
    readonly publicKeyBytes: number;
    readonly signatureBytes: number;
    readonly kem: string;
    readonly encapsulationKeyBytes: number;
    readonly ciphertextBytes: number;
    readonly quorumSharing: string;
    readonly riskEngine: string;
    readonly ringBuffer: string;
  };
  readonly telemetryLedgerDepth: number;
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

export interface SsuoeMlKem1024Proof {
  readonly algorithm: string;
  readonly nistCategory: number;
  readonly encapsulationKeyBytes: number;
  readonly decapsulationKeyBytes: number;
  readonly ciphertextBytes: number;
  readonly sharedSecretBytes: number;
  readonly sharedSecretMatch: boolean;
  readonly implicitRejectionVerified: boolean;
  readonly ekSha256: string;
  readonly ctSha256: string;
  readonly sharedSecretSha256: string;
  readonly durationMs: number;
  readonly engineBinary: 'release' | 'debug';
}

export interface SsuoeRingBufferProof {
  readonly hostAppId: string;
  readonly capacity: number;
  readonly pushed: number;
  readonly resident: number;
  readonly evicted: number;
  readonly chainIntegrityVerified: boolean;
  readonly lastEventHash: string;
  readonly durationMs: number;
}

export interface SsuoeMonteCarloVarResult {
  readonly engine: string;
  readonly confidenceBps: number;
  readonly simulations: number;
  readonly exposureCents: number;
  readonly volatilityBps: number;
  readonly var99Cents: number;
  readonly cvar99Cents: number;
  readonly var99Usd: number;
  readonly cvar99Usd: number;
  readonly seedHex: string;
  readonly durationMs: number;
}

export interface SsuoeCAbiProof {
  readonly executed: boolean;
  readonly cAbiAlignment: boolean;
  readonly pubkeySha256: string;
  readonly envelopeBytes: number;
  readonly mldsa87Sealed: boolean;
  readonly sharedLibraryPath: string;
  readonly durationMs: number;
}

export interface SsuoeUniversalEnvelope {
  readonly schema: string;
  readonly tenantId: string;
  readonly hostAppId: string;
  readonly subsystemId: string;
  readonly nodeId: string;
  readonly prevEventHash: string;
  readonly eventHash: string;
  readonly timestampUnix: number;
  readonly pubkeySha256: string;
  readonly signatureBytes: number;
  readonly mldsa87SigHexPrefix: string;
  readonly verified: boolean;
}

export interface SsuoeComplianceSummary {
  readonly indexSchema: string;
  readonly totalArtifacts: number;
  readonly verifiedCount: number;
  readonly allHashesVerified: boolean;
  readonly sbomFormat: string | null;
  readonly sbomSpecVersion: string | null;
  readonly sbomComponentCount: number;
  readonly artifacts: readonly { path: string; sha256: string; verified: boolean }[];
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

function resolveFirstExisting(relPaths: readonly string[]): string | null {
  for (const rel of relPaths) {
    const full = path.join(ROOT_DIR, rel);
    if (fs.existsSync(full)) return full;
  }
  return null;
}

export class SsuoeBridgeService {
  private readonly telemetryLedger: SsuoeUniversalEnvelope[] = [];
  private readonly maxTelemetryLedger = 128;
  private lastEventHash = '0'.repeat(64);
  private readonly ephemeralSessionSeedHex = randomBytes(32).toString('hex');

  public getStatus(): SsuoeNativeStatus {
    const resolved = resolveCliBinary();
    const sharedLib = resolveFirstExisting([
      'target/release/libssuoe_ffi_sdk.so',
      'target/release/libssuoe_ffi_sdk.dylib',
      'target/release/ssuoe_ffi_sdk.dll',
    ]);
    const staticLib = resolveFirstExisting([
      'target/release/libssuoe_ffi_sdk.a',
      'target/release/ssuoe_ffi_sdk.lib',
    ]);
    const coreRlib = resolveFirstExisting(['target/release/libssuoe_core.rlib']);
    const cAbiSmoke = resolveFirstExisting([
      'target/release/ssuoe_c_abi_smoke',
      'target/release/ssuoe_c_abi_smoke.exe',
    ]);
    const sdkCompiled = fs.existsSync(path.join(ROOT_DIR, 'packages', 'ssuoe-client-sdk', 'dist', 'index.js'));
    const sbomExists = fs.existsSync(path.join(ROOT_DIR, 'dist', 'sbom-cyclonedx-1.5.json'));

    let indexedCount = 0;
    const indexPath = path.join(ROOT_DIR, 'compliance', 'artifacts', 'ARTIFACT_INDEX.json');
    if (fs.existsSync(indexPath)) {
      try {
        const parsed = JSON.parse(fs.readFileSync(indexPath, 'utf8')) as { total_artifacts?: number };
        indexedCount = Number(parsed.total_artifacts ?? 0);
      } catch {
        indexedCount = 0;
      }
    }

    return {
      engine: 'SSUOE v4.0 Native Rust #![no_std] Engine',
      version: '4.0.0',
      zeroDependencyRust: true,
      cliBinaryAvailable: Boolean(resolved),
      cliBinaryMode: resolved?.mode ?? 'not-built',
      artifacts: {
        cAbiSharedLibAvailable: Boolean(sharedLib),
        cAbiStaticLibAvailable: Boolean(staticLib),
        coreRlibAvailable: Boolean(coreRlib),
        cAbiSmokeHarnessAvailable: Boolean(cAbiSmoke),
        clientSdkCompiled: sdkCompiled,
        complianceArtifactsIndexed: indexedCount,
        sbomAvailable: sbomExists,
      },
      algorithms: {
        signature: 'NIST FIPS 204 ML-DSA-87',
        publicKeyBytes: 2592,
        signatureBytes: 4627,
        kem: 'NIST FIPS 203 ML-KEM-1024',
        encapsulationKeyBytes: 1568,
        ciphertextBytes: 1568,
        quorumSharing: 'Constant-Time Shamir GF(2^8) 3-of-5',
        riskEngine: 'Deterministic SHAKE256 + Irwin-Hall(12) Monte Carlo VaR/CVaR',
        ringBuffer: '#![no_std] Bounded SHA-256 Hash-Chained SupervisorRingBuffer',
      },
      telemetryLedgerDepth: this.telemetryLedger.length,
      workspaceCrates: ['ssuoe-core', 'ssuoe-ffi-sdk', 'pqc-compliance-cli'],
    };
  }

  /**
   * 1) Live end-to-end native Rust FIPS 204 ML-DSA-87 ceremony + 3-of-5 Shamir reconstruction
   *    + signed compliance bundle export + offline verification.
   */
  public runNativeMlDsa87Proof(hostAppId = 'cleanimage-os', subsystemId = 'reputation-fortress'): SsuoeAttestationProof {
    const resolved = resolveCliBinary();
    if (!resolved) {
      throw new Error('SSUOE Rust binary pqc_compliance_cli is not built yet. Run: npm run ssuoe:rust:build');
    }

    const start = performance.now();
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cleanimage-ssuoe-'));
    try {
      const keyDir = path.join(tmpDir, 'keys');
      const seedHex = randomBytes(32).toString('hex');

      execFileSync(resolved.binPath, ['keygen', '--out-dir', keyDir, '--seed-hex', seedHex, '--shamir', '3', '5'], {
        cwd: ROOT_DIR,
        stdio: 'pipe',
      });

      const pubPath = path.join(keyDir, 'cold-root-mldsa87.pub');
      const pubBytes = fs.readFileSync(pubPath);
      const pubSha256 = fs.readFileSync(path.join(keyDir, 'cold-root-mldsa87.pub.sha256'), 'utf8').trim();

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

  /**
   * 2) Live native Rust FIPS 203 ML-KEM-1024 KeyGen + Encaps + Decaps + FO Implicit Rejection proof.
   */
  public runNativeMlKem1024Exchange(): SsuoeMlKem1024Proof {
    const resolved = resolveCliBinary();
    if (!resolved) {
      throw new Error('SSUOE Rust binary pqc_compliance_cli is not built yet. Run: npm run ssuoe:rust:build');
    }
    const start = performance.now();
    const out = execFileSync(
      resolved.binPath,
      [
        'kem-exchange',
        '--seed-d',
        randomBytes(32).toString('hex'),
        '--seed-z',
        randomBytes(32).toString('hex'),
        '--seed-m',
        randomBytes(32).toString('hex'),
      ],
      { cwd: ROOT_DIR, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] },
    ).trim();

    const parsed = JSON.parse(out) as {
      algorithm: string;
      nist_category: number;
      encapsulation_key_bytes: number;
      decapsulation_key_bytes: number;
      ciphertext_bytes: number;
      shared_secret_bytes: number;
      shared_secret_match: boolean;
      implicit_rejection_verified: boolean;
      ek_sha256: string;
      ct_sha256: string;
      shared_secret_sha256: string;
    };

    return {
      algorithm: parsed.algorithm,
      nistCategory: parsed.nist_category,
      encapsulationKeyBytes: parsed.encapsulation_key_bytes,
      decapsulationKeyBytes: parsed.decapsulation_key_bytes,
      ciphertextBytes: parsed.ciphertext_bytes,
      sharedSecretBytes: parsed.shared_secret_bytes,
      sharedSecretMatch: parsed.shared_secret_match,
      implicitRejectionVerified: parsed.implicit_rejection_verified,
      ekSha256: parsed.ek_sha256,
      ctSha256: parsed.ct_sha256,
      sharedSecretSha256: parsed.shared_secret_sha256,
      durationMs: Number((performance.now() - start).toFixed(2)),
      engineBinary: resolved.mode,
    };
  }

  /**
   * 3) Live native Rust `#![no_std]` SupervisorRingBuffer wraparound & SHA-256 hash-chain proof.
   */
  public runNativeRingBufferProof(hostAppId = 'cleanimage-os', events = 24): SsuoeRingBufferProof {
    const resolved = resolveCliBinary();
    if (!resolved) {
      throw new Error('SSUOE Rust binary pqc_compliance_cli is not built yet. Run: npm run ssuoe:rust:build');
    }
    const clampedEvents = Math.max(1, Math.min(4096, Math.floor(events)));
    const start = performance.now();
    const out = execFileSync(
      resolved.binPath,
      ['ring-buffer-prove', '--host-app', hostAppId, '--events', String(clampedEvents)],
      { cwd: ROOT_DIR, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] },
    ).trim();

    const parsed = JSON.parse(out) as {
      host_app_id: string;
      capacity: number;
      pushed: number;
      resident: number;
      evicted: number;
      chain_integrity_verified: boolean;
      last_event_hash: string;
    };

    return {
      hostAppId: parsed.host_app_id,
      capacity: parsed.capacity,
      pushed: parsed.pushed,
      resident: parsed.resident,
      evicted: parsed.evicted,
      chainIntegrityVerified: parsed.chain_integrity_verified,
      lastEventHash: parsed.last_event_hash,
      durationMs: Number((performance.now() - start).toFixed(2)),
    };
  }

  /**
   * 4) Live native Rust bit-exact SHAKE256 + Irwin-Hall(12) Monte Carlo 99% VaR / CVaR simulation.
   */
  public runNativeMonteCarloVar(opts?: {
    exposureCents?: number;
    volatilityBps?: number;
    simulations?: number;
    seedLabel?: string;
  }): SsuoeMonteCarloVarResult {
    const resolved = resolveCliBinary();
    if (!resolved) {
      throw new Error('SSUOE Rust binary pqc_compliance_cli is not built yet. Run: npm run ssuoe:rust:build');
    }
    const exposureCents = Math.max(100, Math.floor(opts?.exposureCents ?? 250_000_000));
    const volatilityBps = Math.max(10, Math.min(10_000, Math.floor(opts?.volatilityBps ?? 325)));
    const simulations = Math.max(100, Math.min(200_000, Math.floor(opts?.simulations ?? 2_000)));
    const seedHex = createHash('sha256')
      .update(opts?.seedLabel ?? 'cleanimage-reputation-financial-var-v4')
      .digest('hex');

    const start = performance.now();
    const out = execFileSync(
      resolved.binPath,
      [
        'var-simulate',
        '--exposure-cents',
        String(exposureCents),
        '--volatility-bps',
        String(volatilityBps),
        '--simulations',
        String(simulations),
        '--seed-hex',
        seedHex,
      ],
      { cwd: ROOT_DIR, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] },
    ).trim();

    const parsed = JSON.parse(out) as {
      engine: string;
      confidence_bps: number;
      simulations: number;
      exposure_cents: number;
      volatility_bps: number;
      var_99_cents: number;
      cvar_99_cents: number;
      seed_hex: string;
    };

    return {
      engine: parsed.engine,
      confidenceBps: parsed.confidence_bps,
      simulations: parsed.simulations,
      exposureCents: parsed.exposure_cents,
      volatilityBps: parsed.volatility_bps,
      var99Cents: parsed.var_99_cents,
      cvar99Cents: parsed.cvar_99_cents,
      var99Usd: Number((parsed.var_99_cents / 100).toFixed(2)),
      cvar99Usd: Number((parsed.cvar_99_cents / 100).toFixed(2)),
      seedHex: parsed.seed_hex,
      durationMs: Number((performance.now() - start).toFixed(2)),
    };
  }

  /**
   * 5) Executes the compiled C11 binary linked directly against target/release/libssuoe_ffi_sdk.so.
   */
  public runNativeCAbiSmoke(): SsuoeCAbiProof {
    const harness = resolveFirstExisting([
      'target/release/ssuoe_c_abi_smoke',
      'target/release/ssuoe_c_abi_smoke.exe',
    ]);
    const sharedLib = resolveFirstExisting([
      'target/release/libssuoe_ffi_sdk.so',
      'target/release/libssuoe_ffi_sdk.dylib',
      'target/release/ssuoe_ffi_sdk.dll',
    ]);
    if (!harness || !sharedLib) {
      throw new Error('C-ABI native harness or libssuoe_ffi_sdk shared library not compiled yet.');
    }

    const start = performance.now();
    const out = execFileSync(harness, [], {
      cwd: ROOT_DIR,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    }).trim();

    const parsed = JSON.parse(out) as {
      c_abi_alignment: boolean;
      pubkey_sha256: string;
      envelope_bytes: number;
      mldsa87_sealed: boolean;
    };

    return {
      executed: true,
      cAbiAlignment: parsed.c_abi_alignment,
      pubkeySha256: parsed.pubkey_sha256,
      envelopeBytes: parsed.envelope_bytes,
      mldsa87Sealed: parsed.mldsa87_sealed,
      sharedLibraryPath: path.relative(ROOT_DIR, sharedLib),
      durationMs: Number((performance.now() - start).toFixed(2)),
    };
  }

  /**
   * 6) Seals and appends a live ML-DSA-87 hash-chained Universal Telemetry Attestation envelope.
   */
  public emitAttestedTelemetry(
    hostAppId = 'cleanimage-os',
    subsystemId = 'reputation-fortress',
    payload = 'status=nominal',
  ): SsuoeUniversalEnvelope {
    const resolved = resolveCliBinary();
    if (!resolved) {
      throw new Error('SSUOE Rust binary pqc_compliance_cli is not built yet.');
    }
    const cleanHost = hostAppId.replace(/[^a-z0-9_-]/gi, '').toLowerCase() || 'cleanimage-os';
    const cleanSub = subsystemId.replace(/[^a-z0-9_-]/gi, '').toLowerCase() || 'reputation-fortress';

    const out = execFileSync(
      resolved.binPath,
      [
        'attest-envelope',
        '--host-app',
        cleanHost,
        '--subsystem',
        cleanSub,
        '--tenant',
        'cleanimage-enterprise',
        '--node-id',
        'cleanimage-sovereign-node-01',
        '--prev-hash',
        this.lastEventHash,
        '--payload',
        payload.slice(0, 240),
        '--seed-hex',
        this.ephemeralSessionSeedHex,
      ],
      { cwd: ROOT_DIR, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] },
    ).trim();

    const parsed = JSON.parse(out) as {
      schema: string;
      tenant_id: string;
      host_app_id: string;
      subsystem_id: string;
      node_id: string;
      prev_event_hash: string;
      event_hash: string;
      timestamp_unix: number;
      pubkey_sha256: string;
      signature_bytes: number;
      mldsa87_sig_hex: string;
      verified: boolean;
    };

    const envelope: SsuoeUniversalEnvelope = Object.freeze({
      schema: parsed.schema,
      tenantId: parsed.tenant_id,
      hostAppId: parsed.host_app_id,
      subsystemId: parsed.subsystem_id,
      nodeId: parsed.node_id,
      prevEventHash: parsed.prev_event_hash,
      eventHash: parsed.event_hash,
      timestampUnix: parsed.timestamp_unix,
      pubkeySha256: parsed.pubkey_sha256,
      signatureBytes: parsed.signature_bytes,
      mldsa87SigHexPrefix: parsed.mldsa87_sig_hex.slice(0, 48),
      verified: parsed.verified,
    });

    this.lastEventHash = envelope.eventHash;
    this.telemetryLedger.push(envelope);
    if (this.telemetryLedger.length > this.maxTelemetryLedger) {
      this.telemetryLedger.shift();
    }
    return envelope;
  }

  public getTelemetryLedger(limit = 25): {
    readonly total: number;
    readonly chainContinuityVerified: boolean;
    readonly lastEventHash: string;
    readonly entries: readonly SsuoeUniversalEnvelope[];
  } {
    let chainOk = true;
    for (let i = 1; i < this.telemetryLedger.length; i++) {
      if (this.telemetryLedger[i].prevEventHash !== this.telemetryLedger[i - 1].eventHash) {
        chainOk = false;
        break;
      }
    }
    return {
      total: this.telemetryLedger.length,
      chainContinuityVerified: chainOk,
      lastEventHash: this.lastEventHash,
      entries: this.telemetryLedger.slice(-limit),
    };
  }

  /**
   * 7) Verifies all 20 SHA-256-indexed SSUOE compliance artifacts and CycloneDX 1.5 SBOM on disk.
   */
  public getComplianceArtifactsSummary(): SsuoeComplianceSummary {
    const indexPath = path.join(ROOT_DIR, 'compliance', 'artifacts', 'ARTIFACT_INDEX.json');
    const artifacts: { path: string; sha256: string; verified: boolean }[] = [];
    let indexSchema = 'missing';
    let totalArtifacts = 0;
    let verifiedCount = 0;

    if (fs.existsSync(indexPath)) {
      const idx = JSON.parse(fs.readFileSync(indexPath, 'utf8')) as {
        schema: string;
        total_artifacts: number;
        artifacts: { path: string; sha256: string }[];
      };
      indexSchema = idx.schema;
      totalArtifacts = idx.total_artifacts;
      for (const item of idx.artifacts) {
        const full = path.join(ROOT_DIR, 'compliance', 'artifacts', item.path);
        let ok = false;
        if (fs.existsSync(full)) {
          const actual = createHash('sha256').update(fs.readFileSync(full)).digest('hex');
          ok = actual === item.sha256.toLowerCase();
        }
        if (ok) verifiedCount += 1;
        artifacts.push({ path: item.path, sha256: item.sha256, verified: ok });
      }
    }

    let sbomFormat: string | null = null;
    let sbomSpecVersion: string | null = null;
    let sbomComponentCount = 0;
    const sbomPath = path.join(ROOT_DIR, 'dist', 'sbom-cyclonedx-1.5.json');
    if (fs.existsSync(sbomPath)) {
      const sbom = JSON.parse(fs.readFileSync(sbomPath, 'utf8')) as {
        bomFormat?: string;
        specVersion?: string;
        components?: unknown[];
      };
      sbomFormat = sbom.bomFormat ?? null;
      sbomSpecVersion = sbom.specVersion ?? null;
      sbomComponentCount = Array.isArray(sbom.components) ? sbom.components.length : 0;
    }

    return {
      indexSchema,
      totalArtifacts,
      verifiedCount,
      allHashesVerified: totalArtifacts === 20 && verifiedCount === 20,
      sbomFormat,
      sbomSpecVersion,
      sbomComponentCount,
      artifacts,
    };
  }
}

export const ssuoeBridgeService = new SsuoeBridgeService();
