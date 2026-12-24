/**
 * CleanImage Integration Test Suite #29:
 * OMNI-SOVEREIGN HYPER-SUPERVISOR ENGINE (OSHE v4.0) —
 * Bare-Metal Rust CLI/Bench Bridge, 6-Scenario Chaos Recovery,
 * Zero-Copy SharedArrayBuffer Seqlock Bus, WebGPU WGSL NTT Kernel & Supabase RLS Schema.
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { osheBridgeService } from '../../services/osheBridge.service.ts';
import {
  OSHE_WGSL_NTT_KERNEL,
  OsheZeroCopySeqlockBus,
  detectOsheRuntimeTarget,
} from '../../platform/web/osheBridge.ts';
import { startCleanImageServer } from '../../server.ts';

export async function runOsheBareMetalBridgeIntegrationTest(): Promise<void> {
  // 1. Live Bare-Metal Rust OSHE Cycle Execution
  const cycle = osheBridgeService.executeCycle();
  assert.equal(cycle.activeModulesCount, 55, 'OSHE must report all 55 bare-metal modules active');
  assert.equal(cycle.nativeBinaryExecuted, true, 'Compiled target/release/oshe_cli binary must execute natively');
  assert.equal(cycle.selfCheckPassed, true);
  assert.equal(cycle.qecLogicalClean, true);
  assert.equal(cycle.zkLarsVerified, true);
  assert.equal(cycle.watchdogState, 'HEALTHY');
  assert.ok(Math.abs(cycle.anyonBraidUnitarity - 1.0) < 1e-6, 'Fibonacci Anyon braiding must preserve exact unitarity');
  assert.ok(cycle.quantumPurity > 0.85 && cycle.quantumPurity <= 1.0);
  assert.ok(cycle.sheafCohomologyError < 0.01);

  // 2. Live 6-Scenario Adversarial Chaos Engineering Campaign
  const chaos = osheBridgeService.runChaosCampaign();
  assert.equal(chaos.nativeBinaryExecuted, true);
  assert.equal(chaos.scenariosExecuted, 6);
  assert.equal(chaos.scenariosSurvived, 6);
  assert.equal(chaos.allPassed, true);
  assert.equal(chaos.qecBitflipRecovered, true);
  assert.equal(chaos.canaryTamperHealed, true);
  assert.equal(chaos.splitBrainReconverged, true);
  assert.equal(chaos.synFloodXdpDropped, true);
  assert.equal(chaos.spacelikeReplayBlocked, true);
  assert.equal(chaos.walTamperDetected, true);

  // 3. Silicon Microbenchmark Execution
  const bench = osheBridgeService.runMicroBenchmark();
  assert.equal(bench.nativeBinaryExecuted, true);
  assert.ok(bench.nttAvgNs > 0 && bench.nttAvgNs < 5_000_000);
  assert.ok(bench.closedLoopAvgUs > 0 && bench.closedLoopAvgUs < 50_000);

  // 4. Zero-Copy SharedArrayBuffer Seqlock Ring Bus & WebGPU WGSL NTT Kernel
  const bus = new OsheZeroCopySeqlockBus();
  assert.equal(bus.isSharedMemory, true, 'SharedArrayBuffer must be active in Node 22');
  const seq = bus.publish({
    mlweNorm: cycle.mlweSignatureNorm,
    groundStateEnergy: cycle.groundStateEnergy,
    betti0: cycle.topologicalBetti0,
    betti1: cycle.topologicalBetti1,
    quantumPurity: cycle.quantumPurity,
    sheafError: cycle.sheafCohomologyError,
    reynoldsNumber: cycle.reynoldsNumber,
    timestampMs: 1700000000000,
  });
  assert.ok(seq >= 2);
  const read = bus.readSnapshot();
  assert.equal(read.mlweNorm, cycle.mlweSignatureNorm);
  assert.equal(read.betti0, cycle.topologicalBetti0);
  assert.ok(Math.abs(read.groundStateEnergy - cycle.groundStateEnergy) < 1e-9);
  assert.ok(OSHE_WGSL_NTT_KERNEL.includes('fn ntt_butterfly'));
  assert.equal(detectOsheRuntimeTarget(), 'WASM_PWA_EDGE');

  // 5. Supabase OSHE RLS & Append-Only Migration Audit
  const sqlPath = path.join(process.cwd(), 'supabase', 'migrations', '002_oshe_sovereign_schema.sql');
  const sql = fs.readFileSync(sqlPath, 'utf8');
  assert.ok(sql.includes('ENABLE ROW LEVEL SECURITY'));
  assert.ok(sql.includes('BEFORE UPDATE OR DELETE'));
  assert.ok(sql.includes('sovereign_licenses'));
  assert.ok(sql.includes('sovereign_ip_vault'));

  // 6. Verify Tauri v2 OSHE IPC + build.rs, Electron file: URL Confinement & Cloudflare Worker Hardening
  const tauriBuildRs = path.join(process.cwd(), 'platform', 'tauri', 'build.rs');
  assert.ok(fs.existsSync(tauriBuildRs), 'platform/tauri/build.rs must exist for Tauri v2 builds');
  const tauriMainRs = fs.readFileSync(path.join(process.cwd(), 'platform', 'tauri', 'src', 'main.rs'), 'utf8');
  assert.ok(tauriMainRs.includes('oshe_execute_autonomous_cycle'), 'Tauri must expose oshe_execute_autonomous_cycle');
  assert.ok(tauriMainRs.includes('#![forbid(unsafe_code)]'), 'Tauri host must forbid unsafe code');

  const workerSrc = fs.readFileSync(path.join(process.cwd(), 'edge', 'ssuoe-telemetry-sink', 'src', 'index.ts'), 'utf8');
  assert.ok(workerSrc.includes('timingSafeEqualStr'), 'Cloudflare Worker must use constant-time owner token comparison');
  assert.ok(workerSrc.includes('verifyStripeWebhookSig'), 'Cloudflare Worker must enforce Stripe HMAC-SHA256 replay checks');

  const { createRequire } = await import('node:module');
  const req = createRequire(import.meta.url);
  const { isAllowedDesktopUrl } = req('../../platform/windows/electron-main.cjs') as {
    isAllowedDesktopUrl: (u: string) => boolean;
  };
  assert.equal(isAllowedDesktopUrl('file:///etc/passwd'), false, 'Electron must block arbitrary file: URLs outside public/');
  assert.equal(
    isAllowedDesktopUrl(`file://${path.join(process.cwd(), 'public', 'index.html')}`),
    true,
    'Electron must allow bundled public/index.html fallback',
  );

  // 7. Live HTTP Endpoints (/api/oshe/*, /api/health, /api/stripe/catalog, COEP & Cross-Origin POST CSRF block)
  const { server, port } = await startCleanImageServer(0, '127.0.0.1');
  try {
    const base = `http://127.0.0.1:${port}`;
    const [rStatus, rCycle, rChaos, rBench, rHealth, rCatalog, rCsrf] = await Promise.all([
      fetch(`${base}/api/oshe/status`),
      fetch(`${base}/api/oshe/cycle`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' }),
      fetch(`${base}/api/oshe/chaos`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' }),
      fetch(`${base}/api/oshe/bench`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' }),
      fetch(`${base}/api/health`),
      fetch(`${base}/api/stripe/catalog`),
      fetch(`${base}/api/oshe/cycle`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: 'https://evil-attacker.example' },
        body: '{}',
      }),
    ]);
    assert.equal(rStatus.status, 200);
    assert.equal(rCycle.status, 200);
    assert.equal(rChaos.status, 200);
    assert.equal(rBench.status, 200);
    assert.equal(rHealth.status, 200);
    assert.equal(rCatalog.status, 200);
    assert.equal(rCsrf.status, 403, 'Foreign Origin header on POST must be blocked with 403');
    assert.equal(
      rHealth.headers.get('cross-origin-embedder-policy'),
      'require-corp',
      'COEP: require-corp header must be enforced for browser SharedArrayBuffer isolation',
    );

    const healthJson = (await rHealth.json()) as { status: string; osheModules: number };
    assert.equal(healthJson.status, 'ok');
    assert.equal(healthJson.osheModules, 55);

    const statusJson = (await rStatus.json()) as { totalModules: number; nativeCliAvailable: boolean };
    assert.equal(statusJson.totalModules, 55);
    assert.equal(statusJson.nativeCliAvailable, true);

    const chaosJson = (await rChaos.json()) as { allPassed: boolean; scenariosSurvived: number };
    assert.equal(chaosJson.allPassed, true);
    assert.equal(chaosJson.scenariosSurvived, 6);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}
