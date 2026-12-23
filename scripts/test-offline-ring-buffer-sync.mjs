#!/usr/bin/env node
/**
 * SSUOE v4.0 — Automated Offline-to-Online Ring Buffer & ML-DSA-87 Hash-Chain Integration Test
 * Zero external npm dependencies. Runs on Windows Git Bash (MINGW64), Linux, and macOS.
 *
 * Verifies:
 *   Phase 1: Online baseline delivery (seq 1 -> HTTP 202 ACCEPTED)
 *   Phase 2: HTTP 503 outage (seq 2-3) + hard TCP ECONNREFUSED outage (seq 4-5) -> BUFFERED_OFFLINE
 *   Phase 3: Client restart durability + partial flaky reconnect -> flushOfflineBuffer() { flushed: 2, remaining: 2 }
 *   Phase 4: Full reconnect flush (seq 4-5) + online seq 6 + end-to-end hash-chain & ML-DSA-87 CLI proof
 *   Phase 5: Bounded ring-buffer eviction (maxOfflineBuffer: 3 with 5 offline frames)
 */
import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, "..");

const SLUG_RE = /^[a-z0-9][a-z0-9_-]{1,62}$/;
const HEX64_RE = /^[0-9a-fA-F]{64}$/;
const MLDSA87_HEX_RE = /^[0-9a-fA-F]{9254}$/;

function assert(condition, message) {
  if (!condition) {
    console.error(`[OFFLINE-SYNC-TEST][FAIL] ${message}`);
    process.exit(1);
  }
  console.log(`[OFFLINE-SYNC-TEST][PASS] ${message}`);
}

function sha256Hex(input) {
  return crypto.createHash("sha256").update(input, "utf8").digest("hex");
}

function hmacSha256Hex(secret, message) {
  return crypto.createHmac("sha256", secret).update(message, "utf8").digest("hex");
}

function resolveCliBinary() {
  const candidates = [
    path.join(REPO_ROOT, "target", "release", "pqc_compliance_cli.exe"),
    path.join(REPO_ROOT, "target", "release", "pqc_compliance_cli"),
    path.join(REPO_ROOT, "target", "debug", "pqc_compliance_cli.exe"),
    path.join(REPO_ROOT, "target", "debug", "pqc_compliance_cli"),
  ];
  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }
  throw new Error(
    "pqc_compliance_cli binary not found. Build it first with: cargo build --release --bin pqc_compliance_cli"
  );
}

async function loadSsuoeClientClass() {
  const distEntry = path.join(REPO_ROOT, "packages", "ssuoe-client-sdk", "dist", "index.js");
  const tsEntry = path.join(REPO_ROOT, "packages", "ssuoe-client-sdk", "src", "ssuoeTelemetryClient.ts");
  const entry = fs.existsSync(distEntry) ? distEntry : tsEntry;
  const mod = await import(pathToFileURL(entry).href);
  if (typeof mod.SsuoeUniversalClient !== "function") {
    throw new Error(`SsuoeUniversalClient export missing from ${entry}`);
  }
  return mod.SsuoeUniversalClient;
}

function createMockLocalStorage() {
  const store = new Map();
  return {
    getItem: (key) => (store.has(key) ? store.get(key) : null),
    setItem: (key, value) => {
      store.set(String(key), String(value));
    },
    removeItem: (key) => {
      store.delete(String(key));
    },
    clear: () => {
      store.clear();
    },
  };
}

/**
 * Computes the exact hash-chained ledger event_hash expected by crates/pqc-compliance-cli/src/bundle.rs.
 */
function computeCliLedgerEventHash(seq, timestampUtc, hostAppId, subsystemId, prevHash, payloadSha256) {
  return sha256Hex(`${seq}|${timestampUtc}|${hostAppId}|${subsystemId}|${prevHash}|${payloadSha256}`);
}

/**
 * Creates a simulated Tauri v2 / native mobile signer backed by real FIPS 204 ML-DSA-87
 * signatures produced and verified by crates/pqc-compliance-cli.
 */
function createNativeMlDsa87Signer({ cliBin, seedHex, pubkeyPath, pubkeySha256, nodeId, tmpDir }) {
  let prevEventHash = "0".repeat(64);
  let counter = 0;

  return async function mockTauriInvoke(cmd, args) {
    if (cmd !== "ssuoe_sign_host_attestation") {
      throw new Error(`Unexpected Tauri command: ${cmd}`);
    }
    const input = args?.input;
    if (!input) throw new Error("Missing input payload for ssuoe_sign_host_attestation");

    counter += 1;
    const canonicalPayload = {
      host_app_id: input.host_app_id,
      subsystem_id: input.subsystem_id,
      timestamp_unix: input.timestamp_unix,
      prev_event_hash: prevEventHash,
      metrics: input.metrics,
    };

    const payloadBytes = JSON.stringify(canonicalPayload);
    const eventHash = sha256Hex(payloadBytes);

    // Produce a genuine 4,627-byte (9,254-hex) FIPS 204 ML-DSA-87 signature via pqc_compliance_cli
    const utcStr = new Date(input.timestamp_unix * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
    const entryHash = computeCliLedgerEventHash(
      1,
      utcStr,
      input.host_app_id,
      input.subsystem_id,
      "0".repeat(64),
      eventHash
    );
    const singleLogPath = path.join(tmpDir, `frame-${counter}.jsonl`);
    const singleBundlePath = path.join(tmpDir, `frame-${counter}.bundle.json`);

    fs.writeFileSync(
      singleLogPath,
      `${JSON.stringify({
        seq: 1,
        timestamp_utc: utcStr,
        host_app_id: input.host_app_id,
        subsystem_id: input.subsystem_id,
        prev_hash: "0".repeat(64),
        payload_sha256: eventHash,
        event_hash: entryHash,
      })}\n`,
      "utf8"
    );

    execFileSync(
      cliBin,
      [
        "export",
        "--period",
        utcStr.slice(0, 7),
        "--generated-utc",
        utcStr,
        "--seed-hex",
        seedHex,
        "--in-audit-log",
        singleLogPath,
        "--out-bundle",
        singleBundlePath,
        "--simulations",
        "100",
      ],
      { cwd: REPO_ROOT, stdio: "pipe" }
    );

    // Cryptographically verify the generated ML-DSA-87 bundle immediately against the cold key
    execFileSync(cliBin, ["verify", singleBundlePath, "--pubkey", pubkeyPath], {
      cwd: REPO_ROOT,
      stdio: "pipe",
    });

    const signedBundle = JSON.parse(fs.readFileSync(singleBundlePath, "utf8"));

    const envelope = {
      schema: "ssuoe.v4.universal-attestation/1.0",
      tenant_id: input.tenant_id,
      host_app_id: input.host_app_id,
      subsystem_id: input.subsystem_id,
      node_id: nodeId,
      prev_event_hash: prevEventHash,
      event_hash: eventHash,
      timestamp_unix: input.timestamp_unix,
      payload_json: canonicalPayload,
      mldsa87_sig_hex: signedBundle.signature,
      pubkey_sha256: pubkeySha256,
    };

    prevEventHash = eventHash;
    return envelope;
  };
}

/**
 * Local HTTP mock replicating edge/ssuoe-telemetry-sink/src/index.ts validation rules.
 */
function createMockEdgeSink(hmacSecret) {
  let mode = "ONLINE"; // "ONLINE" | "HTTP_503" | "FLAKY_ACCEPT_N"
  let flakyRemainingAccepts = 0;
  const accepted = [];

  const handler = (req, res) => {
    const finish = (status, bodyObj) => {
      res.writeHead(status, {
        "Content-Type": "application/json",
        Connection: "close",
      });
      res.end(JSON.stringify(bodyObj));
    };

    if (req.method !== "POST" || req.url !== "/api/v1/telemetry/ingest") {
      return finish(404, { error: "NOT_FOUND" });
    }

    if (mode === "HTTP_503") {
      return finish(503, { error: "SIMULATED_EDGE_OUTAGE_503" });
    }
    if (mode === "FLAKY_ACCEPT_N") {
      if (flakyRemainingAccepts <= 0) {
        return finish(503, { error: "SIMULATED_FLAKY_DROP_503" });
      }
      flakyRemainingAccepts -= 1;
    }

    let rawBody = "";
    req.setEncoding("utf8");
    req.on("data", (chunk) => {
      rawBody += chunk;
    });
    req.on("end", () => {
      const ts = String(req.headers["x-ssuoe-timestamp"] ?? "");
      const sig = String(req.headers["x-ssuoe-signature"] ?? "");

      const nowSec = Math.floor(Date.now() / 1000);
      const parsedTs = Number(ts);
      if (!ts || !Number.isFinite(parsedTs) || Math.abs(nowSec - parsedTs) > 300) {
        return finish(401, { error: "STALE_TIMESTAMP_WINDOW_EXCEEDED" });
      }

      const expectedSig = hmacSha256Hex(hmacSecret, `${ts}.${rawBody}`);
      const sigValid =
        /^[0-9a-fA-F]{64}$/.test(sig) &&
        crypto.timingSafeEqual(Buffer.from(sig.toLowerCase(), "hex"), Buffer.from(expectedSig, "hex"));
      if (!sigValid) {
        return finish(401, { error: "INVALID_HMAC_TRANSPORT_SIGNATURE" });
      }

      let envl;
      try {
        envl = JSON.parse(rawBody);
      } catch {
        return finish(400, { error: "INVALID_JSON_BODY" });
      }

      if (
        !SLUG_RE.test(envl.host_app_id ?? "") ||
        !SLUG_RE.test(envl.subsystem_id ?? "") ||
        !HEX64_RE.test(envl.event_hash ?? "") ||
        !HEX64_RE.test(envl.prev_event_hash ?? "") ||
        !HEX64_RE.test(envl.pubkey_sha256 ?? "") ||
        !MLDSA87_HEX_RE.test(envl.mldsa87_sig_hex ?? "")
      ) {
        return finish(400, { error: "INVALID_UNIVERSAL_PQC_ENVELOPE" });
      }

      accepted.push({
        receivedAtSec: nowSec,
        transportTimestampSec: parsedTs,
        envelope: envl,
      });

      const dayPrefix = new Date().toISOString().slice(0, 10);
      return finish(202, {
        status: "ACCEPTED",
        r2_key: `telemetry/${envl.host_app_id}/${dayPrefix}/${envl.event_hash}.json`,
        event_hash: envl.event_hash,
      });
    });
  };

  let server = null;
  let boundPort = 0;

  return {
    async start(port = 0) {
      server = http.createServer(handler);
      await new Promise((resolve, reject) => {
        server.once("error", reject);
        server.listen(port, "127.0.0.1", () => {
          boundPort = server.address().port;
          resolve();
        });
      });
      return boundPort;
    },
    async stop() {
      if (!server) return;
      const s = server;
      server = null;
      s.closeAllConnections?.();
      await new Promise((resolve) => s.close(() => resolve()));
    },
    setMode(nextMode, acceptBudget = 0) {
      mode = nextMode;
      flakyRemainingAccepts = acceptBudget;
    },
    getAccepted() {
      return accepted;
    },
    getPort() {
      return boundPort;
    },
  };
}

async function main() {
  const SsuoeUniversalClient = await loadSsuoeClientClass();
  const cliBin = resolveCliBinary();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ssuoe-offline-sync-"));
  const hmacSecret = crypto.randomBytes(32).toString("hex");
  const mockSink = createMockEdgeSink(hmacSecret);

  const mockStorage = createMockLocalStorage();
  globalThis.localStorage = mockStorage;

  try {
    // ------------------------------------------------------------------------
    // SETUP: Provision ephemeral ML-DSA-87 node keypair via Rust CLI
    // ------------------------------------------------------------------------
    const keyDir = path.join(tmpDir, "keys");
    const seedHex = crypto.randomBytes(32).toString("hex");
    execFileSync(cliBin, ["keygen", "--out-dir", keyDir, "--seed-hex", seedHex], {
      cwd: REPO_ROOT,
      stdio: "pipe",
    });
    const pubkeyPath = path.join(keyDir, "cold-root-mldsa87.pub");
    const pubkeySha256 = fs.readFileSync(path.join(keyDir, "cold-root-mldsa87.pub.sha256"), "utf8").trim();

    const port = await mockSink.start(0);
    const sinkUrl = `http://127.0.0.1:${port}`;
    const hostAppId = "universal-offline-host";
    const storageKey = `ssuoe_v4_ring_buffer_${hostAppId}`;

    const nativeSigner = createNativeMlDsa87Signer({
      cliBin,
      seedHex,
      pubkeyPath,
      pubkeySha256,
      nodeId: "edge-node-sync-01",
      tmpDir,
    });

    const client = new SsuoeUniversalClient({
      sinkUrl,
      hostAppId,
      tenantId: "tenant-offline-resilience",
      transportHmacSecret: hmacSecret,
      maxOfflineBuffer: 250,
      tauriInvoke: nativeSigner,
    });

    // ------------------------------------------------------------------------
    // PHASE 1: Online Baseline Delivery (seq 1)
    // ------------------------------------------------------------------------
    const r1 = await client.emitAttestation({
      subsystemId: "core-runtime",
      metrics: { seq: 1, connectivity: "online" },
    });
    assert(
      r1.status === "ACCEPTED" && HEX64_RE.test(r1.eventHash ?? ""),
      `Phase 1: Online event #1 accepted directly (event_hash=${r1.eventHash.slice(0, 16)}...).`
    );
    assert(mockSink.getAccepted().length === 1, "Phase 1: Sink persisted 1 online frame.");

    // ------------------------------------------------------------------------
    // PHASE 2: Simulated Outage (HTTP 503 + Hard TCP ECONNREFUSED)
    // ------------------------------------------------------------------------
    mockSink.setMode("HTTP_503");
    const r2 = await client.emitAttestation({
      subsystemId: "data-pipeline",
      metrics: { seq: 2, outage_type: "http_503" },
    });
    const r3 = await client.emitAttestation({
      subsystemId: "data-pipeline",
      metrics: { seq: 3, outage_type: "http_503" },
    });
    assert(
      r2.status === "BUFFERED_OFFLINE" && r3.status === "BUFFERED_OFFLINE",
      "Phase 2a: Events #2 and #3 buffered offline during HTTP 503 edge outage."
    );

    // Hard disconnect: shut down TCP listener completely (simulating ECONNREFUSED / WAN loss)
    await mockSink.stop();
    const r4 = await client.emitAttestation({
      subsystemId: "audit-relay",
      metrics: { seq: 4, outage_type: "tcp_disconnected" },
    });
    const r5 = await client.emitAttestation({
      subsystemId: "audit-relay",
      metrics: { seq: 5, outage_type: "tcp_disconnected" },
    });
    assert(
      r4.status === "BUFFERED_OFFLINE" && r5.status === "BUFFERED_OFFLINE",
      "Phase 2b: Events #4 and #5 buffered offline during hard TCP ECONNREFUSED outage."
    );

    const persistedQueue = JSON.parse(mockStorage.getItem(storageKey) ?? "[]");
    assert(
      persistedQueue.length === 4,
      `Phase 2c: localStorage ring buffer persisted exactly 4 signed ML-DSA-87 envelopes.`
    );
    for (const [idx, item] of persistedQueue.entries()) {
      const parsed = JSON.parse(item.rawBody);
      assert(
        MLDSA87_HEX_RE.test(parsed.mldsa87_sig_hex) && parsed.payload_json.metrics.seq === idx + 2,
        `Phase 2d: Buffered frame #${idx + 2} carries a valid 9,254-hex ML-DSA-87 signature.`
      );
    }

    // ------------------------------------------------------------------------
    // PHASE 3: Simulated Host Restart + Partial Flaky Reconnect Flush
    // ------------------------------------------------------------------------
    const restartedClient = new SsuoeUniversalClient({
      sinkUrl,
      hostAppId,
      tenantId: "tenant-offline-resilience",
      transportHmacSecret: hmacSecret,
      maxOfflineBuffer: 250,
      tauriInvoke: nativeSigner,
    });

    await mockSink.start(port);
    mockSink.setMode("FLAKY_ACCEPT_N", 2);

    const partialFlush = await restartedClient.flushOfflineBuffer();
    assert(
      partialFlush.flushed === 2 && partialFlush.remaining === 2,
      `Phase 3a: Partial flaky reconnect flushed 2 frames and retained 2 frames (flushed=${partialFlush.flushed}, remaining=${partialFlush.remaining}).`
    );

    const remainingQueue = JSON.parse(mockStorage.getItem(storageKey) ?? "[]");
    assert(
      remainingQueue.length === 2 &&
        JSON.parse(remainingQueue[0].rawBody).payload_json.metrics.seq === 4 &&
        JSON.parse(remainingQueue[1].rawBody).payload_json.metrics.seq === 5,
      "Phase 3b: Retained ring-buffer entries preserved exact FIFO order (seq 4, seq 5)."
    );

    // ------------------------------------------------------------------------
    // PHASE 4: Full Reconnect Flush + Online Event #6 + Full Hash-Chain Proof
    // ------------------------------------------------------------------------
    mockSink.setMode("ONLINE");
    const finalFlush = await restartedClient.flushOfflineBuffer();
    assert(
      finalFlush.flushed === 2 && finalFlush.remaining === 0,
      `Phase 4a: Final reconnect flush drained remaining 2 frames (flushed=${finalFlush.flushed}, remaining=${finalFlush.remaining}).`
    );
    assert(
      JSON.parse(mockStorage.getItem(storageKey) ?? "[]").length === 0,
      "Phase 4b: localStorage offline ring buffer is now completely empty."
    );

    const r6 = await restartedClient.emitAttestation({
      subsystemId: "core-runtime",
      metrics: { seq: 6, connectivity: "restored" },
    });
    assert(
      r6.status === "ACCEPTED",
      `Phase 4c: Post-reconnect online event #6 accepted (event_hash=${r6.eventHash.slice(0, 16)}...).`
    );

    // Audit all 6 received envelopes on the sink for unbroken hash-chain continuity
    const allReceived = mockSink.getAccepted();
    assert(allReceived.length === 6, `Phase 4d: Edge sink received all 6 frames with zero loss/duplication.`);

    let expectedPrev = "0".repeat(64);
    let cliLedgerPrev = "0".repeat(64);
    const auditJsonlLines = [];

    for (let i = 0; i < allReceived.length; i += 1) {
      const env = allReceived[i].envelope;
      const expectedSeq = i + 1;

      assert(
        env.payload_json.metrics.seq === expectedSeq,
        `Phase 4e[${expectedSeq}/6]: FIFO sequence intact (seq=${env.payload_json.metrics.seq}).`
      );
      assert(
        env.prev_event_hash === expectedPrev && env.payload_json.prev_event_hash === expectedPrev,
        `Phase 4f[${expectedSeq}/6]: prev_event_hash continuity verified (${expectedPrev.slice(0, 12)}...).`
      );

      const recomputedHash = sha256Hex(JSON.stringify(env.payload_json));
      assert(
        recomputedHash === env.event_hash,
        `Phase 4g[${expectedSeq}/6]: SHA-256 event_hash matches canonical payload (${recomputedHash.slice(0, 12)}...).`
      );
      assert(
        MLDSA87_HEX_RE.test(env.mldsa87_sig_hex) && env.pubkey_sha256 === pubkeySha256,
        `Phase 4h[${expectedSeq}/6]: FIPS 204 ML-DSA-87 signature shape & node PK pin intact.`
      );

      // Build matching 6-entry compliance audit JSONL for final Rust CLI cryptographic verification
      const tsUtc = new Date(env.timestamp_unix * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
      const ledgerHash = computeCliLedgerEventHash(
        expectedSeq,
        tsUtc,
        env.host_app_id,
        env.subsystem_id,
        cliLedgerPrev,
        env.event_hash
      );
      auditJsonlLines.push(
        JSON.stringify({
          seq: expectedSeq,
          timestamp_utc: tsUtc,
          host_app_id: env.host_app_id,
          subsystem_id: env.subsystem_id,
          prev_hash: cliLedgerPrev,
          payload_sha256: env.event_hash,
          event_hash: ledgerHash,
        })
      );

      expectedPrev = env.event_hash;
      cliLedgerPrev = ledgerHash;
    }

    // Seal and cryptographically verify the recovered 6-event audit ledger using pqc_compliance_cli
    const fullAuditLogPath = path.join(tmpDir, "recovered-6-frame-audit.jsonl");
    const fullBundlePath = path.join(tmpDir, "recovered-6-frame-bundle.json");
    fs.writeFileSync(fullAuditLogPath, `${auditJsonlLines.join("\n")}\n`, "utf8");

    execFileSync(
      cliBin,
      [
        "export",
        "--period",
        new Date().toISOString().slice(0, 7),
        "--seed-hex",
        seedHex,
        "--in-audit-log",
        fullAuditLogPath,
        "--out-bundle",
        fullBundlePath,
        "--simulations",
        "200",
      ],
      { cwd: REPO_ROOT, stdio: "pipe" }
    );
    execFileSync(cliBin, ["verify", fullBundlePath, "--pubkey", pubkeyPath], {
      cwd: REPO_ROOT,
      stdio: "inherit",
    });
    assert(true, "Phase 4i: Rust pqc_compliance_cli verified the complete 6-entry recovered hash chain & ML-DSA-87 seal.");

    // ------------------------------------------------------------------------
    // PHASE 5: Bounded Ring-Buffer Eviction Test (maxOfflineBuffer = 3)
    // ------------------------------------------------------------------------
    mockSink.setMode("HTTP_503");
    const boundedHostId = "bounded-ring-host";
    const boundedStorageKey = `ssuoe_v4_ring_buffer_${boundedHostId}`;
    const boundedSigner = createNativeMlDsa87Signer({
      cliBin,
      seedHex,
      pubkeyPath,
      pubkeySha256,
      nodeId: "edge-node-bounded-01",
      tmpDir,
    });
    const boundedClient = new SsuoeUniversalClient({
      sinkUrl,
      hostAppId: boundedHostId,
      tenantId: "tenant-offline-resilience",
      transportHmacSecret: hmacSecret,
      maxOfflineBuffer: 3,
      tauriInvoke: boundedSigner,
    });

    for (let s = 1; s <= 5; s += 1) {
      const res = await boundedClient.emitAttestation({
        subsystemId: "core-runtime",
        metrics: { cap_seq: s },
      });
      assert(res.status === "BUFFERED_OFFLINE", `Phase 5: Bounded offline frame cap_seq=${s} buffered.`);
    }

    const boundedQueue = JSON.parse(mockStorage.getItem(boundedStorageKey) ?? "[]").map((x) =>
      JSON.parse(x.rawBody)
    );
    assert(
      boundedQueue.length === 3 &&
        boundedQueue[0].payload_json.metrics.cap_seq === 3 &&
        boundedQueue[1].payload_json.metrics.cap_seq === 4 &&
        boundedQueue[2].payload_json.metrics.cap_seq === 5,
      "Phase 5a: Ring buffer strictly enforced maxOfflineBuffer=3, evicting oldest (1, 2) and keeping newest (3, 4, 5)."
    );
    assert(
      boundedQueue[1].prev_event_hash === boundedQueue[0].event_hash &&
        boundedQueue[2].prev_event_hash === boundedQueue[1].event_hash,
      "Phase 5b: Surviving ring-buffer window (3 -> 4 -> 5) preserved unbroken internal hash-chain continuity."
    );

    console.log("\n[OFFLINE-SYNC-TEST][COMPLETE] ALL 5 OFFLINE RING-BUFFER & ML-DSA-87 HASH-CHAIN PHASES PASSED.");
  } finally {
    await mockSink.stop();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error(`[OFFLINE-SYNC-TEST][FAIL] ${err instanceof Error ? err.stack ?? err.message : String(err)}`);
  process.exit(1);
});
