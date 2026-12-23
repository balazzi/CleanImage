/**
 * CleanImage Zero-Dependency HTTP API & CleanImageOS Static Server
 * Enforces PQC headers, CSP per-request nonces, Fetch Metadata isolation, and strict body limits.
 */
import http, { type IncomingMessage, type ServerResponse } from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { applyApiGatewaySecurityHeaders } from './protocols/apiGatewayPQC.ts';
import { defaultConfig } from './core/config.ts';
import { featureFlags, type FeatureFlagName } from './core/featureFlags.ts';
import type { NicheCategory, QuantumAlgorithmFamily, SecurityContext, SubscriptionTier } from './core/types.ts';
import { reputationService } from './services/reputation.service.ts';
import { pqcService } from './pqc/pqc.service.ts';
import { pqcRegistry } from './pqc/registry.ts';
import { quantumAIService } from './quantum/quantumAI.service.ts';
import { securityAIService } from './security/securityAI.service.ts';
import { moderationService } from './services/moderation.service.ts';
import { orchestrationService } from './services/orchestration.service.ts';
import { autonomousSwarm20 } from './orchestration/swarm20.ts';
import { cryptoAgility } from './orchestration/cryptoAgility.ts';
import { siemTelemetry } from './orchestration/telemetry.ts';
import { stripeService } from './services/stripe.service.ts';
import { supabaseService } from './services/supabase.service.ts';
import { ssuoeBridgeService } from './services/ssuoeBridge.service.ts';
import { aiService } from './services/ai.service.ts';
import { blake3Hex } from './cryptographic/hashing/blake3.ts';
import { sha3Hex } from './cryptographic/hashing/sha3.ts';
import { generateZKProof } from './cryptographic/zk/snark.ts';
import { verifyZKProof } from './cryptographic/zk/verifier.ts';
import { constantTimeEqual, randomUUID } from './utils/secureRandom.ts';
import { securityMetrics } from './utils/metrics.ts';
import { getAndroidSecurityPolicy } from './platform/android/keystore.ts';
import { getIOSSecurityPolicy } from './platform/ios/secureEnclave.ts';
import { getWindowsSecurityPolicy } from './platform/windows/tpmBitlocker.ts';
import { getMacOSSecurityPolicy } from './platform/macos/filevaultEnclave.ts';
import { getWebCryptoPosture } from './platform/web/wasmCrypto.ts';

const ROOT_DIR = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.join(ROOT_DIR, 'public');

const MIME_TYPES: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.webmanifest': 'application/manifest+json; charset=utf-8',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.png': 'image/png',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon',
};

function createSessionContext(niche?: NicheCategory): SecurityContext {
  return {
    requestId: `req_${randomUUID().slice(0, 12)}`,
    actorId: 'cleanimage_os_operator',
    tenantId: 'cleanimage_primary',
    role: 'operator',
    niche,
    timestamp: Date.now(),
    pqcSessionId: `pqc_${randomUUID().slice(0, 10)}`,
    zeroTrustVerified: true,
    complianceScopes: defaultConfig.complianceScopes,
  };
}

import { scrubDeepObject, redactAllLeaks } from './security/secretLeakGuard.ts';

function sendJson(res: ServerResponse, status: number, payload: unknown): void {
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  res.end(JSON.stringify(scrubDeepObject(payload)));
}

async function readBody(req: IncomingMessage, maxBytes = 65_536): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    req.on('data', (chunk: Buffer) => {
      total += chunk.length;
      if (total > maxBytes) {
        reject(new Error('PAYLOAD_TOO_LARGE'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

async function readJsonBody(req: IncomingMessage): Promise<Record<string, unknown>> {
  const raw = await readBody(req);
  if (!raw.trim()) return {};
  return JSON.parse(raw) as Record<string, unknown>;
}

function serveStaticFile(res: ServerResponse, urlPath: string, cspNonce: string): void {
  if (/(?:^|\/)\.|(?:\.(?:env|pem|key|p12|pfx|keystore|jks|bak|sql|log))$/i.test(urlPath)) {
    res.statusCode = 403;
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    res.end('Forbidden');
    return;
  }
  const cleanPath =
    urlPath === '/'
      ? 'index.html'
      : urlPath === '/favicon.ico'
        ? 'assets/reputation_shield_emblem.jpg'
        : urlPath.replace(/^\/+/, '');
  const resolved = path.resolve(PUBLIC_DIR, cleanPath);
  if (!resolved.startsWith(PUBLIC_DIR + path.sep) && resolved !== PUBLIC_DIR) {
    res.statusCode = 403;
    res.end('Forbidden');
    return;
  }
  if (!fs.existsSync(resolved) || fs.statSync(resolved).isDirectory()) {
    res.statusCode = 404;
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    res.end('Not Found');
    return;
  }

  const ext = path.extname(resolved).toLowerCase();
  res.setHeader('Content-Type', MIME_TYPES[ext] ?? 'application/octet-stream');

  if (ext === '.html') {
    const html = fs.readFileSync(resolved, 'utf8').replaceAll('{{CSP_NONCE}}', cspNonce);
    res.setHeader('Cache-Control', 'no-store');
    res.statusCode = 200;
    res.end(html);
    return;
  }

  res.setHeader('Cache-Control', ext === '.jpg' || ext === '.png' ? 'public, max-age=86400' : 'no-cache');
  res.statusCode = 200;
  fs.createReadStream(resolved).pipe(res);
}

export function createCleanImageServer(): http.Server {
  return http.createServer(async (req, res) => {
    try {
      const gateway = applyApiGatewaySecurityHeaders(req, res);
      if (!gateway.allowed) return;

      const parsed = new URL(req.url ?? '/', `http://${req.headers.host || '127.0.0.1'}`);
      const pathname = parsed.pathname;
      const method = req.method ?? 'GET';
      securityMetrics.inc('http_requests_total');

      // === PROMETHEUS METRICS ===
      if (method === 'GET' && pathname === '/metrics') {
        res.statusCode = 200;
        res.setHeader('Content-Type', 'text/plain; version=0.0.4; charset=utf-8');
        res.end(securityMetrics.toPrometheusText());
        return;
      }

      // === SYSTEM STATUS & POSTURE ===
      if (method === 'GET' && pathname === '/api/status') {
        return sendJson(res, 200, {
          appName: defaultConfig.appName,
          osName: defaultConfig.osName,
          version: defaultConfig.version,
          zeroDependency: true,
          pqc: pqcService.getSystemPosture(),
          pqcAlgorithms: pqcRegistry.listAll(),
          orchestration: orchestrationService.getControlPlaneStatus(),
          featureFlags: featureFlags.getAll(),
          providersCount: aiService.listProviders().length,
          swarmRoster: autonomousSwarm20.getRoster(),
          pricingTiers: stripeService.getTiers(),
          stripeMode: defaultConfig.stripeConfigured ? 'live' : 'sandbox-preview',
          supabaseMode: supabaseService.mode,
          ssuoe: ssuoeBridgeService.getStatus(),
          platforms: {
            android: getAndroidSecurityPolicy(),
            ios: getIOSSecurityPolicy(),
            windows: getWindowsSecurityPolicy(),
            macos: getMacOSSecurityPolicy(),
            web: getWebCryptoPosture(),
          },
          siemEvents: siemTelemetry.getEvents(15),
        });
      }

      // === SSUOE v4.0 NATIVE RUST FIPS 203/204, SHAMIR, VAR, RING-BUFFER, C-ABI & COMPLIANCE ===
      if (method === 'GET' && pathname === '/api/ssuoe/status') {
        return sendJson(res, 200, ssuoeBridgeService.getStatus());
      }

      if (method === 'POST' && pathname === '/api/ssuoe/attest') {
        const body = await readJsonBody(req);
        const hostAppId = String(body.hostAppId || 'cleanimage-os').replace(/[^a-z0-9_-]/gi, '').toLowerCase() || 'cleanimage-os';
        const subsystemId = String(body.subsystemId || 'reputation-fortress').replace(/[^a-z0-9_-]/gi, '').toLowerCase() || 'reputation-fortress';
        const proof = ssuoeBridgeService.runNativeMlDsa87Proof(hostAppId, subsystemId);
        siemTelemetry.emit('ssuoe_native_mldsa87', 'low', `SSUOE Rust ML-DSA-87 & 3-of-5 Shamir attestation verified for ${hostAppId}/${subsystemId}`);
        return sendJson(res, 200, proof);
      }

      if (method === 'POST' && pathname === '/api/ssuoe/kem') {
        const proof = ssuoeBridgeService.runNativeMlKem1024Exchange();
        siemTelemetry.emit('ssuoe_native_mlkem1024', 'low', `SSUOE Rust FIPS 203 ML-KEM-1024 + FO implicit rejection verified (${proof.durationMs}ms)`);
        return sendJson(res, 200, proof);
      }

      if (method === 'POST' && pathname === '/api/ssuoe/var') {
        const body = await readJsonBody(req);
        const result = ssuoeBridgeService.runNativeMonteCarloVar({
          exposureCents: body.exposureCents ? Number(body.exposureCents) : undefined,
          volatilityBps: body.volatilityBps ? Number(body.volatilityBps) : undefined,
          simulations: body.simulations ? Number(body.simulations) : undefined,
          seedLabel: body.seedLabel ? String(body.seedLabel) : undefined,
        });
        siemTelemetry.emit('ssuoe_native_var', 'low', `SSUOE Rust Monte Carlo 99% VaR=\$${result.var99Usd} CVaR=\$${result.cvar99Usd}`);
        return sendJson(res, 200, result);
      }

      if (method === 'POST' && pathname === '/api/ssuoe/ring-buffer') {
        const body = await readJsonBody(req);
        const hostAppId = String(body.hostAppId || 'cleanimage-os').replace(/[^a-z0-9_-]/gi, '').toLowerCase() || 'cleanimage-os';
        const events = body.events ? Number(body.events) : 24;
        const proof = ssuoeBridgeService.runNativeRingBufferProof(hostAppId, events);
        return sendJson(res, 200, proof);
      }

      if (method === 'POST' && pathname === '/api/ssuoe/c-abi') {
        const proof = ssuoeBridgeService.runNativeCAbiSmoke();
        siemTelemetry.emit('ssuoe_native_c_abi', 'low', `SSUOE C11 ABI smoke verified libssuoe_ffi_sdk (${proof.envelopeBytes}B sealed envelope)`);
        return sendJson(res, 200, proof);
      }

      if (method === 'GET' && pathname === '/api/ssuoe/compliance') {
        return sendJson(res, 200, ssuoeBridgeService.getComplianceArtifactsSummary());
      }

      if (method === 'GET' && pathname === '/api/ssuoe/telemetry') {
        return sendJson(res, 200, ssuoeBridgeService.getTelemetryLedger(25));
      }

      if (method === 'POST' && pathname === '/api/ssuoe/telemetry') {
        const body = await readJsonBody(req);
        const env = ssuoeBridgeService.emitAttestedTelemetry(
          String(body.hostAppId || 'cleanimage-os'),
          String(body.subsystemId || 'reputation-fortress'),
          String(body.payload || 'status=nominal'),
        );
        return sendJson(res, 201, env);
      }

      // === REPUTATION HQ ===
      if (method === 'GET' && pathname === '/api/reputation') {
        return sendJson(res, 200, reputationService.getOverview());
      }

      if (method === 'POST' && pathname === '/api/reputation/respond') {
        const body = await readJsonBody(req);
        const entityName = String(body.entityName || 'Vespera Fine Bistro');
        const niche = (String(body.niche || 'restaurants') as NicheCategory);
        const source = (String(body.source || 'google_reviews') as 'google_reviews');
        const content = String(body.content || '');
        const rating = body.rating !== undefined ? Number(body.rating) : undefined;
        if (!content.trim()) return sendJson(res, 400, { error: 'Review or mention content is required.' });

        const ctx = createSessionContext(niche);
        const result = await reputationService.ingestAndRespond({
          entityName,
          niche,
          source,
          authorHandle: body.authorHandle ? String(body.authorHandle) : undefined,
          rating,
          content,
          context: ctx,
        });
        await supabaseService.insertRow('monitored_mentions', {
          id: result.mention.id,
          entity_name: result.mention.entityName,
          niche: result.mention.niche,
          status: result.mention.status,
          audit_signature: result.mention.auditVerdict?.signatureHex,
        });
        return sendJson(res, 200, result);
      }

      if (method === 'POST' && pathname === '/api/reputation/campaign') {
        const body = await readJsonBody(req);
        const entityName = String(body.entityName || 'Protected Brand');
        const niche = String(body.niche || 'small_businesses') as NicheCategory;
        const objective = String(body.objective || 'Elevate authoritative brand narratives and restore 4.9★ trust.');
        const campaign = reputationService.launchCampaign(entityName, niche, objective);
        return sendJson(res, 201, { campaign });
      }

      // === LIVE GUARDRAILS & SECURITY INSPECTOR ===
      if (method === 'POST' && pathname === '/api/security/inspect') {
        const body = await readJsonBody(req);
        const text = String(body.text || '');
        const niche = (body.niche ? String(body.niche) : 'small_businesses') as NicheCategory;
        const ctx = createSessionContext(niche);
        const mod = moderationService.moderate(text, ctx);
        const audit = securityAIService.auditAgent.auditContent(mod.sanitizedText, ctx, { niche });
        return sendJson(res, 200, { moderation: mod, auditVerdict: audit });
      }

      // === LIVE PQC CRYPTO BENCHMARK & DEMO ===
      if (method === 'POST' && pathname === '/api/pqc/demo') {
        const body = await readJsonBody(req);
        const kemAlg = (String(body.kem || cryptoAgility.getState().activeHybrid) as QuantumAlgorithmFamily);
        const sigAlg = (String(body.signature || cryptoAgility.getState().activeSignature) as QuantumAlgorithmFamily);
        const messageText = String(body.message || 'CleanImageOS Quantum-Resistant Reputation Integrity Seal');

        const t0 = performance.now();
        const kemKp = pqcService.generateKeyPair(kemAlg);
        const enc = pqcService.encapsulate(kemAlg, kemKp.publicKey);
        const dec = pqcService.decapsulate(kemAlg, enc.ciphertext, kemKp.secretKey);
        const kemMatch = constantTimeEqual(enc.sharedSecret, dec);
        const kemMs = Number((performance.now() - t0).toFixed(2));

        const t1 = performance.now();
        const sigKp = pqcService.generateKeyPair(sigAlg);
        const msgBytes = new TextEncoder().encode(messageText);
        const signature = pqcService.sign(sigAlg, msgBytes, sigKp.secretKey);
        const sigValid = pqcService.verify(sigAlg, msgBytes, signature, sigKp.publicKey);
        const sigMs = Number((performance.now() - t1).toFixed(2));

        const zk = generateZKProof(BigInt(`0x${sha3Hex(messageText).slice(0, 16)}`), 'cleanimage-fortress-demo');
        const zkValid = verifyZKProof(zk);

        return sendJson(res, 200, {
          kem: {
            algorithm: kemAlg,
            publicKeyBytes: kemKp.publicKey.length,
            ciphertextBytes: enc.ciphertext.length,
            sharedSecretFingerprint: sha3Hex(enc.sharedSecret).slice(0, 32),
            roundtripVerified: kemMatch,
            durationMs: kemMs,
          },
          signature: {
            algorithm: sigAlg,
            publicKeyBytes: sigKp.publicKey.length,
            signatureBytes: signature.length,
            signatureHexPrefix: Buffer.from(signature).toString('hex').slice(0, 48),
            verified: sigValid,
            durationMs: sigMs,
          },
          digests: {
            sha3_256: sha3Hex(msgBytes),
            blake3: blake3Hex(msgBytes),
          },
          zkProof: {
            proofId: zk.proofId,
            scheme: zk.scheme,
            verified: zkValid,
          },
        });
      }

      // === LIVE QUANTUM SIMULATION ===
      if (method === 'POST' && pathname === '/api/quantum/simulate') {
        const body = await readJsonBody(req);
        const targetAlg = String(body.algorithm || 'RSA-2048');
        const bell = quantumAIService.runBellStateSelfTest(512);
        const threat = quantumAIService.assessQuantumThreat(targetAlg);
        const qml = quantumAIService.classifyThreatQML([0.75, 0.4, 0.85, 0.2]);
        const noise = quantumAIService.simulateNoise(12, 4);
        return sendJson(res, 200, { bell, threat, qml, noise });
      }

      // === CRYPTO-AGILITY SWITCH & FEATURE FLAGS ===
      if (method === 'POST' && pathname === '/api/agility/switch') {
        const body = await readJsonBody(req);
        if (body.kem) cryptoAgility.switchKem(String(body.kem) as QuantumAlgorithmFamily);
        if (body.signature) cryptoAgility.switchSignature(String(body.signature) as QuantumAlgorithmFamily);
        return sendJson(res, 200, { agility: cryptoAgility.getState() });
      }

      if (method === 'POST' && pathname === '/api/flags/toggle') {
        const body = await readJsonBody(req);
        const flag = String(body.flag || '') as FeatureFlagName;
        const value = Boolean(body.value);
        const updated = featureFlags.setFlag(flag, value, 'cleanimage_os_ui');
        return sendJson(res, 200, {
          updated,
          reason: updated ? 'Flag updated.' : 'Blocked by ZERO_TRUST_STRICT immutability policy.',
          flags: featureFlags.getAll(),
        });
      }

      // === STRIPE CHECKOUT & WEBHOOK ===
      if (method === 'POST' && pathname === '/api/stripe/checkout') {
        const body = await readJsonBody(req);
        const tierId = String(body.tierId || 'executive') as SubscriptionTier['id'];
        const billingCycle = body.billingCycle === 'annual' ? 'annual' : 'monthly';
        const session = await stripeService.createCheckoutSession({
          tierId,
          billingCycle,
          customerEmail: body.email ? String(body.email) : undefined,
          successUrl: `http://${req.headers.host || '127.0.0.1:8787'}/?checkout=success`,
          cancelUrl: `http://${req.headers.host || '127.0.0.1:8787'}/?checkout=cancelled`,
        });
        return sendJson(res, 200, { session });
      }

      if (method === 'POST' && pathname === '/api/stripe/webhook') {
        const rawBody = await readBody(req);
        const sigHeader = String(req.headers['stripe-signature'] ?? '');
        const check = stripeService.verifyWebhookSignature(rawBody, sigHeader);
        if (!check.valid) return sendJson(res, 400, { received: false, error: check.reason });
        siemTelemetry.emit('stripe_webhook', 'low', 'Verified Stripe HMAC-SHA256 webhook event.');
        return sendJson(res, 200, { received: true, timestamp: check.timestamp });
      }

      // === STATIC CleanImageOS FILES ===
      if (method === 'GET') {
        return serveStaticFile(res, pathname, gateway.nonce);
      }

      sendJson(res, 404, { error: 'Endpoint not found.' });
    } catch (err) {
      const rawMsg = err instanceof Error ? err.message : 'Internal Server Error';
      const isTooLarge = rawMsg === 'PAYLOAD_TOO_LARGE';
      const safeMsg = isTooLarge ? 'Request payload exceeds 64 KB security limit.' : redactAllLeaks(rawMsg, true).replace(/\/[\w./-]+/g, '[PATH_REDACTED]');
      sendJson(res, isTooLarge ? 413 : 500, { error: safeMsg });
    }
  });
}

export function startCleanImageServer(
  port = defaultConfig.port,
  host = defaultConfig.host,
): Promise<{ server: http.Server; port: number; host: string }> {
  const server = createCleanImageServer();
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, () => {
      const addr = server.address();
      const boundPort = typeof addr === 'object' && addr ? addr.port : port;
      siemTelemetry.emit('server_boot', 'low', `CleanImageOS server listening on http://${host}:${boundPort}`);
      resolve({ server, port: boundPort, host });
    });
  });
}
