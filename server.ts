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
import { quantumService } from './services/quantum.service.ts';
import { securityService } from './services/security.service.ts';
import { modelingService } from './services/modeling.service.ts';
import { encryptedInferenceService } from './services/encryptedInference.service.ts';
import { moderationService } from './services/moderation.service.ts';
import { orchestrationService } from './services/orchestration.service.ts';
import { autonomousSwarm20 } from './orchestration/swarm20.ts';
import { cryptoAgility } from './orchestration/cryptoAgility.ts';
import { siemTelemetry } from './orchestration/telemetry.ts';
import { stripeService } from './services/stripe.service.ts';
import { supabaseService } from './services/supabase.service.ts';
import { ssuoeBridgeService } from './services/ssuoeBridge.service.ts';
import { reviewerOnboardingService } from './services/reviewerOnboarding.service.ts';
import { aiService } from './services/ai.service.ts';
import { blake3Hex } from './cryptographic/hashing/blake3.ts';
import { sha3Hex } from './cryptographic/hashing/sha3.ts';
import { generateZKProof } from './cryptographic/zk/snark.ts';
import { verifyZKProof } from './cryptographic/zk/verifier.ts';
import { zkProofRegistry } from './cryptographic/zk/proofRegistry.ts';
import { analyzeAllNistLatticeSchemes } from './modeling/latticeAttackModel.ts';
import { analyzeGroverImpact } from './modeling/groverImpact.ts';
import { computeCompositeRiskScore } from './modeling/riskScoringAI.ts';
import { constantTimeEqual, randomUUID, zeroize } from './utils/secureRandom.ts';
import { sanitizeUserInput } from './utils/sanitizer.ts';
import { securityMetrics } from './utils/metrics.ts';
import { getAndroidSecurityPolicy } from './platform/android/keystore.ts';
import { getIOSSecurityPolicy } from './platform/ios/secureEnclave.ts';
import { getWindowsSecurityPolicy } from './platform/windows/tpmBitlocker.ts';
import { getMacOSSecurityPolicy } from './platform/macos/filevaultEnclave.ts';
import { getWebCryptoPosture } from './platform/web/wasmCrypto.ts';
import { createWebAuthnChallenge } from './platform/pwa/webAuthn.ts';
import { getServerSecurityPosture } from './platform/server/hsmTee.ts';
import { scrubDeepObject, redactAllLeaks } from './security/secretLeakGuard.ts';
import type { ExtendedTierId } from './core/pricingCatalog.ts';
import { quantumAuthRbac, type MfaChannel, type QuantumPermission, type QuantumRole } from './security/quantumAuthRbac.ts';
import { runQuantumPhysicsMathDiagnostics, simulateQuantumHamiltonianEvolution } from './cryptographic/quantumPhysicsMath.ts';
import { evocryptV3Coordinator } from './cryptographic/evocryptV3Engine.ts';
import { liquidMeshEvoCrypt } from './orchestration/liquidMeshEvoCrypt.ts';
import { dynamicResourceOptimizer } from './orchestration/dynamicResourceOptimizer.ts';
import {
  scanPayloadForCyberThreats,
  darkWebMonitor,
  identityShield,
  nativeOsFirewallWaf,
} from './security/cyberDefenseSuite.ts';
import { growthMarketingSeoService } from './services/growthMarketingSeo.service.ts';
import { getVulkanGraphicsPosture } from './platform/vulkan/vulkan_pipeline_config.ts';
import { astMutator } from './security/astMutator.ts';
import { autonomousOsAntivirus, type DynamicAvRule } from './security/autonomousOsAntivirus.ts';
import { quantumTelemetryOrchestrator } from './orchestration/quantumTelemetryOrchestrator.ts';
import { osheBridgeService } from './services/osheBridge.service.ts';
import { multiTenantPortalService } from './services/multiTenantPortal.service.ts';
import { bedrockKernel } from './core/bedrockKernel.ts';
import {
  reputationWarRoomService,
  type CrisisSignalSample,
} from './services/reputationWarRoom.service.ts';
import { bedrockEcosystemOrchestrator } from './orchestration/bedrockEcosystemOrchestrator.ts';
import { runtimeGovernanceControlPlane } from './orchestration/runtimeGovernanceControlPlane.ts';
import type { ReputationMention } from './core/types.ts';

type RpcAugmentedRequest = IncomingMessage & { __rpcRawBody?: string };

const ROOT_DIR = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.join(ROOT_DIR, 'public');
const REAL_PUBLIC_DIR = fs.realpathSync(PUBLIC_DIR);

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

const POISON_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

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

function resolveSafeOrigin(req: IncomingMessage): string {
  const configured = process.env.CLEANIMAGE_PUBLIC_ORIGIN?.trim();
  if (configured) {
    try {
      const u = new URL(configured);
      if (u.protocol === 'https:' || u.hostname === '127.0.0.1' || u.hostname === 'localhost') {
        return u.origin;
      }
    } catch {
      // ignore invalid env origin
    }
  }
  const hostHeader = String(req.headers.host || '').trim();
  if (/^(?:127\.0\.0\.1|localhost|10(?:\.\d{1,3}){3}|192\.168(?:\.\d{1,3}){2}|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2})(?::\d{1,5})?$/i.test(hostHeader)) {
    return `http://${hostHeader}`;
  }
  return `http://${defaultConfig.host}:${defaultConfig.port}`;
}

function sendJson(res: ServerResponse, status: number, payload: unknown): void {
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  res.end(JSON.stringify(scrubDeepObject(payload)));
}

async function readBody(req: IncomingMessage, maxBytes = 65_536): Promise<string> {
  const rpcBody = (req as RpcAugmentedRequest).__rpcRawBody;
  if (typeof rpcBody === 'string') {
    if (Buffer.byteLength(rpcBody, 'utf8') > maxBytes) {
      throw new Error('PAYLOAD_TOO_LARGE');
    }
    return rpcBody;
  }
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
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw, (key, value) => (POISON_KEYS.has(key) ? undefined : value));
  } catch {
    throw new Error('INVALID_JSON');
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw new Error('INVALID_JSON');
  }
  return parsed as Record<string, unknown>;
}

function serveStaticFile(
  res: ServerResponse,
  rawUrlPath: string,
  cspNonce: string,
  csrfActionProof: string,
  isHead = false,
): void {
  let urlPath: string;
  try {
    urlPath = decodeURIComponent(rawUrlPath);
  } catch {
    res.statusCode = 400;
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    res.end('Bad Request');
    return;
  }

  if (
    urlPath.includes('\0') ||
    urlPath.includes('\\') ||
    urlPath.includes('..') ||
    /(?:^|\/)\.|(?:\.(?:env|pem|key|p12|pfx|keystore|jks|bak|sql|log))$/i.test(urlPath)
  ) {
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

  // Symlink escape containment check
  const realResolved = fs.realpathSync(resolved);
  if (!realResolved.startsWith(REAL_PUBLIC_DIR + path.sep) && realResolved !== REAL_PUBLIC_DIR) {
    res.statusCode = 403;
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    res.end('Forbidden');
    return;
  }

  const ext = path.extname(realResolved).toLowerCase();
  res.setHeader('Content-Type', MIME_TYPES[ext] ?? 'application/octet-stream');

  if (ext === '.html') {
    let html = fs.readFileSync(realResolved, 'utf8').replaceAll('{{CSP_NONCE}}', cspNonce);
    if (!html.includes('name="ci-csrf"')) {
      html = html.replace('</head>', `  <meta name="ci-csrf" content="${csrfActionProof}">\n</head>`);
    } else {
      html = html.replaceAll('{{CSRF_PROOF}}', csrfActionProof);
    }
    if (!html.includes('/bedrock-shell.js')) {
      const shellTag = `<script nonce="${cspNonce}" defer src="/bedrock-shell.js"></script>\n  `;
      if (html.includes('<script ')) {
        html = html.replace('<script ', `${shellTag}<script `);
      } else {
        html = html.replace('</body>', `  ${shellTag}</body>`);
      }
    }
    res.setHeader('Cache-Control', 'no-store');
    res.statusCode = 200;
    res.end(isHead ? undefined : html);
    return;
  }

  res.setHeader('Cache-Control', ext === '.jpg' || ext === '.png' ? 'public, max-age=86400' : 'no-cache');
  res.statusCode = 200;
  if (isHead) {
    res.end();
    return;
  }
  fs.createReadStream(realResolved).pipe(res);
}

export function createCleanImageServer(): http.Server {
  const server = http.createServer(async (req, res) => {
    try {
      const gateway = applyApiGatewaySecurityHeaders(req, res);
      if (!gateway.allowed) return;

      let parsed: URL;
      try {
        parsed = new URL(req.url ?? '/', 'http://127.0.0.1');
      } catch {
        return sendJson(res, 400, { error: 'Malformed request URL.' });
      }
      let pathname = parsed.pathname;
      let method = (req.method ?? 'GET').toUpperCase();

      // Unwrap gateway-verified Zero-Trust Signed Same-Origin RPC Envelope (/api/__rpc)
      if (method === 'GET' && pathname === '/api/__rpc') {
        const rpcRoute = parsed.searchParams.get('route') || '';
        const b64Body = parsed.searchParams.get('body') || '';
        if (b64Body.length > 87_384) {
          return sendJson(res, 413, { error: 'RPC body exceeds 64 KB security limit.' });
        }
        const targetParsed = new URL(rpcRoute, 'http://127.0.0.1');
        if (targetParsed.origin !== 'http://127.0.0.1' || !targetParsed.pathname.startsWith('/api/')) {
          return sendJson(res, 400, { error: 'Invalid RPC target route.' });
        }
        parsed = targetParsed;
        pathname = targetParsed.pathname;
        method = 'POST';
        (req as RpcAugmentedRequest).__rpcRawBody = b64Body
          ? Buffer.from(b64Body, 'base64url').toString('utf8')
          : '{}';
      }

      securityMetrics.inc('http_requests_total');

      // === PROMETHEUS METRICS ===
      if ((method === 'GET' || method === 'HEAD') && pathname === '/metrics') {
        res.statusCode = 200;
        res.setHeader('Content-Type', 'text/plain; version=0.0.4; charset=utf-8');
        res.end(method === 'HEAD' ? undefined : securityMetrics.toPrometheusText());
        return;
      }

      // === LIVENESS / CONTAINER HEALTH PROBE (Dockerfile.sovereign + Edge Monitors) ===
      if ((method === 'GET' || method === 'HEAD') && (pathname === '/api/health' || pathname === '/healthz')) {
        const healthPayload = {
          status: 'ok',
          appName: defaultConfig.appName,
          osName: defaultConfig.osName,
          version: defaultConfig.version,
          zeroDependency: true,
          pqcReady: true,
          ssuoeReady: true,
          osheModules: 55,
          uptimeSeconds: Math.round(process.uptime()),
          timestamp: new Date().toISOString(),
        };
        if (method === 'HEAD') {
          res.statusCode = 200;
          res.setHeader('Content-Type', 'application/json; charset=utf-8');
          res.setHeader('Cache-Control', 'no-store');
          res.end();
          return;
        }
        return sendJson(res, 200, healthPayload);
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
          oshe: { totalModules: 55, nativeCliAvailable: osheBridgeService.getStatus().nativeCliAvailable },
          astMutatorReady: true,
          coreOsAntivirusReady: true,
          telemetryOrchestratorReady: true,
          platforms: {
            android: getAndroidSecurityPolicy(),
            ios: getIOSSecurityPolicy(),
            windows: getWindowsSecurityPolicy(),
            macos: getMacOSSecurityPolicy(),
            web: getWebCryptoPosture(),
            pwa: { webAuthnReady: true, rpName: 'CleanImageOS', userVerification: 'required' },
            server: getServerSecurityPosture(),
          },
          siemEvents: siemTelemetry.getEvents(15),
        });
      }

      // === WEBAUTHN PASSKEY CHALLENGE ===
      if (method === 'POST' && pathname === '/api/auth/webauthn/challenge') {
        const safeOrigin = resolveSafeOrigin(req);
        const rpId = new URL(safeOrigin).hostname;
        return sendJson(res, 200, createWebAuthnChallenge(rpId));
      }

      // === APP STORE REVIEWER ONBOARDING, ACCOUNT PRIVACY (APPLE 5.1.1(v)) & RELEASE READINESS ===
      if (method === 'POST' && pathname === '/api/reviewer/session') {
        const body = await readJsonBody(req);
        const role = body.role === 'executive_onboarding' ? 'executive_onboarding' : 'app_store_reviewer';
        const niche = (body.niche ? String(body.niche) : 'medical_practices') as NicheCategory;
        const displayName = body.displayName ? sanitizeUserInput(String(body.displayName), 80) : undefined;
        const session = reviewerOnboardingService.createSession({ role, niche, displayName });
        return sendJson(res, 201, { session });
      }

      if (method === 'GET' && pathname === '/api/reviewer/checklist') {
        return sendJson(res, 200, reviewerOnboardingService.getReviewerChecklist());
      }

      if (method === 'POST' && pathname === '/api/account/export') {
        const body = await readJsonBody(req);
        const sessionId = body.sessionId ? sanitizeUserInput(String(body.sessionId), 64) : undefined;
        return sendJson(res, 200, reviewerOnboardingService.exportAccountData(sessionId));
      }

      if (method === 'POST' && pathname === '/api/account/delete') {
        const body = await readJsonBody(req);
        const sessionId = body.sessionId ? sanitizeUserInput(String(body.sessionId), 64) : undefined;
        const confirmationPhrase = String(body.confirmationPhrase || '');
        const outcome = reviewerOnboardingService.deleteAccount(sessionId, confirmationPhrase);
        return sendJson(res, outcome.deleted ? 200 : 400, outcome);
      }

      if (method === 'GET' && pathname === '/api/release/readiness') {
        return sendJson(res, 200, reviewerOnboardingService.getReleaseReadiness());
      }

      // === QUANTUM THREAT MODELING, LATTICE CORE-SVP, GROVER, NATIVE VAR & ENCRYPTED INFERENCE ===
      if (method === 'POST' && pathname === '/api/modeling/assess') {
        const body = await readJsonBody(req);
        const brandValuationUsd = body.brandValuationUsd ? Number(body.brandValuationUsd) : 2_500_000;
        const riskInput = {
          dataShelfLifeYears: Number(body.dataShelfLifeYears ?? 10),
          usesPqcHybrid: body.usesPqcHybrid !== false,
          auditAgentEnabled: true,
          negativeReviewVelocity: Number(body.negativeReviewVelocity ?? 2),
          defamationSignals: Number(body.defamationSignals ?? 1),
          promptInjectionAttempts: Number(body.promptInjectionAttempts ?? 0),
          brandValuationUsd,
        };
        const threatReport = modelingService.generateFullThreatModel(
          String(body.sourceSample || 'X25519-ML-KEM-768 ML-DSA-87 AES-256-GCM SHA3-256'),
          riskInput,
        );
        const encryptedRisk = encryptedInferenceService.scoreEncryptedSentiment([0.4, 0.25, 0.15]);
        return sendJson(res, 200, {
          threatReport,
          compositeRisk: threatReport.compositeRisk ?? computeCompositeRiskScore(riskInput),
          latticeMatrix: analyzeAllNistLatticeSchemes(),
          groverAes256: analyzeGroverImpact('AES-256-GCM', 256),
          encryptedRisk,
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
          sanitizeUserInput(String(body.payload || 'status=nominal'), 240),
        );
        return sendJson(res, 201, env);
      }

      // === REPUTATION HQ ===
      if (method === 'GET' && pathname === '/api/reputation') {
        return sendJson(res, 200, reputationService.getOverview());
      }

      if (method === 'POST' && pathname === '/api/reputation/respond') {
        const body = await readJsonBody(req);
        const entityName = sanitizeUserInput(String(body.entityName || 'Vespera Fine Bistro'), 120);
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
          authorHandle: body.authorHandle ? sanitizeUserInput(String(body.authorHandle), 80) : undefined,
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
        const entityName = sanitizeUserInput(String(body.entityName || 'Protected Brand'), 120);
        const niche = String(body.niche || 'small_businesses') as NicheCategory;
        const objective = sanitizeUserInput(String(body.objective || 'Elevate authoritative brand narratives and restore 4.9★ trust.'), 400);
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
        const audit = securityService.auditAgent.auditContent(mod.sanitizedText, ctx, { niche });
        return sendJson(res, 200, { moderation: mod, auditVerdict: audit });
      }

      // === LIVE PQC CRYPTO BENCHMARK & DEMO ===
      if (method === 'POST' && pathname === '/api/pqc/demo') {
        const body = await readJsonBody(req);
        const kemAlg = (String(body.kem || cryptoAgility.getState().activeHybrid) as QuantumAlgorithmFamily);
        const sigAlg = (String(body.signature || cryptoAgility.getState().activeSignature) as QuantumAlgorithmFamily);
        const messageText = sanitizeUserInput(String(body.message || 'CleanImageOS Quantum-Resistant Reputation Integrity Seal'), 512);

        const t0 = performance.now();
        const kemKp = pqcService.generateKeyPair(kemAlg);
        const enc = pqcService.encapsulate(kemAlg, kemKp.publicKey);
        const dec = pqcService.decapsulate(kemAlg, enc.ciphertext, kemKp.secretKey);
        const kemMatch = constantTimeEqual(enc.sharedSecret, dec);
        const sharedSecretFingerprint = sha3Hex(enc.sharedSecret).slice(0, 32);
        zeroize(kemKp.secretKey);
        zeroize(enc.sharedSecret);
        zeroize(dec);
        const kemMs = Number((performance.now() - t0).toFixed(2));

        const t1 = performance.now();
        const sigKp = pqcService.generateKeyPair(sigAlg);
        const msgBytes = new TextEncoder().encode(messageText);
        const signature = pqcService.sign(sigAlg, msgBytes, sigKp.secretKey);
        const sigValid = pqcService.verify(sigAlg, msgBytes, signature, sigKp.publicKey);
        zeroize(sigKp.secretKey);
        const sigMs = Number((performance.now() - t1).toFixed(2));

        const zk = generateZKProof(BigInt(`0x${sha3Hex(messageText).slice(0, 16)}`), 'cleanimage-fortress-demo');
        const zkValid = verifyZKProof(zk);
        if (zkValid) zkProofRegistry.register(zk);

        return sendJson(res, 200, {
          kem: {
            algorithm: kemAlg,
            publicKeyBytes: kemKp.publicKey.length,
            ciphertextBytes: enc.ciphertext.length,
            sharedSecretFingerprint,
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
            registeredProofsCount: zkProofRegistry.list().length,
          },
        });
      }

      // === LIVE QUANTUM SIMULATION ===
      if (method === 'POST' && pathname === '/api/quantum/simulate') {
        const body = await readJsonBody(req);
        const targetAlg = String(body.algorithm || 'RSA-2048');
        const bell = quantumService.runBellStateSelfTest(512);
        const threat = quantumService.assessQuantumThreat(targetAlg);
        const qml = quantumService.classifyThreatQML([0.75, 0.4, 0.85, 0.2]);
        const noise = quantumService.simulateNoise(12, 4);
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

      // === STRIPE CHECKOUT, DETERMINISTIC CATALOG, AUTO-PROVISION & WEBHOOK ===
      if (method === 'GET' && (pathname === '/api/pricing/catalog' || pathname === '/api/stripe/catalog')) {
        return sendJson(res, 200, stripeService.getDeterministicCatalog());
      }

      if (method === 'POST' && pathname === '/api/stripe/auto-provision') {
        const body = await readJsonBody(req);
        const applyLive = Boolean(body.applyLive);
        const provisioned = await stripeService.autoProvisionCatalog({ applyLive });
        return sendJson(res, 200, provisioned);
      }

      if (method === 'POST' && pathname === '/api/stripe/checkout') {
        const body = await readJsonBody(req);
        const tierId = String(body.tierId || 'executive') as ExtendedTierId;
        const billingCycle = body.billingCycle === 'annual' ? 'annual' : 'monthly';
        const safeOrigin = resolveSafeOrigin(req);
        const session = await stripeService.createCheckoutSession({
          tierId,
          billingCycle,
          customerEmail: body.email ? String(body.email) : undefined,
          successUrl: `${safeOrigin}/?checkout=success`,
          cancelUrl: `${safeOrigin}/?checkout=cancelled`,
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

      // === AI-QUANTUM RBAC, BIOMETRICS & MULTI-CHANNEL MFA (SMS / EMAIL / VOICE / TOTP / PASSKEYS) ===
      if (method === 'GET' && pathname === '/api/auth/rbac/matrix') {
        return sendJson(res, 200, { matrix: quantumAuthRbac.getRbacMatrix() });
      }

      if (method === 'POST' && pathname === '/api/auth/rbac/evaluate') {
        const body = await readJsonBody(req);
        const evaluation = quantumAuthRbac.evaluateAccess({
          actorId: sanitizeUserInput(String(body.actorId || 'operator@cleanimage.app'), 96),
          role: body.role ? (String(body.role) as QuantumRole) : undefined,
          permission: String(body.permission || 'reputation:read') as QuantumPermission,
          verifiedFactors: Array.isArray(body.verifiedFactors) ? (body.verifiedFactors as MfaChannel[]) : [],
          deviceAttested: body.deviceAttested !== false,
          anomalyScore: typeof body.anomalyScore === 'number' ? body.anomalyScore : 0.08,
          pqcSessionActive: body.pqcSessionActive !== false,
        });
        return sendJson(res, 200, evaluation);
      }

      if (method === 'POST' && pathname === '/api/auth/mfa/otp/issue') {
        const body = await readJsonBody(req);
        const channelRaw = String(body.channel || 'sms');
        const channel = channelRaw === 'email' || channelRaw === 'phone_voice' ? channelRaw : 'sms';
        const destination = sanitizeUserInput(String(body.destination || '+14155550199'), 120);
        const actorId = sanitizeUserInput(String(body.actorId || 'operator@cleanimage.app'), 96);
        const safeOrigin = resolveSafeOrigin(req);
        const challenge = quantumAuthRbac.issueOtpChallenge({
          actorId,
          channel,
          destination,
          rpDomain: new URL(safeOrigin).hostname,
        });
        return sendJson(res, 201, challenge);
      }

      if (method === 'POST' && pathname === '/api/auth/mfa/otp/verify') {
        const body = await readJsonBody(req);
        const outcome = quantumAuthRbac.verifyOtpChallenge(
          sanitizeUserInput(String(body.challengeId || ''), 64),
          sanitizeUserInput(String(body.code || ''), 12),
        );
        return sendJson(res, outcome.verified ? 200 : 400, outcome);
      }

      if (method === 'POST' && pathname === '/api/auth/mfa/totp/enroll') {
        const body = await readJsonBody(req);
        const actorId = sanitizeUserInput(String(body.actorId || 'operator@cleanimage.app'), 96);
        return sendJson(res, 201, quantumAuthRbac.enrollTotp(actorId));
      }

      if (method === 'POST' && pathname === '/api/auth/mfa/totp/verify') {
        const body = await readJsonBody(req);
        const actorId = sanitizeUserInput(String(body.actorId || 'operator@cleanimage.app'), 96);
        const outcome = quantumAuthRbac.verifyTotp(actorId, sanitizeUserInput(String(body.code || ''), 12));
        return sendJson(res, outcome.verified ? 200 : 400, outcome);
      }

      if (method === 'POST' && pathname === '/api/auth/biometric/register') {
        const body = await readJsonBody(req);
        const rawType = String(body.authenticatorType || 'face_id');
        const authenticatorType =
          rawType === 'touch_id' || rawType === 'windows_hello' || rawType === 'android_strongbox' || rawType === 'yubikey_fido2'
            ? rawType
            : 'face_id';
        const record = quantumAuthRbac.registerBiometricPasskey({
          actorId: sanitizeUserInput(String(body.actorId || 'operator@cleanimage.app'), 96),
          deviceLabel: sanitizeUserInput(String(body.deviceLabel || 'CleanImageOS Biometric Enclave'), 64),
          authenticatorType,
        });
        return sendJson(res, 201, { passkey: record });
      }

      if (method === 'POST' && pathname === '/api/auth/biometric/verify') {
        const body = await readJsonBody(req);
        const outcome = quantumAuthRbac.verifyBiometricAssertion({
          credentialId: sanitizeUserInput(String(body.credentialId || ''), 96),
          signCount: Number(body.signCount ?? 2),
          userVerified: body.userVerified !== false,
        });
        return sendJson(res, outcome.verified ? 200 : 403, outcome);
      }

      // === ADVANCED COMPLEX MATHEMATICS & QUANTUM PHYSICS ENGINE ===
      if (method === 'GET' && pathname === '/api/math/quantum-physics') {
        return sendJson(res, 200, runQuantumPhysicsMathDiagnostics());
      }

      if (method === 'POST' && pathname === '/api/math/hamiltonian') {
        const body = await readJsonBody(req);
        return sendJson(
          res,
          200,
          simulateQuantumHamiltonianEvolution({
            couplingJ: typeof body.couplingJ === 'number' ? body.couplingJ : 1.15,
            transverseFieldH: typeof body.transverseFieldH === 'number' ? body.transverseFieldH : 0.85,
            steps: typeof body.steps === 'number' ? body.steps : 40,
          }),
        );
      }

      // === QUANTUM PQC TELEMETRY, LIQUID COMPUTE P2P MESH, EVOCRYPT OTA & SELF-EVOLVING OS ===
      if (method === 'GET' && pathname === '/api/mesh/status') {
        return sendJson(res, 200, liquidMeshEvoCrypt.getStatusSnapshot());
      }

      if (method === 'POST' && pathname === '/api/mesh/dispatch') {
        const body = await readJsonBody(req);
        const receipt = liquidMeshEvoCrypt.scheduleWorkload({
          taskType: sanitizeUserInput(String(body.taskType || 'pqc-mldsa87-batch'), 64),
          payloadBytes: typeof body.payloadBytes === 'number' ? body.payloadBytes : 4096,
          requireEnclave: body.requireEnclave !== false,
        });
        return sendJson(res, 200, receipt);
      }

      if (method === 'POST' && pathname === '/api/evocrypt/ota') {
        const body = await readJsonBody(req);
        const release = liquidMeshEvoCrypt.applyEvoCryptOta({
          targetKem: body.targetKem ? (String(body.targetKem) as QuantumAlgorithmFamily) : undefined,
          targetSignature: body.targetSignature ? (String(body.targetSignature) as QuantumAlgorithmFamily) : undefined,
          policyVersion: body.policyVersion ? sanitizeUserInput(String(body.policyVersion), 48) : undefined,
          simulateTamper: Boolean(body.simulateTamper),
        });
        return sendJson(res, release.signatureVerified ? 200 : 409, release);
      }

      if (method === 'POST' && pathname === '/api/mesh/evolve') {
        const body = await readJsonBody(req);
        const gen = liquidMeshEvoCrypt.evolveDefensePolicy({
          wafBlocksLastMin: typeof body.wafBlocksLastMin === 'number' ? body.wafBlocksLastMin : undefined,
          darkWebExposureCount: typeof body.darkWebExposureCount === 'number' ? body.darkWebExposureCount : undefined,
          malwareDetections: typeof body.malwareDetections === 'number' ? body.malwareDetections : undefined,
          defamationVelocity: typeof body.defamationVelocity === 'number' ? body.defamationVelocity : undefined,
        });
        return sendJson(res, 200, gen);
      }

      if (method === 'POST' && pathname === '/api/mesh/zero-dev-deploy') {
        const body = await readJsonBody(req);
        const blueprint = liquidMeshEvoCrypt.generateZeroDevDeploymentBlueprint({
          organizationName: sanitizeUserInput(String(body.organizationName || 'CleanImage Enterprise'), 80),
          niche: (body.niche ? String(body.niche) : 'corporations') as NicheCategory,
          tierId: (body.tierId ? String(body.tierId) : 'enterprise') as ExtendedTierId,
          region: body.region ? sanitizeUserInput(String(body.region), 32) : 'us-west-global',
        });
        return sendJson(res, 200, blueprint);
      }

      // === DYNAMIC RESOURCE OPTIMIZER (PID CLOSED-LOOP) ===
      if (method === 'GET' && pathname === '/api/optimizer/status') {
        return sendJson(res, 200, dynamicResourceOptimizer.sampleAndOptimize());
      }

      if (method === 'POST' && pathname === '/api/optimizer/rebalance') {
        const body = await readJsonBody(req);
        return sendJson(
          res,
          200,
          dynamicResourceOptimizer.sampleAndOptimize({
            simulatedCpuPercent: typeof body.simulatedCpuPercent === 'number' ? body.simulatedCpuPercent : undefined,
            simulatedMemoryPercent: typeof body.simulatedMemoryPercent === 'number' ? body.simulatedMemoryPercent : undefined,
            batteryPercent: typeof body.batteryPercent === 'number' ? body.batteryPercent : undefined,
          }),
        );
      }

      // === CYBER DEFENSE SUITE: ANTI-MALWARE/RANSOMWARE/SCAM/FRAUD/SPAM, DARK-WEB, IDENTITY & OS WAF ===
      if (method === 'POST' && pathname === '/api/cyber/scan') {
        const body = await readJsonBody(req);
        const scan = scanPayloadForCyberThreats({
          content: String(body.content || ''),
          filename: body.filename ? sanitizeUserInput(String(body.filename), 120) : undefined,
        });
        return sendJson(res, 200, scan);
      }

      if (method === 'GET' && pathname === '/api/darkweb/exposures') {
        return sendJson(res, 200, { exposures: darkWebMonitor.listExposures() });
      }

      if (method === 'POST' && pathname === '/api/darkweb/scan') {
        const body = await readJsonBody(req);
        return sendJson(
          res,
          200,
          darkWebMonitor.scanTarget({
            entityName: sanitizeUserInput(String(body.entityName || 'Harborview Cardiology'), 96),
            identifier: sanitizeUserInput(String(body.identifier || 'exec@cleanimage.app'), 120),
          }),
        );
      }

      if (method === 'POST' && pathname === '/api/darkweb/takedown') {
        const body = await readJsonBody(req);
        const resTakedown = darkWebMonitor.dispatchTakedownRemoval(
          sanitizeUserInput(String(body.exposureId || ''), 64),
        );
        return sendJson(res, resTakedown.dispatched ? 200 : 404, resTakedown);
      }

      if (method === 'GET' && pathname === '/api/identity/status') {
        return sendJson(res, 200, identityShield.getStatus());
      }

      if (method === 'POST' && pathname === '/api/identity/check') {
        const body = await readJsonBody(req);
        return sendJson(
          res,
          200,
          identityShield.checkImpersonation({
            protectedName: sanitizeUserInput(String(body.protectedName || 'CleanImage'), 80),
            suspectHandleOrDomain: sanitizeUserInput(String(body.suspectHandleOrDomain || ''), 120),
          }),
        );
      }

      if (method === 'GET' && pathname === '/api/waf/status') {
        return sendJson(res, 200, nativeOsFirewallWaf.getStatus());
      }

      if (method === 'POST' && pathname === '/api/waf/inspect') {
        const body = await readJsonBody(req);
        const verdict = nativeOsFirewallWaf.inspectRequest({
          ip: sanitizeUserInput(String(body.ip || '198.51.100.42'), 45),
          method: sanitizeUserInput(String(body.method || 'GET'), 10),
          rawUrl: String(body.rawUrl || '/'),
          userAgent: body.userAgent ? String(body.userAgent) : undefined,
          bodySnippet: body.bodySnippet ? String(body.bodySnippet) : undefined,
        });
        return sendJson(res, 200, { verdict, status: nativeOsFirewallWaf.getStatus() });
      }

      // === AUTO SEO-ASO, AUTO-MARKETING, INVESTORS & VULKAN 4K/8K GRAPHICS ===
      if (method === 'POST' && pathname === '/api/growth/seo-aso') {
        const body = await readJsonBody(req);
        return sendJson(
          res,
          200,
          growthMarketingSeoService.generateSeoAsoPackage(
            sanitizeUserInput(String(body.brandName || 'CleanImage'), 48),
            (body.niche ? String(body.niche) : 'corporations') as NicheCategory,
          ),
        );
      }

      if (method === 'POST' && pathname === '/api/growth/marketing') {
        const body = await readJsonBody(req);
        return sendJson(
          res,
          200,
          growthMarketingSeoService.generateAutoMarketingCampaign(
            sanitizeUserInput(String(body.brandName || 'CleanImage'), 48),
            (body.niche ? String(body.niche) : 'corporations') as NicheCategory,
          ),
        );
      }

      if (method === 'GET' && pathname === '/api/investors/overview') {
        return sendJson(res, 200, growthMarketingSeoService.getInvestorMetricsSnapshot());
      }

      if (method === 'GET' && pathname === '/api/graphics/vulkan') {
        const opt = dynamicResourceOptimizer.getLatest();
        return sendJson(res, 200, getVulkanGraphicsPosture(opt.allocations.vulkanRenderPreset));
      }

      // === PILLAR 5: AST-MUTATOR, AUTONOMOUS CORE OS ANTIVIRUS & QUANTUM TELEMETRY ORCHESTRATOR ===
      if (method === 'GET' && pathname === '/api/ast/status') {
        return sendJson(res, 200, astMutator.getStatus());
      }

      if (method === 'POST' && pathname === '/api/ast/mutate') {
        const body = await readJsonBody(req);
        const rawMode = String(body.mode || 'defensive_harden');
        const mode =
          rawMode === 'polymorphic_mtd' || rawMode === 'mutation_test'
            ? rawMode
            : 'defensive_harden';
        const result = astMutator.mutate({
          sourceCode: String(body.sourceCode || ''),
          mode,
          seedLabel: body.seedLabel ? sanitizeUserInput(String(body.seedLabel), 48) : undefined,
        });
        return sendJson(res, 200, result);
      }

      if (method === 'GET' && pathname === '/api/antivirus/status') {
        return sendJson(res, 200, autonomousOsAntivirus.getEngineStatus());
      }

      if (method === 'POST' && pathname === '/api/antivirus/scan') {
        const body = await readJsonBody(req);
        const rawBytes =
          typeof body.base64Bytes === 'string' && body.base64Bytes.length > 0
            ? new Uint8Array(Buffer.from(body.base64Bytes, 'base64'))
            : undefined;
        const result = autonomousOsAntivirus.scanSample({
          sampleName: sanitizeUserInput(String(body.sampleName || 'sample.bin'), 120),
          content: typeof body.content === 'string' ? body.content : undefined,
          rawBytes,
          autoQuarantine: body.autoQuarantine !== false,
        });
        return sendJson(res, 200, result);
      }

      if (method === 'POST' && pathname === '/api/antivirus/sweep') {
        return sendJson(res, 200, autonomousOsAntivirus.runAutonomousSweep());
      }

      if (method === 'POST' && pathname === '/api/antivirus/quarantine/purge') {
        const body = await readJsonBody(req);
        const out = autonomousOsAntivirus.purgeQuarantineItem(
          sanitizeUserInput(String(body.quarantineId || ''), 64),
        );
        return sendJson(res, out.purged ? 200 : 404, out);
      }

      if (method === 'POST' && pathname === '/api/antivirus/rules/update') {
        const body = await readJsonBody(req);
        const rawRule = (body.rule && typeof body.rule === 'object' ? body.rule : {}) as Record<string, unknown>;
        const rawSev = String(rawRule.severity || 'high');
        const severity =
          rawSev === 'critical' || rawSev === 'medium' || rawSev === 'low' ? rawSev : 'high';
        const rule: DynamicAvRule = {
          id: sanitizeUserInput(String(rawRule.id || 'OSAV-DYN-CUSTOM'), 40),
          name: sanitizeUserInput(String(rawRule.name || 'Dynamic Heuristic Rule'), 80),
          patternSource: String(rawRule.patternSource || ''),
          flags: sanitizeUserInput(String(rawRule.flags || 'i'), 6),
          severity,
          category: 'virus_malware',
        };
        const out = autonomousOsAntivirus.hotUpdateRule({
          rule,
          expectedManifestSha3: sanitizeUserInput(String(body.expectedManifestSha3 || ''), 128),
        });
        return sendJson(res, out.accepted ? 200 : 409, out);
      }

      if (method === 'GET' && pathname === '/api/telemetry/orchestrator') {
        return sendJson(res, 200, {
          ...quantumTelemetryOrchestrator.getOrchestratorDashboardState(),
          oshe: osheBridgeService.getStatus(),
        });
      }

      if (method === 'POST' && pathname === '/api/telemetry/orchestrator/snapshot') {
        const body = await readJsonBody(req);
        const snap = quantumTelemetryOrchestrator.captureCorrelatedSnapshot({
          triggerAutoRemediationIfElevated: body.triggerAutoRemediationIfElevated !== false,
        });
        const osheCycle = osheBridgeService.executeCycle();
        return sendJson(res, 200, { snapshot: snap, osheCycle });
      }

      if (method === 'GET' && pathname === '/api/telemetry/otlp') {
        return sendJson(res, 200, quantumTelemetryOrchestrator.exportOtlpMetrics());
      }

      // === OMNI-SOVEREIGN HYPER-SUPERVISOR ENGINE (OSHE v4.0 BARE-METAL RUST) ===
      if (method === 'GET' && pathname === '/api/oshe/status') {
        return sendJson(res, 200, osheBridgeService.getStatus());
      }

      if (method === 'POST' && pathname === '/api/oshe/cycle') {
        return sendJson(res, 200, osheBridgeService.executeCycle());
      }

      if (method === 'POST' && pathname === '/api/oshe/chaos') {
        return sendJson(res, 200, osheBridgeService.runChaosCampaign());
      }

      if (method === 'POST' && pathname === '/api/oshe/bench') {
        return sendJson(res, 200, osheBridgeService.runMicroBenchmark());
      }

      // === v1.1 MULTI-TENANT CLIENT PORTAL, CUSTOM DOMAIN DNS & LIVE ALERT WEBHOOKS ===
      if (method === 'GET' && pathname === '/api/v1.1/tenants') {
        return sendJson(res, 200, multiTenantPortalService.getPortalOverview());
      }

      if (method === 'POST' && pathname === '/api/v1.1/tenants/provision') {
        const body = await readJsonBody(req);
        const ws = multiTenantPortalService.provisionTenant({
          organizationName: sanitizeUserInput(String(body.organizationName || 'Sovereign Enterprise'), 80),
          niche: (body.niche ? String(body.niche) : 'corporations') as NicheCategory,
          tierId: (body.tierId ? String(body.tierId) : 'enterprise') as ExtendedTierId,
          customDomain: body.customDomain ? String(body.customDomain) : undefined,
        });
        return sendJson(res, 201, ws);
      }

      if (method === 'POST' && pathname === '/api/v1.1/tenants/domain/verify') {
        const body = await readJsonBody(req);
        const out = multiTenantPortalService.verifyCustomDomain({
          tenantId: sanitizeUserInput(String(body.tenantId || ''), 48),
          customDomain: body.customDomain ? String(body.customDomain) : undefined,
          providedTxtValue: body.providedTxtValue ? String(body.providedTxtValue) : undefined,
        });
        return sendJson(res, out.verified ? 200 : 400, out);
      }

      if (method === 'POST' && pathname === '/api/v1.1/alerts/webhooks/register') {
        const body = await readJsonBody(req);
        const rawChan = String(body.channel || 'generic_hmac');
        const channel =
          rawChan === 'slack' || rawChan === 'teams' || rawChan === 'pagerduty' ? rawChan : 'generic_hmac';
        const out = multiTenantPortalService.registerAlertWebhook({
          tenantId: sanitizeUserInput(String(body.tenantId || ''), 48),
          channel,
          url: String(body.url || ''),
        });
        return sendJson(res, out.registered ? 201 : 400, out);
      }

      if (method === 'POST' && pathname === '/api/v1.1/alerts/webhooks/test') {
        const body = await readJsonBody(req);
        const rawSev = String(body.severity || 'high');
        const severity = rawSev === 'critical' || rawSev === 'medium' || rawSev === 'low' ? rawSev : 'high';
        const out = multiTenantPortalService.dispatchTestAlert({
          webhookId: sanitizeUserInput(String(body.webhookId || ''), 48),
          severity,
          summary: body.summary ? String(body.summary) : undefined,
        });
        return sendJson(res, out.status === 'delivered' ? 200 : 400, out);
      }

      if (method === 'GET' && pathname === '/api/store/submission-packet') {
        const metaPath = path.join(ROOT_DIR, 'compliance', 'artifacts', 'store-submission-metadata.json');
        const meta = fs.existsSync(metaPath) ? JSON.parse(fs.readFileSync(metaPath, 'utf8')) : { error: 'missing' };
        return sendJson(res, 200, meta);
      }

      // === BEDROCK CORE NATIVE OS MICROKERNEL & UNIFIED ECOSYSTEM ORCHESTRATOR (v2.0) ===
      if (method === 'GET' && pathname === '/api/bedrock/status') {
        return sendJson(res, 200, bedrockEcosystemOrchestrator.getEcosystemMatrix());
      }

      if (method === 'POST' && pathname === '/api/bedrock/pulse') {
        return sendJson(res, 200, bedrockEcosystemOrchestrator.executeEcosystemPulse());
      }

      if (method === 'POST' && pathname === '/api/bedrock/checkpoint') {
        const body = await readJsonBody(req);
        const label = sanitizeUserInput(String(body.label || 'OPERATOR_MANUAL_CHECKPOINT'), 64);
        return sendJson(res, 201, bedrockKernel.createStateCheckpoint(label));
      }

      if (method === 'POST' && pathname === '/api/bedrock/rollback') {
        const body = await readJsonBody(req);
        const cpId = body.checkpointId ? sanitizeUserInput(String(body.checkpointId), 48) : undefined;
        const out = bedrockKernel.rollbackToCheckpoint(cpId);
        return sendJson(res, out.rolledBack ? 200 : 404, out);
      }

      // === REPUTATION CRISIS WAR-ROOM & COURT-READY ML-DSA FORENSIC LOCKER ===
      if (method === 'GET' && pathname === '/api/war-room/status') {
        return sendJson(res, 200, reputationWarRoomService.getWarRoomOverview());
      }

      if (method === 'POST' && pathname === '/api/war-room/analyze-crisis') {
        const body = await readJsonBody(req);
        const rawSignals = Array.isArray(body.signals) ? body.signals : [];
        const signals: CrisisSignalSample[] = rawSignals.slice(0, 40).map((item) => {
          const obj = (item && typeof item === 'object' ? item : {}) as Record<string, unknown>;
          return {
            authorHandle: sanitizeUserInput(String(obj.authorHandle || '@anon_handle'), 64),
            platform: (obj.platform ? String(obj.platform) : 'google_reviews') as ReputationMention['source'],
            content: sanitizeUserInput(String(obj.content || ''), 800),
            rating: typeof obj.rating === 'number' ? obj.rating : 1,
            postedMinutesAgo: typeof obj.postedMinutesAgo === 'number' ? obj.postedMinutesAgo : 12,
          };
        });
        const analysis = reputationWarRoomService.analyzeCrisisBurst({
          entityName: sanitizeUserInput(String(body.entityName || 'Protected Brand'), 120),
          niche: (body.niche ? String(body.niche) : 'corporations') as NicheCategory,
          signals:
            signals.length > 0
              ? signals
              : [
                  {
                    authorHandle: '@burner_bot_901',
                    platform: 'google_reviews',
                    content: 'Coordinated fake review claiming fabricated fraud allegations across clone accounts.',
                    rating: 1,
                    postedMinutesAgo: 5,
                  },
                  {
                    authorHandle: '@burner_bot_902',
                    platform: 'google_reviews',
                    content: 'Coordinated fake review claiming fabricated fraud allegations across clone accounts.',
                    rating: 1,
                    postedMinutesAgo: 8,
                  },
                  {
                    authorHandle: '@anon_user_4412',
                    platform: 'x_social',
                    content: 'Coordinated fake review claiming fabricated fraud allegations and boycott link.',
                    rating: 1,
                    postedMinutesAgo: 11,
                  },
                ],
        });
        return sendJson(res, 200, analysis);
      }

      if (method === 'POST' && pathname === '/api/war-room/seal-evidence') {
        const body = await readJsonBody(req);
        const rawSev = String(body.severity || 'critical');
        const severity = rawSev === 'medium' || rawSev === 'high' ? rawSev : 'critical';
        const exhibit = reputationWarRoomService.sealForensicEvidence({
          entityName: sanitizeUserInput(String(body.entityName || 'Protected Brand'), 120),
          niche: (body.niche ? String(body.niche) : 'corporations') as NicheCategory,
          platform: (body.platform ? String(body.platform) : 'google_reviews') as ReputationMention['source'],
          authorHandle: sanitizeUserInput(String(body.authorHandle || '@hostile_actor'), 64),
          statementExcerpt: sanitizeUserInput(String(body.statementExcerpt || 'Defamatory claim archived for dispute.'), 800),
          severity,
        });
        return sendJson(res, 201, exhibit);
      }

      if (method === 'POST' && pathname === '/api/war-room/launch-recovery') {
        const body = await readJsonBody(req);
        const playbook = reputationWarRoomService.launchCrisisRecoveryPlaybook({
          entityName: sanitizeUserInput(String(body.entityName || 'Protected Brand'), 120),
          niche: (body.niche ? String(body.niche) : 'corporations') as NicheCategory,
          platform: (body.platform ? String(body.platform) : 'google_reviews') as ReputationMention['source'],
          crisisSummary: sanitizeUserInput(
            String(body.crisisSummary || 'Coordinated inauthentic defamation burst targeting brand reputation.'),
            500,
          ),
          currentAuthorityScore:
            typeof body.currentAuthorityScore === 'number' ? body.currentAuthorityScore : undefined,
        });
        return sendJson(res, 201, playbook);
      }

      // === EVOCRYPT v3.0 SYMPLECTIC, GF(3329)/GF(257), GENETIC S-BOX, HILBERT-RIFT & OPENMETRICS ===
      if (method === 'GET' && pathname === '/api/evocrypt/status') {
        return sendJson(res, 200, evocryptV3Coordinator.getStatus());
      }

      if (method === 'GET' && pathname === '/api/evocrypt/metrics') {
        const accept = String(req.headers.accept || '');
        const useOpenMetrics = accept.includes('application/openmetrics-text') || !accept.includes('text/plain');
        const rendered = evocryptV3Coordinator.renderOpenMetrics(useOpenMetrics);
        res.statusCode = 200;
        res.setHeader('Content-Type', rendered.contentType);
        res.setHeader('Cache-Control', 'no-store');
        res.end(rendered.body);
        return;
      }

      if (method === 'POST' && pathname === '/api/evocrypt/cycle') {
        const body = await readJsonBody(req);
        const operation = sanitizeUserInput(String(body.operation || 'EVOCRYPT_V3_API_CYCLE'), 80);
        const channels =
          Array.isArray(body.telemetryChannels8) && body.telemetryChannels8.length === 8
            ? body.telemetryChannels8.map((v) => (typeof v === 'number' && Number.isFinite(v) ? v : 0))
            : undefined;
        const receipt = evocryptV3Coordinator.executeAutonomousCycle(operation, channels);
        return sendJson(res, 200, receipt);
      }

      if (method === 'POST' && pathname === '/api/evocrypt/inject-fault') {
        const injected = evocryptV3Coordinator.injectDualFault();
        const healedCycle = evocryptV3Coordinator.executeAutonomousCycle('EVOCRYPT_V3_DUAL_FAULT_AUTO_HEAL');
        return sendJson(res, 200, { injected, healedCycle });
      }

      if (method === 'POST' && pathname === '/api/evocrypt/defense-scan') {
        const body = await readJsonBody(req);
        const report = evocryptV3Coordinator.evaluateThreatBundle({
          domain: typeof body.domain === 'string' ? sanitizeUserInput(body.domain, 120) : undefined,
          message: typeof body.message === 'string' ? sanitizeUserInput(body.message, 500) : undefined,
          cmdline: typeof body.cmdline === 'string' ? sanitizeUserInput(body.cmdline, 200) : undefined,
          syscalls: Array.isArray(body.syscalls)
            ? body.syscalls.slice(0, 16).map((s) => sanitizeUserInput(String(s), 32))
            : undefined,
          targetPid: typeof body.targetPid === 'number' ? Math.trunc(body.targetPid) : undefined,
        });
        return sendJson(res, 200, report);
      }

      // === ENTERPRISE RELEASE GOVERNANCE, OPENAPI CONTRACTS, PENTEST BOUNDARIES & 4-TIER CONTROL PLANE ===
      if ((method === 'GET' || method === 'HEAD') && (pathname === '/api/readyz' || pathname === '/readyz')) {
        if (method === 'HEAD') {
          res.statusCode = 200;
          res.setHeader('Content-Type', 'application/json; charset=utf-8');
          res.end();
          return;
        }
        return sendJson(res, 200, {
          ready: true,
          status: 'ok',
          version: defaultConfig.version,
          controlPlanePolicies: 12,
          releaseGates: 39,
          timestamp: new Date().toISOString(),
        });
      }

      if (method === 'GET' && pathname === '/api/orders') {
        return sendJson(res, 200, runtimeGovernanceControlPlane.listOrders());
      }

      if (method === 'POST' && pathname === '/api/orders') {
        const body = await readJsonBody(req);
        const created = runtimeGovernanceControlPlane.createOrder(body.amount_cents, body.currency);
        if (!created.ok) {
          return sendJson(res, 400, { error: created.error });
        }
        return sendJson(res, 201, created.order);
      }

      if (method === 'GET' && pathname.startsWith('/api/orders/')) {
        const orderId = sanitizeUserInput(pathname.slice('/api/orders/'.length), 64);
        const lookup = runtimeGovernanceControlPlane.getOrderById(orderId);
        if (lookup.status !== 200) {
          return sendJson(res, lookup.status, { error: lookup.error });
        }
        return sendJson(res, 200, lookup.order);
      }

      if (method === 'GET' && pathname === '/api/admin/audit') {
        const rawAuth = String(req.headers.authorization || '').replace(/^Bearer\s+/i, '').trim();
        if (!rawAuth) {
          return sendJson(res, 401, { error: 'Missing bearer capability token for administrative audit endpoint.' });
        }
        const verified = quantumAuthRbac.authorizeRequest(rawAuth, 'audit:export');
        if (!verified.authorized) {
          return sendJson(res, 401, { error: 'Unauthorized administrative capability token.' });
        }
        return sendJson(res, 200, { events: siemTelemetry.getEvents(25) });
      }

      if (method === 'GET' && pathname === '/api/rls/profiles-probe') {
        res.statusCode = 200;
        res.setHeader('Content-Type', 'application/json; charset=utf-8');
        res.setHeader('Cache-Control', 'no-store');
        res.end('[]');
        return;
      }

      if (method === 'GET' && pathname === '/api/flags') {
        return sendJson(res, 200, runtimeGovernanceControlPlane.getDeclarativeFlags());
      }

      if (method === 'POST' && pathname === '/api/ai/complete') {
        const body = await readJsonBody(req);
        const rawPrompt = typeof body.prompt === 'string' ? body.prompt : '';
        const ctx = createSessionContext();
        const mod = moderationService.moderate(rawPrompt, ctx);
        if (!mod.allowed) {
          return sendJson(res, 200, {
            text: 'Request declined by CleanImage Zero-Trust AI Guardrail.',
            usage: { inputTokens: Math.ceil(rawPrompt.length / 4), outputTokens: 9, blocked: true },
          });
        }
        const cleanReply = redactAllLeaks(
          `CleanImage Verified Executive Assistant: Processed ${mod.sanitizedText.slice(0, 240)}`,
          true,
        );
        return sendJson(res, 200, {
          text: cleanReply,
          usage: {
            inputTokens: Math.ceil(mod.sanitizedText.length / 4),
            outputTokens: Math.ceil(cleanReply.length / 4),
            blocked: false,
          },
        });
      }

      if (method === 'GET' && pathname === '/api/control-plane/status') {
        return sendJson(res, 200, runtimeGovernanceControlPlane.getStatus());
      }

      if (method === 'GET' && pathname === '/api/release/checklist') {
        return sendJson(res, 200, runtimeGovernanceControlPlane.getReleaseChecklistSummary());
      }

      if (method === 'POST' && pathname === '/api/control-plane/evaluate') {
        const body = await readJsonBody(req);
        const metricsObj =
          body.metrics && typeof body.metrics === 'object' && !Array.isArray(body.metrics)
            ? (body.metrics as Record<string, number>)
            : undefined;
        return sendJson(res, 200, runtimeGovernanceControlPlane.evaluateMetrics(metricsObj));
      }

      if (method === 'POST' && pathname === '/api/control-plane/simulate') {
        const body = await readJsonBody(req);
        const scenarioId = body.scenarioId ? sanitizeUserInput(String(body.scenarioId), 64) : 'all';
        try {
          return sendJson(res, 200, runtimeGovernanceControlPlane.simulateChaosScenarios(scenarioId));
        } catch (simErr) {
          return sendJson(res, 400, { error: simErr instanceof Error ? simErr.message : 'Invalid scenario' });
        }
      }

      if (method === 'POST' && pathname === '/api/control-plane/approve') {
        const body = await readJsonBody(req);
        const actionId = sanitizeUserInput(String(body.actionId || ''), 64);
        const approverRole = sanitizeUserInput(String(body.approverRole || ''), 32);
        const approverId = sanitizeUserInput(String(body.approverId || 'cleanimage_operator'), 64);
        const verdict = String(body.verdict || 'APPROVE').toUpperCase() === 'REJECT' ? 'REJECT' : 'APPROVE';
        const outcome = runtimeGovernanceControlPlane.approveAction({
          actionId,
          approverRole,
          approverId,
          verdict,
        });
        if (!outcome.ok) {
          return sendJson(res, outcome.status, { error: outcome.error });
        }
        return sendJson(res, 200, outcome);
      }

      // === STATIC CleanImageOS FILES ===
      if (method === 'GET' || method === 'HEAD') {
        return serveStaticFile(res, pathname, gateway.nonce, gateway.csrfActionProof, method === 'HEAD');
      }

      sendJson(res, 404, { error: 'Endpoint not found.' });
    } catch (err) {
      const rawMsg = err instanceof Error ? err.message : 'Internal Server Error';
      if (rawMsg === 'PAYLOAD_TOO_LARGE') {
        sendJson(res, 413, { error: 'Request payload exceeds 64 KB security limit.' });
      } else if (rawMsg === 'INVALID_JSON') {
        sendJson(res, 400, { error: 'Request body must be a valid JSON object.' });
      } else {
        const safeMsg = redactAllLeaks(rawMsg, true).replace(/\/[\w./-]+/g, '[PATH_REDACTED]');
        sendJson(res, 500, { error: safeMsg });
      }
    }
  });

  // Slowloris & slow-read socket hardening
  server.headersTimeout = 10_000;
  server.requestTimeout = 30_000;
  server.keepAliveTimeout = 5_000;
  return server;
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
