/**
 * Test Suite #25:
 * Deterministic Multi-Store & Stripe Pricing Auto-Catalog,
 * AI-Quantum RBAC + Biometrics + SMS/Email/Voice/TOTP MFA,
 * and Advanced Complex Math & Quantum Physics Solvers.
 */
import assert from 'node:assert/strict';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import {
  DETERMINISTIC_PRICING_CATALOG,
  getCatalogChecksum,
  resolveAutofilledStripeIds,
} from '../../../core/pricingCatalog.ts';
import { stripeService } from '../../../services/stripe.service.ts';
import { QuantumAuthRbacEngine } from '../../../security/quantumAuthRbac.ts';
import {
  kyberForwardNtt,
  kyberInverseNtt,
  kyberNegacyclicMultiply,
  isProbablePrimeBigInt,
  solveChineseRemainder,
  simulateQuantumHamiltonianEvolution,
  computeRenyiEntropySuite,
  solveReputationRecoveryDynamics,
  runQuantumPhysicsMathDiagnostics,
} from '../../../cryptographic/quantumPhysicsMath.ts';

const ROOT_DIR = path.resolve(path.dirname(new URL(import.meta.url).pathname), '../../..');

export async function runPricingRbacMathUnitTest(): Promise<void> {
  // 1. Deterministic 6-tier multi-store & Stripe pricing catalog
  assert.equal(DETERMINISTIC_PRICING_CATALOG.length, 6);
  const checksumA = getCatalogChecksum();
  const checksumB = getCatalogChecksum();
  assert.equal(checksumA, checksumB);
  assert.equal(checksumA.length, 64);

  const autofilled = resolveAutofilledStripeIds({});
  assert.equal(autofilled.length, 6);
  assert.ok(autofilled.every((a) => a.productId.startsWith('prod_ci_') && a.monthlyPriceId.startsWith('price_ci_mo_')));

  const prov = await stripeService.autoProvisionCatalog({ applyLive: false });
  assert.equal(prov.items.length, 6);
  assert.ok(prov.envAutofillSnippet.includes('STRIPE_PRICE_ENTERPRISE='));

  const cliOut = execFileSync(
    process.execPath,
    ['--experimental-strip-types', path.join(ROOT_DIR, 'scripts/release/provision-stripe-catalog.mjs'), '--dry-run'],
    { cwd: ROOT_DIR, encoding: 'utf8' },
  );
  assert.ok(cliOut.includes('[STRIPE-CATALOG][PASS]'));

  // 2. AI-Quantum RBAC, Biometric Passkeys & Multi-Channel MFA
  const auth = new QuantumAuthRbacEngine();
  const deniedGuest = auth.evaluateAccess({
    actorId: 'guest@cleanimage.app',
    role: 'guest',
    permission: 'evocrypt:ota',
  });
  assert.equal(deniedGuest.permitted, false);

  const stepUpAdmin = auth.evaluateAccess({
    actorId: 'admin@cleanimage.app',
    role: 'security_admin',
    permission: 'evocrypt:ota',
    verifiedFactors: ['email'],
  });
  assert.equal(stepUpAdmin.permitted, false);
  assert.ok(stepUpAdmin.reason.includes('MFA_STEP_UP_REQUIRED'));

  const grantedAdmin = auth.evaluateAccess({
    actorId: 'admin@cleanimage.app',
    role: 'security_admin',
    permission: 'evocrypt:ota',
    verifiedFactors: ['biometric_passkey', 'sms'],
    deviceAttested: true,
    pqcSessionActive: true,
  });
  assert.equal(grantedAdmin.permitted, true);

  // Origin-bound SMS OTP (@domain #code) + replay block
  const sms = auth.issueOtpChallenge({
    actorId: 'operator@cleanimage.app',
    channel: 'sms',
    destination: '+14155550199',
    rpDomain: 'cleanimage.app',
  });
  assert.ok(sms.sandboxPreviewCode && /^\d{6}$/.test(sms.sandboxPreviewCode));
  assert.ok(sms.deliveryFormatPreview.endsWith(`@cleanimage.app #${sms.sandboxPreviewCode}`));

  const smsOk = auth.verifyOtpChallenge(sms.challengeId, sms.sandboxPreviewCode);
  assert.equal(smsOk.verified, true);
  assert.ok(smsOk.capabilityToken?.startsWith('ci_cap_v1.'));
  assert.equal(auth.verifyCapabilityToken(smsOk.capabilityToken!).valid, true);
  assert.equal(auth.verifyOtpChallenge(sms.challengeId, sms.sandboxPreviewCode).verified, false);

  // Email OTP & Voice PIN
  const emailCh = auth.issueOtpChallenge({ actorId: 'operator@cleanimage.app', channel: 'email', destination: 'op@cleanimage.app' });
  assert.equal(auth.verifyOtpChallenge(emailCh.challengeId, emailCh.sandboxPreviewCode!).verified, true);
  const voiceCh = auth.issueOtpChallenge({ actorId: 'operator@cleanimage.app', channel: 'phone_voice', destination: '+14155550199' });
  assert.equal(auth.verifyOtpChallenge(voiceCh.challengeId, voiceCh.sandboxPreviewCode!).verified, true);

  // RFC 6238 TOTP
  const totpEnroll = auth.enrollTotp('operator@cleanimage.app');
  assert.ok(totpEnroll.currentSandboxCode);
  assert.equal(auth.verifyTotp('operator@cleanimage.app', totpEnroll.currentSandboxCode).verified, true);

  // Biometric Passkey + anti-clone monotonic signCount
  const pk = auth.registerBiometricPasskey({
    actorId: 'operator@cleanimage.app',
    deviceLabel: 'iPhone Secure Enclave',
    authenticatorType: 'face_id',
  });
  assert.equal(auth.verifyBiometricAssertion({ credentialId: pk.credentialId, signCount: 2, userVerified: true }).verified, true);
  const cloneCheck = auth.verifyBiometricAssertion({ credentialId: pk.credentialId, signCount: 2, userVerified: true });
  assert.equal(cloneCheck.verified, false);
  assert.equal(cloneCheck.cloneSuspected, true);

  // 3. Complex Math & Quantum Physics Solvers
  const poly = Array.from({ length: 256 }, (_, i) => (i * 37 + 13) % 3329);
  const rt = kyberInverseNtt(kyberForwardNtt(poly));
  assert.deepEqual(rt, poly);

  const xPoly = new Array<number>(256).fill(0);
  const x255 = new Array<number>(256).fill(0);
  xPoly[1] = 1;
  x255[255] = 1;
  const negProd = kyberNegacyclicMultiply(xPoly, x255);
  assert.equal(negProd[0], 3328);
  assert.ok(negProd.slice(1).every((v) => v === 0));

  assert.equal(isProbablePrimeBigInt(2305843009213693951n), true);
  assert.equal(isProbablePrimeBigInt(2305843009213693953n), false);
  const crt = solveChineseRemainder([
    { remainder: 2n, modulus: 3n },
    { remainder: 3n, modulus: 5n },
    { remainder: 2n, modulus: 7n },
  ]);
  assert.equal(crt.solution, 23n);

  const ham = simulateQuantumHamiltonianEvolution({ couplingJ: 1.2, transverseFieldH: 0.9, steps: 50 });
  assert.ok(Math.abs(1 - ham.probabilityNorm) < 1e-10);
  assert.ok(ham.vonNeumannEntanglementBits > 0);

  const renyi = computeRenyiEntropySuite(randomBytes(2048));
  assert.ok(renyi.minEntropyHInf <= renyi.collisionEntropyH2 + 1e-4);
  assert.ok(renyi.collisionEntropyH2 <= renyi.shannonBitsPerByte + 1e-4);

  const ou = solveReputationRecoveryDynamics({
    currentScore: 70,
    targetScore: 96,
    defenseRateTheta: 0.15,
    volatilitySigma: 1.5,
    horizonDays: 14,
  });
  assert.equal(ou.asymptoticallyStable, true);
  assert.ok(ou.lyapunovExponent < 0);
  assert.ok(ou.expectedScoreAtHorizon > 90);

  const diag = runQuantumPhysicsMathDiagnostics();
  assert.equal(diag.nttRing.exactRoundtripVerified, true);
  assert.equal(diag.nttRing.negacyclicMultiplyVerified, true);
  assert.equal(diag.numberTheory.isPrime, true);
  assert.equal(diag.numberTheory.crtVerified, true);
}
