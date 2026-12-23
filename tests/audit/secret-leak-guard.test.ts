/**
 * CleanImage Automated Secret, PII, GitHub Token & App Leak Guardrail Regression Suite
 * Constructs ALL test secret fixtures dynamically at runtime so zero static secret literals exist in Git.
 */
import assert from 'node:assert/strict';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { scanTextForLeaks, scrubDeepObject, scanRepositoryForLeaks } from '../../security/secretLeakGuard.ts';
import { createCleanImageServer } from '../../server.ts';

const ROOT_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');

export async function runSecretLeakGuardTest(): Promise<void> {
  // Dynamically construct realistic synthetic secret shapes at runtime (zero static literals!)
  const ghClassic = ['ghp', 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6'].join('_');
  const ghFineGrained = ['github', 'pat', '11ABCDEFG0123456789_xyz9876543210ABCDE'].join('_');
  const stripeLive = ['sk', 'live', '000011112222333344445555'].join('_');
  const stripeWhsec = ['whsec', '000011112222333344445555'].join('_');
  const awsKey = ['AK', 'IA', 'IOSFODNN7EXAMPLE'].join('');
  const googleKey = ['AI', 'za', 'SyA0000000000000000000000000000000000'].join('');
  const anthropicKey = ['sk', 'ant', 'api03', '0000111122223333444455556666'].join('-');
  const dbUri = ['postgres', '://admin:', 'S3cr3tP4ss!@db.internal:5432/prod'].join('');
  const pemBlock = `${['-----', 'BEGIN RSA ', 'PRIVATE KEY-----'].join('')}\nMIIEowIBAAKCAQEAnFakeTestKey\n${['-----', 'END RSA ', 'PRIVATE KEY-----'].join('')}`;
  const fakeSsn = ['123', '45', '6789'].join('-');
  const fakeMrn = 'MRN-98432109';
  const fakeEmail = ['patient', 'clinic.example'].join('@');

  const combined = [
    ghClassic,
    ghFineGrained,
    stripeLive,
    stripeWhsec,
    awsKey,
    googleKey,
    anthropicKey,
    dbUri,
    pemBlock,
    fakeSsn,
    fakeMrn,
    fakeEmail,
  ].join('\n');

  const scan = scanTextForLeaks(combined, { includePii: true });
  assert.equal(scan.clean, false);
  assert.ok(scan.findingsCount >= 12, `Expected >=12 leak detections, got ${scan.findingsCount}`);
  assert.ok(!scan.redactedText.includes(ghClassic), 'GitHub classic PAT must be redacted');
  assert.ok(!scan.redactedText.includes(ghFineGrained), 'GitHub fine-grained PAT must be redacted');
  assert.ok(!scan.redactedText.includes(stripeLive), 'Stripe secret key must be redacted');
  assert.ok(!scan.redactedText.includes(stripeWhsec), 'Stripe webhook secret must be redacted');
  assert.ok(!scan.redactedText.includes(awsKey), 'AWS key must be redacted');
  assert.ok(!scan.redactedText.includes(googleKey), 'Google API key must be redacted');
  assert.ok(!scan.redactedText.includes(anthropicKey), 'Anthropic key must be redacted');
  assert.ok(!scan.redactedText.includes('S3cr3tP4ss!'), 'DB URI password must be redacted');
  assert.ok(!scan.redactedText.includes('MIIEowIBAAKCAQEAnFakeTestKey'), 'PEM private key block must be redacted');
  assert.ok(scan.redactedText.includes('[REDACTED_SSN]'));
  assert.ok(scan.redactedText.includes('[REDACTED_MRN]'));
  assert.ok(scan.redactedText.includes('[REDACTED_EMAIL]'));

  // Verify deep JSON egress scrubbing prevents accidental object leaks
  const scrubbed = scrubDeepObject({
    status: 'ok',
    nested: {
      note: `Leak check ${ghClassic} and ${fakeEmail}`,
      apiKey: 'should-never-leave-server',
    },
  });
  assert.equal(scrubbed.nested.apiKey, '[REDACTED]');
  assert.ok(!scrubbed.nested.note.includes(ghClassic));
  assert.ok(!scrubbed.nested.note.includes(fakeEmail));

  // Verify server blocks .env and key-file static requests with HTTP 403
  const server = createCleanImageServer();
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  const port = typeof addr === 'object' && addr ? addr.port : 0;
  try {
    for (const forbidden of ['/.env', '/.env.example', '/.git/config', '/secret.pem', '/private.key']) {
      const res = await fetch(`http://127.0.0.1:${port}${forbidden}`);
      assert.equal(res.status, 403, `Server must reject ${forbidden} with 403`);
    }
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }

  // Full Repository Leak Scan: ZERO secrets or forbidden files anywhere in CleanImage!
  const repoScan = scanRepositoryForLeaks(ROOT_DIR);
  assert.equal(
    repoScan.clean,
    true,
    `Repository leak scan found issues: forbidden=${JSON.stringify(repoScan.forbiddenFiles)} findings=${JSON.stringify(repoScan.findings)}`,
  );
}
