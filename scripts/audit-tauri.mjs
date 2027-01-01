#!/usr/bin/env node
import { readFileSync, existsSync, readdirSync } from 'node:fs';
import { join } from 'node:path';

const errors = [];
const warnings = [];
const CONF = 'src-tauri/tauri.conf.json';
const CAPS = 'src-tauri/capabilities';

if (!existsSync(CONF)) {
  console.error(`❌ Missing ${CONF}`);
  process.exit(1);
}
const conf = JSON.parse(readFileSync(CONF, 'utf8'));

const csp = conf.app?.security?.csp;
if (!csp) errors.push('CSP not set');
else if (typeof csp === 'string') {
  if (csp.includes('unsafe-eval')) errors.push('CSP has unsafe-eval');
  if (csp.includes('unsafe-inline') && !csp.includes('nonce-')) warnings.push('CSP unsafe-inline without nonce');
  if (csp.includes('*')) errors.push('CSP wildcard');
}

const updater = conf.plugins?.updater;
if (updater) {
  if (!updater.pubkey) errors.push('Updater without pubkey');
  for (const ep of updater.endpoints ?? []) {
    if (!ep.startsWith('https://')) errors.push(`Updater endpoint not HTTPS: ${ep}`);
  }
  if (updater.dangerousInsecureTransportProtocol) errors.push('Updater insecure transport enabled');
} else {
  warnings.push('Updater not configured');
}

const DANGEROUS = [
  'shell:allow-execute',
  'shell:allow-open',
  'fs:allow-write-file',
  'fs:allow-read-file',
  'process:allow-exit',
  'process:allow-restart',
  'http:allow-fetch',
];
if (!existsSync(CAPS)) errors.push(`Missing ${CAPS}`);
else {
  const files = readdirSync(CAPS).filter((f) => f.endsWith('.json'));
  if (!files.length) errors.push('No capability files');
  for (const f of files) {
    const cap = JSON.parse(readFileSync(join(CAPS, f), 'utf8'));
    for (const p of cap.permissions ?? []) {
      const id = typeof p === 'string' ? p : p.identifier;
      if (DANGEROUS.includes(id)) errors.push(`[${f}] dangerous permission: ${id}`);
      if (id.includes('*')) warnings.push(`[${f}] wildcard permission: ${id}`);
    }
    if (!cap.windows?.length) warnings.push(`[${f}] no window scope`);
  }
}

const id = conf.identifier;
if (!id || !/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(id)) errors.push(`Invalid bundle id: ${id}`);
if (id?.includes('com.example')) errors.push(`Placeholder bundle id: ${id}`);

warnings.forEach((w) => console.warn('⚠️ ', w));
if (errors.length > 0) {
  console.error('❌ Tauri audit FAILED:');
  errors.forEach((e) => console.error('   -', e));
  process.exit(1);
}
console.log('✅ Tauri audit PASSED');
