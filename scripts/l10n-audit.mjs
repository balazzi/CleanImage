#!/usr/bin/env node
import { readFileSync, existsSync, readdirSync } from 'node:fs';
import { join } from 'node:path';

const LOCALES_DIR = 'src/locales';
const BASE_LOCALE = 'en';
const errors = [];
const warnings = [];

if (!existsSync(LOCALES_DIR)) {
  console.error(`❌ Missing ${LOCALES_DIR}`);
  process.exit(1);
}

function flattenKeys(obj, prefix = '') {
  const out = [];
  for (const [k, v] of Object.entries(obj)) {
    if (k === '_meta') continue;
    const full = prefix ? `${prefix}.${k}` : k;
    if (typeof v === 'object' && v !== null) out.push(...flattenKeys(v, full));
    else out.push(full);
  }
  return out;
}

const locales = readdirSync(LOCALES_DIR).filter((f) => f.endsWith('.json'));
const base = JSON.parse(readFileSync(join(LOCALES_DIR, `${BASE_LOCALE}.json`), 'utf8'));
const baseKeys = new Set(flattenKeys(base));

for (const file of locales) {
  const locale = file.replace('.json', '');
  if (locale === BASE_LOCALE) continue;

  const data = JSON.parse(readFileSync(join(LOCALES_DIR, file), 'utf8'));
  const keys = new Set(flattenKeys(data));

  for (const k of baseKeys) {
    if (!keys.has(k)) errors.push(`[${locale}] missing key: ${k}`);
  }
  for (const k of keys) {
    if (!baseKeys.has(k)) warnings.push(`[${locale}] extra key: ${k}`);
  }
  for (const k of keys) {
    if (k.endsWith('_one') && !keys.has(k.replace(/_one$/, '_other'))) {
      errors.push(`[${locale}] pluralization incomplete: ${k}`);
    }
  }
  if (['ar', 'he', 'fa', 'ur'].includes(locale)) {
    if (data._meta?.direction !== 'rtl') {
      errors.push(`[${locale}] RTL direction metadata (_meta.direction = "rtl") not set`);
    }
  }
}

if (!existsSync(join(LOCALES_DIR, 'pseudo.json'))) {
  warnings.push('pseudo.json missing — run scripts/generate-pseudo.mjs');
}

warnings.forEach((w) => console.warn('⚠️ ', w));
if (errors.length > 0) {
  console.error('❌ L10n audit FAILED:');
  errors.forEach((e) => console.error('   -', e));
  process.exit(1);
}
console.log(`✅ L10n audit PASSED (${locales.length} locales verified)`);
