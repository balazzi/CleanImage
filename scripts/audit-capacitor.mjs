#!/usr/bin/env node
import { readFileSync, existsSync } from 'node:fs';

const errors = [];
const warnings = [];
const CONF = 'capacitor.config.ts';

if (!existsSync(CONF)) {
  console.error(`❌ Missing ${CONF}`);
  process.exit(1);
}

const content = readFileSync(CONF, 'utf8');

if (/webContentsDebuggingEnabled:\s*true/.test(content)) {
  errors.push('Android WebView debugging enabled');
}
if (/allowMixedContent:\s*true/.test(content)) {
  errors.push('Android allowMixedContent enabled');
}
if (!/limitsNavigationsToAppBoundDomains:\s*true/.test(content)) {
  warnings.push('iOS limitsNavigationsToAppBoundDomains not enabled');
}

const idMatch = content.match(/appId:\s*['"]([^'"]+)['"]/);
if (!idMatch) errors.push('Missing appId');
else if (idMatch[1].includes('com.example')) errors.push(`Placeholder appId: ${idMatch[1]}`);

warnings.forEach((w) => console.warn('⚠️ ', w));
if (errors.length > 0) {
  console.error('❌ Capacitor audit FAILED:');
  errors.forEach((e) => console.error('   -', e));
  process.exit(1);
}
console.log('✅ Capacitor audit PASSED');
