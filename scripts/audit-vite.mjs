#!/usr/bin/env node
import { readFileSync, existsSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';

const errors = [];
const warnings = [];
const CONF = 'vite.config.ts';

if (!existsSync(CONF)) {
  console.error(`❌ Missing ${CONF}`);
  process.exit(1);
}

const content = readFileSync(CONF, 'utf8');

if (/sourcemap:\s*true/.test(content) && !/isProd/.test(content)) {
  warnings.push('Sourcemaps may leak in production');
}
if (!/envPrefix:\s*['"]VITE_['"]/.test(content)) {
  warnings.push('envPrefix not explicitly set to VITE_');
}

for (const distDir of ['dist', 'dist-public']) {
  const assets = join(distDir, 'assets');
  if (existsSync(assets)) {
    let totalBytes = 0;
    for (const f of readdirSync(assets)) {
      const st = statSync(join(assets, f));
      if (st.isFile()) totalBytes += st.size;
    }
    const totalMB = totalBytes / 1024 / 1024;
    console.log(`[${distDir}] Bundle size: ${totalMB.toFixed(2)} MB`);
    if (totalMB > 5) errors.push(`${distDir} bundle exceeds 5 MB budget (${totalMB.toFixed(2)} MB)`);
    else if (totalMB > 3) warnings.push(`${distDir} bundle exceeds 3 MB soft limit (${totalMB.toFixed(2)} MB)`);
  }
}

for (const f of ['.env', '.env.production', '.env.staging']) {
  if (!existsSync(f)) continue;
  const env = readFileSync(f, 'utf8');
  for (const line of env.split(/\r?\n/)) {
    if (/^\s*VITE_.*(?:SERVICE_ROLE|SECRET_KEY|PRIVATE_KEY)/i.test(line)) {
      errors.push(`${f} exposes privileged secret via VITE_ prefix`);
    }
  }
}

warnings.forEach((w) => console.warn('⚠️ ', w));
if (errors.length > 0) {
  console.error('❌ Vite audit FAILED:');
  errors.forEach((e) => console.error('   -', e));
  process.exit(1);
}
console.log('✅ Vite audit PASSED');
