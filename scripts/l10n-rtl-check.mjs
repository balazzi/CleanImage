#!/usr/bin/env node
/**
 * Zero-dependency RTL layout & CSS overflow safety verifier across public/*.css and RTL locales.
 */
import { readFileSync, readdirSync, existsSync } from 'node:fs';
import { join } from 'node:path';

const RTL_LOCALES = ['ar'];
let failed = 0;

for (const locale of RTL_LOCALES) {
  const path = join('src/locales', `${locale}.json`);
  if (!existsSync(path)) {
    console.error(`❌ Missing RTL locale: ${path}`);
    failed++;
    continue;
  }
  const json = JSON.parse(readFileSync(path, 'utf8'));
  if (json._meta?.direction !== 'rtl') {
    console.error(`❌ RTL locale ${locale} missing _meta.direction="rtl"`);
    failed++;
  } else {
    console.log(`✅ RTL locale metadata verified: ${locale}`);
  }
}

for (const cssFile of readdirSync('public').filter((f) => f.endsWith('.css'))) {
  const css = readFileSync(join('public', cssFile), 'utf8');
  if (/width:\s*[5-9]\d{3,}px/i.test(css)) {
    console.error(`❌ Fixed multi-thousand-pixel width detected in public/${cssFile} (causes RTL overflow)`);
    failed++;
  }
}

if (failed > 0) process.exit(1);
console.log('✅ RTL layout overflow check PASSED');
