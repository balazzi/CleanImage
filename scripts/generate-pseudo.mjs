#!/usr/bin/env node
import { readFileSync, writeFileSync } from 'node:fs';

const ACCENTS = { a: 'á', e: 'é', i: 'í', o: 'ó', u: 'ú', n: 'ñ', c: 'ç', A: 'Á', E: 'É', I: 'Í', O: 'Ó', U: 'Ú', N: 'Ñ', C: 'Ç' };

function pseudo(str) {
  return str.replace(/(\{\{[^}]+\}\})|([aeiouncAEIOUNC])/g, (m, token, ch) => {
    if (token) return token;
    return ACCENTS[ch] ?? ch;
  });
}

function walk(obj, isMeta = false) {
  if (isMeta) return { locale: 'pseudo', direction: 'ltr' };
  const out = {};
  for (const [k, v] of Object.entries(obj)) {
    if (k === '_meta') out[k] = walk(v, true);
    else if (typeof v === 'object' && v !== null) out[k] = walk(v, false);
    else if (typeof v === 'string') out[k] = `[${pseudo(v)}]`;
    else out[k] = v;
  }
  return out;
}

const base = JSON.parse(readFileSync('src/locales/en.json', 'utf8'));
writeFileSync('src/locales/pseudo.json', `${JSON.stringify(walk(base), null, 2)}\n`);
console.log('✅ src/locales/pseudo.json generated (interpolation placeholders preserved)');
