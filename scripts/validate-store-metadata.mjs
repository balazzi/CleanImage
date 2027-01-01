#!/usr/bin/env node
import { readFileSync, existsSync } from 'node:fs';
import { parseYamlOrJson } from './lib/zero-dep-governance.mjs';

const META = 'audit/store-metadata.yml';
const BANNED = [
  'blazing',
  'revolutionary',
  'military-grade',
  'world-class',
  'best-in-class',
  'cutting-edge',
  'game-changing',
  'unrivaled',
  'unmatched',
  'industry-leading',
  'next-generation',
  'seamless',
  'effortless',
  'magical',
  'insanely',
  'killer',
  'epic',
];
const REQUIRED = {
  android: ['title', 'shortDescription', 'fullDescription', 'screenshots', 'privacyPolicyUrl', 'dataSafety'],
  ios: ['name', 'subtitle', 'description', 'keywords', 'screenshots', 'privacyPolicyUrl', 'privacyManifest'],
  windows: ['name', 'description', 'screenshots', 'privacyPolicyUrl'],
  macos: ['name', 'subtitle', 'description', 'screenshots', 'privacyPolicyUrl'],
  web: ['title', 'description', 'ogImage', 'privacyPolicyUrl'],
};
const LIMITS = {
  android: { title: 30, shortDescription: 80, fullDescription: 4000, screenshots: { min: 2, max: 8 } },
  ios: { name: 30, subtitle: 30, description: 4000, keywords: 100, screenshots: { min: 3, max: 10 } },
  windows: { name: 256, description: 10000, screenshots: { min: 1, max: 9 } },
  macos: { name: 30, subtitle: 30, description: 4000, screenshots: { min: 3, max: 10 } },
  web: { title: 60, description: 160 },
};

const errors = [];
const warnings = [];
if (!existsSync(META)) {
  console.error(`❌ Missing ${META}`);
  process.exit(1);
}
const meta = parseYamlOrJson(readFileSync(META, 'utf8'));

for (const [platform, fields] of Object.entries(REQUIRED)) {
  const d = meta[platform];
  if (!d) {
    errors.push(`[${platform}] section missing`);
    continue;
  }
  for (const f of fields) {
    if (!d[f] || (Array.isArray(d[f]) && !d[f].length)) {
      errors.push(`[${platform}] missing ${f}`);
    }
  }
  const lim = LIMITS[platform];
  for (const [k, v] of Object.entries(lim)) {
    if (typeof v !== 'number') continue;
    if (typeof d[k] === 'string' && d[k].length > v) {
      errors.push(`[${platform}] ${k} length ${d[k].length} exceeds limit ${v}`);
    }
  }
  if (lim.screenshots && Array.isArray(d.screenshots)) {
    const { min, max } = lim.screenshots;
    if (d.screenshots.length < min || d.screenshots.length > max) {
      errors.push(`[${platform}] screenshots count ${d.screenshots.length} outside ${min}-${max}`);
    }
  }
  const text = JSON.stringify(d).toLowerCase();
  for (const w of BANNED) {
    if (text.includes(w)) errors.push(`[${platform}] banned marketing superlative: "${w}"`);
  }
  if (d.privacyPolicyUrl && !String(d.privacyPolicyUrl).startsWith('https://')) {
    errors.push(`[${platform}] privacyPolicyUrl must use HTTPS`);
  }
}

const names = ['android', 'ios', 'windows', 'macos', 'web']
  .map((p) => meta[p]?.title ?? meta[p]?.name)
  .filter(Boolean);
if (new Set(names).size > 1) {
  warnings.push(`Product name differs across platforms: ${[...new Set(names)].join(' | ')}`);
}

warnings.forEach((w) => console.warn('⚠️ ', w));
if (errors.length > 0) {
  console.error('❌ Store metadata validation FAILED:');
  errors.forEach((e) => console.error('   -', e));
  process.exit(1);
}
console.log('✅ Store metadata validation PASSED');
