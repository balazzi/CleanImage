#!/usr/bin/env node
import { readFileSync, existsSync } from 'node:fs';

const errors = [];

if (!existsSync('package.json')) {
  errors.push('Missing package.json');
} else {
  const pkg = JSON.parse(readFileSync('package.json', 'utf8'));
  const depCount = Object.keys(pkg.dependencies ?? {}).length + Object.keys(pkg.devDependencies ?? {}).length;
  if (existsSync('package-lock.json')) {
    const lock = JSON.parse(readFileSync('package-lock.json', 'utf8'));
    if (Number(lock.lockfileVersion ?? 0) < 3) {
      errors.push(`package-lock.json lockfileVersion must be >= 3 (got ${lock.lockfileVersion})`);
    }
  } else if (depCount > 0) {
    errors.push('Missing package-lock.json while package.json declares dependencies');
  }
}

if (!existsSync('Cargo.toml')) {
  errors.push('Missing Cargo.toml');
} else if (existsSync('Cargo.lock')) {
  const cargoLock = readFileSync('Cargo.lock', 'utf8');
  if (!cargoLock.includes('name = "ssuoe-core"') || !cargoLock.includes('name = "oshe-core"')) {
    errors.push('Cargo.lock missing core workspace members');
  }
}

if (errors.length > 0) {
  console.error('❌ Lockfile verification FAILED:');
  errors.forEach((e) => console.error('   -', e));
  process.exit(1);
}
console.log('✅ Lockfile & zero-dependency manifest verification PASSED');
