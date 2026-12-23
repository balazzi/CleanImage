#!/usr/bin/env bash
# CleanImage Post-Quantum Cryptography Inventory Scanner & Migration Planner
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

node --experimental-strip-types -e "
import fs from 'node:fs';
import { scanCryptoInventory } from './modeling/cryptoInventoryScanner.ts';
import { buildPQCMigrationPlan } from './modeling/migrationPlanner.ts';
import { pqcService } from './pqc/pqc.service.ts';

const sample = fs.readFileSync('core/config.ts', 'utf8');
const findings = scanCryptoInventory(sample);
const plan = buildPQCMigrationPlan(findings);
console.log('=== CleanImage PQC Posture ===');
console.log(JSON.stringify(pqcService.getSystemPosture(), null, 2));
console.log('Legacy Crypto Findings in core/config.ts:', findings.length);
console.log('Migration Phases:', plan.map((p) => p.phase + '. ' + p.title).join(' | '));
"
