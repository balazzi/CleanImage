#!/usr/bin/env node
import { readFileSync } from 'node:fs';
import { parseYamlOrJson, validateOpenApiSchema } from '../../scripts/lib/zero-dep-governance.mjs';

const contract = parseYamlOrJson(readFileSync('tests/contracts/openapi.yml', 'utf8'));
const schemas = contract.components?.schemas ?? {};

let ephemeralServer = null;
let base = process.env.API_BASE ?? '';

if (!base) {
  const mod = await import('../../server.ts');
  const started = await mod.startCleanImageServer(0, '127.0.0.1');
  ephemeralServer = started.server;
  base = `http://127.0.0.1:${started.port}`;
}

async function check(routePath, method, body, expectedStatus) {
  const headers = { 'content-type': 'application/json' };
  if (process.env.TEST_TOKEN) headers.authorization = `Bearer ${process.env.TEST_TOKEN}`;
  const res = await fetch(`${base}${routePath}`, {
    method: method.toUpperCase(),
    headers,
    body: body ? JSON.stringify(body) : undefined,
  });
  if (res.status !== expectedStatus) {
    throw new Error(`${method.toUpperCase()} ${routePath} expected ${expectedStatus}, got ${res.status}`);
  }
  const respSchema =
    contract.paths?.[routePath]?.[method.toLowerCase()]?.responses?.[String(expectedStatus)]?.content?.[
      'application/json'
    ]?.schema;
  if (respSchema) {
    const data = await res.json();
    const validation = validateOpenApiSchema(data, respSchema, schemas);
    if (!validation.valid) {
      throw new Error(`${method.toUpperCase()} ${routePath} schema mismatch: ${validation.errors.join('; ')}`);
    }
  }
  console.log(`✅ ${method.toUpperCase()} ${routePath} → ${expectedStatus}`);
}

try {
  await check('/api/orders', 'get', null, 200);
  await check('/api/orders', 'post', { amount_cents: 9900, currency: 'usd' }, 201);
  await check('/api/orders', 'post', { amount_cents: -1, currency: 'usd' }, 400);
  console.log('✅ OpenAPI contract verification PASSED');
} catch (err) {
  console.error('❌ Contract verification FAILED:', err instanceof Error ? err.message : String(err));
  process.exitCode = 1;
} finally {
  if (ephemeralServer) {
    await new Promise((resolve) => ephemeralServer.close(() => resolve()));
  }
}
