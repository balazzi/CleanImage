#!/usr/bin/env node
/**
 * CleanImage Zero-Dependency Enterprise Release Governance & Control Plane Core Library
 * Replaces external npm packages (yaml, ajv, ajv-formats, playwright/axe, eval/new Function)
 * with deterministic, zero-eval, zero-dependency Node.js 22 implementations.
 */
import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';

// ============================================================================
// 1. ZERO-DEPENDENCY YAML & FLOW-OBJECT PARSER
// ============================================================================

function stripInlineComment(line) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle && line[i - 1] !== '\\') inDouble = !inDouble;
    else if (ch === '#' && !inSingle && !inDouble && (i === 0 || /\s/.test(line[i - 1]))) {
      return line.slice(0, i).trimEnd();
    }
  }
  return line.trimEnd();
}

function splitTopLevel(input, delimiter) {
  const parts = [];
  let current = '';
  let depthBrace = 0;
  let depthBracket = 0;
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle && input[i - 1] !== '\\') inDouble = !inDouble;
    else if (!inSingle && !inDouble) {
      if (ch === '{') depthBrace++;
      else if (ch === '}') depthBrace = Math.max(0, depthBrace - 1);
      else if (ch === '[') depthBracket++;
      else if (ch === ']') depthBracket = Math.max(0, depthBracket - 1);
      else if (ch === delimiter && depthBrace === 0 && depthBracket === 0) {
        parts.push(current.trim());
        current = '';
        continue;
      }
    }
    current += ch;
  }
  if (current.trim().length > 0) parts.push(current.trim());
  return parts;
}

function findTopLevelColon(input) {
  let depthBrace = 0;
  let depthBracket = 0;
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle && input[i - 1] !== '\\') inDouble = !inDouble;
    else if (!inSingle && !inDouble) {
      if (ch === '{') depthBrace++;
      else if (ch === '}') depthBrace = Math.max(0, depthBrace - 1);
      else if (ch === '[') depthBracket++;
      else if (ch === ']') depthBracket = Math.max(0, depthBracket - 1);
      else if (ch === ':' && depthBrace === 0 && depthBracket === 0) {
        if (i + 1 === input.length || /\s/.test(input[i + 1])) return i;
      }
    }
  }
  return -1;
}

export function parseYamlScalar(raw) {
  const s = raw.trim();
  if (s === '' || s === 'null' || s === '~') return null;
  if (s === 'true') return true;
  if (s === 'false') return false;
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    const inner = s.slice(1, -1);
    return s.startsWith('"') ? inner.replace(/\\"/g, '"').replace(/\\n/g, '\n') : inner;
  }
  if (s.startsWith('[') && s.endsWith(']')) {
    const inner = s.slice(1, -1).trim();
    if (!inner) return [];
    return splitTopLevel(inner, ',').map((item) => parseYamlScalar(item));
  }
  if (s.startsWith('{') && s.endsWith('}')) {
    const inner = s.slice(1, -1).trim();
    const obj = {};
    if (!inner) return obj;
    for (const pair of splitTopLevel(inner, ',')) {
      const colonIdx = findTopLevelColon(pair);
      if (colonIdx > 0) {
        const k = pair.slice(0, colonIdx).trim().replace(/^['"]|['"]$/g, '');
        const v = pair.slice(colonIdx + 1).trim();
        obj[k] = parseYamlScalar(v);
      }
    }
    return obj;
  }
  if (/^-?\d+(\.\d+)?$/.test(s)) return Number(s);
  return s;
}

export function parseYamlOrJson(content) {
  const trimmed = content.trim();
  if (!trimmed) return {};
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    try {
      return JSON.parse(trimmed);
    } catch {
      // Fall through to YAML parser
    }
  }

  const lines = [];
  for (const rawLine of content.split(/\r?\n/)) {
    const cleaned = stripInlineComment(rawLine);
    const stripped = cleaned.trim();
    if (!stripped || stripped.startsWith('#') || stripped.startsWith('===')) continue;
    const indent = cleaned.match(/^ */)?.[0].length ?? 0;
    lines.push({ indent, text: stripped });
  }

  function parseBlock(startIdx, minIndent) {
    if (startIdx >= lines.length || lines[startIdx].indent < minIndent) {
      return { value: null, nextIdx: startIdx };
    }
    const first = lines[startIdx];
    const isSequence = first.text.startsWith('- ') || first.text === '-' || (first.text.startsWith('{') && first.text.endsWith('}'));
    if (isSequence) {
      const arr = [];
      let idx = startIdx;
      const seqIndent = first.indent;
      while (idx < lines.length && lines[idx].indent === seqIndent) {
        const t = lines[idx].text;
        if (t.startsWith('{') && t.endsWith('}')) {
          arr.push(parseYamlScalar(t));
          idx++;
          continue;
        }
        if (!t.startsWith('-')) break;
        const afterDash = t.slice(1).trim();
        if (!afterDash) {
          const child = parseBlock(idx + 1, seqIndent + 1);
          arr.push(child.value);
          idx = child.nextIdx;
        } else if (afterDash.startsWith('{') && afterDash.endsWith('}')) {
          arr.push(parseYamlScalar(afterDash));
          idx++;
        } else {
          const colonIdx = findTopLevelColon(afterDash);
          if (colonIdx > 0) {
            const itemObj = {};
            const k = afterDash.slice(0, colonIdx).trim().replace(/^['"]|['"]$/g, '');
            const vRaw = afterDash.slice(colonIdx + 1).trim();
            idx++;
            if (vRaw) {
              itemObj[k] = parseYamlScalar(vRaw);
            } else {
              const nested = parseBlock(idx, seqIndent + 2);
              itemObj[k] = nested.value;
              idx = nested.nextIdx;
            }
            while (idx < lines.length && lines[idx].indent > seqIndent) {
              const subLine = lines[idx];
              if (subLine.text.startsWith('-')) break;
              const sc = findTopLevelColon(subLine.text);
              if (sc > 0) {
                const sk = subLine.text.slice(0, sc).trim().replace(/^['"]|['"]$/g, '');
                const sv = subLine.text.slice(sc + 1).trim();
                idx++;
                if (sv) {
                  itemObj[sk] = parseYamlScalar(sv);
                } else {
                  const nestedSub = parseBlock(idx, subLine.indent + 1);
                  itemObj[sk] = nestedSub.value;
                  idx = nestedSub.nextIdx;
                }
              } else {
                idx++;
              }
            }
            arr.push(itemObj);
          } else {
            arr.push(parseYamlScalar(afterDash));
            idx++;
          }
        }
      }
      return { value: arr, nextIdx: idx };
    }

    const obj = {};
    let idx = startIdx;
    const mapIndent = first.indent;
    while (idx < lines.length && lines[idx].indent === mapIndent) {
      const t = lines[idx].text;
      if (t.startsWith('-') || (t.startsWith('{') && t.endsWith('}'))) break;
      const colonIdx = findTopLevelColon(t);
      if (colonIdx < 0) {
        idx++;
        continue;
      }
      const key = t.slice(0, colonIdx).trim().replace(/^['"]|['"]$/g, '');
      const valPart = t.slice(colonIdx + 1).trim();
      idx++;
      if (valPart) {
        obj[key] = parseYamlScalar(valPart);
      } else {
        const child = parseBlock(idx, mapIndent + 1);
        obj[key] = child.value ?? {};
        idx = child.nextIdx;
      }
    }
    return { value: obj, nextIdx: idx };
  }

  return parseBlock(0, 0).value ?? {};
}

// ============================================================================
// 2. ZERO-EVAL DETERMINISTIC POLICY EXPRESSION AST EVALUATOR
// ============================================================================

function tokenizeCondition(expr) {
  const tokens = [];
  let i = 0;
  while (i < expr.length) {
    const ch = expr[i];
    if (/\s/.test(ch)) {
      i++;
      continue;
    }
    if (ch === '(' || ch === ')') {
      tokens.push({ type: 'paren', value: ch });
      i++;
      continue;
    }
    const two = expr.slice(i, i + 2);
    const three = expr.slice(i, i + 3);
    if (three === '===' || three === '!==') {
      tokens.push({ type: 'op', value: three.slice(0, 2) });
      i += 3;
      continue;
    }
    if (['>=', '<=', '==', '!=', '&&', '||'].includes(two)) {
      if (two === '&&') tokens.push({ type: 'logic', value: 'and' });
      else if (two === '||') tokens.push({ type: 'logic', value: 'or' });
      else tokens.push({ type: 'op', value: two });
      i += 2;
      continue;
    }
    if (ch === '>' || ch === '<') {
      tokens.push({ type: 'op', value: ch });
      i++;
      continue;
    }
    if (ch === '!') {
      tokens.push({ type: 'not', value: 'not' });
      i++;
      continue;
    }
    if (ch === '"' || ch === "'") {
      const quote = ch;
      let j = i + 1;
      let str = '';
      while (j < expr.length && expr[j] !== quote) {
        str += expr[j];
        j++;
      }
      tokens.push({ type: 'literal', value: str });
      i = j + 1;
      continue;
    }
    if (/[-0-9]/.test(ch) && (ch !== '-' || /[0-9]/.test(expr[i + 1] ?? ''))) {
      let j = i + 1;
      while (j < expr.length && /[0-9.]/.test(expr[j])) j++;
      tokens.push({ type: 'literal', value: Number(expr.slice(i, j)) });
      i = j;
      continue;
    }
    if (/[A-Za-z_]/.test(ch)) {
      let j = i + 1;
      while (j < expr.length && /[A-Za-z0-9_.]/.test(expr[j])) j++;
      const word = expr.slice(i, j);
      if (word === 'and' || word === 'or') tokens.push({ type: 'logic', value: word });
      else if (word === 'not') tokens.push({ type: 'not', value: 'not' });
      else if (word === 'true') tokens.push({ type: 'literal', value: true });
      else if (word === 'false') tokens.push({ type: 'literal', value: false });
      else if (word === 'null') tokens.push({ type: 'literal', value: null });
      else tokens.push({ type: 'ident', value: word });
      i = j;
      continue;
    }
    throw new Error(`Unexpected character "${ch}" in policy condition: ${expr}`);
  }
  return tokens;
}

export function evaluatePolicyCondition(conditionExpr, metrics = {}) {
  const tokens = tokenizeCondition(String(conditionExpr || 'false'));
  let pos = 0;

  function resolveIdent(ident) {
    // Accept both a context ({ metrics: {...} }) and a flat metrics map.
    const root = metrics && typeof metrics.metrics === 'object' ? metrics.metrics : metrics;
    const clean = ident.startsWith('metrics.') ? ident.slice('metrics.'.length) : ident;
    const parts = clean.split('.');
    let cur = root;
    for (const p of parts) {
      if (cur === null || cur === undefined) return 0;
      cur = cur[p];
    }
    return cur ?? 0;
  }

  function parseValue() {
    const tok = tokens[pos];
    if (!tok) return 0;
    if (tok.type === 'literal') {
      pos++;
      return tok.value;
    }
    if (tok.type === 'ident') {
      pos++;
      return resolveIdent(tok.value);
    }
    if (tok.type === 'paren' && tok.value === '(') {
      pos++;
      const val = parseOr();
      if (tokens[pos]?.type === 'paren' && tokens[pos]?.value === ')') pos++;
      return val;
    }
    throw new Error(`Unexpected token ${JSON.stringify(tok)} in condition`);
  }

  function parseComparison() {
    if (tokens[pos]?.type === 'not') {
      pos++;
      return !parseComparison();
    }
    const left = parseValue();
    if (tokens[pos]?.type === 'op') {
      const op = tokens[pos].value;
      pos++;
      const right = parseValue();
      switch (op) {
        case '>':
          return Number(left) > Number(right);
        case '>=':
          return Number(left) >= Number(right);
        case '<':
          return Number(left) < Number(right);
        case '<=':
          return Number(left) <= Number(right);
        case '==':
          return left === right;
        case '!=':
          return left !== right;
        default:
          return false;
      }
    }
    return Boolean(left);
  }

  function parseAnd() {
    let left = parseComparison();
    while (tokens[pos]?.type === 'logic' && tokens[pos]?.value === 'and') {
      pos++;
      const right = parseComparison();
      left = Boolean(left) && Boolean(right);
    }
    return Boolean(left);
  }

  function parseOr() {
    let left = parseAnd();
    while (tokens[pos]?.type === 'logic' && tokens[pos]?.value === 'or') {
      pos++;
      const right = parseAnd();
      left = Boolean(left) || Boolean(right);
    }
    return Boolean(left);
  }

  return Boolean(parseOr());
}

// ============================================================================
// 3. ZERO-DEPENDENCY OPENAPI 3.0.3 / JSON-SCHEMA VALIDATOR
// ============================================================================

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

export function validateOpenApiSchema(data, schema, componentsSchemas = {}, pathLabel = '$') {
  const errors = [];
  if (!schema || typeof schema !== 'object') return { valid: true, errors };

  if (schema.$ref && typeof schema.$ref === 'string') {
    const refName = schema.$ref.replace('#/components/schemas/', '');
    const resolved = componentsSchemas[refName];
    if (!resolved) {
      return { valid: false, errors: [`${pathLabel}: unresolved $ref ${schema.$ref}`] };
    }
    return validateOpenApiSchema(data, resolved, componentsSchemas, pathLabel);
  }

  if (schema.type === 'array') {
    if (!Array.isArray(data)) {
      return { valid: false, errors: [`${pathLabel}: expected array`] };
    }
    if (schema.items) {
      data.forEach((item, idx) => {
        const res = validateOpenApiSchema(item, schema.items, componentsSchemas, `${pathLabel}[${idx}]`);
        errors.push(...res.errors);
      });
    }
    return { valid: errors.length === 0, errors };
  }

  if (schema.type === 'object') {
    if (typeof data !== 'object' || data === null || Array.isArray(data)) {
      return { valid: false, errors: [`${pathLabel}: expected object`] };
    }
    for (const reqKey of schema.required ?? []) {
      if (!(reqKey in data) || data[reqKey] === undefined) {
        errors.push(`${pathLabel}: missing required property "${reqKey}"`);
      }
    }
    for (const [propKey, propSchema] of Object.entries(schema.properties ?? {})) {
      if (data[propKey] !== undefined) {
        const res = validateOpenApiSchema(data[propKey], propSchema, componentsSchemas, `${pathLabel}.${propKey}`);
        errors.push(...res.errors);
      }
    }
    return { valid: errors.length === 0, errors };
  }

  if (schema.type === 'integer') {
    if (typeof data !== 'number' || !Number.isInteger(data)) {
      errors.push(`${pathLabel}: expected integer`);
    } else {
      if (typeof schema.minimum === 'number' && data < schema.minimum) {
        errors.push(`${pathLabel}: ${data} < minimum ${schema.minimum}`);
      }
      if (typeof schema.maximum === 'number' && data > schema.maximum) {
        errors.push(`${pathLabel}: ${data} > maximum ${schema.maximum}`);
      }
    }
  } else if (schema.type === 'number') {
    if (typeof data !== 'number' || !Number.isFinite(data)) {
      errors.push(`${pathLabel}: expected number`);
    }
  } else if (schema.type === 'boolean') {
    if (typeof data !== 'boolean') errors.push(`${pathLabel}: expected boolean`);
  } else if (schema.type === 'string') {
    if (typeof data !== 'string') {
      errors.push(`${pathLabel}: expected string`);
    } else {
      if (Array.isArray(schema.enum) && !schema.enum.includes(data)) {
        errors.push(`${pathLabel}: "${data}" not in enum [${schema.enum.join(', ')}]`);
      }
      if (schema.format === 'uuid' && !UUID_RE.test(data)) {
        errors.push(`${pathLabel}: "${data}" is not a valid UUID`);
      }
      if (schema.format === 'email' && !EMAIL_RE.test(data)) {
        errors.push(`${pathLabel}: "${data}" is not a valid email`);
      }
      if (schema.format === 'date-time' && Number.isNaN(Date.parse(data))) {
        errors.push(`${pathLabel}: "${data}" is not a valid ISO date-time`);
      }
    }
  }

  return { valid: errors.length === 0, errors };
}

// ============================================================================
// 4. STATISTICAL CANARY GATES: TWO-PROPORTION Z-TEST & MANN-WHITNEY U
// ============================================================================

export function twoProportionZTest(p1, n1, p2, n2) {
  if (n1 <= 0 || n2 <= 0) return 0;
  const pooled = (p1 * n1 + p2 * n2) / (n1 + n2);
  const se = Math.sqrt(pooled * (1 - pooled) * (1 / n1 + 1 / n2));
  if (se === 0 || !Number.isFinite(se)) return 0;
  return Number(((p1 - p2) / se).toFixed(4));
}

export function mannWhitneyUTest(canarySamples, baselineSamples) {
  const n1 = canarySamples.length;
  const n2 = baselineSamples.length;
  if (n1 === 0 || n2 === 0) return { uStatistic: 0, zScore: 0 };

  const combined = [
    ...canarySamples.map((v) => ({ v, group: 1 })),
    ...baselineSamples.map((v) => ({ v, group: 2 })),
  ].sort((a, b) => a.v - b.v);

  let i = 0;
  let tieCorrectionSum = 0;
  const ranks = new Array(combined.length);
  while (i < combined.length) {
    let j = i + 1;
    while (j < combined.length && combined[j].v === combined[i].v) j++;
    const avgRank = (i + 1 + j) / 2;
    const t = j - i;
    if (t > 1) tieCorrectionSum += t * t * t - t;
    for (let k = i; k < j; k++) ranks[k] = avgRank;
    i = j;
  }

  let r1 = 0;
  for (let idx = 0; idx < combined.length; idx++) {
    if (combined[idx].group === 1) r1 += ranks[idx];
  }
  const u1 = r1 - (n1 * (n1 + 1)) / 2;
  const meanU = (n1 * n2) / 2;
  const N = n1 + n2;
  const varianceU =
    ((n1 * n2) / 12) * (N + 1 - tieCorrectionSum / Math.max(1, N * (N - 1)));
  const sigmaU = Math.sqrt(Math.max(1e-9, varianceU));
  const zScore = Number(((u1 - meanU) / sigmaU).toFixed(4));
  return { uStatistic: Number(u1.toFixed(2)), zScore };
}

// ============================================================================
// 5. DUAL-HASH (SHA-256 + SHA3-256) TAMPER-EVIDENT AUDIT LEDGER
// ============================================================================

function canonicalizeWithoutHashes(entry) {
  const ordered = {};
  for (const key of Object.keys(entry).sort()) {
    if (key === 'hash' || key === 'sha3_256') continue;
    ordered[key] = entry[key];
  }
  return JSON.stringify(ordered);
}

export function appendHashChainedLedger(ledgerPath, entry) {
  fs.mkdirSync(path.dirname(ledgerPath), { recursive: true });
  let prevHash = '0'.repeat(64);
  let seq = 1;
  if (fs.existsSync(ledgerPath)) {
    const lines = fs.readFileSync(ledgerPath, 'utf8').trim().split('\n').filter(Boolean);
    if (lines.length > 0) {
      const last = JSON.parse(lines[lines.length - 1]);
      if (typeof last.hash === 'string' && last.hash.length === 64) {
        prevHash = last.hash;
      }
      seq = lines.length + 1;
    }
  }
  const recordBase = {
    ...entry,
    seq,
    prev_hash: prevHash,
    ts: entry.ts ?? new Date().toISOString(),
  };
  const payload = `${prevHash}|${canonicalizeWithoutHashes(recordBase)}`;
  const hash = createHash('sha256').update(payload).digest('hex');
  const sha3_256 = createHash('sha3-256').update(payload).digest('hex');
  const sealed = { ...recordBase, hash, sha3_256 };
  fs.appendFileSync(ledgerPath, `${JSON.stringify(sealed)}\n`);
  return sealed;
}

export function verifyHashChainedLedger(ledgerPath) {
  if (!fs.existsSync(ledgerPath)) {
    return { valid: true, entries: 0, headHash: '0'.repeat(64), errors: [] };
  }
  const lines = fs.readFileSync(ledgerPath, 'utf8').trim().split('\n').filter(Boolean);
  let prevHash = '0'.repeat(64);
  const errors = [];

  for (let i = 0; i < lines.length; i++) {
    let entry;
    try {
      entry = JSON.parse(lines[i]);
    } catch {
      errors.push(`Line ${i + 1}: malformed JSON`);
      continue;
    }
    if (!entry || typeof entry.hash !== 'string' || entry.hash.length !== 64) {
      errors.push(`Line ${i + 1}: missing or invalid SHA-256 hash`);
      continue;
    }
    if (entry.prev_hash && entry.prev_hash !== prevHash) {
      errors.push(`Line ${i + 1}: broken prev_hash link`);
    }
    const payload = `${prevHash}|${canonicalizeWithoutHashes(entry)}`;
    const expectedSha256 = createHash('sha256').update(payload).digest('hex');
    const expectedSha3 = createHash('sha3-256').update(payload).digest('hex');
    if (entry.hash !== expectedSha256) {
      errors.push(`Line ${i + 1}: SHA-256 hash mismatch`);
    }
    if (entry.sha3_256 && entry.sha3_256 !== expectedSha3) {
      errors.push(`Line ${i + 1}: SHA3-256 hash mismatch`);
    }
    prevHash = entry.hash;
  }

  return { valid: errors.length === 0, entries: lines.length, headHash: prevHash, errors };
}

// ============================================================================
// 6. NATIVE WCAG 2.2 AA & CSP NONCE HTML AUDITOR
// ============================================================================

export function auditHtmlAccessibility(html, urlLabel, requireTemplateNonce = false) {
  const violations = [];
  let passes = 0;

  if (/<!doctype html>/i.test(html)) passes++;
  else violations.push({ id: 'html-doctype', impact: 'moderate', help: 'Document must declare <!DOCTYPE html>', nodes: ['html'] });

  if (/<html[^>]*\blang=["'][a-zA-Z-]+["']/i.test(html)) passes++;
  else violations.push({ id: 'html-has-lang', impact: 'serious', help: '<html> element must have a valid lang attribute', nodes: ['html'] });

  if (/<title>\s*[^<\s][^<]*<\/title>/i.test(html)) passes++;
  else violations.push({ id: 'document-title', impact: 'serious', help: 'Document must have a non-empty <title>', nodes: ['head > title'] });

  if (/<meta[^>]*name=["']viewport["']/i.test(html)) passes++;
  else violations.push({ id: 'meta-viewport', impact: 'moderate', help: 'Document must include responsive viewport meta tag', nodes: ['head'] });

  if (/<main[\s>]|role=["']main["']/i.test(html)) passes++;
  else violations.push({ id: 'landmark-one-main', impact: 'moderate', help: 'Document must have a <main> landmark or role="main"', nodes: ['body'] });

  // Every <img> must have an alt attribute
  const imgTags = html.match(/<img\b[^>]*>/gi) ?? [];
  let imgViolations = 0;
  for (const tag of imgTags) {
    if (!/\balt=["'][^"']*["']/i.test(tag)) imgViolations++;
  }
  if (imgViolations === 0) passes++;
  else violations.push({ id: 'image-alt', impact: 'critical', help: 'Images must have alternate text', nodes: [`img (${imgViolations})`] });

  // Every <script> must carry CSP nonce
  const scriptTags = html.match(/<script\b[^>]*>/gi) ?? [];
  let missingNonce = 0;
  for (const tag of scriptTags) {
    if (requireTemplateNonce) {
      if (!tag.includes('nonce="{{CSP_NONCE}}"')) missingNonce++;
    } else if (!/\bnonce=["'][^"']+["']/i.test(tag)) {
      missingNonce++;
    }
  }
  if (missingNonce === 0) passes++;
  else violations.push({ id: 'csp-script-nonce', impact: 'critical', help: 'All <script> tags must include CSP nonce', nodes: [`script (${missingNonce})`] });

  // Form inputs (excluding hidden/submit/button) must have id+label or aria-label/title/placeholder
  const labelForIds = new Set([...html.matchAll(/<label\b[^>]*\bfor=["']([^"']+)["']/gi)].map((m) => m[1]));
  const inputTags = html.match(/<(?:input|select|textarea)\b[^>]*>/gi) ?? [];
  let unlabeledInputs = 0;
  for (const tag of inputTags) {
    if (/\btype=["'](?:hidden|submit|button|reset)["']/i.test(tag)) continue;
    const idMatch = tag.match(/\bid=["']([^"']+)["']/i);
    const hasForLabel = idMatch && labelForIds.has(idMatch[1]);
    const hasAria = /\b(?:aria-label|aria-labelledby|title|placeholder)=["'][^"']+["']/i.test(tag);
    if (!hasForLabel && !hasAria) unlabeledInputs++;
  }
  if (unlabeledInputs === 0) passes++;
  else violations.push({ id: 'label', impact: 'serious', help: 'Form elements must have accessible labels', nodes: [`input/select/textarea (${unlabeledInputs})`] });

  return { url: urlLabel, violations, passes };
}
