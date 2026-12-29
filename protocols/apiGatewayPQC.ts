/**
 * CleanImage API Gateway with PQC Termination, Strict CSP Nonces, Fetch Metadata,
 * HTTP Method Filtering, Adaptive Rate Limiting & Companion Security Headers.
 */
import type { IncomingMessage, ServerResponse } from 'node:http';
import { createHmac, timingSafeEqual } from 'node:crypto';
import { randomBase64Url, randomBytes } from '../utils/secureRandom.ts';
import { getTls13PqcPolicy } from '../pqc/tls/tls13_pqc.ts';
import { AdaptiveRateLimiter } from '../security/rateLimiter.ts';
import { nativeOsFirewallWaf } from '../security/cyberDefenseSuite.ts';

export interface GatewaySecurityResult {
  readonly allowed: boolean;
  readonly nonce: string;
  readonly csrfActionProof: string;
  readonly reason?: string;
}

const GATEWAY_PROOF_KEY = randomBytes(32);

export function mintGatewayCsrfProof(ttlSeconds = 14_400): string {
  const nowSec = Math.floor(Date.now() / 1000);
  const expSec = nowSec + ttlSeconds;
  const salt = randomBase64Url(12);
  const body = `${nowSec}.${expSec}.${salt}`;
  const mac = createHmac('sha256', GATEWAY_PROOF_KEY).update(body).digest('base64url');
  return `ciprf1.${body}.${mac}`;
}

export function verifyGatewayCsrfProof(proof: string): boolean {
  if (!proof || typeof proof !== 'string') return false;
  const parts = proof.trim().split('.');
  if (parts.length !== 5 || parts[0] !== 'ciprf1') return false;
  const [, iatStr, expStr, salt, providedMac] = parts;
  const expSec = Number(expStr);
  const iatSec = Number(iatStr);
  if (!Number.isFinite(expSec) || !Number.isFinite(iatSec)) return false;
  const nowSec = Math.floor(Date.now() / 1000);
  if (nowSec > expSec || iatSec > nowSec + 60) return false;
  const body = `${iatStr}.${expStr}.${salt}`;
  const expectedMac = createHmac('sha256', GATEWAY_PROOF_KEY).update(body).digest('base64url');
  const a = Buffer.from(providedMac, 'utf8');
  const b = Buffer.from(expectedMac, 'utf8');
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

// Separate HTTP gateway limiter (burst-friendly for UI assets & tests, strict against floods)
export const httpGatewayRateLimiter = new AdaptiveRateLimiter(300, 30, 10_000);

const ALLOWED_METHODS = new Set(['GET', 'HEAD', 'POST']);

function computeRouteCost(urlPath: string, method: string): number {
  if (method !== 'POST') return 1;
  if (
    urlPath.startsWith('/api/ssuoe/') ||
    urlPath.startsWith('/api/pqc/') ||
    urlPath.startsWith('/api/swarm/') ||
    urlPath.startsWith('/api/oshe/') ||
    urlPath.startsWith('/api/bedrock/pulse')
  ) {
    return 4;
  }
  if (
    urlPath.startsWith('/api/ast/') ||
    urlPath.startsWith('/api/antivirus/') ||
    urlPath.startsWith('/api/cyber/') ||
    urlPath.startsWith('/api/war-room/') ||
    urlPath.startsWith('/api/evocrypt/')
  ) {
    return 3;
  }
  return 2;
}

export function applyApiGatewaySecurityHeaders(req: IncomingMessage, res: ServerResponse): GatewaySecurityResult {
  const nonce = randomBase64Url(16);
  const csrfActionProof = mintGatewayCsrfProof();
  const pqcPolicy = getTls13PqcPolicy();
  const method = (req.method ?? 'GET').toUpperCase();
  const rawUrl = req.url ?? '/';
  const isRpcEnvelope = rawUrl.startsWith('/api/__rpc?');

  // 1) Enforced CSP + Cross-Origin Isolation (COOP + COEP for SharedArrayBuffer) + Companion Security Headers
  const csp = [
    "default-src 'self'",
    `script-src 'nonce-${nonce}' 'self'`,
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data: blob:",
    "font-src 'self' data:",
    "connect-src 'self'",
    "media-src 'self' blob:",
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'self'",
    "frame-ancestors 'none'",
  ].join('; ');

  res.setHeader('Vary', 'Origin, Sec-Fetch-Dest, Sec-Fetch-Mode, Sec-Fetch-Site');
  res.setHeader('Content-Security-Policy', csp);
  res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains; preload');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('X-Permitted-Cross-Domain-Policies', 'none');
  res.setHeader('X-DNS-Prefetch-Control', 'off');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader('Cross-Origin-Embedder-Policy', 'require-corp');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  res.setHeader('Permissions-Policy', 'camera=(self), geolocation=(), microphone=(), payment=(), usb=()');
  res.setHeader('X-CleanImage-PQC-Group', pqcPolicy.preferredGroups[0]);
  res.setHeader('X-CleanImage-ZeroTrust', 'enforced');

  // 2) Reject null bytes, encoded traversal probes, or overly long request targets (URI smuggling / DoS)
  const maxUrlLen = isRpcEnvelope ? 16_384 : 2048;
  if (rawUrl.length > maxUrlLen || rawUrl.includes('\0') || /%00/i.test(rawUrl)) {
    res.statusCode = 400;
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.end(JSON.stringify({ error: 'Malformed or unsafe request target.' }));
    return { allowed: false, nonce, csrfActionProof, reason: 'unsafe_request_target' };
  }
  if (/(?:\.\.|%2e%2e|%252e|%5c|\\)/i.test(rawUrl)) {
    res.statusCode = 403;
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.end(JSON.stringify({ error: 'Path traversal sequence blocked by CleanImage gateway.' }));
    return { allowed: false, nonce, csrfActionProof, reason: 'path_traversal_blocked' };
  }

  // 3) Strict HTTP Method Allowlist (blocks TRACE/TRACK/PUT/DELETE/PATCH smuggling)
  if (!ALLOWED_METHODS.has(method)) {
    res.statusCode = 405;
    res.setHeader('Allow', 'GET, HEAD, POST');
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.end(JSON.stringify({ error: `HTTP method ${method} is not allowed.` }));
    return { allowed: false, nonce, csrfActionProof, reason: 'method_not_allowed' };
  }

  // Validate Zero-Trust Signed Same-Origin RPC Envelope (/api/__rpc) if used
  const fetchSite = req.headers['sec-fetch-site'] as string | undefined;
  const fetchMode = req.headers['sec-fetch-mode'] as string | undefined;
  const fetchDest = req.headers['sec-fetch-dest'] as string | undefined;
  let effectiveUrlForInspection = rawUrl;
  let effectiveMethodForCost = method;

  if (isRpcEnvelope) {
    const rpcHeader = req.headers['x-cleanimage-rpc'];
    const csrfHeader = typeof req.headers['x-cleanimage-csrf'] === 'string' ? req.headers['x-cleanimage-csrf'] : '';
    if (
      method !== 'GET' ||
      rpcHeader !== '1' ||
      fetchSite === 'cross-site' ||
      fetchMode === 'navigate' ||
      !verifyGatewayCsrfProof(csrfHeader)
    ) {
      res.statusCode = 403;
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.end(JSON.stringify({ error: 'Zero-Trust signed RPC envelope verification failed.' }));
      return { allowed: false, nonce, csrfActionProof, reason: 'rpc_csrf_blocked' };
    }
    try {
      const u = new URL(rawUrl, 'http://127.0.0.1');
      const targetRoute = u.searchParams.get('route') || '';
      if (!targetRoute.startsWith('/api/') || targetRoute.startsWith('/api/__rpc') || targetRoute.includes('..')) {
        res.statusCode = 400;
        res.setHeader('Content-Type', 'application/json; charset=utf-8');
        res.end(JSON.stringify({ error: 'Invalid RPC target route.' }));
        return { allowed: false, nonce, csrfActionProof, reason: 'invalid_rpc_route' };
      }
      effectiveUrlForInspection = targetRoute;
      effectiveMethodForCost = 'POST';
    } catch {
      res.statusCode = 400;
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.end(JSON.stringify({ error: 'Malformed RPC envelope.' }));
      return { allowed: false, nonce, csrfActionProof, reason: 'malformed_rpc_envelope' };
    }
  }

  // 4) Adaptive Rate Limiting per client IP (with higher weight for heavy PQC/Swarm/OSHE routes)
  const clientIp = req.socket?.remoteAddress || 'unknown';
  const cost = computeRouteCost(effectiveUrlForInspection, effectiveMethodForCost);
  const rl = httpGatewayRateLimiter.consume(clientIp, cost);
  res.setHeader('X-RateLimit-Remaining', String(rl.remaining));
  if (!rl.allowed) {
    res.statusCode = 429;
    res.setHeader('Retry-After', String(Math.max(1, Math.ceil(rl.retryAfterMs / 1000))));
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.end(JSON.stringify({ error: 'Rate limit exceeded. Slow down and retry after cooldown.' }));
    return { allowed: false, nonce, csrfActionProof, reason: 'rate_limit_exceeded' };
  }

  // 5) Core Native OS Firewall & WAF Edge Inspection (SQLi, XSS, SSRF, XXE, CMDi, Scanner Bots)
  const wafVerdict = nativeOsFirewallWaf.inspectRequest({
    ip: clientIp,
    method: effectiveMethodForCost,
    rawUrl: effectiveUrlForInspection,
    userAgent: typeof req.headers['user-agent'] === 'string' ? req.headers['user-agent'] : undefined,
  });
  res.setHeader('X-CleanImage-WAF', wafVerdict.allowed ? 'enforced-pass' : `blocked:${wafVerdict.matchedRuleId ?? 'rule'}`);
  if (!wafVerdict.allowed) {
    res.statusCode = 403;
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.end(JSON.stringify({ error: wafVerdict.reason, ruleId: wafVerdict.matchedRuleId }));
    return { allowed: false, nonce, csrfActionProof, reason: `waf_blocked_${wafVerdict.matchedRuleId ?? 'rule'}` };
  }

  // 6) Fetch Metadata & Explicit Origin CSRF Isolation
  if (
    fetchSite === 'cross-site' &&
    !(fetchMode === 'navigate' && method === 'GET' && fetchDest !== 'object' && fetchDest !== 'embed') &&
    !rawUrl.startsWith('/api/stripe/webhook')
  ) {
    res.statusCode = 403;
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.end(JSON.stringify({ error: 'Cross-site request blocked by CleanImage Fetch Metadata policy.' }));
    return { allowed: false, nonce, csrfActionProof, reason: 'cross_site_fetch_metadata_blocked' };
  }

  if (method === 'POST' && !rawUrl.startsWith('/api/stripe/webhook')) {
    const originHeader = typeof req.headers.origin === 'string' ? req.headers.origin.trim() : '';
    const refererHeader = typeof req.headers.referer === 'string' ? req.headers.referer.trim() : '';
    const candidateOriginSource = originHeader || refererHeader;
    if (candidateOriginSource) {
      const hostHeader = String(req.headers.host || '').trim().toLowerCase();
      const configuredOrigin = (process.env.CLEANIMAGE_PUBLIC_ORIGIN || '').trim().toLowerCase();
      let originAllowed = false;
      try {
        const parsedOrigin = new URL(candidateOriginSource);
        const originHost = parsedOrigin.host.toLowerCase();
        const isLoopback = (h: string) => h === 'localhost' || h === '127.0.0.1' || h === '[::1]';
        const hostNamePart = hostHeader.replace(/:\d+$/, '');
        const hostPortPart = hostHeader.includes(':') ? hostHeader.split(':').pop() || '' : '';
        const originPortPart = parsedOrigin.port || (parsedOrigin.protocol === 'https:' ? '443' : '80');
        const loopbackMatch =
          isLoopback(parsedOrigin.hostname.toLowerCase()) &&
          isLoopback(hostNamePart) &&
          (!hostPortPart || hostPortPart === originPortPart);

        if (
          originHost === hostHeader ||
          loopbackMatch ||
          (configuredOrigin && parsedOrigin.origin.toLowerCase() === configuredOrigin)
        ) {
          originAllowed = true;
        }
      } catch {
        originAllowed = false;
      }
      if (!originAllowed) {
        res.statusCode = 403;
        res.setHeader('Content-Type', 'application/json; charset=utf-8');
        res.end(JSON.stringify({ error: 'Cross-origin POST blocked by CleanImage Origin/Referer CSRF policy.' }));
        return { allowed: false, nonce, csrfActionProof, reason: 'cross_origin_post_blocked' };
      }
    }
  }

  return { allowed: true, nonce, csrfActionProof };
}
