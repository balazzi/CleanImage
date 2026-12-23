/**
 * CleanImage API Gateway with PQC Termination, Strict CSP Nonces, Fetch Metadata & Companion Security Headers
 * Applies Modern Web Guidance Phase 3 security defenses out-of-the-box.
 */
import type { IncomingMessage, ServerResponse } from 'node:http';
import { randomBase64Url } from '../utils/secureRandom.ts';
import { getTls13PqcPolicy } from '../pqc/tls/tls13_pqc.ts';

export interface GatewaySecurityResult {
  readonly allowed: boolean;
  readonly nonce: string;
  readonly reason?: string;
}

export function applyApiGatewaySecurityHeaders(req: IncomingMessage, res: ServerResponse): GatewaySecurityResult {
  const nonce = randomBase64Url(16);
  const pqcPolicy = getTls13PqcPolicy();

  // Fetch Metadata Resource Isolation
  res.setHeader('Vary', 'Sec-Fetch-Dest, Sec-Fetch-Mode, Sec-Fetch-Site');
  const fetchSite = req.headers['sec-fetch-site'] as string | undefined;
  const fetchMode = req.headers['sec-fetch-mode'] as string | undefined;
  const fetchDest = req.headers['sec-fetch-dest'] as string | undefined;
  if (
    fetchSite === 'cross-site' &&
    !(fetchMode === 'navigate' && req.method === 'GET' && fetchDest !== 'object' && fetchDest !== 'embed') &&
    !(req.url?.startsWith('/api/stripe/webhook'))
  ) {
    res.statusCode = 403;
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.end(JSON.stringify({ error: 'Cross-site request blocked by CleanImage Fetch Metadata policy.' }));
    return { allowed: false, nonce, reason: 'cross_site_fetch_metadata_blocked' };
  }

  // Enforced CSP + Companion Security Headers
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

  res.setHeader('Content-Security-Policy', csp);
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin-allow-popups');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  res.setHeader('Permissions-Policy', 'camera=(self), geolocation=(), microphone=()');
  res.setHeader('X-CleanImage-PQC-Group', pqcPolicy.preferredGroups[0]);
  res.setHeader('X-CleanImage-ZeroTrust', 'enforced');

  return { allowed: true, nonce };
}
