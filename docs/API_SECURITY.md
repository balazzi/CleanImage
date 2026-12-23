# CleanImage API & Web Security Specification

## HTTP Security Controls (`protocols/apiGatewayPQC.ts`)
- **Content Security Policy**: Per-request cryptographic CSPRNG nonce (`script-src 'nonce-...' 'self'`), `object-src 'none'`, `base-uri 'none'`, `frame-ancestors 'none'`, `form-action 'self'`.
- **Clickjacking & MIME Sniffing**: `X-Frame-Options: DENY` and `X-Content-Type-Options: nosniff`.
- **Cross-Origin Isolation & Fetch Metadata**: `Cross-Origin-Opener-Policy: same-origin-allow-popups`, `Cross-Origin-Resource-Policy: same-origin`, `Referrer-Policy: strict-origin-when-cross-origin`, and strict `Sec-Fetch-Site` enforcement (blocking cross-site non-navigational API calls while permitting verified Stripe HMAC webhooks).
- **WebSocket CSWSH Defense**: Explicit `Origin` allowlist verification in `protocols/websocket_pqc.ts`.
- **Stripe Webhook Authenticity**: Constant-time HMAC-SHA256 `Stripe-Signature` verification with 300-second replay protection in `services/stripe.service.ts`.
- **Body Limits**: 64 KB cap preventing memory exhaustion.
