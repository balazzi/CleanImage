# CleanImage + SSUOE v4.0 — API Security Architecture

## 1. Zero-Trust HTTP Gateway (`protocols/apiGatewayPQC.ts` & `server.ts`)
Every HTTP request passes through `applyApiGatewaySecurityHeaders` before reaching any route handler:
- **Per-Request Cryptographic CSP Nonces:** Fresh 128-bit CSPRNG nonces (`script-src 'nonce-<nonce>' 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'`).
- **Companion Browser Isolation Headers:** `Strict-Transport-Security`, `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `X-Permitted-Cross-Domain-Policies: none`, `X-DNS-Prefetch-Control: off`, `Referrer-Policy: strict-origin-when-cross-origin`, and strict `Permissions-Policy`.
- **Fetch Metadata Resource Isolation:** Blocks cross-site XHR/fetch/CSRF requests with HTTP `403` (exempting only Stripe's signed webhook receiver `/api/stripe/webhook` and top-level `GET` navigations).
- **Strict Method Allowlist:** Only `GET`, `HEAD`, and `POST` are accepted; `TRACE`, `PUT`, `DELETE`, `PATCH`, and unknown verbs return HTTP `405 Method Not Allowed`.
- **Adaptive Rate Limiting (`security/rateLimiter.ts`):** Memory-bounded LRU token bucket (`maxBuckets = 10,000`) applying weighted token costs on heavy cryptographic routes (`/api/ssuoe/*`, `/api/pqc/*`, `/api/swarm/*`) and returning HTTP `429` with `Retry-After`.
- **Slowloris & Body-Flood Protection:** `headersTimeout = 10s`, `requestTimeout = 30s`, `keepAliveTimeout = 5s`, and strict `64 KB` max body limit (`HTTP 413`).

## 2. Input, JSON, Path & Redirect Hardening
- **Prototype Pollution Immunity:** `readJsonBody()` uses a `JSON.parse` reviver stripping `__proto__`, `constructor`, and `prototype` keys and returns HTTP `400` on malformed or non-object JSON payloads.
- **Static File Path & Symlink Containment:** `serveStaticFile()` decodes URIs, blocks null bytes (`%00`), `..`, backslashes, dotfiles, and sensitive extensions (`.env`, `.pem`, `.key`, `.sql`, `.log`) with HTTP `403`, and verifies `fs.realpathSync()` stays strictly inside `public/`.
- **Host-Header Open-Redirect Prevention:** Stripe Checkout `successUrl` and `cancelUrl` resolve through `resolveSafeOrigin()` against an explicit localhost / `CLEANIMAGE_PUBLIC_ORIGIN` allowlist rather than trusting arbitrary `Host` headers.

## 3. Egress Secret & PII Scrubbing (`security/secretLeakGuard.ts`)
- Every JSON response is recursively scrubbed through `scrubDeepObject()` before serialization.
- Error responses redact credentials, PII, and internal filesystem paths (`[PATH_REDACTED]`).
- Inbound mentions and outbound AI provider prompts are scrubbed with `redactAllLeaks()` before storage or external HTTPS transmission.

## 4. Webhook & Upstream Transport Security
- **Stripe Webhooks (`services/stripe.service.ts`):** Constant-time HMAC-SHA256 verification supporting multiple `v1` signatures (zero-downtime secret rotation), strict 64-hex validation, 5-minute timestamp tolerance, and a bounded replay-attack prevention cache.
- **Supabase PostgREST (`services/supabase.service.ts`):** Enforces table-name identifier regex (`^[a-z][a-z0-9_]{1,62}$`), HTTPS-only remote hosts, 10-second `AbortSignal.timeout`, and pre-insert secret scrubbing.
- **AI Providers (`providers/secureTransport.wrapper.ts`):** Enforces HTTPS-only external endpoints (loopback allowed only for local Ollama/LLM), 15-second timeouts, `SECURITY_PROMPTS.universalGuard`, and mandatory Independent Audit Agent sign-off.
