/**
 * CleanImage Zero-Dependency Crash & Error Telemetry Scrubber (Sentry Envelope Compatible)
 * Scrubs Authorization/Cookie headers and hashes user email addresses before transmission.
 */

export interface TelemetryErrorEvent {
  readonly message: string;
  readonly environment: string;
  readonly release: string;
  readonly timestamp: string;
  readonly requestHeaders?: Record<string, string>;
  readonly user?: { readonly id?: string; readonly emailHash?: string };
}

export function hashEmailDeterministic(email: string): string {
  const normalized = email.trim().toLowerCase();
  let h1 = 0x811c9dc5;
  let h2 = 0x01000193;
  for (let i = 0; i < normalized.length; i++) {
    const code = normalized.charCodeAt(i);
    h1 = Math.imul(h1 ^ code, 0x01000193);
    h2 = Math.imul(h2 ^ code, 0x85ebca6b);
  }
  return `usr_${(h1 >>> 0).toString(16).padStart(8, '0')}${(h2 >>> 0).toString(16).padStart(8, '0')}`;
}

export function scrubTelemetryEvent(input: {
  message: string;
  environment: string;
  release: string;
  headers?: Record<string, string>;
  userEmail?: string;
  userId?: string;
}): TelemetryErrorEvent {
  const safeHeaders: Record<string, string> = {};
  for (const [k, v] of Object.entries(input.headers ?? {})) {
    const lower = k.toLowerCase();
    if (lower === 'authorization' || lower === 'cookie' || lower === 'x-api-key' || lower.includes('token')) {
      continue;
    }
    safeHeaders[k] = v;
  }
  return {
    message: input.message,
    environment: input.environment,
    release: input.release,
    timestamp: new Date().toISOString(),
    requestHeaders: safeHeaders,
    user: {
      id: input.userId,
      emailHash: input.userEmail ? hashEmailDeterministic(input.userEmail) : undefined,
    },
  };
}
