/**
 * CleanImage Input Sanitizer
 * Protects against XSS, HTML/script injection, control character smuggling, and prototype pollution.
 */

const HTML_ESCAPE_MAP: Record<string, string> = {
  '&': '&amp;',
  '<': '&lt;',
  '>': '&gt;',
  '"': '&quot;',
  "'": '&#39;',
  '`': '&#96;',
};

export function escapeHtml(input: string): string {
  return String(input).replace(/[&<>"'`]/g, (ch) => HTML_ESCAPE_MAP[ch] ?? ch);
}

export function stripControlChars(input: string): string {
  // Preserve \n (0x0A) and \t (0x09), remove other C0/C1/Bidi controls
  return input.replace(/[\u0000-\u0008\u000B-\u001F\u007F-\u009F\u202A-\u202E\u2066-\u2069]/g, '');
}

export function sanitizeUserInput(input: string, maxLength = 8192): string {
  const cleaned = stripControlChars(String(input ?? '')).normalize('NFKC').trim();
  return cleaned.length > maxLength ? cleaned.slice(0, maxLength) : cleaned;
}

export function sanitizeIdentifier(input: string): string {
  return String(input ?? '').replace(/[^a-zA-Z0-9._-]/g, '').slice(0, 128);
}

export function sanitizeObjectKeys<T extends Record<string, unknown>>(obj: T): Record<string, unknown> {
  const forbidden = new Set(['__proto__', 'constructor', 'prototype']);
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(obj)) {
    if (forbidden.has(k)) continue;
    out[k] = v && typeof v === 'object' && !Array.isArray(v)
      ? sanitizeObjectKeys(v as Record<string, unknown>)
      : v;
  }
  return out;
}
