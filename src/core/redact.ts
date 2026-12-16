/**
 * Secret redaction for text and structured values. Applied before anything
 * is stored in the audit log, shown in the dashboard, or exported, so a
 * tool call that carries a credential never persists it in plain text.
 */

const REDACTED = "[REDACTED]";

const TEXT_RULES: Array<{ pattern: RegExp; replacement: string }> = [
  // PEM private key blocks (whole block, including newlines).
  {
    pattern: /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g,
    replacement: "[REDACTED PRIVATE KEY]",
  },
  // Authorization headers.
  { pattern: /\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}/gi, replacement: `$1 ${REDACTED}` },
  // Well-known token formats.
  { pattern: /\bgh[pousr]_[A-Za-z0-9_]{20,}\b/g, replacement: REDACTED },
  { pattern: /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g, replacement: REDACTED },
  { pattern: /\bglpat-[A-Za-z0-9_-]{15,}\b/g, replacement: REDACTED },
  { pattern: /\bsk-(proj-)?[A-Za-z0-9_-]{20,}\b/g, replacement: REDACTED },
  { pattern: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g, replacement: REDACTED },
  { pattern: /\bAKIA[0-9A-Z]{16}\b/g, replacement: REDACTED },
  { pattern: /\bAIza[0-9A-Za-z_-]{30,}\b/g, replacement: REDACTED },
  // JWTs.
  { pattern: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\b/g, replacement: REDACTED },
  // Passwords embedded in URLs: scheme://user:pass@host
  { pattern: /(\b[a-z][a-z0-9+.-]*:\/\/[^\s:/@]+:)[^\s@/]+@/gi, replacement: `$1${REDACTED}@` },
  // key=value / key: value assignments for sensitive names.
  {
    pattern:
      /\b(api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|client[_-]?secret|password|passwd|secret|token|private[_-]?key)\b(\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s,;}\]]+)/gi,
    replacement: `$1$2${REDACTED}`,
  },
  // Credit-card-like digit runs (grouped or continuous, 13-19 digits).
  { pattern: /\b(?:\d[ -]?){12,18}\d\b/g, replacement: "[REDACTED CARD]" },
];

function looksLikeSecretBlob(token: string): boolean {
  if (token.length < 40) return false;
  const hasLetter = /[A-Za-z]/.test(token);
  const hasDigit = /[0-9]/.test(token);
  if (!hasLetter || !hasDigit) return false;
  // Long hex strings and base64/base64url blobs with mixed case are treated
  // as secrets. A single-case long word (e.g. a slug) is left alone.
  const isHex = /^[0-9a-fA-F]+$/.test(token);
  const isBase64 = /^[A-Za-z0-9+/=_-]+$/.test(token) && /[a-z]/.test(token) && /[A-Z]/.test(token);
  return isHex || isBase64;
}

/** Redact secrets from a free-text string. */
export function redactText(text: string): string {
  let result = text;
  for (const rule of TEXT_RULES) {
    result = result.replace(rule.pattern, rule.replacement);
  }
  // Long hex / base64 secret blobs that no named rule caught.
  result = result.replace(/[A-Za-z0-9+/=_-]{40,}/g, (token) =>
    looksLikeSecretBlob(token) ? REDACTED : token,
  );
  return result;
}

const SENSITIVE_KEY =
  /(password|passwd|secret|token|api[_-]?key|apikey|authorization|cookie|credential|private[_-]?key|client[_-]?secret|session|otp|pin$)/i;

/**
 * Deep-redact a structured value: sensitive object keys are masked
 * outright, string values pass through redactText, arrays and nested
 * objects are walked. Circular references become "[Circular]". The input
 * is never mutated.
 */
export function redactValue(value: unknown): unknown {
  const seen = new WeakSet<object>();

  const walk = (input: unknown): unknown => {
    if (typeof input === "string") return redactText(input);
    if (input === null || typeof input !== "object") return input;
    if (input instanceof Date) return input;
    if (seen.has(input)) return "[Circular]";
    seen.add(input);
    try {
      if (Array.isArray(input)) return input.map(walk);
      const record = input as Record<string, unknown>;
      const output: Record<string, unknown> = {};
      for (const [key, entry] of Object.entries(record)) {
        output[key] = SENSITIVE_KEY.test(key) && entry !== null && entry !== undefined && entry !== ""
          ? REDACTED
          : walk(entry);
      }
      return output;
    } finally {
      seen.delete(input);
    }
  };

  return walk(value);
}
