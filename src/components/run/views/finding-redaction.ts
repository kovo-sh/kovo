// Shared credential redaction primitives for the Finding inspector, proof viewers, Exchanges drawer and the
// "Copy fix prompt" CTA. Pure, zero JSX: thin wrappers over the canonical redactor in `src/secret-redaction.ts`.
import {
  isCredentialFieldName,
  isRedactionPlaceholder,
  isSensitiveHttpHeaderName,
  redactCredentialText,
  REDACTED,
} from '../../../secret-redaction.ts'

export { REDACTED }

/** Credential-named JSON / header keys beyond the canonical `SENSITIVE_HTTP_HEADER_RE` header table. */
const SENSITIVE_KEY_RE =
  /(?:^|[_-])(?:authorization|cookie|password|passwd|secret|token|api[_-]?key|session[_-]?id|credential|private[_-]?key)(?:$|[_-])/i

export function isSensitiveHeader(name: string): boolean {
  const k = name.trim().toLowerCase()
  return isSensitiveHttpHeaderName(k) || SENSITIVE_KEY_RE.test(k) || isCredentialFieldName(name)
}

/**
 * Mask credential-shaped substrings inside free text with the canonical shared redactor (`src/secret-redaction.ts`):
 * known token prefixes (`sk_live_`, `ghp_`, `github_pat_`, `AKIA`, `AIza`, …), JWTs, PEM private keys, bearer / basic
 * tokens, sensitive header lines, signed-URL query parameters and credential-named JSON fields.
 */
export function redactSecretText(text: string): string {
  return redactCredentialText(String(text ?? ''))
}

/** Header map with sensitive values replaced (or kept verbatim when `reveal`); never throws on junk. */
export function redactHeaders(headers: unknown, reveal = false): Record<string, string> {
  const out: Record<string, string> = {}
  if (!headers || typeof headers !== 'object' || Array.isArray(headers)) return out
  for (const [k, v] of Object.entries(headers as Record<string, unknown>)) {
    const val = v == null ? '' : typeof v === 'string' ? v : (JSON.stringify(v) ?? '')
    out[k] = reveal ? val : isSensitiveHeader(k) ? REDACTED : redactSecretText(val)
  }
  return out
}

/** Query parameters that carry signatures, credentials or bearer material (signed URLs, OAuth, API keys). */
const SECRET_QUERY_RE =
  /([?&;](?:x-goog-signature|x-goog-credential|x-amz-signature|x-amz-credential|x-amz-security-token|sig|signature|token|access_token|id_token|refresh_token|auth|key|api_key|apikey|password|passwd|secret|client_secret|code|session|sessionid|sid|sas|sv|se)=)[^&\s'"#<>`)\]]+/gi
/** `Header-Name: value` at a line start or inside a quoted shell argument (`-H 'Cookie: …'`). */
const HEADER_LINE_RE = /(^|['"])([ \t]*)([A-Za-z][A-Za-z0-9_-]{0,63})([ \t]*:[ \t]*)([^'"\n]*)/gm
/** JSON / form fields named like credentials (`"password": "…"`, `"api_key":"…"`). */
const SECRET_JSON_FIELD_RE =
  /("(?:[\w-]*?(?:password|passwd|secret|token|api[_-]?key|session[_-]?id|credential|private[_-]?key|authorization|cookie)[\w-]*)"\s*:\s*)"(?:[^"\\]|\\.)*"/gi

/**
 * Redact credential material from text that will leave Kovo (clipboard, prompts, tickets):
 * sensitive headers (`Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`, `X-Auth-Token`, …), bearer /
 * basic tokens and JWTs, credential-named JSON fields, and signature / token query parameters.
 * Already-redacted placeholders such as `[persona:user_a:secret]` are kept so the command stays runnable.
 */
export function redactPromptText(text: string): string {
  return redactSecretText(String(text ?? ''))
    .replace(
      HEADER_LINE_RE,
      (m, lead: string, sp: string, name: string, sep: string, value: string) => {
        if (!isSensitiveHeader(name)) return m
        const v = value.trim()
        return v && !isRedactionPlaceholder(v) ? `${lead}${sp}${name}${sep}${REDACTED}` : m
      },
    )
    .replace(SECRET_JSON_FIELD_RE, (_m, key: string) => `${key}"${REDACTED}"`)
    .replace(SECRET_QUERY_RE, (m, key: string) =>
      m.slice(key.length).startsWith('[') ? m : `${key}${REDACTED}`,
    )
}
