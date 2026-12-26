/**
 * Canonical, browser-safe credential redaction shared by every user-facing surface.
 *
 * One source of truth for the secret *shapes* Kovo scrubs (known token prefixes, JWTs, PEM private keys,
 * auth-scheme tokens, sensitive header names, signed-URL / secret query parameters, credential-named JSON
 * fields, URL userinfo passwords). Imported by the server redactor (`src/server/redact.ts`), the UI proof cards / clipboard /
 * fix-prompt (`src/components/run/views/finding-redaction.ts`) and the report summary
 * (`src/report-summary.ts`). The zero-dependency CLI (`packages/cli/src/fix-prompt.mjs`) ships standalone
 * and mirrors these rules; `tests/redaction-parity.test.ts` pins all surfaces to the same adversarial vector.
 *
 * Constraints: no `node:*` imports (runs in the browser) and only literal RegExps (WS-20 boundary guard).
 * Every pattern is linear: alternatives are disjoint and there is no nested quantification.
 */

export const REDACTED = '[redacted]'

/** Header names whose values are credentials, session material, or request signatures (anchored, case-insensitive). */
export const SENSITIVE_HTTP_HEADER_RE = /^(?:authorization|proxy-authorization|www-authenticate|proxy-authenticate|cookie|set-cookie|set-cookie2|x-forwarded-cookie|x-api-key|api-key|apikey|x-auth-token|x-access-token|x-refresh-token|x-session-token|x-session-id|x-csrf-token|x-csrftoken|x-xsrf-token|csrf-token|xsrf-token|x-amz-security-token|x-amz-signature|x-amz-credential|x-goog-signature|x-goog-credential|x-forwarded-authorization|private-token|x-vault-token|x-(?=[a-z0-9-]*(?:key|secret|salt|token)$)[a-z0-9-]*?(?:delegation|signing|hmac|webhook|secret|api|service|internal)[a-z0-9-]*(?:key|secret|salt|token))$/i

/**
 * Known credential prefixes / shapes: OpenRouter / Anthropic / OpenAI (`sk-…`), GitHub (`ghp_`, `gho_`, `ghu_`,
 * `ghs_`, `ghr_`, `github_pat_`), AWS access key ids (`AKIA` / `ASIA`), Stripe (`sk_live_`, `sk_test_`, `rk_live_`,
 * `whsec_`), Slack (`xox[baprs]-`), GitLab (`glpat-`), SendGrid, Google (`AIza`), npm, PyPI, Hugging Face.
 */
export const KNOWN_CREDENTIAL_TOKEN_RE = /\b(?:sk-or-v1-[A-Za-z0-9_-]+|sk-ant-[A-Za-z0-9_-]+|sk-proj-[A-Za-z0-9_-]+|sk-svcacct-[A-Za-z0-9_-]+|sk-[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]+|gh[pousr]_[A-Za-z0-9_]+|(?:AKIA|ASIA)[0-9A-Z]{16}|(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}|whsec_[0-9A-Za-z]{16,}|xox[baprs]-[0-9A-Za-z-]{10,}|glpat-[0-9A-Za-z_-]{16,}|SG\.[0-9A-Za-z_-]{16,}\.[0-9A-Za-z_-]{16,}|AIza[0-9A-Za-z_-]{35}|npm_[0-9A-Za-z]{20,}|pypi-[0-9A-Za-z_-]{20,}|hf_[0-9A-Za-z]{20,})\b/g

/** Compact JWS/JWT (`eyJ<header>.<payload>[.<signature>]`). */
export const JWT_RE = /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]*)?/g

/** `Bearer` / `Basic` / `Token` credentials; the value is redacted only when it is token-shaped (see `isTokenShaped`). */
const AUTH_SCHEME_TOKEN_RE = /\b(Bearer|Basic|Token)([ \t]+)([A-Za-z0-9._~+/=-]{8,})/gi

/**
 * Signed-URL and secret query parameters (`?X-Amz-Signature=`, `&X-Goog-Credential=`, `?Signature=`, `&sig=`,
 * `?token=`, `&access_token=`, `?key=`, …). The name must be the whole parameter name, so `key_count=5`,
 * `primary_key=…` and `signature_algorithm=RS256` are left alone.
 */
export const SECRET_QUERY_PARAM_RE = /([?&;][ \t]?)(x-amz-signature|x-amz-credential|x-amz-security-token|x-goog-signature|x-goog-credential|signature|sig|token|access_token|id_token|refresh_token|api_key|apikey|api-key|key|secret|client_secret|password|passwd|session|sessionid|session_id|auth)=([^&\s'"#<>`)\]]+)/gi

/** `Header-Name: value` at a line start or inside a quoted argument (`-H 'Cookie: …'`). */
const HEADER_LINE_RE = /(^|['"`])([ \t]*)([A-Za-z][A-Za-z0-9_-]{0,63})([ \t]*:[ \t]*)([^'"`\n]*)/gm
/** Inline `Cookie: a=b; …` / `Set-Cookie: …` / `Set-Cookie2: …` anywhere in prose ; the caller checks for a cookie pair. */
const INLINE_COOKIE_HEADER_RE = /\b((?:set-cookie2?|cookie)[ \t]*:[ \t]*)([^\n\r'"`]+)/gi
/** Inline credential header anywhere in prose; redacted only when the value is token-shaped. */
const INLINE_TOKEN_HEADER_RE = /\b((?:proxy-)?authorization|x-api-key|api-key|apikey|x-auth-token|x-access-token|x-refresh-token|x-session-token|x-session-id|x-csrf-token|x-xsrf-token|x-amz-security-token|x-amz-signature|x-amz-credential|x-goog-signature|x-goog-credential)([ \t]*:[ \t]*)([^\s'"`<>]{6,})/gi
/** Credential-named JSON string fields (`"password": "…"`, `"client_secret":"…"`, `"refresh_token": "…"`). */
const SECRET_JSON_FIELD_RE = /("[A-Za-z0-9_-]{0,48}?(?:password|passwd|secret|token|api[_-]?key|apikey|session[_-]?id|credentials?|private[_-]?key|access[_-]?key|authorization|cookie)"[ \t]*:[ \t]*)"((?:[^"\\\n]|\\.){0,4096})"/gi

/**
 * Password of a URL userinfo (`scheme://user:PASS@host`, `redis://:PASS@host`, JSON-escaped `:\/\/`); the last `@` before
 * the path wins. Anchored on `://`, which neither class can cross, so every start scans a disjoint run (linear). A
 * leading `[…]` user is a placeholder, so `://[redacted:dsn]@host` holds no password.
 */
const URL_PASSWORD_RE = /(:(?:\/\/|\\\/\\\/)(?:\[[^\]\s/@]*\])?[^\s/?#:@"'<>`[\]]*:)([^\s/?#"'<>`]+)(?=@)/g

/** Already-redacted placeholders (`[redacted]`, `[persona:user_a:secret]`) stay so commands remain runnable. */
const PLACEHOLDER_RE = /^\[[^\]\n]{1,80}\]$/
/** The broker's fixed public anon header-presence probe sentinel is not a secret (mirrors `src/server/redact.ts`). */
const SYNTHETIC_PROBE_SENTINEL = 'kovo-invalid-probe'

export function isRedactionPlaceholder(value: string): boolean {
  return PLACEHOLDER_RE.test(value.trim())
}

/**
 * True for values that look like a credential rather than English prose: a digit, token punctuation (`_ ~ + / =`),
 * an internal `.`, or an upper-case letter after the first character. `Bearer authentication`, `Token expiry.`,
 * `Basic Authentication` and kebab-case words stay readable.
 */
export function isTokenShaped(value: string): boolean {
  if (value === SYNTHETIC_PROBE_SENTINEL) return false
  return /[0-9_~+/=]/.test(value) || /[A-Z]/.test(value.slice(1)) || /\.[A-Za-z0-9]/.test(value)
}

/**
 * True when an object / JSON key names a credential under the SAME rule the text path applies to `"key": "…"` fields
 * (`SECRET_JSON_FIELD_RE`): `refreshToken`, `clientSecret`, `access_key`, `credentials` match; `tokenizerVersion` and
 * `userId` do not. Object walks (clipboard, header maps) use this so they never diverge from free-text redaction.
 */
export function isCredentialFieldName(name: string): boolean {
  const key = String(name ?? '').trim()
  if (key.includes('"') || key.includes('\n')) return false
  // `String.prototype.search` ignores the shared global regex's `lastIndex`.
  return `"${key}":"v"`.search(SECRET_JSON_FIELD_RE) === 0
}

export function isSensitiveHttpHeaderName(name: string): boolean {
  return SENSITIVE_HTTP_HEADER_RE.test(String(name ?? '').trim())
}

// ---------------------------------------------------------------- PEM private keys (linear indexOf scanner, R2-H-27)

const PEM_BEGIN_PREFIX = '-----BEGIN '
const PEM_END_PREFIX = '-----END '
const PEM_SUFFIX = 'PRIVATE KEY-----'
const PEM_SUFFIX_LABEL = 'PRIVATE KEY'
/** RFC 1421 encapsulated headers of an encrypted key, before its base64 body. */
const PEM_ENCAPSULATED_HEADER_RE = /(?:\s|\\+[nrt])*(?:Proc-Type|DEK-Info):[^\n\\"'<]*/y
/** Base64 key body with raw or string-escaped (`\n`, `\\n`) line breaks. */
const PEM_BODY_RE = /[A-Za-z0-9+/=\s\\]*/y
/** What may join two body runs: an HTML line-break reference, or line decoration (`" +`, `> `) before a full base64 run. */
const PEM_BODY_JOINT_RE = /&#(?:[xX]0*[aAdD]|0*1[03]);|[^A-Za-z0-9]+[A-Za-z0-9+/=]{40}/y

export interface PemPrivateKeySpan {
  start: number
  end: number
  /** False when the `END` marker is missing (cut-off key): `end` is then the end of the key body that is there. */
  closed: boolean
}

function findPemMarker(text: string, prefix: string, fromIndex: number): { start: number; end: number } | null {
  let pos = fromIndex
  while (pos < text.length) {
    const idx = text.indexOf(prefix, pos)
    if (idx === -1) return null
    let cursor = idx + prefix.length
    while (cursor < text.length) {
      const ch = text.charCodeAt(cursor)
      if (ch === 45 /* '-' */ || ch === 10 /* '\n' */) break
      cursor += 1
    }
    if (
      cursor < text.length &&
      text.charCodeAt(cursor) === 45 &&
      cursor - (idx + prefix.length) >= PEM_SUFFIX_LABEL.length &&
      text.startsWith(PEM_SUFFIX, cursor - PEM_SUFFIX_LABEL.length)
    ) {
      return { start: idx, end: cursor + 5 }
    }
    pos = cursor > idx + prefix.length ? cursor : idx + prefix.length
  }
  return null
}

/** End of the last match of sticky `re` at `pos`, or `pos` when it does not match there. */
function stickyEnd(re: RegExp, text: string, pos: number): number {
  re.lastIndex = pos
  return re.test(text) ? re.lastIndex : pos
}

/**
 * End of the key body after an unclosed `BEGIN` marker, or `from` when no body follows. It stops where the body grammar
 * stops, so markup or JSON after a bare marker (a form placeholder, a doc example) stays readable. A marker's dashes
 * end every scan, so repeated unclosed markers never rescan each other's tail.
 */
function unclosedPemBodyEnd(text: string, from: number): number {
  let pos = from
  for (let next = stickyEnd(PEM_ENCAPSULATED_HEADER_RE, text, pos); next > pos;) {
    pos = next
    next = stickyEnd(PEM_ENCAPSULATED_HEADER_RE, text, pos)
  }
  for (let joint = pos; ; pos = joint) {
    pos = stickyEnd(PEM_BODY_RE, text, joint)
    joint = stickyEnd(PEM_BODY_JOINT_RE, text, pos)
    if (joint === pos) break
  }
  // Trailing line breaks and a lone escape before a quote belong to the surrounding text.
  while (pos > from && /[\s\\]/.test(text[pos - 1]!)) pos -= 1
  return pos
}

/**
 * Strictly linear O(n) spans of `-----BEGIN … PRIVATE KEY-----` … `-----END … PRIVATE KEY-----` blocks, plus cut-off
 * blocks whose `END` is missing. Once no `END` marker remains, later `BEGIN`s never search for one again. A bare
 * marker without key body and public `CERTIFICATE` / `PUBLIC KEY` blocks are not matched.
 */
export function findPemPrivateKeySpans(text: string, maxSpans = Infinity): PemPrivateKeySpan[] {
  if (!text.includes(PEM_BEGIN_PREFIX)) return []
  const spans: PemPrivateKeySpan[] = []
  let pos = 0
  let endsExhausted = !text.includes(PEM_END_PREFIX)
  while (spans.length < maxSpans && pos < text.length) {
    const begin = findPemMarker(text, PEM_BEGIN_PREFIX, pos)
    if (!begin) break
    const close = endsExhausted ? null : findPemMarker(text, PEM_END_PREFIX, begin.end)
    if (close) {
      spans.push({ start: begin.start, end: close.end, closed: true })
      pos = close.end
      continue
    }
    endsExhausted = true
    pos = unclosedPemBodyEnd(text, begin.end)
    if (pos > begin.end) spans.push({ start: begin.start, end: pos, closed: false })
  }
  return spans
}

/** `replace` renders one key block (default: the placeholder). */
export function redactPemPrivateKeys(text: string, replace: (block: string) => string = () => REDACTED): string {
  const spans = findPemPrivateKeySpans(text)
  if (spans.length === 0) return text
  const parts: string[] = []
  let cursor = 0
  for (const span of spans) {
    parts.push(text.slice(cursor, span.start), replace(text.slice(span.start, span.end)))
    cursor = span.end
  }
  parts.push(text.slice(cursor))
  return parts.join('')
}

// ---------------------------------------------------------------- composed redactors

/**
 * Redact URL userinfo passwords, keeping scheme, username, host, port and path. `render` returns the replacement for
 * one password; placeholders are kept.
 */
export function redactUrlPasswords(text: string, render: (password: string) => string = () => REDACTED): string {
  if (!text.includes('@')) return text
  return text.replace(URL_PASSWORD_RE, (m, lead: string, password: string) =>
    isRedactionPlaceholder(password) ? m : `${lead}${render(password)}`)
}

/**
 * Redact the pairs of inline `Cookie:` / `Set-Cookie:` / `Set-Cookie2:` headers anywhere in text, also inside a quoted
 * string. `render` returns the replacement for one header from its `Name: ` prefix and value; placeholders are kept.
 */
export function redactInlineCookiePairs(
  text: string,
  render: (prefix: string, value: string) => string = prefix => `${prefix}${REDACTED}`,
): string {
  return text.replace(INLINE_COOKIE_HEADER_RE, (m, prefix: string, value: string) => {
    if (!value.includes('=') || isRedactionPlaceholder(value)) return m
    // The backslash of an escaped closing quote (`\"`) belongs to the surrounding string.
    let end = value.length
    while (end > 0 && value[end - 1] === '\\') end -= 1
    return `${render(prefix, value.slice(0, end))}${value.slice(end)}`
  })
}

/** Redact secret-bearing query parameters (`name=[redacted]`), keeping placeholders and benign parameters. */
export function redactSecretQueryParams(text: string): string {
  return text.replace(SECRET_QUERY_PARAM_RE, (m, lead: string, name: string, value: string) =>
    value.startsWith('[') ? m : `${lead}${name}=${REDACTED}`)
}

/**
 * Value-shape credential redaction for arbitrary free text (titles, narratives, bodies, cURL, Markdown): known token
 * prefixes, JWTs, PEM private keys, URL userinfo passwords, `Bearer`/`Basic`/`Token` credentials (scheme kept),
 * sensitive header lines,
 * signed-URL / secret query parameters, and credential-named JSON string fields. Idempotent; never throws on junk.
 */
export function redactCredentialText(input: string): string {
  let text = String(input ?? '')
  if (text.length < 6) return text
  text = text.replace(KNOWN_CREDENTIAL_TOKEN_RE, REDACTED)
  if (text.includes('eyJ')) text = text.replace(JWT_RE, REDACTED)
  text = redactUrlPasswords(redactPemPrivateKeys(text))
  text = text.replace(AUTH_SCHEME_TOKEN_RE, (m, scheme: string, sp: string, value: string) => (isTokenShaped(value) ? `${scheme}${sp}${REDACTED}` : m))
  if (text.includes(':')) {
    text = text
      .replace(HEADER_LINE_RE, (m, lead: string, sp: string, name: string, sep: string, value: string) => {
        const v = value.trim()
        return v && isSensitiveHttpHeaderName(name) && !isRedactionPlaceholder(v) ? `${lead}${sp}${name}${sep}${REDACTED}` : m
      })
    text = redactInlineCookiePairs(text)
      .replace(INLINE_TOKEN_HEADER_RE, (m, name: string, sep: string, value: string) =>
        !value.startsWith('[') && isTokenShaped(value) ? `${name}${sep}${REDACTED}` : m)
      .replace(SECRET_JSON_FIELD_RE, (m, prefix: string, value: string) => (!value || isRedactionPlaceholder(value) ? m : `${prefix}"${REDACTED}"`))
  }
  if (text.includes('=')) text = redactSecretQueryParams(text)
  return text
}

/** Header map with sensitive names replaced by `[redacted]` and every other value passed through `redactCredentialText`. */
export function redactCredentialHeaders(headers: unknown): Record<string, string> {
  const out: Record<string, string> = {}
  if (!headers || typeof headers !== 'object' || Array.isArray(headers)) return out
  for (const [k, v] of Object.entries(headers as Record<string, unknown>)) {
    if (k === '__proto__' || k === 'constructor' || k === 'prototype') continue
    const val = v == null ? '' : Array.isArray(v) ? v.join(', ') : typeof v === 'string' ? v : JSON.stringify(v) ?? ''
    out[k] = isSensitiveHttpHeaderName(k) ? REDACTED : redactCredentialText(val)
  }
  return out
}
