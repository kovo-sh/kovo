/**
 * The one RFC 9110 §11.4 `credentials` grammar (`Authorization` / `Proxy-Authorization` field values):
 *
 *   credentials = auth-scheme [ 1*SP ( token68 / #auth-param ) ]
 *   token68     = 1*( ALPHA / DIGIT / "-" / "." / "_" / "~" / "+" / "/" ) *"="
 *   auth-param  = token BWS "=" BWS ( token / quoted-string )
 *
 * Scheme-generic: `Bearer`, `Basic`, `Token`, `ApiKey`, `Digest`, ... all parse the same way. Pure, zero I/O.
 */

/** A parsed credentials value. `scheme` is lowercased (auth-scheme is case-insensitive, RFC 9110 §11.1). */
export type AuthCredentials =
  | { readonly scheme: string; readonly token68: string }
  | { readonly scheme: string; readonly params: readonly AuthParam[] }

/** One `auth-param`: `name` lowercased (case-insensitive, RFC 9110 §11.2), `value` with quoted-pairs unescaped. */
export interface AuthParam {
  readonly name: string
  readonly value: string
}

// @syntactic-regex: rfc — RFC 9110 §5.6.2 tchar
const TCHAR_RE = /[!#$%&'*+.^_`|~0-9A-Za-z-]/
// @syntactic-regex: rfc — RFC 9110 §11.2 token68
const TOKEN68_RE = /^[A-Za-z0-9\-._~+/]+=*$/
// @syntactic-regex: rfc — RFC 9110 §5.6.4 qdtext (HTAB / SP / %x21 / %x23-5B / %x5D-7E / obs-text)
const QDTEXT_RE = /[\t \x21\x23-\x5b\x5d-\x7e\x80-\xff]/
// @syntactic-regex: rfc — RFC 9110 §5.6.4 quoted-pair octet (HTAB / SP / VCHAR / obs-text)
const QUOTED_PAIR_RE = /[\t \x21-\x7e\x80-\xff]/

const isOws = (c: string | undefined): boolean => c === ' ' || c === '\t'

/**
 * Parse an RFC 9110 §11.4 credentials field value (surrounding OWS ignored, RFC 9110 §5.5). A bare `auth-scheme`
 * yields empty `params`; `Digest a=b, c=d` yields `params`, never `token68`. `null` for anything off-grammar.
 */
export function parseAuthCredentials(value: string): AuthCredentials | null {
  let start = 0,
    end = value.length
  while (start < end && isOws(value[start])) start += 1
  while (end > start && isOws(value[end - 1])) end -= 1
  const v = value.slice(start, end)
  let i = 0
  while (i < v.length && TCHAR_RE.test(v[i]!)) i += 1
  if (i === 0) return null
  const scheme = v.slice(0, i).toLowerCase()
  if (i === v.length) return { scheme, params: [] }
  if (v[i] !== ' ') return null
  while (v[i] === ' ') i += 1
  const rest = v.slice(i)
  if (TOKEN68_RE.test(rest)) return { scheme, token68: rest }
  const params = parseAuthParams(rest)
  return params ? { scheme, params } : null
}

/** `#auth-param` (RFC 9110 §5.6.1 list: empty elements and OWS around commas tolerated); `null` off-grammar. */
function parseAuthParams(s: string): AuthParam[] | null {
  const params: AuthParam[] = []
  let i = 0
  const skipOws = () => {
    while (isOws(s[i])) i += 1
  }
  for (;;) {
    skipOws()
    while (s[i] === ',') {
      i += 1
      skipOws()
    }
    if (i >= s.length) break
    const nameStart = i
    while (i < s.length && TCHAR_RE.test(s[i]!)) i += 1
    if (i === nameStart) return null
    const name = s.slice(nameStart, i).toLowerCase()
    skipOws()
    if (s[i] !== '=') return null
    i += 1
    skipOws()
    let paramValue = ''
    if (s[i] === '"') {
      i += 1
      for (;;) {
        const c = s[i]
        if (c === undefined) return null
        if (c === '"') break
        if (c === '\\') {
          const escaped = s[i + 1]
          if (escaped === undefined || !QUOTED_PAIR_RE.test(escaped)) return null
          paramValue += escaped
          i += 2
          continue
        }
        if (!QDTEXT_RE.test(c)) return null
        paramValue += c
        i += 1
      }
      i += 1
    } else {
      const valueStart = i
      while (i < s.length && TCHAR_RE.test(s[i]!)) i += 1
      if (i === valueStart) return null
      paramValue = s.slice(valueStart, i)
    }
    params.push({ name, value: paramValue })
    skipOws()
    if (i >= s.length) break
    if (s[i] !== ',') return null
  }
  return params.length > 0 ? params : null
}

/** The RFC 6750 §2.1 `Bearer` token68 of a credentials value; `null` for any other scheme or form. */
export function bearerToken68(value: string): string | null {
  const credentials = parseAuthCredentials(value)
  return credentials?.scheme === 'bearer' && 'token68' in credentials ? credentials.token68 : null
}

// @syntactic-regex: rfc — RFC 9110 §11.4 `auth-scheme` + separator, whitespace-tolerant (custody over-approximation)
const SCHEME_REMAINDER_RE = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+\s+(\S[\s\S]*)$/

/**
 * The raw remainder after a credentials value's leading `auth-scheme` and separator (`Token abc` -> `abc`,
 * `Digest a="b", c=d` -> `a="b", c=d`), for ANY scheme, surrounding whitespace trimmed; `null` for a value with no
 * scheme separator (a raw API key, a JWT, a cookie pair list).
 */
export function credentialRemainder(value: string): string | null {
  return SCHEME_REMAINDER_RE.exec(value.trim())?.[1] ?? null
}

/**
 * Every bare secret form a credentials value carries, for ANY scheme, for custody exclusion: the `token68` or each
 * `auth-param` value (`Token token="..."`), plus the raw remainder after the leading `auth-scheme` so an off-grammar
 * value (`Bearer a:b`, an HTAB separator) still excludes its secret (fail closed: over-approximates, never narrows).
 * Empty for a value with no scheme separator (a raw API key, a JWT, a cookie pair list).
 */
export function credentialBareForms(value: string): string[] {
  const forms = new Set<string>()
  const credentials = parseAuthCredentials(value)
  if (credentials && 'token68' in credentials) forms.add(credentials.token68)
  else if (credentials) for (const p of credentials.params) forms.add(p.value)
  const remainder = credentialRemainder(value)
  if (remainder !== null) forms.add(remainder)
  return [...forms]
}
