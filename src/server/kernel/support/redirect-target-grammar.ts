/**
 * Pure redirect-target URL grammar of the `temporal_revocation` cookie-auth refusal (`redirectedLikeAnon`): the single
 * `Location` URI shape, canonical / strict redirect pathnames, the decoded-first request-path twin, non-challenge auth
 * segments, and OAuth2 / OIDC / SAML response or error parameters in a target's query or fragment. Moved verbatim out of
 * `kernel/oracles/temporal-revocation.ts` (a frozen C95-W2 legacy oracle): string-only and zero-I/O, and it imports no
 * kernel module on the oracle's import cycle, so it stays acyclic.
 */
import { matchAuthWireSink } from '../../core/http/auth-custody-facts.ts'
import { authSinkPathKind } from '../../core/http/next-flight.ts'
import { decodeUrlencodedPlane, readDecodedKey } from './decoded-request-plane.ts'

/** Single printable-ASCII URI-reference: non-empty, no comma (folded header list), whitespace, backslash, or controls. */
export const isSingleLocationUri = (loc: string): boolean =>
  loc !== '' &&
  Array.from({ length: loc.length }, (_, i) => loc.charCodeAt(i)).every(
    c => c > 0x20 && c < 0x7f && c !== 0x2c && c !== 0x5c,
  )
/** Decoded character forbidden inside a redirect target segment (URL-delimiter / whitespace / encoding smuggling). */
function hasForbiddenTargetChar(s: string, allowSemicolon: boolean): boolean {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i)
    if (
      c <= 0x20 ||
      (c >= 0x7f && c <= 0x9f) ||
      c === 0x23 || // '#' (fragment injection)
      c === 0x25 || // '%' (nested encoding)
      c === 0x2f || // '/' (encoded path separator)
      c === 0x3f || // '?' (query injection)
      c === 0x5c || // '\' (backslash traversal)
      (!allowSemicolon && c === 0x3b) || // ';' (encoded semicolon inside segment)
      (c > 0x7e && s[i]!.trim() === '') // Unicode whitespace trimmed by authPathSegment / header parsers
    )
      return true
  }
  return false
}
/** Canonical lowercase pathname (split on raw `/` before matrix-param strip and single percent-decode). On strict
 * redirect targets, rejects malformed `%XX`, encoded delimiters (`%2F`, `%3F`, `%23`, `%3B`, `%5C`), nested `%`,
 * decoded controls/whitespace, and any post-URL-parse `.` / `..` segment (`%2e%2e`, `..;v=1`, `.;v=1`). */
export function normalizedRedirectPath(pathname: string, strictTarget: boolean): string | null {
  const out: string[] = []
  for (const rawPart of pathname.split('/')) {
    const semi = rawPart.indexOf(';')
    const rawSeg = semi < 0 ? rawPart : rawPart.slice(0, semi)
    const rawMatrix = semi < 0 ? '' : rawPart.slice(semi + 1)
    let seg: string, matrix: string
    try {
      seg = decodeURIComponent(rawSeg)
      matrix = rawMatrix ? decodeURIComponent(rawMatrix) : ''
    } catch {
      return null
    }
    if (strictTarget) {
      if (hasForbiddenTargetChar(seg, false) || (matrix && hasForbiddenTargetChar(matrix, true)))
        return null
      if (seg === '.' || seg === '..' || (seg === '' && semi >= 0)) return null
    } else if (seg.includes('\\') || matrix.includes('\\')) {
      return null
    }
    if (!seg || seg === '.') continue
    if (seg === '..') out.pop()
    else out.push(seg.toLowerCase())
  }
  return `/${out.join('/')}`
}
/** Request-path twin decoded once before `/` / `;` splitting, so a self-redirect hidden behind encoded separators
 * (`%2f`, `%3b`) is vetoed under either server normalization; `null` on malformed `%XX` or decoded `\`. */
export function decodedFirstRequestPath(pathname: string): string | null {
  let decoded: string
  try {
    decoded = decodeURIComponent(pathname)
  } catch {
    return null
  }
  if (decoded.includes('\\')) return null
  const heads = decoded.split('/').map(seg => encodeURIComponent(seg.split(';', 1)[0]!))
  return normalizedRedirectPath(heads.join('/'), false)
}
/** A shared-table denial / step-up / non-challenge auth segment at ANY position of a target (`/errors/forbidden`,
 * `/app/reauth`, `/idp/error`), read through the one positional table as a bare and an `auth`-prefixed segment. */
export const hasNonChallengeAuthSegment = (targetPath: string): boolean =>
  targetPath
    .split('/')
    .some(
      s =>
        s !== '' &&
        (authSinkPathKind(`/${s}`) === 'non_challenge' ||
          authSinkPathKind(`/auth/${s}`) === 'non_challenge'),
    )
/** True when `params` carries an OAuth2/OIDC error code other than an allowed single query `login_required`, or
 * repeated `error` params carrying any registered OAuth2/OIDC error (RFC 6749 §3.1 forbids duplicate parameters). */
function hasDisallowedOAuthError(
  origin: string,
  params: ParamLookup,
  allowQueryLoginRequired: boolean,
): boolean {
  const errors = params.getAll('error')
  if (errors.length === 0) return false
  let sawRegistered = false
  for (const val of errors) {
    const hit = matchAuthWireSink({
      method: 'GET',
      url: `${origin}/?error=${encodeURIComponent(val.trim().toLowerCase())}`,
      body: null,
    })
    if (hit?.kind === 'oauth2_authorization_response') {
      sawRegistered = true
      if (!allowQueryLoginRequired || val !== 'login_required') return true
    }
  }
  return sawRegistered && errors.length > 1
}
/** `has`/`getAll` key lookup over one urlencoded `DecodedParamPlane`. */
type ParamLookup = Pick<URLSearchParams, 'has' | 'getAll'>
/** One form-urlencoded `DecodedParamPlane` with case-folded keys; strips any leading `?` prefix before the first
 * `=`/`&` after validating the whole raw plane, and on a fragment splits nested `#` sections and reads any
 * `?`-delimited hash-route query tail even when the hash-route prefix carries `=` / `&` (e.g.
 * `#/callback;v=1?error=access_denied`, `#/callback#error=access_denied`). Returns `null` when any plane does not
 * decode losslessly (fail closed). */
function decodedParams(raw: string, isFragment: boolean): ParamLookup | null {
  const stripLeadingQ = (s: string): string | null => {
    const eq = s.indexOf('='),
      amp = s.indexOf('&'),
      sep = eq < 0 ? (amp < 0 ? s.length : amp) : amp < 0 ? eq : Math.min(eq, amp)
    const qIdx = sep > 0 ? s.lastIndexOf('?', sep - 1) : -1
    return qIdx >= 0 ? s.slice(qIdx + 1) : null
  }
  const pairs: (readonly [string, string])[] = []
  const segments = isFragment ? raw.split('#') : [raw]
  for (const seg of segments) {
    const full = decodeUrlencodedPlane(seg, 'form')
    if (full.kind === 'unreadable') return null
    const firstQ = isFragment ? seg.indexOf('?') : -1
    const subRaw =
      firstQ >= 0
        ? (stripLeadingQ(seg.slice(firstQ + 1)) ?? seg.slice(firstQ + 1))
        : stripLeadingQ(seg)
    const sub = subRaw !== null ? decodeUrlencodedPlane(subRaw, 'form') : null
    if (sub?.kind === 'unreadable') return null
    if (firstQ >= 0 && sub) pairs.push(...full.pairs, ...sub.pairs)
    else if (sub) pairs.push(...sub.pairs)
    else pairs.push(...full.pairs)
  }
  const getAll = (key: string): string[] => {
    const r = readDecodedKey(pairs, key)
    switch (r.kind) {
      case 'absent':
        return []
      case 'single':
        return [r.value]
      case 'ambiguous_duplicate':
        return [...r.values]
      case 'unreadable':
        throw new TypeError('temporal-revocation: decoded param key unreadable')
      default:
        throw new TypeError(`temporal-revocation: unhandled key reading ${JSON.stringify(r)}`)
    }
  }
  return { has: key => getAll(key).length > 0, getAll }
}
/** True when `u` carries OAuth2/OIDC or SAML response/artifact parameters in query or fragment — even when shadowed by
 * a challenge (`response_type`+`client_id` / `SAMLRequest`) or query `error=login_required`, or duplicated/malformed so
 * `matchAuthWireSink`'s positive recognizer returns `null`, or mixed-protocol / case-variant-duplicate challenge params. */
export function hasConflictingAuthResponse(
  u: URL,
  authWire: ReturnType<typeof matchAuthWireSink>,
): boolean {
  const q = decodedParams(u.search.slice(1), false),
    f = decodedParams(u.hash.slice(1), true)
  if (q === null || f === null) return true
  const hasResponseParam = (p: ParamLookup): boolean =>
    p.has('SAMLResponse') ||
    p.has('SAMLart') ||
    p.has('access_token') ||
    p.has('id_token') ||
    (p.has('code') && p.has('state'))
  if (hasResponseParam(q) || hasResponseParam(f)) return true
  if (q.getAll('SAMLRequest').length > 1 || f.has('SAMLRequest')) return true
  if (q.has('SAMLRequest') && authWire?.kind !== 'saml2_message') return true
  if (
    authWire?.kind === 'oauth2_authorization_request' &&
    (q.getAll('response_type').length > 1 || q.getAll('client_id').length > 1)
  )
    return true
  if (authWire?.kind === 'saml2_message' && q.has('response_type') && q.has('client_id'))
    return true
  const allowQueryLoginRequired =
    authWire?.kind === 'oauth2_authorization_response' &&
    authWire.carrier === 'query' &&
    authWire.errorCode === 'login_required'
  return (
    hasDisallowedOAuthError(u.origin, q, allowQueryLoginRequired) ||
    hasDisallowedOAuthError(u.origin, f, false)
  )
}
