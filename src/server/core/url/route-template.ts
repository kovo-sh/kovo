/**
 * Canonical route-template normalizer shared across recon, static program-graph extraction,
 * and execution/planner route matching. Leaf module importing only the sibling `id-segment-shape.ts`.
 */
import {
  isCapabilityHandleSegment,
  isNumericSegment,
  isRedactedPlaceholderSegment,
  isUuidSegment,
  uuidFileTemplateOf,
} from './id-segment-shape.ts'

export interface RouteTemplateOptions {
  /**
   * Preserve literal segment casing (`true` by default for request/discovery paths such as
   * `/trpc/user.getById` or `/api/getInvoice`; pass `false` for case-insensitive dedupe).
   */
  preserveCase?: boolean
  /**
   * Preserve parameter names (`:orgId`, `{orgId}`, `<int:user_id>` -> `:orgId` / `:user_id`)
   * instead of collapsing placeholders to `:id`. Default `false`.
   */
  preserveParamNames?: boolean
  /**
   * Preserve existing Express `:name` parameter names while collapsing bracketed/braced/angled
   * framework tokens (`[id]`, `{id}`, `<int:id>`) to `:id` (discovery template mode).
   */
  preserveColonParams?: boolean
  /**
   * Collapse concrete runtime ID segments (UUIDs, ULIDs, numeric IDs, hex/base64url opaque
   * tokens, prefixed IDs) to `:id`, and a UUID-named file to `:id.<ext>`. Default `true`.
   */
  collapseConcreteIds?: boolean
  /**
   * Fold a `<words>[_-]<token>` prefixed ID only when its token is all digits (`org-1`, `sales-order-7`), so static
   * route words with a digit inside a word (`search-v2`, `upload-s3`, `login-2fa`) stay literal; the opaque-token shapes
   * likewise skip a {@link isNumberedWords} segment (`oauth2callback`, `search-results-v10`). A static route that ends in
   * a separate number (`export-report-2024`) has the shape of an id and folds. Lead operation identity mode, where a
   * folded `:id` is a coverage wildcard. Default `false`.
   */
  literalDigitBearingWords?: boolean
}

const isLower = (ch: string): boolean => ch >= 'a' && ch <= 'z'
const isUpper = (ch: string): boolean => ch >= 'A' && ch <= 'Z'
const isLetter = (ch: string): boolean => isLower(ch) || isUpper(ch)
const isDigit = (ch: string): boolean => ch >= '0' && ch <= '9'
const isAlnum = (ch: string): boolean => isLetter(ch) || isDigit(ch)
const isHex = (ch: string): boolean => isDigit(ch) || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F')
const isIdSep = (ch: string): boolean => ch === '_' || ch === '-'
const isAlnumOrSep = (ch: string): boolean => isAlnum(ch) || isIdSep(ch)
const every = (v: string, pred: (ch: string) => boolean): boolean => [...v].every(pred)
const some = (v: string, pred: (ch: string) => boolean): boolean => [...v].some(pred)
const countOf = (v: string, pred: (ch: string) => boolean): number => [...v].filter(pred).length
/** Length of the leading run of `pred` characters. */
const leadRun = (v: string, pred: (ch: string) => boolean): number => {
  let i = 0
  while (i < v.length && pred(v[i]!)) i += 1
  return i
}
/** ASCII-only lowercase (a non-ASCII letter never folds into an ASCII one, matching regex `/i` without `u`). */
const asciiLower = (v: string): string => [...v].map(ch => (isUpper(ch) ? ch.toLowerCase() : ch)).join('')

/** Route parameter name: an identifier start, then `[A-Za-z0-9_-]`, at most 64 characters. */
const isParamName = (v: string): boolean =>
  v.length >= 1 &&
  v.length <= 64 &&
  (isLetter(v[0]!) || v[0] === '_') &&
  every(v, ch => isAlnum(ch) || isIdSep(ch))

/** Express `:name`, and the path-to-regexp catch-alls `:name+` / `:name*`. */
function expressParamName(segment: string): string | undefined {
  const name = segment.slice(1, segment.endsWith('+') || segment.endsWith('*') ? -1 : undefined)
  return segment.startsWith(':') && isParamName(name) ? name : undefined
}

/** Next.js `[id]` / `[...slug]` / `[[...slug]]` (one or two brackets on each side, counted independently). */
function nextParamName(segment: string): string | undefined {
  const open = leadRun(segment, ch => ch === '[')
  let close = 0
  while (close < segment.length - open && segment[segment.length - 1 - close] === ']') close += 1
  if (open < 1 || open > 2 || close < 1 || close > 2) return undefined
  const inner = segment.slice(open, segment.length - close)
  const name = inner.startsWith('...') ? inner.slice(3) : inner
  return isParamName(name) ? name : undefined
}

/** Text between an `open` / `close` delimiter pair spanning the whole segment, else `undefined`. */
function enclosed(segment: string, open: string, close: string): string | undefined {
  return segment.length >= open.length + close.length && segment.startsWith(open) && segment.endsWith(close)
    ? segment.slice(open.length, -close.length)
    : undefined
}

/** True when every `}` in `text` closes an earlier `{` and every `{` is closed (`[0-9]{4}`, not `x}-{y`). */
function bracesBalanced(text: string): boolean {
  let depth = 0
  for (const ch of text) {
    if (ch === '{') depth += 1
    else if (ch === '}' && --depth < 0) return false
  }
  return depth === 0
}

/** OpenAPI `{id}` and the `{id:constraint}` spelling (ASP.NET / Symfony / FastAPI path converters, `{code:[0-9]{4}}`). */
function openApiParamName(segment: string): string | undefined {
  const inner = enclosed(segment, '{', '}')
  if (inner === undefined) return undefined
  const colon = inner.indexOf(':')
  const name = colon < 0 ? inner : inner.slice(0, colon)
  if (colon >= 0 && !bracesBalanced(inner.slice(colon + 1))) return undefined
  return isParamName(name) ? name : undefined
}

/** Django / Flask `<id>` / `<int:id>` (converter `[A-Za-z0-9_]+`). */
function djangoParamName(segment: string): string | undefined {
  const inner = enclosed(segment, '<', '>')
  if (inner === undefined) return undefined
  const colon = inner.indexOf(':')
  const converter = colon < 0 ? null : inner.slice(0, colon)
  if (converter !== null && (converter === '' || !every(converter, ch => isAlnum(ch) || ch === '_'))) return undefined
  const name = inner.slice(colon + 1)
  return isParamName(name) ? name : undefined
}

/** Any `[...]` / `{...}` / `<...>` placeholder of 1-64 characters that never contain the closing delimiter. */
function isGenericBracketParam(segment: string): boolean {
  for (const [open, close] of [['[', ']'], ['{', '}'], ['<', '>']] as const) {
    const inner = enclosed(segment, open, close)
    if (inner !== undefined && inner.length >= 1 && inner.length <= 64 && !inner.includes(close))
      return true
  }
  return false
}

/** Protocol / encoding literal words and the number each pairs with (`oauth2`, `http_2`, `utf-8`, `sha256`, `base64`). */
const PROTOCOL_LITERAL_NUMBERS: Readonly<Record<string, string>> = {
  oauth: '2',
  http: '2',
  utf: '8',
  sha: '256',
  base: '64',
}
/** Pre-release labels of a `v<n>` version segment (`v2-beta`, `v1_rc3`). */
const PRE_RELEASE_LABELS: Readonly<Record<string, true>> = { alpha: true, beta: true, rc: true }
const isDigits = (v: string): boolean => v.length > 0 && every(v, isDigit)
/** The `_`/`-` separated parts of a segment (an empty part for a leading, trailing or doubled separator). */
const wordsOf = (v: string): string[] => v.replaceAll('_', '-').split('-')
const withoutOptionalSep = (v: string): string => (v.length > 0 && isIdSep(v[0]!) ? v.slice(1) : v)

/** `v<n>` optionally followed by `[_-]alpha|beta|rc<n?>` (input already ASCII-lowercased). */
function isVersionWord(lower: string): boolean {
  if (!lower.startsWith('v')) return false
  const digits = leadRun(lower.slice(1), isDigit)
  if (digits === 0) return false
  const rest = lower.slice(1 + digits)
  if (rest === '') return true
  if (!isIdSep(rest[0]!)) return false
  const label = rest.slice(1)
  const labelEnd = leadRun(label, isLower)
  return Object.hasOwn(PRE_RELEASE_LABELS, label.slice(0, labelEnd)) && every(label.slice(labelEnd), isDigit)
}

/** API version (`v2`, `api_v1`, `v3-beta2`) and protocol / encoding literals that look numeric but are route words. */
function isVersionOrProtocolSegment(decoded: string): boolean {
  const lower = asciiLower(decoded)
  if (lower.startsWith('api')) {
    const rest = withoutOptionalSep(lower.slice(3))
    if (rest.startsWith('v') && isDigits(rest.slice(1))) return true
  }
  if (isVersionWord(lower)) return true
  const wordEnd = leadRun(lower, isLower)
  const word = lower.slice(0, wordEnd)
  return Object.hasOwn(PROTOCOL_LITERAL_NUMBERS, word) && withoutOptionalSep(lower.slice(wordEnd)) === PROTOCOL_LITERAL_NUMBERS[word]
}

const ULID_LENGTH = 26
/** Crockford base32 (case-insensitive; `I`, `L`, `O`, `U` excluded). */
const isCrockfordChar = (ch: string): boolean => {
  if (isDigit(ch)) return true
  const upper = isLower(ch) ? ch.toUpperCase() : ch
  return isUpper(upper) && upper !== 'I' && upper !== 'L' && upper !== 'O' && upper !== 'U'
}
const isUlidSegment = (v: string): boolean => v.length === ULID_LENGTH && every(v, isCrockfordChar) && some(v, isDigit)

/** Optional `<1-10 letters>[_-]` prefix, then >= 8 hex digits (`deadbeef01`, `ord_9f86d081`). */
function isPrefixedOrBareHex(v: string): boolean {
  const prefix = leadRun(v, isLetter)
  const hex = prefix >= 1 && prefix <= 10 && isIdSep(v[prefix] ?? '') ? v.slice(prefix + 1) : v
  return hex.length >= 8 && every(hex, isHex)
}

/**
 * `<1-12 letters>[_-]` then `[0-9a-z_-]*` whose first digit precedes its first separator (`inv_2024a`, `job-7`);
 * with `digitsOnly`, letter words then an all-digit token (`job-7`, `sales-order-7`, never `search-v2` / `login-2fa`).
 */
function isPrefixedDigitId(v: string, digitsOnly: boolean): boolean {
  if (digitsOnly) {
    const words = wordsOf(v)
    const token = words.pop()!
    return words.length > 0 && words.every(w => w.length > 0 && every(w, isLetter)) && isDigits(token)
  }
  const prefix = leadRun(v, isLetter)
  if (prefix < 1 || !isIdSep(v[prefix] ?? '')) return false
  const rest = v.slice(prefix + 1)
  return prefix <= 12 && every(rest, isAlnumOrSep) && leadRun(rest, isAlnum) > leadRun(rest, isLetter)
}

/** `<2-6 lowercase>_` then >= 4 alphanumerics mixing upper and lower case (`cus_NffrFeUfNV2Hib`). */
function isPrefixedMixedCaseId(v: string): boolean {
  const prefix = leadRun(v, isLower)
  if (prefix < 2 || prefix > 6 || v[prefix] !== '_') return false
  const rest = v.slice(prefix + 1)
  return rest.length >= 4 && every(rest, isAlnum) && some(rest, isUpper) && some(rest, isLower)
}

/** A year is the longest number a route word carries (`report2024export`); a longer digit run is an id. */
const YEAR_DIGITS = 4

/**
 * Words that carry a number inside a word rather than a random token: one digit run in the whole text
 * (`oauth2callback`), or a number only at the end of each `_`/`-` separated word (`oauth2-callback-v2`), never longer
 * than a year. Random tokens interleave digits and letters (`a1b2c3d4e5f6`); an id carries a separate number part
 * (`sales-order-1042`, `order-2024-0012`) or a long one (`cm1234567890abcd`).
 */
function isNumberedWords(v: string): boolean {
  const words = wordsOf(v)
  if (words.some(isDigits)) return false
  const digitRuns = [...v].flatMap((ch, i) =>
    isDigit(ch) && !isDigit(v[i - 1] ?? '') ? [leadRun(v.slice(i), isDigit)] : [],
  )
  if (digitRuns.some(length => length > YEAR_DIGITS)) return false
  if (digitRuns.length <= 1) return true
  return words.every(word => {
    const letters = leadRun(word, isLetter)
    return letters > 0 && every(word.slice(letters), isDigit)
  })
}

/**
 * Multi-word prefixed opaque IDs (`envelope_item_ylfvlhhyhfvvbvxd`, `job-export-a1b2c3d4e5f6`): one or more letter
 * words joined by `_`/`-`, then a separator-free trailing token that is either >= 16 alphanumerics (random-alphabet
 * ids, letters-only included) or >= 12 alphanumerics mixing digits and letters. Static snake/kebab route words
 * (`user_profile`, `export_csv`, `health_check`) never carry such a token, so they stay literal. With `literalWords`,
 * a 12-15 character numbered word (`google-oauth2callback`) is no token either.
 */
function isPrefixedOpaqueId(v: string, literalWords: boolean): boolean {
  const words = wordsOf(v)
  const token = words.pop()!
  if (words.length === 0 || !words.every(w => w.length > 0 && every(w, isLetter))) return false
  if (!every(token, isAlnum)) return false
  if (token.length >= 16) return true
  if (literalWords && isNumberedWords(token)) return false
  return token.length >= 12 && some(token, isDigit) && some(token, isLetter)
}

/** `<2-8 letters><3+ digits>` (`inv00042`), except an `es20xx` language-edition literal. */
function isCompactPrefixNumId(v: string): boolean {
  const prefix = leadRun(v, isLetter)
  if (prefix < 2 || prefix > 8 || !isDigits(v.slice(prefix)) || v.length - prefix < 3) return false
  return !(v.length === 6 && asciiLower(v.slice(0, 4)) === 'es20')
}

/**
 * Random-alphabet opaque tokens: >= 12 mixed-case with a digit, >= 14 alphanumerics with a digit and a letter, or >= 14
 * with `_`/`-` and >= 2 digits. With `literalWords`, single-case numbered words are no token; mixed case still is.
 */
function isOpaqueToken(v: string, literalWords: boolean): boolean {
  if (!every(v, isAlnumOrSep)) return false
  if (v.length >= 12 && some(v, isLower) && some(v, isUpper) && some(v, isDigit)) return true
  if (literalWords && isNumberedWords(v)) return false
  const hasLetter = some(v, isLetter)
  if (v.length >= 14 && hasLetter && every(v, isAlnum) && some(v, isDigit)) return true
  return v.length >= 14 && hasLetter && countOf(v, isDigit) >= 2
}

/** Framework (non-Express) named param: Next.js `[id]` / `[...slug]` / `[[...slug]]`, OpenAPI `{id}`, Django `<int:id>`. */
function frameworkParamName(segment: string): string | undefined {
  return nextParamName(segment) ?? openApiParamName(segment) ?? djangoParamName(segment)
}

/**
 * THE named route-placeholder grammar: the parameter name of an Express / Next.js / OpenAPI / Django template
 * segment (`:orgId`, `:slug+`, `[...slug]`, `{orgId}`, `{orgId:uuid}`, `<int:id>` -> `orgId` / `slug` / `orgId` / `id`); `undefined` otherwise.
 */
export function placeholderName(segment: string): string | undefined {
  return expressParamName(segment) ?? frameworkParamName(segment)
}

/** `open` ... `close` spanning the segment around a non-empty name that never contains `close`. */
function isDelimitedParam(segment: string, open: string, close: string): boolean {
  const inner = enclosed(segment, open, close)
  return inner !== undefined && inner.length >= 1 && !inner.includes(close)
}

/**
 * THE placeholder predicate of one template segment in any syntax, percent-encoded or not: Express `:id` / `:id(\d+)`,
 * Next.js `[id]` / `[...slug]` / `[[...slug]]`, OpenAPI `{id}` / `{id:constraint}`, Django `<int:id>`, and the
 * catch-all wildcards `*` / `*rest`. A concrete id is never a placeholder.
 */
export function isPlaceholderSegment(segment: string): boolean {
  const decoded = decodeSegmentSafe(segment)
  return (
    decoded.startsWith('*') ||
    (decoded.startsWith(':') && decoded.length > 1) ||
    placeholderName(decoded) !== undefined ||
    isDelimitedParam(decoded, '{', '}') ||
    isDelimitedParam(decoded, '<', '>') ||
    isDelimitedParam(decoded, '[', ']') ||
    isDelimitedParam(decoded, '[[', ']]')
  )
}

/** What one template segment stands for: its own text, one path segment, or every segment left (`min`: how many at least). */
export type RouteSegment =
  | { readonly kind: 'literal' }
  | { readonly kind: 'param' }
  | { readonly kind: 'catch_all'; readonly min: 0 | 1 }

export type SegmentKind = RouteSegment['kind']

const CATCH_ALL = { kind: 'catch_all', min: 1 } as const
const OPTIONAL_CATCH_ALL = { kind: 'catch_all', min: 0 } as const

/**
 * Reads one template segment, percent-encoded or not. Catch-alls: Next.js `[...slug]` (one segment or more) and
 * `[[...slug]]` (none or more), path-to-regexp `:slug+` / `:slug*` for the same two, and the wildcards `*` / `*rest`.
 */
export function routeSegmentOf(segment: string): RouteSegment {
  if (!isPlaceholderSegment(segment)) return { kind: 'literal' }
  const decoded = decodeSegmentSafe(segment)
  if (enclosed(decoded, '[[', ']]')?.startsWith('...')) return OPTIONAL_CATCH_ALL
  if (enclosed(decoded, '[', ']')?.startsWith('...') || decoded.startsWith('*')) return CATCH_ALL
  if (expressParamName(decoded) === undefined) return { kind: 'param' }
  return decoded.endsWith('*') ? OPTIONAL_CATCH_ALL : decoded.endsWith('+') ? CATCH_ALL : { kind: 'param' }
}

/** Length of a leading RFC 3986 `scheme://` (`scheme = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )`), else `0`. */
export function urlSchemePrefixLength(text: string): number {
  if (!isLetter(text[0] ?? '')) return 0
  const end = 1 + leadRun(text.slice(1), ch => isAlnum(ch) || ch === '+' || ch === '.' || ch === '-')
  return text.startsWith('://', end) ? end + 3 : 0
}

/** Collapse every run of two or more `/` into one. */
export function collapseSlashRuns(text: string): string {
  let out = ''
  for (const ch of text) if (ch !== '/' || !out.endsWith('/')) out += ch
  return out
}

function decodeSegmentSafe(segment: string): string {
  if (!segment.includes('%')) return segment
  try {
    return decodeURIComponent(segment)
  } catch {
    return segment
  }
}

function isConcreteIdSegment(decoded: string, literalDigitBearingWords: boolean): boolean {
  if (isVersionOrProtocolSegment(decoded)) return false
  return (
    isUuidSegment(decoded) ||
    isUlidSegment(decoded) ||
    isNumericSegment(decoded) ||
    isPrefixedOrBareHex(decoded) ||
    isPrefixedDigitId(decoded, literalDigitBearingWords) ||
    isPrefixedMixedCaseId(decoded) ||
    isPrefixedOpaqueId(decoded, literalDigitBearingWords) ||
    isCompactPrefixNumId(decoded) ||
    isOpaqueToken(decoded, literalDigitBearingWords) ||
    isRedactedPlaceholderSegment(decoded) ||
    isCapabilityHandleSegment(decoded)
  )
}

declare const canonicalRouteTemplateBrand: unique symbol

/**
 * A route template produced by {@link toCanonicalRouteTemplate}. Assignable to `string`, but a raw `string` is never
 * assignable to it, so template-keyed helpers can require proof of normalization at compile time.
 */
export type CanonicalRouteTemplate = string & { readonly [canonicalRouteTemplateBrand]: true }

/**
 * Normalize a route path or URL into a canonical `RouteTemplate` (`/api/orders/:id`).
 *
 * Handles Express (`:id`), OpenAPI (`{id}`), Next.js (`[id]` / `[...slug]`), and Django/Flask
 * (`<int:id>` / `<id>`) param templates as well as concrete runtime IDs (UUIDs, ULIDs, numeric IDs,
 * hex/base64url opaque tokens, and generic prefixed IDs). A catch-all in any spelling (`[...slug]`, `:slug+`, `*rest`) reads
 * `*`, so {@link routeSegmentOf} still tells it from a one-segment `:id`; its name and whether it may be empty are dropped.
 */
export function normalizeRouteTemplate(path?: string | null, options?: RouteTemplateOptions): CanonicalRouteTemplate {
  return toCanonicalRouteTemplate(path ?? '', options)
}

/** {@link normalizeRouteTemplate} for a definite path: THE minting point of the {@link CanonicalRouteTemplate} brand. */
export function toCanonicalRouteTemplate(path: string, options?: RouteTemplateOptions): CanonicalRouteTemplate {
  return canonicalRouteTemplateText(path, options) as CanonicalRouteTemplate
}

function canonicalRouteTemplateText(path: string, options?: RouteTemplateOptions): string {
  const preserveCase = options?.preserveCase !== false
  const preserveParamNames = options?.preserveParamNames === true
  const preserveColonParams = options?.preserveColonParams === true
  const collapseConcreteIds = options?.collapseConcreteIds !== false
  const literalDigitBearingWords = options?.literalDigitBearingWords === true

  const raw = path.trim()
  if (!raw) return '/'

  let pathname = raw
  if (urlSchemePrefixLength(raw) > 0) {
    try {
      pathname = new URL(raw).pathname || '/'
    } catch {
      pathname = raw
    }
  }
  const qIdx = pathname.indexOf('?')
  if (qIdx >= 0) pathname = pathname.slice(0, qIdx)
  const hIdx = pathname.indexOf('#')
  if (hIdx >= 0) pathname = pathname.slice(0, hIdx)

  if (!pathname.startsWith('/')) pathname = `/${pathname}`
  pathname = collapseSlashRuns(pathname)
  if (pathname.length > 1 && pathname.endsWith('/')) {
    pathname = pathname.slice(0, -1)
  }

  const segments = pathname.split('/').map((seg, idx) => {
    if (idx === 0 && seg === '') return ''
    if (!seg) return ''

    const decoded = decodeSegmentSafe(seg)

    if (routeSegmentOf(seg).kind === 'catch_all') return '*'

    const expressName = expressParamName(decoded)
    if (expressName !== undefined) {
      return preserveParamNames || preserveColonParams ? `:${expressName}` : ':id'
    }

    const frameworkName = frameworkParamName(decoded)
    if (frameworkName !== undefined) {
      return preserveParamNames && !preserveColonParams ? `:${frameworkName}` : ':id'
    }
    if (isGenericBracketParam(decoded)) {
      return ':id'
    }

    if (collapseConcreteIds && isConcreteIdSegment(decoded, literalDigitBearingWords)) {
      return ':id'
    }

    const template = (collapseConcreteIds ? uuidFileTemplateOf(decoded) : null) ?? seg
    return preserveCase ? template : template.toLowerCase()
  })

  return segments.join('/') || '/'
}
