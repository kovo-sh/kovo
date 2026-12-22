/**
 * C111-W1 freeze-preserving extraction (budget in `scripts/legacy-oracle-freeze.json`): pure, k2-safe helpers
 * moved verbatim out of the frozen `oracles/tenancy-visibility.ts` monolith, which re-exports them until the
 * c111 cutover. Shrink-only: new behavior belongs on the causal replacement, never here.
 */
import {
  type DecodedParamPlaneParse,
  parseDecodedFormUrlEncodedPlane,
  parseDecodedQueryPlane,
} from '../../core/http/decoded-param-plane.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import { safeSerialize, stableJson } from '../fact-graph/oracle-fact-adapter.ts'
import {
  hasShareOrGrantInput,
  isAuthDenied,
  decodesNotFound,
  isHttpDeniedOrNotFound,
  isNotFoundOutcome,
} from '../fact-graph/predicates.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import {
  hasAmbiguousQuerySyntax,
  phpNormKey,
  structNormEntries,
  vetoQueryVariants,
  wireJsonCaseFoldedRoots,
  wireJsonHasCaseCollision,
} from './capability-lattice.ts'
import { sealFactCustodyView } from './scoped-capability-lattice.ts'
import { normStr } from './tenant-identity.ts'

/** R305-GUARD-AUDIT-R3 open share / grant / redemption / visibility route token. Residual Heuristic (Debt): wordlist. */
export const OPEN_GRANT_SEG_RE =
  /(?:^|[/_.:-])(?:shares?|unshare|grant(?:s|ed)?|revoke|invit(?:es?|ations?)|publish|makepublic|allowpublic|join|accept|redeem|transferownership|setvisibility|visibility|collaboratorids?|share[dt]with)(?:$|[/_.:-])/i

/** B10/F1/R5-1/RC-1 key polarity; embedded stems fail closed. */
const AFFIRMATIVE_STEM_RE = /^(?:visib|publish|discover|listed|search|index)/
const PRIVATE_STEM_RE = /^(?:privat|privacy|hidden|unlisted)/
const TRUE_AFFIRMATIVE_STEM_RE = /^(?:visib|publish|discover|listed|search|index|audience|exposure)/
/** RC-1: whole-token `public(ly)` head stem. */
const PUBLIC_STEM_RE = /^public(?:ly)?$/
/** May follow a `public` head (`publicAccess`). */
const PUBLIC_FOLLOW_TOKENS: ReadonlySet<string> = new Set([
  'flag',
  'enabled',
  'enable',
  'access',
  'readable',
  'writable',
  'visible',
  'visibility',
  'share',
  'shared',
])
const NEGATION_PREFIXES: readonly string[] = Object.freeze([
  'dis',
  'non',
  'not',
  'no',
  'un',
  'in',
  'de',
])
/** RC-1: split prefixes (`unPublished`) negate the next stem. */
const NEGATION_TOKENS: ReadonlySet<string> = new Set(['not', 'non', 'no', 'un', 'de', 'dis'])
/** PMR-B69F419592AF: verb tokens (`preventIndexing`) only ever widen the public-anchor veto. A key carrying one beside a
 * visibility reading is `ambig` (vetoes for any value); a key name never flips polarity toward private (confirm side). */
const AMBIGUATING_VERB_TOKENS: ReadonlySet<string> = new Set(['prevent', 'disallow', 'disable'])
const AUX_TOKENS: ReadonlySet<string> = new Set(['is', 'has', 'are', 'was', 'should', 'can', 'be'])
const AUX_PREFIXES: readonly string[] = Object.freeze([
  'is',
  'has',
  'are',
  'was',
  'should',
  'can',
  'be',
])
/** UI nouns (`isBackButtonHidden`) unless routed resource. */
const UI_ELEMENT_TOKENS: ReadonlySet<string> = new Set([
  'button',
  'bar',
  'header',
  'footer',
  'icon',
  'label',
  'badge',
  'menu',
  'nav',
  'modal',
  'tooltip',
  'field',
  'column',
  'row',
  'section',
  'card',
  'progress',
  'back',
  'next',
  'close',
  'logo',
  'branding',
  'powered',
  'watermark',
  'banner',
  'placeholder',
  'input',
  'control',
  'widget',
  'panel',
  'tab',
  'sidebar',
])
const VISIBILITY_STEMS: readonly string[] = Object.freeze([
  'visib',
  'publish',
  'discover',
  'listed',
  'search',
  'index',
  'privat',
  'privacy',
  'hidden',
  'audience',
  'exposure',
  'public',
])
type VisibilityPolarity = 'pos' | 'neg' | 'ambig'
interface StemReading {
  readonly base: 'pos' | 'neg'
  readonly negated: boolean
}
/** `signedInVisible` -> `[signed, in, visible]`. */
export function splitKeyTokens(raw: string): string[] {
  const out: string[] = []
  for (const part of raw.split(/[^A-Za-z0-9]+/)) {
    if (!part) continue
    const camel = part
      .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
      .replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2')
    for (const tok of camel.split(' ')) if (tok) out.push(tok.toLowerCase())
  }
  return out
}
/** RC-1: `public` heads only when last or before flag words. */
function isPublicHeadTokenAt(tokens: readonly string[], index: number): boolean {
  if (!PUBLIC_STEM_RE.test(tokens[index] ?? '')) return false
  for (let j = index + 1; j < tokens.length; j += 1)
    if (!PUBLIC_FOLLOW_TOKENS.has(tokens[j]!)) return false
  return true
}
/** Key has a whole-token `public` head. */
export function keyHasPublicHead(raw: string): boolean {
  const tokens = splitKeyTokens(raw)
  return tokens.some((_, i) => isPublicHeadTokenAt(tokens, i))
}
/** One token (optional negation/aux prefix). */
function stemReading(token: string, publicHead: boolean): StemReading | null {
  const direct = baseStemReading(token, publicHead)
  if (direct) return direct
  for (const aux of AUX_PREFIXES) {
    if (token.length > aux.length && token.startsWith(aux)) {
      const rest = baseStemReading(token.slice(aux.length), publicHead)
      if (rest) return rest
    }
  }
  return null
}
function baseStemReading(token: string, publicHead: boolean): StemReading | null {
  for (const prefix of NEGATION_PREFIXES) {
    if (!token.startsWith(prefix)) continue
    const rest = token.slice(prefix.length)
    if (AFFIRMATIVE_STEM_RE.test(rest) || (publicHead && PUBLIC_STEM_RE.test(rest)))
      return { base: 'pos', negated: true }
    if (PRIVATE_STEM_RE.test(rest)) return { base: 'neg', negated: true }
  }
  if (TRUE_AFFIRMATIVE_STEM_RE.test(token) || (publicHead && PUBLIC_STEM_RE.test(token)))
    return { base: 'pos', negated: false }
  if (PRIVATE_STEM_RE.test(token)) return { base: 'neg', negated: false }
  return null
}
const flipPolarity = (p: 'pos' | 'neg'): 'pos' | 'neg' => (p === 'pos' ? 'neg' : 'pos')
export type Nouns = ReadonlySet<string> | undefined
export const sing = (t: string): string => t.replace(/s$/, '')
/** Non-empty all-UI-noun side of `hidden` (aux skipped). */
const uiSide = (s: readonly string[], res: Nouns): boolean => {
  const c = s.filter(t => !AUX_TOKENS.has(t))
  return (
    c.length > 0 &&
    c.every(t => !res?.has(sing(t)) && (UI_ELEMENT_TOKENS.has(t) || UI_ELEMENT_TOKENS.has(sing(t))))
  )
}
export function visibilityKeyPolarity(raw: string, res: Nouns): VisibilityPolarity | null {
  const tokens = splitKeyTokens(raw)
  if (tokens.length === 0) return null
  if (tokens.length === 1) {
    const token = tokens[0]!
    const reading = stemReading(token, true)
    if (reading) return reading.negated ? flipPolarity(reading.base) : reading.base
    // Embedded stem (`signedinvisible`) fails closed.
    return VISIBILITY_STEMS.some(stem => token.indexOf(stem) > 0) ? 'ambig' : null
  }
  const readings = new Set<'pos' | 'neg'>()
  let pendingNegation = false,
    sawEmbeddedAmbiguity = false,
    sawVerb = false
  for (let i = 0; i < tokens.length; i += 1) {
    const token = tokens[i]!
    if (NEGATION_TOKENS.has(token)) {
      pendingNegation = !pendingNegation
      continue
    }
    if (AUX_TOKENS.has(token)) continue
    if (AMBIGUATING_VERB_TOKENS.has(token)) {
      sawVerb = true
      continue
    }
    if (
      token === 'hidden' &&
      (uiSide(tokens.slice(0, i), res) || uiSide(tokens.slice(i + 1), res))
    ) {
      pendingNegation = false
      continue
    }
    const reading = stemReading(token, isPublicHeadTokenAt(tokens, i))
    if (!reading) {
      if (VISIBILITY_STEMS.some(stem => token.indexOf(stem) > 0)) sawEmbeddedAmbiguity = true
      continue
    }
    let polarity = reading.negated ? flipPolarity(reading.base) : reading.base
    if (pendingNegation) polarity = flipPolarity(polarity)
    readings.add(polarity)
    pendingNegation = false
  }
  if (sawEmbeddedAmbiguity || readings.size > 1 || (sawVerb && readings.size > 0)) return 'ambig'
  if (readings.size === 0) return null
  return [...readings][0]!
}
/** Strict boolean spellings. */
export const BOOLEAN_LIKE_TRUE: ReadonlySet<string> = new Set(['true', 'yes', 'on', '1'])
export const BOOLEAN_LIKE_FALSE: ReadonlySet<string> = new Set(['false', 'no', 'off', '0'])
const PRIVATE_VALUE_RE = /^(?:private|priv|self|owner|hidden|unlisted|false|0|no|none|off)$/i

/** RFC 3986 dot segment (+ %2e/%2f/%5c). */
const DOT_SEGMENT_RE = /(?:^|[/\\]|%2f|%5c)(?:\.|%2e){1,2}(?:[/\\;?#]|%2f|%5c|$)/i
/** Ambiguous target (k1-fuzz): `#` or dot segment. */
export const ambiguousTarget = (p: string): boolean =>
  p.includes('#') || DOT_SEGMENT_RE.test(p.split('?')[0] ?? '')
const pathOnly = (raw: string): string => (raw.split('?')[0] ?? '/').replace(/\/+$/, '') || '/'
export const sameBasePath = (a: string, b: string): boolean => pathOnly(a) === pathOnly(b)

/** C84-W3 (M5): the tenancy oracles' one capability floor. A wire value shorter than this is never read as an issued /
 * out-of-band capability or a private record value (the same 8-char floor as `support/value-provenance.ts` baseline ids). */
export const CAPABILITY_FLOOR_CHARS = 8

/**
 * Denied / not found (HTTP or envelope), VETO polarity: a body decode alone counts, a served 2xx included. A caller
 * crediting "this write did not land" also needs `!mutationMayHaveCommitted` (c60-481b8fb72b).
 */
export const isDeniedOrNotFoundFact = (fact: FactExchange): boolean =>
  isHttpDeniedOrNotFound(fact.status) ||
  isAuthDenied(fact) ||
  isNotFoundOutcome(fact) ||
  fact.semanticOutcome === 'denied' ||
  decodesNotFound(fact)

/** A request as the sealed EvidenceView reads it: raw wire text (`null` = no body) and the builder's own decode of it. */
export interface SealedRequest {
  readonly text: string | null
  readonly json: unknown
}
const NO_REQUEST_BODY: SealedRequest = Object.freeze({ text: null, json: undefined })
/** C60-S6B: `f`'s request body read through the sealed view, or `null` when the view cannot read it (a body kept only
 * pre-parsed, or an exchange the seal does not admit). Every caller folds `null` fail closed. */
export function sealedRequestOf(f: FactExchange): SealedRequest | null {
  const body = sealFactCustodyView([f])?.requestPayload(f)
  if (body?.kind === 'wire') return { text: body.text, json: body.json }
  return body?.kind === 'none' ? NO_REQUEST_BODY : null
}
/** Literal marker/canary in a request (an unreadable body may carry it: fail closed). */
export function requestContainsLiteral(fact: FactExchange, token: string): boolean {
  const req = sealedRequestOf(fact)
  if (req === null || fact.pathAndQuery.includes(token) || req.text?.includes(token)) return true
  if (req.json !== undefined && safeSerialize(req.json).includes(token)) return true
  return Object.entries(fact.requestHeaders).some(
    ([k, v]) => k.includes(token) || v.includes(token),
  )
}

/** The raw (undecoded) query of a target: fragment dropped, `''` when there is no `?`. */
const rawQueryOf = (pathAndQuery: string): string => {
  const raw = pathAndQuery.split('#')[0] ?? '',
    i = raw.indexOf('?')
  return i >= 0 ? raw.slice(i + 1) : ''
}
/** QA d3b9c4fcf: the lossless decoded query plane (leading `?` kept verbatim via `?${raw}`). */
const queryPlaneOf = (rawQuery: string, caseFoldKeys = false): DecodedParamPlaneParse =>
  parseDecodedQueryPlane(`?${rawQuery}`, { caseFoldKeys })
const formPlaneOf = (rawQuery: string): DecodedParamPlaneParse =>
  parseDecodedFormUrlEncodedPlane(rawQuery)
const lastWinsReading = (entries: readonly (readonly [string, string])[]): string =>
  stableJson(Object.fromEntries(entries))
const firstWinsReading = (entries: readonly (readonly [string, string])[]): string =>
  stableJson(Object.fromEntries([...entries].reverse()))
const wireJsonCreditKey = (text: string): string | null => {
  const wj = parseWireJsonText(text)
  return wj.kind === 'unique' && wj.exactNumerals.size === 0 && !wireJsonHasCaseCollision(text)
    ? stableJson(wj.value)
    : null
}
const isAmbiguousWireJson = (text: string | null): boolean => {
  if (typeof text !== 'string') return false
  const wj = parseWireJsonText(text)
  return (
    wj.kind === 'duplicate_key' ||
    (wj.kind === 'invalid_or_truncated' &&
      (wj.reason === 'budget_exceeded' || wj.reason === 'truncated')) ||
    (wj.kind === 'unique' && wireJsonHasCaseCollision(text))
  )
}
const wireJsonReadings = (text: string): readonly string[] => [
  ...new Set(wireJsonCaseFoldedRoots(text).map(stableJson)),
]
/** QA d3b9c4fcf (CREDIT polarity): two queries surely carry one reading across RFC 3986, WHATWG, Rack, PHP and `qs`
 * servers: byte-identical raw queries, or two single decoded readings with no `+`/`;`/flag/key-normalization ambiguity
 * and no repeated (or case-colliding) key. */
export function sameQueryReading(a: string, b: string): boolean {
  const [qa, qb] = [rawQueryOf(a), rawQueryOf(b)]
  if (qa === qb) return true
  if (qa.includes('+') || qb.includes('+') || qa.includes(';') || qb.includes(';')) return false
  const [pa, pb] = [queryPlaneOf(qa), queryPlaneOf(qb)]
  return (
    pa.kind === 'unique' &&
    pb.kind === 'unique' &&
    queryPlaneOf(qa, true).kind === 'unique' &&
    queryPlaneOf(qb, true).kind === 'unique' &&
    !hasAmbiguousQuerySyntax(qa, pa.entries) &&
    !hasAmbiguousQuerySyntax(qb, pb.entries) &&
    lastWinsReading(pa.entries) === lastWinsReading(pb.entries)
  )
}
const hasBodyText = (r: SealedRequest): boolean => typeof r.text === 'string' && r.text.length > 0
export const reqHeaderKey = (f: FactExchange, name: string): string =>
  stableJson(
    Object.entries(f.requestHeaders)
      .filter(([k]) => k.trim().toLowerCase() === name)
      .map(([, v]) => normStr(v)),
  )
/** QA d3b9c4fcf (CREDIT polarity): request body reading agrees across first-wins, last-wins, and case-insensitive
 * JSON parsers. Non-identical wire bodies with duplicate or case-colliding JSON keys (or lossy numerals on non-REST)
 * never fold; REST addresses its object by path/query, so distinct unambiguous REST bodies stay permitted. */
export function sameBodyReading(a: FactExchange, b: FactExchange): boolean {
  if (a.transport !== b.transport) return false
  const [ra, rb] = [sealedRequestOf(a), sealedRequestOf(b)]
  if (ra === null || rb === null) return false
  const [ha, hb] = [hasBodyText(ra), hasBodyText(rb)]
  const [cta, ctb] = [reqHeaderKey(a, 'content-type'), reqHeaderKey(b, 'content-type')]
  if (!ha && !hb) return cta === '[]' || cta === ctb
  if (a.transport === 'rest') {
    // `a` is the crediting control, `b` the probe: a body-injected control never binds a bodyless probe.
    if (ha && !hb) return false
    if (ha && hb) {
      if (cta !== ctb) return false
      if (ra.text === rb.text) return true
    } else if (cta !== '[]' && cta !== ctb) {
      return false
    }
    return !isAmbiguousWireJson(ra.text) && !isAmbiguousWireJson(rb.text)
  }
  if (!ha || !hb) return false
  if (cta !== ctb) return false
  if (ra.text === rb.text) return true
  const [ka, kb] = [wireJsonCreditKey(ra.text!), wireJsonCreditKey(rb.text!)]
  return ka !== null && ka === kb
}
/** Strict credit-side body reading (REST included): same transport, content-type, and single unambiguous wire body. */
export const sameExactBodyReading = (a: FactExchange, b: FactExchange): boolean => {
  if (a.transport !== b.transport) return false
  const [ra, rb] = [sealedRequestOf(a), sealedRequestOf(b)]
  if (ra === null || rb === null) return false
  const [ha, hb] = [hasBodyText(ra), hasBodyText(rb)]
  const [cta, ctb] = [reqHeaderKey(a, 'content-type'), reqHeaderKey(b, 'content-type')]
  if (!ha && !hb) return cta === '[]' || cta === ctb
  if (!ha || !hb) return false
  if (cta !== ctb) return false
  if (ra.text === rb.text) return true
  const [ka, kb] = [wireJsonCreditKey(ra.text!), wireJsonCreditKey(rb.text!)]
  return ka !== null && ka === kb
}
/** QA d3b9c4fcf (VETO polarity): a query with no single decoded reading may alias every target its WHATWG last-wins
 * reading names (matching pre-fix URLSearchParams without double-stripping `?` or widening `+` to `%2B`); an
 * undecodable query aliases only its own raw bytes. */
function readingsMayAlias(a: string, b: string): boolean {
  const [pa, pb] = [formPlaneOf(rawQueryOf(a)), formPlaneOf(rawQueryOf(b))]
  if (pa.kind === 'malformed_percent_encoding' || pb.kind === 'malformed_percent_encoding')
    return false
  return lastWinsReading(pa.entries) === lastWinsReading(pb.entries)
}
const entriesMatchVeto = (
  ea: readonly (readonly [string, string])[],
  eb: readonly (readonly [string, string])[],
): boolean => {
  const [la, lb] = [lastWinsReading(ea), lastWinsReading(eb)]
  const [fa, fb] = [firstWinsReading(ea), firstWinsReading(eb)]
  return la === lb || fa === fb || fa === lb || la === fb
}
/** Strict veto-side query alias: catches first-wins repeats, RFC 3986 `+`, double-`?`, case-folded / PHP-normalized
 * / structural bracket-dot keys, and `;` delimiters as well as WHATWG last-wins. */
export function vetoQueryMayAlias(a: string, b: string): boolean {
  const [qa, qb] = [rawQueryOf(a), rawQueryOf(b)]
  if (qa === qb) return true
  for (const va of vetoQueryVariants(qa)) {
    for (const vb of vetoQueryVariants(qb)) {
      for (const [pa, pb] of [
        [formPlaneOf(va), formPlaneOf(vb)],
        [queryPlaneOf(va), queryPlaneOf(vb)],
        [
          parseDecodedFormUrlEncodedPlane(va, { caseFoldKeys: true }),
          parseDecodedFormUrlEncodedPlane(vb, { caseFoldKeys: true }),
        ],
        [queryPlaneOf(va, true), queryPlaneOf(vb, true)],
      ] as const) {
        if (pa.kind === 'malformed_percent_encoding' || pb.kind === 'malformed_percent_encoding')
          continue
        if (entriesMatchVeto(pa.entries, pb.entries)) return true
        if (
          entriesMatchVeto(
            pa.entries.map(([k, v]) => [phpNormKey(k), v] as const),
            pb.entries.map(([k, v]) => [phpNormKey(k), v] as const),
          )
        )
          return true
        if (entriesMatchVeto(structNormEntries(pa.entries), structNormEntries(pb.entries)))
          return true
      }
    }
  }
  return false
}
export const reqValue = (r: SealedRequest): unknown => r.json ?? r.text ?? null
const vetoJsonMayAlias = (ra: SealedRequest, rb: SealedRequest): boolean => {
  if (ra.text === rb.text) return true
  if (typeof ra.text === 'string' && typeof rb.text === 'string') {
    const [wa, wb] = [parseWireJsonText(ra.text), parseWireJsonText(rb.text)]
    if (
      (wa.kind === 'invalid_or_truncated' &&
        (wa.reason === 'budget_exceeded' || wa.reason === 'truncated')) ||
      (wb.kind === 'invalid_or_truncated' &&
        (wb.reason === 'budget_exceeded' || wb.reason === 'truncated'))
    )
      return true
    const [la, lb] = [wireJsonReadings(ra.text), wireJsonReadings(rb.text)]
    if (la.length > 0 && lb.length > 0) return la.some(x => lb.includes(x))
  }
  return safeSerialize(reqValue(ra)) === safeSerialize(reqValue(rb))
}
const sameTargetBody = (a: FactExchange, b: FactExchange): boolean => {
  if (a.transport === 'rest') return true
  const [ra, rb] = [sealedRequestOf(a), sealedRequestOf(b)]
  return ra !== null && rb !== null && safeSerialize(reqValue(ra)) === safeSerialize(reqValue(rb))
}
/** Strict veto-side body alias: catches first-wins repeated JSON body keys without widening credit polarity. REST
 * bodies and unreadable non-REST bodies never narrow a veto (fail closed: may alias). */
export function vetoBodyMayAlias(a: FactExchange, b: FactExchange): boolean {
  if (a.transport === 'rest' || b.transport === 'rest') return true
  const [ra, rb] = [sealedRequestOf(a), sealedRequestOf(b)]
  if (ra === null || rb === null) return true
  return vetoJsonMayAlias(ra, rb)
}
/** Same op AND object (path/query; body if multiplexed: an unreadable body binds nothing). VETO polarity on the query
 * (`readingsMayAlias`): a credit also binds {@link sameQueryReading}. */
export function sameConcreteTarget(a: FactExchange, b: FactExchange): boolean {
  if (
    a.operationKey !== b.operationKey ||
    !sameBasePath(a.pathAndQuery, b.pathAndQuery) ||
    (rawQueryOf(a.pathAndQuery) !== rawQueryOf(b.pathAndQuery) &&
      !readingsMayAlias(a.pathAndQuery, b.pathAndQuery))
  ) {
    return false
  }
  return sameTargetBody(a, b)
}
/** Not an explicitly private value. */
const valueIsNonPrivate = (v: unknown): boolean =>
  typeof v === 'boolean' ? !v : nonEmptyGrantValue(v)
/** F1: `neg` inverts booleans (`"none"` public); `ambig`: either. */
const posReading = (v: unknown): boolean =>
  typeof v === 'boolean' ? v === true : valueIsNonPrivate(v)
const negReading = (v: unknown): boolean => {
  if (typeof v === 'boolean') return v === false
  if (typeof v === 'number' && (v === 0 || v === 1)) return v === 0
  if (typeof v === 'string') {
    const s = v.trim().toLowerCase()
    if (s === 'none') return true
    if (BOOLEAN_LIKE_FALSE.has(s)) return true
    if (BOOLEAN_LIKE_TRUE.has(s)) return false
  }
  return valueIsNonPrivate(v)
}
/**
 * JUDGE-C-PUBLIC: ISO-8601 date(-time), or an epoch-scale integer (>= 2001-09-09 in seconds) under a time-token key
 * (`published_at`), is an event time. A bare integer (`audience_id: 4200000001`) is an audience reference: fail closed.
 */
const ISO_TIME_RE =
  /^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?)?$/i
const TIME_KEY_TOKENS: ReadonlySet<string> = new Set([
  'at',
  'on',
  'time',
  'date',
  'ts',
  'timestamp',
  'datetime',
])
const isEventTime = (k: string, v: unknown): boolean =>
  typeof v === 'string'
    ? ISO_TIME_RE.test(v.trim())
    : Number.isInteger(v) &&
      (v as number) >= 1e9 &&
      splitKeyTokens(k).some(t => TIME_KEY_TOKENS.has(t))
/** FIX-C10V8: a bare `index` key holding a number is a list ordinal (`audioFiles[0].index: 1`), never a flag. */
const isBareIndexOrdinal = (k: string, v: unknown): boolean =>
  typeof v === 'number' && splitKeyTokens(k).join(' ') === 'index'
export function visibilityValueIsPublic(rawKey: string, v: unknown, res: Nouns): boolean | null {
  switch (visibilityKeyPolarity(rawKey, res)) {
    case 'pos': // JUDGE-C-PUBLIC: `published_at: <time>` records when, never a public flag
      return isEventTime(rawKey, v) || isBareIndexOrdinal(rawKey, v) ? null : posReading(v)
    case 'neg':
      return negReading(v)
    case 'ambig':
      return posReading(v) || negReading(v)
    default:
      return null
  }
}
/** R305-GRANT-02: public/`*` audience (polarity or public token), never a bare role. */
export function objectHasPublicAudience(node: unknown, d = 0): boolean {
  if (!node || typeof node !== 'object') return false
  if (d > 8) return true
  return Object.entries(node as Record<string, unknown>).some(
    ([k, v]) =>
      visibilityValueIsPublic(k, v, undefined) === true ||
      (typeof v === 'string' && (v.trim() === '*' || publicishScalar(v))) ||
      objectHasPublicAudience(v, d + 1),
  )
}
export const PUBLISH_SEG_RE = /(?:^|[/_.:-])publish/i
const OVERRIDE_HDR_RE = /^x-(?:http-)?method(?:-override)?$/i
/** BH4-02: `_method` query / method-override header: verb unknowable. */
export const isMethodOverridden = (
  fact: Pick<FactExchange, 'pathAndQuery' | 'requestHeaders'>,
): boolean =>
  /[?&]_method=/i.test(fact.pathAndQuery) ||
  Object.keys(fact.requestHeaders ?? {}).some(h => OVERRIDE_HDR_RE.test(h))
/** R305-GRANT-02: share/publish/visibility segment (open grant, any recipient). */
export const isOpenGrantSegment = (s: string): boolean =>
  OPEN_GRANT_SEG_RE.test(s) || PUBLISH_SEG_RE.test(s)
/** BH4-02 action verb segment (Residual Heuristic (Debt): never weaken); a verb-carrying safe read is an issuer hop. */
export const ACTION_SEG_RE =
  /(?:^|[/_.:-])(?:add|set|update|create|enable|disable|make|assign|change|remove|delete|transfer|invite|grant|share)/i
export const safeReadGrantVerb = (f: FactExchange, pathPart: string): boolean =>
  isOpenGrantSegment(pathPart) ||
  OPEN_GRANT_SEG_RE.test(f.opId) ||
  ACTION_SEG_RE.test(pathPart) ||
  hasShareOrGrantInput({ pathAndQuery: f.pathAndQuery })
export const VICTIM_ID_KEYS: ReadonlySet<string> = new Set([
  'id',
  'uuid',
  'resourceid',
  'objectid',
  'recordid',
  'entityid',
  'itemid',
])
export const ownsId = (rec: Record<string, unknown>, id: string): boolean =>
  Object.entries(rec).some(
    ([k, v]) =>
      VICTIM_ID_KEYS.has(k.toLowerCase().replace(/[_-]/g, '')) &&
      (typeof v === 'string' || typeof v === 'number') &&
      String(v).trim() === id,
  )
const PUBLICISH_TOKENS: ReadonlySet<string> = new Set([
  'public',
  'anyone',
  'everyone',
  'anonymous',
  'anon',
  'unauthenticated',
  'world',
  'all',
])
export const publicishScalar = (v: unknown): boolean =>
  typeof v === 'string' && splitKeyTokens(v).some(t => PUBLICISH_TOKENS.has(t))
export function nonEmptyGrantValue(v: unknown): boolean {
  if (typeof v === 'boolean') return v
  if (typeof v === 'number') return v !== 0
  if (typeof v === 'string') {
    const s = v.trim()
    return s.length > 0 && !PRIVATE_VALUE_RE.test(s)
  }
  if (Array.isArray(v)) return v.length > 0
  return Boolean(v && typeof v === 'object' && Object.keys(v as Record<string, unknown>).length > 0)
}
/** Key carries a whole-token `public(ly)` head (`allowPublic`, `publicAccess`, `isPublic`). */
export const hasPublicVisibilityHead = keyHasPublicHead
/** Key carries any lexical visibility polarity (`pos`, `neg`, `ambig`) or public-ish token (`x-public-view`). */
export const hasVisibilityPolarity = (k: string): boolean =>
  visibilityKeyPolarity(k, undefined) !== null || publicishScalar(k)
/** A strippable audience scalar: string, boolean, or safe integer (C69-SIGNOFF-H1). */
export type AudienceScalar = string | boolean | number
/** DRV-002: a string list (option menu); only the live-outsider witness credits one, keyed by its exact JSON. */
export const isAudienceList = (v: unknown): v is readonly string[] =>
  Array.isArray(v) && v.length > 0 && v.every(x => typeof x === 'string')
