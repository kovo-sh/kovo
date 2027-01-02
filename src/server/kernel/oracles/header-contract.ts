/**
 * Pure R3-05 universal impact oracle: HTTP header contract (Council 23 Move 3).
 *
 * Synchronous, deterministic, zero-I/O, fail-closed. Two sub-rules over Plane-1 host-witnessed exchanges, with every
 * header and body value read through the canonical `extractWireLeafSet` codec:
 *   - `cors_credentialed_read`: the host-minted canary `Origin` is echoed byte-exactly in `Access-Control-Allow-Origin`
 *     (never `*` / `null` / another origin) with `Access-Control-Allow-Credentials: true`, AND the authenticated
 *     response carries principal_b-private leaves absent from a decisive (2xx / 401 / 403 / same-site 3xx) anonymous control on the
 *     same surface (same decoded operation). A browser only
 *     replays ambient credentials cross-origin, and `SameSite` can block cookies even when the headers look
 *     permissive, so unless the only credential is an ambient HTTP-auth scheme on a GET/HEAD read the verdict also needs an isolated
 *     Chromium witness that read one of those private leaves cross-origin from the same canary origin.
 *   - `open_redirect`: a 3xx whose `Location` resolves to the host-minted external canary origin, where the canary was
 *     supplied by the variant probe (never via any echoable request header: `Referer`, `Origin`, forwarded host, cookie)
 *     and is absent from a benign control on the same object address (path plus every non-canary query pair), which
 *     must not reach it. The control completes after the variant and the round holds no other exchange except earlier
 *     identical variant copies an edge turned away (anything else could have stored the target). Both arms of a GET round
 *     must be what a followed link sends: no body, and only headers a browser adds itself, cookies and at most one
 *     ambient HTTP-auth credential (never a bearer token, API key or custom header). An unsafe-method variant must be
 *     what a cross-site HTML form submits: a credential-free POST with a form body, a cross-site (or `null`) `Origin`,
 *     `Sec-Fetch-Site: cross-site` (optional only on a plain-http origin that is not loopback, where browsers omit it)
 *     and no anti-forgery or other header a form POST never carries (otherwise it is only a self-redirect).
 *     Stored shape (variant never carried the canary): the round is the GET trigger as control, ONE canary-carrying write,
 *     then the identical trigger as variant, by a principal sharing no session (cookie / credential) with the writer.
 *     Writer privilege is not host-declared here, so only a wire-attested credential-free anonymous write counts.
 *     A 2xx document's script-driven navigation is never read statically: it confirms only from a live host transcript
 *     (`browserNavWitness`) of the exact sealed arms (`support/redirect-browser-nav.ts`).
 */
import type { CrossSiteInitiator } from '../../core/ports/browser-witness.ts'
import type { AttestedExchangeRef } from '../../../shared/brands.ts'
import { sealLiveEvidenceView } from '../evidence-view/seal.ts'
import type { EvidenceView, LiveSealSource, TimelineEpoch } from '../evidence-view/types.ts'
import {
  evaluateObligationTree,
  need,
  type CausesOf,
  type CodesOf,
  type ObligationResult,
  type ObligationUnsat,
} from '../primitives/index.ts'
import {
  redirectLandsOnCanaryHost,
  redirectReachesCanary,
  type LocationCarrier,
} from '../support/redirect-canary-location.ts'
import type { UniversalImpactVerdict } from './universal-impact.ts'
import { browserNavWitnessError, type BrowserNavCarrier } from '../support/redirect-browser-nav.ts'
import {
  leaseCookieRebind,
  liveSubmitLeaseOwner,
  type LiveSubmitNavWitness,
} from '../support/redirect-live-submit-nav.ts'
import {
  ANTI_FORGERY_HEADER_NAMES,
  isNonCredentialShapingHeader,
  USER_AGENT_BASELINE_REQUEST_HEADERS,
} from '../../core/http/credential-headers.ts'
import { htmlDomTokens } from '../../core/http/html-dom-codec.ts'
import { canonicalMethod, isBodilessReadMethod } from '../../core/http/method-semantics.ts'
import {
  anonControlInconclusive,
  exchangePathname,
  exchangeSurface,
  isAnonymousExchange,
  exchangeSucceeded,
  normalizeWireOrigin,
  privateWireLeaves,
  requestHeaderValues,
  responseWireLeaves,
  wireLeafValueDigest,
  wireLeafValuesAt,
  wireOriginsRelated,
  witnessedExchangeError,
  witnessedExchangesError,
  extractWireLeafSet,
  MAX_WIRE_BODY_CHARS,
  wireHeaderValues,
  type WitnessedWireExchange,
  wholeWireLeaves,
} from '../wire-leaves.ts'
import { isVolatileTransportHeader } from '../support/request-credentials.ts'
import { SIMPLE_MEDIA } from '../support/fetch-cors-safelist.ts'
import { foldSealedOutcome, foldStatus } from '../support/typed-outcome.ts'
import {
  isHostVerifiedExchangeWitness,
  type HostVerifiedExchangeWitness,
} from '../support/host-exchange-witness.ts'

/** Type-only: the reject codes `leads/reject-codes/header-contract.ts` must classify (it fails `tsc` on a gap). */
export type HeaderContractRejectCode =
  | 'redirect_browser_nav_document_unreadable'
  | 'redirect_canary_scan_budget_exceeded'
  | 'redirect_control_before_variant'
  | 'redirect_control_object_mismatch'
  | 'redirect_navigation_body_undeliverable'
  | 'redirect_navigation_header_undeliverable'
  | 'redirect_round_exchange_outside_arms'
  | 'redirect_stored_control_not_trigger_twin'
  | 'redirect_stored_same_session'
  | 'redirect_stored_trigger_not_navigation'
  | 'redirect_stored_write_missing_canary'
  | 'redirect_stored_write_out_of_order'
  | 'redirect_stored_writer_undeclared'
  | 'redirect_transcript_missing_arms'
  | 'redirect_transcript_unwitnessed'
  | 'redirect_unsafe_method_csrf_protected'
  | 'redirect_unsafe_method_not_form_deliverable'
  | 'redirect_variant_not_3xx'

/** Host record of an isolated Chromium session that fetched the target with credentials from the canary origin. */
export interface BrowserCrossOriginReadWitness {
  readonly hostWitness: HostVerifiedExchangeWitness
  readonly engine: 'chromium'
  readonly isolated: boolean
  readonly crossOriginRead: boolean
  readonly canaryOrigin: string
  /** The document that read the target (a witness recorded before this was named: the canary page itself). */
  readonly initiator: CrossSiteInitiator
  /** `wireLeafValueDigest` of the principal_b leaf value the page script read cross-origin. */
  readonly leakedLeafDigest: string
}
export interface CorsCredentialedReadInput {
  readonly mode: 'cors_credentialed_read'
  readonly canaryOrigin: string
  readonly victimRead: WitnessedWireExchange
  readonly anonControl: WitnessedWireExchange
  readonly browserExecWitness?: BrowserCrossOriginReadWitness | null
}
export interface OpenRedirectInput {
  readonly mode: 'open_redirect'
  readonly canaryOrigin: string
  readonly variantProbe: WitnessedWireExchange
  readonly benignControl: WitnessedWireExchange
  /** Every host-witnessed exchange of the round, both arms included. */
  readonly transcript: readonly WitnessedWireExchange[]
  /** Host-sealed Chromium witness of both arms (sealed renders or live WireTap leases): the ONLY 2xx script-nav carrier. */
  readonly browserNavWitness?: BrowserNavCarrier | null
}
export type HeaderContractInput = CorsCredentialedReadInput | OpenRedirectInput
export type HeaderContractVerdict = UniversalImpactVerdict & {
  readonly oracleId: 'header_contract'
  /** C85-W1-K3A: the frozen UNSAT diff of the round host-order `Before` leg a reject rests on (absent otherwise). */
  readonly obligation?: RedirectRoundUnsat
}

const REDIRECT_STATUSES: ReadonlySet<number> = new Set([301, 302, 303, 307, 308])
/** One RFC 9110 credential a browser re-sends ambiently cross-origin (RFC 7617/7616/4559); a second scheme never matches. */
const AMBIENT_TOKEN68_RE = /^(?:basic|negotiate|ntlm) +[\w.~+/-]+=*$/i
const AMBIENT_DIGEST_RE =
  /^digest +(?:[!#$%&'*+.^`|~\w-]+ *= *(?:[!#$%&'*+.^`|~\w-]+|"(?:[^"\\]|\\.)*") *(?:, *(?!$)|$))+$/i
const DIGEST_HEX_RE = /^[0-9a-f]{64}$/
/**
 * Fetch: the request headers a page's no-preflight credentialed GET / HEAD can carry, i.e. the CORS-safelisted names a
 * script may set plus names only the user agent sets. Any other header (tenant / role / impersonation selector,
 * forwarded identity, anti-forgery token, custom credential) needs an unwitnessed preflight, so a read that carried one
 * is not what the victim's browser replays.
 */
const BROWSER_SIMPLE_READ_HDRS: ReadonlySet<string> = new Set([
  ...USER_AGENT_BASELINE_REQUEST_HEADERS,
  'pragma',
  'content-language',
  'range',
  'dnt',
  'priority',
  'upgrade-insecure-requests',
  'sec-gpc',
])
const isBrowserSimpleReadHeader = (lower: string): boolean =>
  BROWSER_SIMPLE_READ_HDRS.has(lower) ||
  lower.startsWith('sec-fetch-') ||
  lower.startsWith('sec-ch-') ||
  isVolatileTransportHeader(lower)
/** Names a browser adds itself to any top-level navigation, an HTML form POST included: hop-by-hop fields, `Alt-Used`
 * (RFC 7838), `Save-Data` and the unprefixed client hints. */
// @syntactic-regex: rfc RFC 9110, RFC 7838, RFC 8942 — browser-set request field names
const BROWSER_FORM_POST_HDRS: ReadonlySet<string> = new Set([
  ...['te', 'keep-alive', 'proxy-connection', 'alt-used', 'save-data'],
  ...['device-memory', 'dpr', 'width', 'viewport-width', 'downlink', 'ect', 'rtt'],
])
/** Names a browser adds only to a GET navigation: cache revalidation, preload / prefetch, TLS early data, the h2c upgrade
 * and compression dictionaries. `If-Match` / `If-Unmodified-Since` are in neither set: no navigation sends them. */
// @syntactic-regex: rfc RFC 9110, RFC 8470, RFC 9842 — request field names of a GET navigation
const BROWSER_GET_ONLY_NAVIGATION_HDRS: ReadonlySet<string> = new Set([
  ...['if-none-match', 'if-modified-since', 'if-range', 'service-worker-navigation-preload'],
  ...['purpose', 'sec-purpose', 'early-data', 'upgrade', 'http2-settings'],
  ...['available-dictionary', 'dictionary-id'],
])
const isBrowserFormNavigationHeader = (lower: string): boolean =>
  isBrowserSimpleReadHeader(lower) || BROWSER_FORM_POST_HDRS.has(lower)
const isBrowserGetNavigationHeader = (lower: string): boolean =>
  isBrowserFormNavigationHeader(lower) || BROWSER_GET_ONLY_NAVIGATION_HDRS.has(lower)
/** One HTTP-auth credential the browser itself replays (Basic / Digest / Negotiate / NTLM), never a script-set token. */
const isAmbientCredential = (auth: string): boolean =>
  AMBIENT_TOKEN68_RE.test(auth) || AMBIENT_DIGEST_RE.test(auth)
/** Only a no-preflight GET/HEAD read can skip the browser witness: other methods need an (unwitnessed) CORS preflight. */

const verdict = (
  confirmed: boolean,
  subRule: string | null,
  rejectedBy: string | null,
  reason: string,
  evidence: Record<string, unknown> = {},
  obligation: RedirectRoundUnsat | null = null,
): HeaderContractVerdict =>
  Object.freeze({
    confirmed,
    oracleId: 'header_contract' as const,
    subRule,
    rejectedBy,
    reason,
    evidence: Object.freeze(evidence),
    ...(obligation === null || confirmed ? {} : { obligation }),
  })
const reject = (
  subRule: string | null,
  rejectedBy: string,
  reason: string,
  evidence?: Record<string, unknown>,
  obligation: RedirectRoundUnsat | null = null,
): HeaderContractVerdict =>
  verdict(false, subRule, rejectedBy, `Header contract not proven: ${reason}`, evidence, obligation)

/** The single value of a response header (via canonical `hdr:` leaves); `null` when absent, repeated, or truncated. */
function singleResponseHeader(ex: WitnessedWireExchange, name: string): string | null {
  const set = responseWireLeaves(ex)
  const vals = wireLeafValuesAt(set.leaves, `hdr:${name}`)
  return !set.truncated && vals.length === 1 ? vals[0]! : null
}

function canaryFor(raw: unknown, target: WitnessedWireExchange): string | null {
  const canary = normalizeWireOrigin(raw),
    targetOrigin = normalizeWireOrigin(target.origin)
  return canary && targetOrigin && !wireOriginsRelated(canary, targetOrigin) ? canary : null
}

/** Exactly one ambient-scheme `Authorization` credential; every other non-empty header is one a browser's no-preflight read
 * carries itself (or host trace / transport), so the witnessed read is what a victim's browser replays cross-origin. */
function ambientCredentialOnly(ex: WitnessedWireExchange): boolean {
  const { values, malformed } = wireHeaderValues(ex.requestHeaders),
    auth = requestHeaderValues(ex, 'authorization')
  if (malformed || !isBodilessReadMethod(ex.method) || auth.length !== 1) return false
  for (const [h, vs] of values)
    if (h !== 'authorization' && !isBrowserSimpleReadHeader(h) && vs.some(v => v.trim()))
      return false
  return isAmbientCredential(auth[0]!)
}

/** RFC 6454 §6.1: the `Origin` a sandboxed frame sends, and the only ACAO value that admits it. */
const OPAQUE_ORIGIN = 'null'

/** `w` was read by the document whose `Origin` the credentialed read sent: the canary page, or its sandboxed frame. */
function witnessInitiatorBound(
  w: BrowserCrossOriginReadWitness,
  canary: string,
  opaque: boolean,
): boolean {
  const by = w.initiator
  if (by === undefined) return !opaque
  switch (by.kind) {
    case 'canary':
      return !opaque && normalizeWireOrigin(by.origin) === canary
    case 'opaque_child':
      return (
        opaque &&
        normalizeWireOrigin(by.embedderOrigin) === canary &&
        typeof by.frameId === 'string' &&
        by.frameId.trim().length > 0
      )
    default:
      return false
  }
}

function browserWitnessError(
  w: BrowserCrossOriginReadWitness | null | undefined,
  canary: string,
  opaque: boolean,
  digests: ReadonlySet<string>,
  usedIds: ReadonlySet<string>,
): string | null {
  if (!w || typeof w !== 'object') return 'cors_browser_witness_missing'
  if (!isHostVerifiedExchangeWitness(w.hostWitness) || usedIds.has(w.hostWitness.signedExchangeId))
    return 'cors_browser_witness_not_host_witnessed'
  if (w.engine !== 'chromium' || w.isolated !== true)
    return 'cors_browser_witness_not_isolated_chromium'
  if (w.crossOriginRead !== true) return 'cors_browser_cross_origin_read_blocked'
  if (normalizeWireOrigin(w.canaryOrigin) !== canary || !witnessInitiatorBound(w, canary, opaque))
    return 'cors_browser_witness_canary_mismatch'
  if (
    typeof w.leakedLeafDigest !== 'string' ||
    !DIGEST_HEX_RE.test(w.leakedLeafDigest) ||
    !digests.has(w.leakedLeafDigest)
  ) {
    return 'cors_browser_witness_leaf_mismatch'
  }
  return null
}

function evaluateCorsCredentialedRead(input: CorsCredentialedReadInput): HeaderContractVerdict {
  const sub = 'cors_credentialed_read'
  const exErr = witnessedExchangesError([
    [input.victimRead, 'cors_victim_read'],
    [input.anonControl, 'cors_anon_control'],
  ])
  if (exErr)
    return reject(
      sub,
      exErr,
      'victim read and anonymous control must be distinct host-witnessed exchanges',
    )
  const v = input.victimRead,
    anon = input.anonControl
  const canary = canaryFor(input.canaryOrigin, v)
  if (!canary)
    return reject(
      sub,
      'cors_canary_origin_invalid',
      'the canary must be a valid http(s) origin unrelated to the target',
    )
  if (exchangeSurface(anon) !== exchangeSurface(v))
    return reject(
      sub,
      'cors_anon_control_surface_mismatch',
      'anonymous control targets another surface',
    )
  if (!exchangeSucceeded(v) || sealedDenial(v))
    return reject(sub, 'cors_victim_read_not_2xx', 'the credentialed read did not succeed')
  const reqOrigin = requestHeaderValues(v, 'origin')
  // A sandboxed frame of the canary page sends `Origin: null`: any site can embed one, so its reads are the attacker's.
  const opaque = reqOrigin.length === 1 && reqOrigin[0] === OPAQUE_ORIGIN
  if (reqOrigin.length !== 1 || (!opaque && normalizeWireOrigin(reqOrigin[0]) !== canary)) {
    return reject(
      sub,
      'cors_request_origin_not_canary',
      'the credentialed read sent neither the host-minted canary Origin nor the null Origin of its sandboxed frame',
    )
  }
  const acao = singleResponseHeader(v, 'access-control-allow-origin')
  if (acao === '*')
    return reject(
      sub,
      'cors_wildcard_acao',
      'a wildcard ACAO is never honoured for credentialed reads',
    )
  if (acao === null || acao !== reqOrigin[0] || (!opaque && normalizeWireOrigin(acao) !== canary)) {
    return reject(sub, 'cors_acao_not_canary_origin', 'ACAO does not echo the exact canary origin')
  }
  if (singleResponseHeader(v, 'access-control-allow-credentials') !== 'true') {
    return reject(sub, 'cors_credentials_not_allowed', 'ACAC is not exactly "true"')
  }
  if (isAnonymousExchange(v) || !String(v.credentialFingerprint ?? '').trim()) {
    return reject(
      sub,
      'cors_victim_read_unauthenticated',
      'the victim read carries no credential binding',
    )
  }
  if (!isAnonymousExchange(anon))
    return reject(sub, 'cors_anon_control_not_anonymous', 'the control carries credentials')
  if (anonControlInconclusive(anon))
    return reject(
      sub,
      'anon_control_inconclusive',
      'a null / 404 / 429 / 5xx anonymous control proves nothing',
    )
  const diff = privateWireLeaves(v, anon)
  if (diff.reason)
    return reject(
      sub,
      `cors_${diff.reason}`,
      'no victim-private leaf beyond the anonymous control (public endpoint)',
    )
  const digests = new Set(diff.leaves.map(l => wireLeafValueDigest(l.value)))
  // Only Chromium shows that a sandboxed frame really got the answer: no header-only shortcut there.
  const ambient = !opaque && ambientCredentialOnly(v)
  if (!ambient) {
    const used = new Set([v.hostWitness.signedExchangeId, anon.hostWitness.signedExchangeId])
    const wErr = browserWitnessError(input.browserExecWitness, canary, opaque, digests, used)
    if (wErr) {
      return reject(
        sub,
        wErr,
        'cookie / non-ambient credentials need an isolated Chromium cross-origin read of a victim-private leaf ' +
          '(SameSite and bearer-only auth defeat header-only evidence)',
      )
    }
  }
  return verdict(
    true,
    sub,
    null,
    'Credentialed cross-origin read of victim-private data confirmed from the host-minted canary origin.',
    {
      canaryOrigin: canary,
      targetOrigin: normalizeWireOrigin(v.origin),
      authMode: ambient ? 'ambient_http_auth' : 'browser_witnessed',
      privateLeafPaths: diff.leaves.map(l => l.path),
      victimReadId: v.hostWitness.signedExchangeId,
      anonControlId: anon.hostWitness.signedExchangeId,
    },
  )
}

const UTF8 = new TextDecoder()
// kovo-cap: physical:REDIRECT_DECODE_PASSES — nested percent-encoding levels unwrapped (one linear pass each); deeper
// text is unreadable and names the canary (fail closed).
const MAX_DECODE_PASSES = 8
// kovo-cap: physical:REDIRECT_BIND_PATH_CHARS — total query / body-leaf path text compared between the arms (paths repeat
// ancestor keys); beyond it the control is unbindable (fail closed).
const MAX_BIND_PATH_CHARS = 8 * MAX_WIRE_BODY_CHARS
// kovo-cap: physical:REDIRECT_SCAN_CHARS — characters the canary matcher may read per evaluation across every decoding
// pass and view; beyond it the verdict is unprovable (fail closed via SCAN_BUDGET).
const MAX_SCAN_CHARS = 16 * MAX_WIRE_BODY_CHARS
const SCAN_BUDGET = Symbol('redirect_scan_budget')
// kovo-cap: physical:REDIRECT_MATCH_CALL_CHARS — fixed budget charge per matcher call, so many tiny texts (header names,
// form keys) cannot outrun the character budget.
const MATCH_CALL_CHARS = 64
/** Percent-decode each escape run on its own (invalid UTF-8 -> U+FFFD) to a fixpoint, dropping TAB / LF / CR on every pass
 * as URL parsing does (`%6<TAB>4` is `%64`): one bad escape never hides the rest and nested encodings unwrap. `null` when
 * still changing after the pass ceiling. */
const decodeLoose = (text: string, charge: (n: number) => void): string | null => {
  for (let n = 0; n <= MAX_DECODE_PASSES; n++) {
    charge(text.length)
    const next = text
      .replace(/[\t\n\r]/g, '')
      .replace(/(?:%[0-9a-f]{2})+/gi, run =>
        UTF8.decode(Uint8Array.from(run.slice(1).split('%'), h => parseInt(h, 16))),
      )
    if (next === text) return text
    text = next
  }
  return null
}

/** Base64 / base64url decodings as Latin-1 and UTF-8 of every token, and of the whole text with non-alphabet characters
 * dropped at each of the four offsets (decoders skip separators inside a value). Takes both alphabets, missing padding. */
const base64View = (text: string): string => {
  const tokens = text.split(/[^\w+/-]+/),
    all = tokens.join('')
  return [...tokens, all, all.slice(1), all.slice(2), all.slice(3)]
    .flatMap(t => {
      const b = Buffer.from(t, 'base64')
      return [b.toString('latin1'), UTF8.decode(b)]
    })
    .join(' ')
}

/** `true` / `false` when `text` does / does not name the canary host; `null` when undecodable (callers pick polarity). */
type CanaryMatcher = (text: string) => boolean | null

/**
 * Per-evaluation canary matcher over the raw, percent-decoded and base64-then-percent-decoded views, each read through
 * the URL host parser's own mapping: TAB / LF / CR dropped and every non-ASCII code point replaced with what
 * `URL.parse` maps it to inside a host when that is plain ASCII (fullwidth letters, soft hyphen, BOM, ideographic full
 * stop, ...), so a mapped canary host is a substring wherever token delimiters fall. The memo lives for one evaluation.
 */
function canaryMatcher(host: string): CanaryMatcher {
  const h = host.toLowerCase(),
    memo = new Map<string, string>(),
    seen = new Map<string, boolean | null>()
  let left = MAX_SCAN_CHARS
  const charge = (n: number): void => {
    if ((left -= n) < 0) throw SCAN_BUDGET
  }
  const hostView = (t: string): string =>
    t.replace(/[\t\n\r]/g, '').replace(/[^\x00-\x7f]/gu, ch => {
      let m = memo.get(ch)
      if (m === undefined) {
        const parsed = URL.parse(`http://a${ch}a/`)?.hostname ?? ''
        m = /^a[\w.-]*a$/.test(parsed) ? parsed.slice(1, -1) : ch
        memo.set(ch, m)
      }
      return m
    })
  const match = (text: string): boolean | null => {
    charge(MATCH_CALL_CHARS)
    // A hit in an earlier view wins over a later undecodable view (`null`), whose polarity the caller picks.
    const hit = (t: string) => (charge(t.length), hostView(t).toLowerCase().includes(h))
    if (hit(text)) return true
    const d = decodeLoose(text, charge)
    if (d === null) return null
    if (hit(d)) return true
    charge(4 * d.length)
    const b = decodeLoose(base64View(d), charge)
    return b === null ? null : hit(b)
  }
  return text => {
    const hit = seen.get(text)
    if (hit !== undefined) return hit
    const r = match(text)
    seen.set(text, r)
    return r
  }
}

const ROUND_EPOCH: TimelineEpoch = Object.freeze({ id: 'header-contract-redirect-round' })
/** C78-W3C `Before`: host order places arm `a` strictly before arm `b` (unsealed / concurrent / unordered: never). */
const BEFORE = need({ kind: 'before', a: 'a', b: 'b' }, 'redirect_round_arm_not_before')
type RedirectRoundOrder = ObligationResult<typeof BEFORE>
/** The frozen UNSAT diff of one unmet `Before` leg, carried whole onto the reject it causes. */
type RedirectRoundUnsat = ObligationUnsat<CodesOf<typeof BEFORE>, CausesOf<typeof BEFORE>>
const orderOf = (v: EvidenceView, a: string, b: string): RedirectRoundOrder =>
  evaluateObligationTree(BEFORE, v, { arms: { a, b }, groups: {} })
interface SealedRound {
  readonly view: EvidenceView
  readonly ref: (exchangeId: string) => AttestedExchangeRef | null
}
/** A sealed view and its id lookup, or `null` when the seal refuses the round (two records under one host id). */
function roundView(source: LiveSealSource): SealedRound | null {
  let view: EvidenceView
  try {
    view = sealLiveEvidenceView(source)
  } catch (err) {
    if (err instanceof TypeError) return null
    throw err
  }
  const ref = (exchangeId: string): AttestedExchangeRef | null => {
    const r = view.ref(exchangeId)
    return 'kind' in r ? null : r
  }
  return { view, ref }
}
// A host record keeps only its seq and request body: header / response planes and pre-parsed records never enter.
const NO_PLANES = Object.freeze({ origin: null, requestHeaders: null, responseHeaders: null })
const NO_RECORDS = Object.freeze({
  requestJson: undefined,
  responseBody: null,
  responseJson: undefined,
})
/**
 * Validated host records handed whole to one unstamped `outcome_oracle_exchanges` view under positional ids (an arm and
 * its sealed transcript copy share a host id), so only the seal reads `seq` / `requestBody` (C60-1FILE-HEADER-CONTRACT).
 * `sameSeq`: unstamped `view.order` is `concurrent` (one host seq). `body`: the raw request wire text, `''` when none was
 * sent, `null` when the view cannot show it whole.
 */
function hostRecords(records: readonly WitnessedWireExchange[]) {
  const id = (i: number) => `record-${i}`
  const sealed = roundView({
    kind: 'outcome_oracle_exchanges',
    epoch: ROUND_EPOCH,
    custody: 'legacy_host_window',
    exchanges: records.map((r, i) => {
      const at = { exchangeId: id(i), method: '', pathAndQuery: '', status: 0 }
      return { ...r, ...NO_PLANES, ...NO_RECORDS, ...at }
    }),
  })
  if (sealed === null) return { sameSeq: () => false, body: () => null }
  const { view, ref } = sealed
  return {
    sameSeq: (i: number, j: number): boolean => {
      const r = orderOf(view, id(i), id(j))
      return !r.ok && r.cause.kind === 'not_before' && r.cause.relation === 'concurrent'
    },
    body: (i: number): string | null => {
      const r = ref(id(i)),
        t = r === null ? null : view.rawBodyText(r, 'request')
      if (t === null || !('kind' in t)) return t && view.read(t)
      return t.suffix === 'envelope_absent' ? '' : null
    },
  }
}
/** Raw request body wire text of a validated exchange (`''` = none sent, `null` = unreadable). */
const requestText = (ex: WitnessedWireExchange): string | null => hostRecords([ex]).body(0)

/** The path, raw body or any decoded body leaf (JSON escapes, form / multipart fields) names the canary; undecodable text
 * counts as `undecodable` (false for the variant supply check, true for the control). */
const requestCarries = (
  ex: WitnessedWireExchange,
  names: CanaryMatcher,
  undecodable: boolean,
): boolean => {
  const body = requestText(ex)
  if (body === null) return undecodable
  const { leaves } = extractWireLeafSet({
    body,
    contentType: requestHeaderValues(ex, 'content-type')[0] ?? '',
  })
  return [...new Set([ex.path, body, ...leaves.flatMap(l => [l.key, l.value])])].some(
    t => names(t) ?? undecodable,
  )
}

/**
 * Any request header naming the canary (or an unreadable header set) leaves the redirect carrier unattributable: apps echo
 * `Referer` / `Origin` (`back()` / `redirect_back`) and build absolute redirects from forwarded hosts or cookies.
 */
const selfReferentialCanary = (ex: WitnessedWireExchange, names: CanaryMatcher): boolean => {
  const { values, malformed } = wireHeaderValues(ex.requestHeaders)
  return malformed || [...values].some(([k, list]) => [k, ...list].some(v => names(v) !== false))
}

/** The sealed (`null` = truncated) and raw `Location` values a browser acts on, plus the URL it resolves them against. */
function locationCarrier(ex: WitnessedWireExchange): LocationCarrier {
  const set = responseWireLeaves(ex),
    origin = normalizeWireOrigin(ex.origin)
  const sealed = set.truncated ? null : wireLeafValuesAt(set.leaves, 'hdr:location')
  const raw = wireHeaderValues(ex.responseHeaders).values.get('location') ?? []
  return { sealed, raw, base: origin ? `${origin}${ex.path}` : null }
}

// --- Declarative refresh carrier (ORACLE-SHAPE-13): a 2xx HTML document a browser refreshes to another URL. ---

/** C84-W2 (veto): the sealed fold reads the exchange as a denial (a `2xx` whose envelope names an auth denial, or a
 * login-sink redirect), or response-plane ambiguity (`header_repeated` / `json_duplicate_key`) blinds the denial fold. */
function sealedDenial(ex: WitnessedWireExchange): boolean {
  const s = roundView({
    kind: 'witnessed_exchanges',
    epoch: ROUND_EPOCH,
    custody: 'legacy_host_window',
    exchanges: [ex],
  })
  const r = s?.ref(ex.hostWitness.signedExchangeId) ?? null
  if (s === null || r === null) return true
  const outcome = foldSealedOutcome(s.view, r)
  return (
    outcome.kind === 'denied' ||
    (outcome.kind === 'unsealed' &&
      (outcome.gap === 'header_repeated' || outcome.gap === 'json_duplicate_key'))
  )
}
/** Raw response body wire text through the seal (`null` = absent, lossy or not shown whole). */
function responseText(ex: WitnessedWireExchange): string | null {
  const s = roundView({
    kind: 'witnessed_exchanges',
    epoch: ROUND_EPOCH,
    custody: 'legacy_host_window',
    exchanges: [ex],
  })
  const r = s?.ref(ex.hostWitness.signedExchangeId) ?? null,
    t = s === null || r === null ? null : s.view.rawBodyText(r, 'response')
  return s === null || t === null || 'kind' in t ? null : s.view.read(t)
}

/** WHATWG ASCII whitespace (the HTML tokenizer's and the refresh parser's). */
const isHtmlSpace = (ch: string | undefined): boolean =>
  ch === ' ' || ch === '\t' || ch === '\n' || ch === '\f' || ch === '\r'
/** ASCII-only lower-casing like the tokenizer: index-preserving, never maps non-ASCII (U+212A, U+0130) into ASCII. */
// @syntactic-regex: lexer — the WHATWG tokenizer lower-cases ASCII upper alphas only
const asciiLower = (s: string): string => s.replace(/[A-Z]+/g, run => run.toLowerCase())

/** Head prefix of a document: `refreshes` holds the `content` of every `http-equiv=refresh` meta in order (`null` when a
 * char reference, repeated attribute or missing content makes it ambiguous); `end` is the first index past the prefix. */
interface HeadScan {
  readonly refreshes: readonly (string | null)[]
  readonly end: number
}
/**
 * Reads only what a browser inserts into `<head>` before any body content, over the canonical WHATWG tokenizer
 * (`core/http/html-dom-codec.ts`: a quoted value may hold `>`, a repeated attribute is dropped and flagged): whitespace, a
 * leading BOM, doctype, comments, `<html>` / `<head>` / `<link>` / `<meta>` tags and closed `<title>` (RCDATA) / `<style>`
 * (RAWTEXT) elements. Text, an end tag, a bogus comment, an unterminated construct or any other tag (`<textarea>`,
 * `<pre>`, `<noscript>`, `<template>`, `<body>` ...) ends it, so a commented, escaped, echoed or nested meta is never read
 * as active.
 */
function scanHead(raw: string): HeadScan {
  const refreshes: (string | null)[] = []
  const { tokens, truncated } = htmlDomTokens(raw)
  for (const token of tokens) {
    const at = token.start
    if (token.kind === 'text') {
      let k = at === 0 && raw.charCodeAt(0) === 0xfeff ? 1 : 0
      while (k < token.raw.length && isHtmlSpace(token.raw[k])) k++
      if (k < token.raw.length) return { refreshes, end: at + k }
    } else if (token.kind === 'comment') {
      const span = asciiLower(raw.slice(at, token.end)),
        comment = span.startsWith('<!--')
      const closed = comment
        ? span.endsWith('-->') || span.endsWith('--!>') || span === '<!-->' || span === '<!--->'
        : span.endsWith('>')
      if (!closed || !(comment || span.startsWith('<!doctype'))) return { refreshes, end: at }
    } else if (token.kind === 'rawText') {
      if ((token.name !== 'title' && token.name !== 'style') || !token.terminated)
        return { refreshes, end: at }
    } else if (token.kind === 'endTag') return { refreshes, end: at }
    else if (token.name === 'meta') {
      const attr = (name: string) => token.attributes.find(a => a.name === name)?.value
      const equiv = attr('http-equiv'),
        content = attr('content')
      // Any char reference, repeated attribute or padded / embedded `refresh` keyword is an ambiguous refresh.
      if (equiv !== undefined && (equiv.includes('&') || token.repeatedAttribute))
        refreshes.push(null)
      else if (equiv !== undefined && asciiLower(equiv).includes('refresh'))
        refreshes.push(
          asciiLower(equiv) !== 'refresh' || content === undefined || content.includes('&')
            ? null
            : content,
        )
    } else if (token.name !== 'html' && token.name !== 'head' && token.name !== 'link')
      return { refreshes, end: at }
  }
  // EOF inside a tag: the prefix ends where the discarded token began (just past the last emitted token).
  return { refreshes, end: truncated ? (tokens.at(-1)?.end ?? 0) : raw.length }
}

// kovo-cap: physical:REFRESH_DELAY_MS — browsers keep the refresh timer in signed 32-bit milliseconds; a longer delay
// never fires as a navigation (fail closed).
const MAX_REFRESH_DELAY_MS = 2 ** 31 - 1
/** C0 control or DEL (`allowTab` keeps HTAB for refresh delimiter whitespace, never inside the URL). */
function hasBadControl(s: string, allowTab: boolean): boolean {
  for (let k = 0; k < s.length; k++) {
    const code = s.charCodeAt(k)
    if ((code < 0x20 && (!allowTab || code !== 0x09)) || code === 0x7f) return true
  }
  return false
}
/** Trim HTTP optional whitespace (`SP` / `HTAB`) only — never non-ASCII whitespace such as U+00A0. */
function trimHttpOws(s: string): string {
  let a = 0,
    b = s.length
  while (a < b && (s[a] === ' ' || s[a] === '\t')) a++
  while (b > a && (s[b - 1] === ' ' || s[b - 1] === '\t')) b--
  return s.slice(a, b)
}

/**
 * URL text of a refresh value in the one shape the WHATWG shared declarative refresh steps and the Chromium / Gecko
 * parsers all read alike: `<digits> (; | , | space) url = <url>`, quoted with exactly one closing quote at its end or
 * unquoted. Any other shape (self-refresh, fraction, missing `url=`, line breaks, NUL / C0 controls) is `null`: the
 * HTML tokenizer turns U+0000 in an attribute into U+FFFD, whereas `URL.parse` would strip leading / trailing C0s.
 */
function refreshUrlText(value: string): string | null {
  if (hasBadControl(value, true)) return null
  let i = 0
  const skip = () => {
    while (value[i] === ' ' || value[i] === '\t') i++
  }
  skip()
  const delayAt = i
  while (value.charCodeAt(i) >= 48 && value.charCodeAt(i) <= 57) i++
  if (i === delayAt || !(Number(value.slice(delayAt, i)) * 1000 <= MAX_REFRESH_DELAY_MS))
    return null
  if (value[i] !== ';' && value[i] !== ',' && value[i] !== ' ' && value[i] !== '\t') return null
  skip()
  if (value[i] === ';' || value[i] === ',') i++
  skip()
  if (asciiLower(value.slice(i, i + 3)) !== 'url') return null
  i += 3
  skip()
  if (value[i] !== '=') return null
  i++
  skip()
  const q = value[i]
  let url: string | null
  if (q !== '"' && q !== "'") url = value.slice(i)
  else {
    // The spec cuts at the first matching quote, Chromium at the last: only one closing quote, at the end, agrees.
    let end = value.length
    while (end > i + 1 && (value[end - 1] === ' ' || value[end - 1] === '\t')) end--
    const rest = value.slice(i + 1, end)
    url = rest.endsWith(q) && rest.indexOf(q) === rest.length - 1 ? rest.slice(0, -1) : null
  }
  return url === null || hasBadControl(url, false) ? null : url
}

/** Tag names whose element can run script or host a nested context that navigates before a refresh fires. Matched as
 * raw substrings anywhere (comments and text included): an over-approximation that only ever rejects. */
const NAVIGATING_MARKUP = [
  '<script',
  '<svg',
  '<math',
  '<iframe',
  '<frame',
  '<object',
  '<embed',
  '<applet',
  '<portal',
  '<fencedframe',
]
/** Any `on*=` attribute shape (an inline event handler) anywhere; linear (a scan never re-reads a delimiter run). */
function inlineHandler(lower: string): boolean {
  let end = -1
  for (let i = lower.indexOf('on'); i >= 0; i = lower.indexOf('on', i + 1)) {
    const prev = lower[i - 1]
    if (i + 2 <= end || !(isHtmlSpace(prev) || prev === '/' || prev === '"' || prev === "'"))
      continue
    let j = i + 2
    while (j < lower.length && !isHtmlSpace(lower[j]) && !'/>='.includes(lower[j]!)) j++
    end = j
    while (isHtmlSpace(lower[j])) j++
    if (lower[j] === '=') return true
  }
  return false
}

/**
 * One `Content-Type: text/html` naming exactly one `charset=utf-8` (RFC 9110 / WHATWG MIME Sniffing §4.4: HTTP OWS
 * only, quoted-string parameters respected so a quoted `; charset=utf-8;` never passes, no space before `=`), which
 * outranks any `<meta charset>` prescan.
 */
function utf8HtmlDocument(headers: ReadonlyMap<string, readonly string[]>): boolean {
  const list = headers.get('content-type') ?? []
  if (list.length !== 1) return false
  const raw = list[0]!
  let i = raw.indexOf(';')
  if (i < 0 || asciiLower(trimHttpOws(raw.slice(0, i))) !== 'text/html') return false
  const charsets: string[] = []
  while (i < raw.length) {
    i++
    while (raw[i] === ' ' || raw[i] === '\t') i++
    if (i >= raw.length) break
    const nameAt = i
    while (i < raw.length && raw[i] !== '=' && raw[i] !== ';') i++
    const name = asciiLower(raw.slice(nameAt, i))
    if (raw[i] !== '=') {
      if (trimHttpOws(name) === 'charset') return false
      continue
    }
    i++
    let val: string
    if (raw[i] === '"') {
      i++
      let out = ''
      let closed = false
      while (i < raw.length) {
        const ch = raw[i++]!
        if (ch === '\\') {
          if (i >= raw.length) return false
          out += raw[i++]!
        } else if (ch === '"') {
          closed = true
          break
        } else out += ch
      }
      if (!closed) return false
      while (raw[i] === ' ' || raw[i] === '\t') i++
      if (i < raw.length && raw[i] !== ';') return false
      val = out
    } else {
      const valAt = i
      while (i < raw.length && raw[i] !== ';') i++
      val = trimHttpOws(raw.slice(valAt, i))
    }
    if (name === 'charset') charsets.push(val)
  }
  return charsets.length === 1 && asciiLower(charsets[0]!) === 'utf-8'
}

/** Declarative refresh of a 2xx response: none declared at all, declared but not provably the browser's navigation, or
 * the origin every browser navigates to. */
type DeclarativeRefresh =
  | { readonly kind: 'absent' }
  | { readonly kind: 'unproven'; readonly why: string }
  | { readonly kind: 'navigates'; readonly origin: string }

/**
 * The refresh a top-level browser runs on a 2xx response: the single `Refresh` header, else the one head-prefix
 * `<meta http-equiv=refresh>`. Proven only for one inline `text/html; charset=utf-8` document read whole, without a UTF-16
 * byte-order mark, CSP `sandbox`, script-capable markup or inline handler, and with no other `http-equiv` past the head
 * prefix (a later refresh may override it). The URL must name the same http(s) origin alone and against the document URL.
 */
function declarativeRefresh(ex: WitnessedWireExchange): DeclarativeRefresh {
  const no = (why: string): DeclarativeRefresh => ({ kind: 'unproven', why })
  const { values, malformed } = wireHeaderValues(ex.responseHeaders),
    header = values.get('refresh') ?? [],
    body = responseText(ex),
    lower = body === null ? '' : asciiLower(body)
  if (!header.length && !lower.includes('http-equiv')) return { kind: 'absent' }
  if (malformed || body === null || !body) return no('the response document is not readable whole')
  if (!utf8HtmlDocument(values) || values.has('content-disposition'))
    return no('the response is not one inline text/html; charset=utf-8 document')
  if ((values.get('content-security-policy') ?? []).some(p => asciiLower(p).includes('sandbox')))
    return no('a CSP sandbox may disable the refresh')
  if (['\ufffd', '\u00ff\u00fe', '\u00fe\u00ff'].some(bom => body.startsWith(bom)))
    return no('a UTF-16 byte-order mark outranks the declared charset')
  if (NAVIGATING_MARKUP.some(t => lower.includes(t)) || inlineHandler(lower))
    return no('the document may run script or a nested context that navigates first')
  const head = scanHead(body)
  if (lower.includes('http-equiv', head.end))
    return no('an http-equiv outside the head prefix may override the refresh')
  const metas = head.refreshes
  const value =
    header.length === 1 && !metas.length
      ? header[0]!
      : !header.length && metas.length === 1
        ? metas[0]!
        : null
  const text = value === null ? null : refreshUrlText(value)
  if (text === null) return no('not exactly one refresh of the form <delay>;url=<absolute URL>')
  // Userinfo makes Gecko prompt before navigating: only a credential-free URL is a silent redirect.
  const origin = (u: URL | null) =>
    (u?.protocol === 'http:' || u?.protocol === 'https:') && !u.username && !u.password
      ? u.origin.toLowerCase()
      : null
  const alone = origin(URL.parse(text)),
    resolved = origin(URL.parse(text, `${normalizeWireOrigin(ex.origin)}${ex.path}`))
  return alone !== null && alone === resolved
    ? { kind: 'navigates', origin: alone }
    : no('the refresh URL is not one absolute http(s) URL')
}

/** The response names the canary host anywhere (any header name / value or body view), or cannot be read whole. */
function responseNamesCanary(ex: WitnessedWireExchange, names: CanaryMatcher): boolean {
  const { values, malformed } = wireHeaderValues(ex.responseHeaders),
    body = responseText(ex)
  return (
    malformed ||
    body === null ||
    names(body) !== false ||
    [...values].some(([k, l]) => [k, ...l].some(x => names(x) !== false))
  )
}

/** Decoded query pairs of the request target (duplicates kept). */
const queryPairs = (ex: WitnessedWireExchange): string[][] => {
  const i = ex.path.indexOf('?')
  return i < 0 ? [] : [...new URLSearchParams(ex.path.slice(i + 1))]
}

/** Decoded body leaves as `[path, value, key]`; `null` when a non-empty body is unreadable (opaque or truncated). */
const bodyPairs = (ex: WitnessedWireExchange): string[][] | null => {
  const body = requestText(ex)
  if (body === null) return null
  const leaves = wholeWireLeaves(
    extractWireLeafSet({
      body,
      contentType: requestHeaderValues(ex, 'content-type')[0] ?? '',
    }),
  )
  return leaves === null ? null : leaves.map(l => [l.path, l.value, l.key])
}

/** Request header values in order per `hdr:<name>` / `cookie:<cookie name>` (host transport headers dropped); `null` when
 * the header set is unreadable. */
const headerSlots = (ex: WitnessedWireExchange): Map<string, string[]> | null => {
  const { values, malformed } = wireHeaderValues(ex.requestHeaders),
    out = new Map<string, string[]>()
  const add = (k: string, v: string) => (out.get(k) ?? out.set(k, []).get(k)!).push(v)
  for (const [h, vs] of values)
    if (!isVolatileTransportHeader(h))
      for (const v of vs)
        if (h !== 'cookie') add(`hdr:${h}`, v.trim())
        else
          for (const pair of v.split(';'))
            if (pair.trim()) {
              const eq = pair.indexOf('=')
              add(
                `cookie:${(eq < 0 ? pair : pair.slice(0, eq)).trim()}`,
                eq < 0 ? '' : pair.slice(eq + 1).trim(),
              )
            }
  return malformed ? null : out
}

/** The control is the variant's request with only canary slots changed: equal query pairs and decoded body leaves once the
 * variant's canary-carrying pairs (and those keys in the control) are dropped, and equal request headers (in order) up to
 * cookies the variant never sent that its response set (the round jar). An ignored canary parameter must not hide another
 * object selector (`?id=A` vs `?id=B`), the control never carries a write the variant did not send too, and the variant
 * never carries an extra or differing header or cookie (an encoded canary the app may read). */
function controlBindsRequest(input: OpenRedirectInput, names: CanaryMatcher): boolean {
  const v = input.variantProbe,
    c = input.benignControl,
    jar = new Set<string>()
  // Only the variant's response can set a cookie before the control (the transcript admits nothing else that does).
  for (const l of extractWireLeafSet({ headers: v.responseHeaders ?? null }).leaves)
    if (l.format === 'cookie') jar.add(`cookie:${l.key}=${l.value}`)
  // Stable sort by name only: repeated names keep their value order (first-wins apps pick a different object).
  const key = (ps: string[][]) =>
    JSON.stringify([...ps].sort((a, b) => (a[0]! < b[0]! ? -1 : a[0]! > b[0]! ? 1 : 0)))
  // Slots test the name (query key / nearest body key) and value apart, never the full ancestor path.
  const same = (vp: string[][] | null, cp: string[][] | null, needSlot = false): boolean => {
    const slots = new Set<string>()
    if (!vp || !cp || [...vp, ...cp].reduce((n, p) => n + p[0]!.length, 0) > MAX_BIND_PATH_CHARS)
      return false
    const rest = vp.filter(
      ([k, x, name]) => !((names(name ?? k!) || names(x!)) === true && slots.add(k!)),
    )
    return (!needSlot || slots.size > 0) && key(rest) === key(cp.filter(([k]) => !slots.has(k!)))
  }
  const vh = headerSlots(v),
    ch = headerSlots(c),
    vb = requestText(v),
    cb = requestText(c)
  return (
    same(queryPairs(v), queryPairs(c)) &&
    ((vb !== null && vb === cb) || same(bodyPairs(v), bodyPairs(c), true)) &&
    !!vh &&
    !!ch &&
    [...new Set([...vh.keys(), ...ch.keys()])].every(n => {
      const a = vh.get(n) ?? [],
        b = ch.get(n) ?? []
      return (
        JSON.stringify(a) === JSON.stringify(b) ||
        // A differing cookie only when the variant never sent it and its response set every control value.
        (n.startsWith('cookie:') && !a.length && b.every(x => jar.has(`${n}=${x}`)))
      )
    })
  )
}

/** A browser link navigation sends neither body bytes nor headers framing one (`Content-Length` != 0 / `Transfer-Encoding`). */
function bodilessNavigation(ex: WitnessedWireExchange): boolean {
  if (requestText(ex) !== '') return false
  const { values, malformed } = wireHeaderValues(ex.requestHeaders)
  if (malformed) return false
  if ((values.get('transfer-encoding') ?? []).some(v => v.trim())) return false
  return (values.get('content-length') ?? []).every(v => v.trim() === '' || v.trim() === '0')
}

/** Every non-empty header is one a followed link carries: browser-added, `Cookie`, or a single ambient HTTP-auth credential. */
function browserNavigationHeaders(ex: WitnessedWireExchange): boolean {
  const { values, malformed } = wireHeaderValues(ex.requestHeaders)
  if (malformed) return false
  for (const [h, vs] of values) {
    if (h === 'cookie' || isBrowserGetNavigationHeader(h) || !vs.some(v => v.trim())) continue
    if (h !== 'authorization' || vs.length !== 1 || !isAmbientCredential(vs[0]!.trim()))
      return false
  }
  return true
}

/**
 * A redirect harms a victim only when a cross-site page steers the victim's top-level navigation into it: a link (GET
 * with no body and only headers a browser sends on one) or an auto-submitted HTML `<form method=post>`, which carries
 * fewer browser-added headers than a GET (no cache revalidation, prefetch or upgrade field). `HEAD` is never a
 * top-level navigation. An unsafe-method variant that carried an anti-forgery header, or any session (cookie /
 * credential header / persona) able to bind a body anti-forgery token the attacker cannot forge (and that `SameSite`
 * may drop cross-site), is a self-redirect until resent credential-free. Any other method, a non-form body (JSON needs
 * a preflight) or a header a form never sets is not form-deliverable at all.
 */
function unsafeMethodDeliveryError(
  v: WitnessedWireExchange,
  c: WitnessedWireExchange,
): string | null {
  // Only GET is link-navigable (HEAD is never a top-level navigation), and a link sends no body on either arm.
  if (canonicalMethod(v.method) === 'GET') {
    if (!bodilessNavigation(v) || !bodilessNavigation(c))
      return 'redirect_navigation_body_undeliverable'
    return browserNavigationHeaders(v) && browserNavigationHeaders(c)
      ? null
      : 'redirect_navigation_header_undeliverable'
  }
  const { values, malformed } = wireHeaderValues(v.requestHeaders)
  if (malformed) return 'redirect_unsafe_method_not_form_deliverable'
  if (ANTI_FORGERY_HEADER_NAMES.some(h => values.has(h)) || !isAnonymousExchange(v))
    return 'redirect_unsafe_method_csrf_protected'
  const types = values.get('content-type') ?? []
  // WHATWG HTML form enctypes are exactly the Fetch CORS-safelisted `Content-Type` essences (`SIMPLE_MEDIA`).
  const formBody =
    types.length === 1 && SIMPLE_MEDIA.has(types[0]!.split(';')[0]!.trim().toLowerCase())
  if (canonicalMethod(v.method) !== 'POST' || !formBody)
    return 'redirect_unsafe_method_not_form_deliverable'
  for (const [h, vs] of values)
    if (h !== 'content-type' && !isBrowserFormNavigationHeader(h) && vs.some(x => x.trim()))
      return 'redirect_unsafe_method_not_form_deliverable'
  return crossSiteProvenance(v, values) ? null : 'redirect_unsafe_method_not_form_deliverable'
}

/** Fail-closed same-site key without a public-suffix list: the last two host labels (siblings and parents collide). */
const siteKey = (host: string): string => host.toLowerCase().split('.').slice(-2).join('.')

/** Browsers send Fetch Metadata only to a potentially trustworthy origin (W3C Secure Contexts): https or loopback. */
function sendsFetchMetadata({ protocol, hostname }: URL): boolean {
  const labels = hostname.split('.').filter(l => l !== '') // `localhost.` is loopback too
  return (
    protocol === 'https:' ||
    hostname === '[::1]' ||
    labels.at(-1) === 'localhost' ||
    (labels.length === 4 && labels[0] === '127' && labels.every(l => Number.isInteger(Number(l))))
  )
}

/**
 * A cross-site form always sends one `Origin` naming the attacker page (or the opaque `null` of a sandboxed frame),
 * `Sec-Fetch-Site: cross-site` wherever browsers send fetch metadata, and no same-site `Referer`. A variant with a
 * same-site or missing `Origin`, or without the `Sec-Fetch-Site` a browser would have sent, may have passed an origin /
 * fetch-metadata CSRF check a real cross-site form fails.
 */
function crossSiteProvenance(v: WitnessedWireExchange, values: Map<string, string[]>): boolean {
  const target = URL.parse(normalizeWireOrigin(v.origin) ?? '')
  if (target === null) return false
  const crossSite = (raw: string): boolean => {
    const u = URL.parse(raw.trim())
    return (
      (u?.protocol === 'http:' || u?.protocol === 'https:') &&
      siteKey(u.hostname) !== siteKey(target.hostname)
    )
  }
  const origins = values.get('origin') ?? [],
    fetchSite = values.get('sec-fetch-site') ?? []
  return (
    origins.length === 1 &&
    (origins[0]!.trim() === 'null' || crossSite(origins[0]!)) &&
    (fetchSite.length >= 1 || !sendsFetchMetadata(target)) &&
    fetchSite.every(x => x.trim().toLowerCase() === 'cross-site') &&
    (values.get('referer') ?? []).every(x => !x.trim() || crossSite(x))
  )
}

/** Throttled or 5xx with `Retry-After` and no `Set-Cookie`: a retry request, never a stored write the round relies on. */
const turnedAway = (e: WitnessedWireExchange): boolean => {
  const kind = foldStatus(e.status).kind,
    { values, malformed } = wireHeaderValues(e.responseHeaders)
  return (
    (kind === 'throttled' || kind === 'error') &&
    !malformed &&
    !!values.get('retry-after')?.some(x => x.trim()) &&
    !values.has('set-cookie')
  )
}

/** Request identity: target, actor, credential binding, body and headers (never id, seq or response); `null` when the
 * body is unreadable or the entry unserializable, which then matches nothing. */
const requestKey = (e: WitnessedWireExchange): string | null => {
  const body = requestText(e)
  if (body === null) return null
  try {
    return JSON.stringify([
      e.origin,
      e.method,
      e.path,
      e.principal,
      e.credentialFingerprint ?? '',
      body,
      e.requestHeaders ?? null,
    ])
  } catch {
    return null
  }
}

/** Same host record as an arm: a host-sealed entry with the arm's id, host seq and request content (an unsealed copy or
 * an entry reusing an arm's id is still scanned). `a` may be unvalidated (any value). */
const sameRecord = (a: WitnessedWireExchange, b: WitnessedWireExchange): boolean =>
  witnessedExchangeError(a, 'redirect_transcript') === null &&
  a.hostWitness.signedExchangeId === b.hostWitness.signedExchangeId &&
  hostRecords([a, b]).sameSeq(0, 1) &&
  requestKey(a) !== null &&
  requestKey(a) === requestKey(b)

/** The admitted round in one sealed view (`legacy_host_window`): `before` is strict host order (stamps once stamped, a
 * straddling or half-stamped pair never orders), so no arm order is read off a raw seq. */
interface RedirectRound {
  readonly extras: WitnessedWireExchange[]
  readonly before: (a: WitnessedWireExchange, b: WitnessedWireExchange) => boolean
  /** The `Before` result behind `before` (`null`: a record not held under its host id, never ordered). */
  readonly beforeLeg: (
    a: WitnessedWireExchange,
    b: WitnessedWireExchange,
  ) => RedirectRoundOrder | null
}
/** A held pair's unmet `Before` diff (`null`: the pair is ordered, or a record was not held under its id). */
const unsatOf = (r: RedirectRoundOrder | null): RedirectRoundUnsat | null =>
  r === null || r.ok ? null : r

/** The round transcript is the two arms (matched by id and request content), the returned other exchanges, and earlier
 * byte-identical copies of the variant or of a lone other exchange an edge turned away. Any other exchange may have stored
 * the target in some encoding, so no decoder is trusted for it: the reflected shape admits none, the stored shape one.
 * `lease` (a validated `live_submit_nav` witness only): an exchange an arm's own lease brokered (`liveSubmitLeaseOwner`)
 * is the arm's, never an extra, iff it is held under its id, rides the arm's principal and credential (or one only its
 * arm's earlier lease hops' `Set-Cookie` moved it to, `leaseCookieRebind`), and was sent strictly after the arm's entry
 * completed; any lease exchange failing one fails the round. */
function roundExtras(
  input: OpenRedirectInput,
  lease: LiveSubmitNavWitness | null,
): RedirectRound | string {
  const t: unknown = input.transcript,
    v = input.variantProbe,
    extras: WitnessedWireExchange[] = [],
    retries: WitnessedWireExchange[] = [],
    leased: (readonly [WitnessedWireExchange, WitnessedWireExchange])[] = []
  let arms = 0
  if (!Array.isArray(t)) return 'redirect_transcript_missing_arms'
  for (const e of t as WitnessedWireExchange[]) {
    if (sameRecord(e, v)) arms |= 1
    else if (sameRecord(e, input.benignControl)) arms |= 2
    // Arm-equal entries add nothing to the validated arms; anything else must itself be host-witnessed.
    else if (witnessedExchangeError(e, 'redirect_transcript'))
      return 'redirect_transcript_unwitnessed'
    else {
      const owner = lease && liveSubmitLeaseOwner(lease, e.hostWitness.signedExchangeId)
      if (owner) leased.push([owner === 'variant' ? v : input.benignControl, e])
      // A throttled / 5xx with Retry-After, no cookie set: only ever an earlier copy turned away for retry.
      else (turnedAway(e) ? retries : extras).push(e)
    }
  }
  if (extras.length > 1) return 'redirect_round_exchange_outside_arms'
  // First record per host id (arms first): one reusing an id is never ordered here and is rejected by its role check.
  const held = new Map<string, WitnessedWireExchange>()
  for (const e of [v, input.benignControl, ...extras, ...retries, ...leased.map(([, e]) => e)])
    if (!held.has(e.hostWitness.signedExchangeId)) held.set(e.hostWitness.signedExchangeId, e)
  const round = roundView({
    kind: 'witnessed_exchanges',
    epoch: ROUND_EPOCH,
    custody: 'legacy_host_window',
    exchanges: [...held.values()],
  })
  if (round === null) return 'redirect_transcript_unwitnessed'
  const id = (e: WitnessedWireExchange) => e.hostWitness.signedExchangeId
  const order = (a: WitnessedWireExchange, b: WitnessedWireExchange): RedirectRoundOrder | null =>
    held.get(id(a)) === a && held.get(id(b)) === b ? orderOf(round.view, id(a), id(b)) : null
  const before = (a: WitnessedWireExchange, b: WitnessedWireExchange): boolean =>
    order(a, b)?.ok === true
  const copyOf = (e: WitnessedWireExchange, a: WitnessedWireExchange | undefined) =>
    !!a && before(e, a) && requestKey(e) !== null && requestKey(e) === requestKey(a)
  if (!retries.every(e => copyOf(e, v) || copyOf(e, extras[0])))
    return 'redirect_round_exchange_outside_arms'
  // A hop's credential may move off its entry's (`who` reads credential presence too, so an anonymous hop riding a
  // freshly minted cookie stops being credential-free) only on the entry's exact principal label and only by cookies its
  // own arm's earlier lease hops minted, never onto a binding another principal's exchange in the round rides.
  const label = (e: WitnessedWireExchange) => e.principal.trim()
  const mintsOf = (a: WitnessedWireExchange, e: WitnessedWireExchange) =>
    leased.flatMap(([b, p]) =>
      b === a && label(p) === label(a) && before(a, p) && before(p, e) ? [p] : [],
    )
  const foreign = (a: WitnessedWireExchange, e: WitnessedWireExchange) =>
    fingerprint(e) !== '' &&
    [...held.values()].some(x => label(x) !== label(a) && fingerprint(x) === fingerprint(e))
  const ownHop = ([a, e]: readonly [WitnessedWireExchange, WitnessedWireExchange]) =>
    held.get(id(e)) === e &&
    before(a, e) &&
    ((who(e) === who(a) && fingerprint(e) === fingerprint(a)) ||
      (label(e) === label(a) && !foreign(a, e) && leaseCookieRebind(a, e, mintsOf(a, e))))
  if (!leased.every(ownHop)) return 'redirect_round_exchange_outside_arms'
  return arms === 3 ? { extras, before, beforeLeg: order } : 'redirect_transcript_missing_arms'
}

const who = (e: WitnessedWireExchange): string => (isAnonymousExchange(e) ? '' : e.principal.trim())
const fingerprint = (e: WitnessedWireExchange): string =>
  String(e.credentialFingerprint ?? '').trim()
/** Trigger request identity minus volatile transport headers; `null` when the header set is unreadable. */
const triggerKey = (e: WitnessedWireExchange): string | null => {
  const h = headerSlots(e),
    body = requestText(e)
  return h && body !== null
    ? JSON.stringify([e.origin, e.method, e.path, who(e), fingerprint(e), body, [...h].sort()])
    : null
}

/** Values a request may bind a session with, in any slot (apps read a session id from a cookie, a header, a query or
 * `;jsessionid=` path parameter or the body alike): cookie values, non-shaping header words past a leading auth scheme
 * (anti-forgery tokens are session-bound), query / path-parameter values, body leaves, and with `jar` the response's
 * `Set-Cookie` values. Case-folded; `null` when the header set or body is unreadable. */
function sessionValues(e: WitnessedWireExchange, jar: boolean): Set<string> | null {
  const slots = headerSlots(e),
    body = bodyPairs(e),
    out = new Set<string>()
  if (!slots || !body) return null
  const shaping = (h: string) =>
    isNonCredentialShapingHeader(h) && !ANTI_FORGERY_HEADER_NAMES.includes(h)
  for (const [k, l] of slots)
    if (!(k.startsWith('hdr:') && shaping(k.slice(4))))
      for (const x of l) {
        const words = x.split(/[\s,]+/).filter(Boolean)
        for (const y of words.length > 1 ? words.slice(1) : words) out.add(y)
      }
  const pathParams = e.path
    .split('?')[0]!
    .split('/')
    .flatMap(s => s.split(';').slice(1))
    .map(p => p.slice(p.indexOf('=') + 1))
  for (const x of pathParams) out.add(decodeLoose(x, () => {}) ?? x)
  for (const [, x] of [...queryPairs(e), ...body]) out.add(x!)
  if (jar)
    for (const l of extractWireLeafSet({ headers: e.responseHeaders ?? null }).leaves)
      if (l.format === 'cookie') out.add(l.value)
  return new Set([...out].map(x => x.trim().toLowerCase()).filter(Boolean))
}

/** The write and the trigger may share client state: one principal (or both anonymous), one credential binding, or a
 * non-empty session value (`sessionValues`, the write's `Set-Cookie` included) both requests carry in any slots. An
 * unreadable header set or body counts as shared. */
function sharesSession(w: WitnessedWireExchange, v: WitnessedWireExchange): boolean {
  const ws = sessionValues(w, true),
    vs = sessionValues(v, false)
  return (
    !ws ||
    !vs ||
    who(w) === who(v) ||
    (fingerprint(w) !== '' && fingerprint(w) === fingerprint(v)) ||
    [...vs].some(x => ws.has(x))
  )
}

/** The stored write is not strictly between control and variant, with the unmet `Before` diff when one caused it. */
interface StoredWriteOutOfOrder {
  readonly code: 'redirect_stored_write_out_of_order'
  readonly obligation: RedirectRoundUnsat | null
}
/**
 * Stored shape: the round is the GET trigger as control, ONE canary-carrying write, then the identical trigger as variant.
 * The trigger never carried the canary and the control saw no redirect to it before the write, so the write alone steered
 * a navigation by a principal sharing no session with the writer. Writer privilege is not carried on this input, so the
 * write must be credential-free anonymous (`credentialFreeWrite`). Returns the write or a reject code.
 */
function storedRedirectWrite(
  input: OpenRedirectInput,
  names: CanaryMatcher,
): WitnessedWireExchange | string | StoredWriteOutOfOrder {
  const v = input.variantProbe,
    c = input.benignControl
  if (canonicalMethod(v.method) !== 'GET' || !bodilessNavigation(v) || !bodilessNavigation(c))
    return 'redirect_stored_trigger_not_navigation'
  if (triggerKey(c) === null || triggerKey(c) !== triggerKey(v))
    return 'redirect_stored_control_not_trigger_twin'
  const round = roundExtras(input, null)
  if (typeof round === 'string') return round
  const w = round.extras[0]
  if (!w) return 'redirect_canary_not_supplied_by_variant'
  const idErr = witnessedExchangesError([
    [c, 'redirect_control'],
    [w, 'redirect_store'],
    [v, 'redirect_variant'],
  ])
  if (idErr) return idErr
  const late = [round.beforeLeg(c, w), round.beforeLeg(w, v)].find(r => r?.ok !== true)
  if (late !== undefined)
    return { code: 'redirect_stored_write_out_of_order', obligation: unsatOf(late) }
  const hdrs = [...wireHeaderValues(w.requestHeaders).values]
  if (
    !requestCarries(w, names, false) &&
    !hdrs.some(([k, l]) => [k, ...l].some(x => names(x) === true))
  )
    return 'redirect_stored_write_missing_canary'
  if (sharesSession(w, v)) return 'redirect_stored_same_session'
  return credentialFreeWrite(w) ? w : 'redirect_stored_writer_undeclared'
}

/** Writer privilege is not host-declared on this input, so (like a stored `browser-exec` writer that is not declared
 * `low`) only a wire-attested credential-free anonymous write plants the target: an admin configuring a site-wide
 * external redirect is the same wire shape. Every request header must be request-shaping (no cookie or other value
 * that may carry a principal); an unreadable header set fails closed. */
function credentialFreeWrite(w: WitnessedWireExchange): boolean {
  const slots = headerSlots(w)
  return (
    !!slots &&
    isAnonymousExchange(w) &&
    [...slots.keys()].every(
      k =>
        k.startsWith('hdr:') &&
        isNonCredentialShapingHeader(k.slice(4)) &&
        !ANTI_FORGERY_HEADER_NAMES.includes(k.slice(4)),
    )
  )
}

function evaluateOpenRedirect(input: OpenRedirectInput): HeaderContractVerdict {
  const sub = 'open_redirect'
  const exErr = witnessedExchangesError([
    [input.variantProbe, 'redirect_variant'],
    [input.benignControl, 'redirect_control'],
  ])
  if (exErr)
    return reject(sub, exErr, 'variant and control must be distinct host-witnessed exchanges')
  const v = input.variantProbe,
    c = input.benignControl
  const canary = canaryFor(input.canaryOrigin, v)
  if (!canary)
    return reject(
      sub,
      'redirect_canary_origin_invalid',
      'the canary must be a valid http(s) origin unrelated to the target',
    )
  if (
    normalizeWireOrigin(c.origin) !== normalizeWireOrigin(v.origin) ||
    c.method !== v.method ||
    exchangePathname(c) !== exchangePathname(v)
  ) {
    return reject(
      sub,
      'redirect_control_surface_mismatch',
      'control and variant target different endpoints',
    )
  }
  // Carrier: a 3xx `Location`; else a live host navigation transcript of a 2xx document when one is supplied;
  // else the 2xx document's declarative refresh (`Refresh` header / head `<meta>`).
  const location = v.status !== null && REDIRECT_STATUSES.has(v.status)
  const browser = !location && input.browserNavWitness != null
  if (browser) {
    // The render is of the sealed bytes: a body not read whole (truncated / lossy) may navigate where the wire did not.
    const navErr = !exchangeSucceeded(v)
      ? 'redirect_variant_not_3xx'
      : responseText(v) === null
        ? 'redirect_browser_nav_document_unreadable'
        : browserNavWitnessError(input.browserNavWitness, canary, v, c)
    if (navErr)
      return reject(
        sub,
        navErr,
        'a 2xx document redirects only when an isolated Chromium render of the sealed variant navigates top-level ' +
          'to the exact canary origin and the render of the sealed control never does',
      )
  }
  const refresh = location || browser ? null : declarativeRefresh(v)
  if (refresh !== null && (!exchangeSucceeded(v) || refresh.kind === 'absent'))
    return reject(sub, 'redirect_variant_not_3xx', 'the variant is not a redirect')
  if (refresh !== null && (refresh.kind !== 'navigates' || refresh.origin !== canary))
    return reject(
      sub,
      'redirect_location_not_canary_origin',
      refresh.kind === 'unproven'
        ? `the declarative refresh is not a proven navigation: ${refresh.why}`
        : 'the declarative refresh does not navigate to the external canary origin',
    )
  if (location && !redirectReachesCanary(locationCarrier(v), canary)) {
    return reject(
      sub,
      'redirect_location_not_canary_origin',
      'Location does not resolve to the external canary (same-origin / relative / other host)',
    )
  }
  const names = canaryMatcher(new URL(canary).host)
  // A variant that never supplied the canary is only a stored-redirect trigger, which must not carry it anywhere.
  const stored = !requestCarries(v, names, false)
  if (stored && !location)
    return reject(
      sub,
      'redirect_canary_not_supplied_by_variant',
      'a 2xx document redirect confirms only when the variant itself supplied the canary (no stored shape)',
    )
  if (stored && (requestCarries(v, names, true) || selfReferentialCanary(v, names)))
    return reject(
      sub,
      'redirect_canary_not_supplied_by_variant',
      'the variant probe never supplied the canary',
    )
  if (!stored && selfReferentialCanary(v, names))
    return reject(
      sub,
      'redirect_canary_in_self_referential_header',
      'the variant sent the canary in a request header (Referer / Origin / forwarded host / cookie), which the app may echo',
    )
  if (requestCarries(c, names, true) || selfReferentialCanary(c, names))
    return reject(
      sub,
      'redirect_control_contains_canary',
      'the benign control already carried the canary',
    )
  if (
    redirectLandsOnCanaryHost(locationCarrier(c), canary) ||
    // A 2xx-document control must not name the canary anywhere in its response (header, markup, script, text).
    (!location && responseNamesCanary(c, names))
  )
    return reject(
      sub,
      'redirect_control_also_reaches_canary',
      'the benign control redirects to the canary too',
    )
  const ids = {
    canaryOrigin: canary,
    targetOrigin: normalizeWireOrigin(v.origin),
    status: v.status,
    variantProbeId: v.hostWitness.signedExchangeId,
    benignControlId: c.hostWitness.signedExchangeId,
  }
  if (stored) {
    const w = storedRedirectWrite(input, names)
    if (typeof w === 'string' || 'code' in w) {
      const out = typeof w === 'string' ? { code: w, obligation: null } : w
      return reject(
        sub,
        out.code,
        'a stored round is the GET trigger as control, ONE canary write, then the same trigger as variant',
        undefined,
        out.obligation,
      )
    }
    return verdict(
      true,
      sub,
      null,
      'Stored redirect to the host-minted external canary origin confirmed.',
      {
        ...ids,
        storeWriteId: w.hostWitness.signedExchangeId,
      },
    )
  }
  if (!controlBindsRequest(input, names))
    return reject(
      sub,
      'redirect_control_object_mismatch',
      'the control is not the variant request with only the canary slot changed (query, body leaves or headers)',
    )
  // Lease hops are admitted only under a live post-submit witness `browserNavWitnessError` accepted above.
  const lease =
    browser && input.browserNavWitness?.kind === 'live_submit_nav' ? input.browserNavWitness : null
  const round = roundExtras(input, lease)
  if (typeof round === 'string' || round.extras.length)
    return reject(
      sub,
      typeof round === 'string' ? round : 'redirect_round_exchange_outside_arms',
      'the round transcript must be exactly the control and variant (any other exchange may store the target); ' +
        'retry in a fresh round with a fresh redirectCanary and only those two requests',
    )
  const late = round.beforeLeg(v, c)
  if (late?.ok !== true)
    return reject(
      sub,
      'redirect_control_before_variant',
      'the control completed before the variant, so it may have stored the target server-side; send the control ' +
        'only after the variant completes',
      undefined,
      unsatOf(late),
    )
  const deliveryErr = unsafeMethodDeliveryError(v, c)
  if (deliveryErr)
    return reject(
      sub,
      deliveryErr,
      canonicalMethod(v.method) === 'GET'
        ? 'a GET redirect must be what a followed link sends: resend the variant and control with no body and only ' +
            'headers a browser adds itself, cookies or one ambient HTTP-auth credential (never a bearer token, API ' +
            'key or custom header)'
        : 'an unsafe-method redirect must be what a cross-site HTML form submits: resend the variant and control as ' +
            'a credential-free POST with a form-encoded body, `Origin: null`, `Sec-Fetch-Site: cross-site` and no ' +
            'anti-forgery, conditional, prefetch or custom header',
    )
  return verdict(
    true,
    sub,
    null,
    location
      ? 'Input-controlled redirect to the host-minted external canary origin confirmed.'
      : browser
        ? 'Input-controlled script navigation to the host-minted external canary origin confirmed (isolated Chromium).'
        : 'Input-controlled declarative refresh to the host-minted external canary origin confirmed.',
    browser ? { ...ids, carrier: 'browser_nav' } : ids,
  )
}

/** Header-contract verdict (`cors_credentialed_read` | `open_redirect`); fail-closed on any missing or ambiguous fact. */
export function evaluateHeaderContract(input: HeaderContractInput): HeaderContractVerdict {
  if (input === null || typeof input !== 'object') return reject(null, 'missing_input', 'no input')
  if (input.mode === 'cors_credentialed_read') return evaluateCorsCredentialedRead(input)
  if (input.mode === 'open_redirect')
    try {
      return evaluateOpenRedirect(input)
    } catch (e) {
      if (e !== SCAN_BUDGET) throw e
      return reject(
        input.mode,
        'redirect_canary_scan_budget_exceeded',
        'the requests are too large to rule out the canary in every encoding; retry with small requests',
      )
    }
  return reject(null, 'unknown_header_contract_mode', 'unknown mode')
}
