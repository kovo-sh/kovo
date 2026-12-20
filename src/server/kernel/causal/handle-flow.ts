/**
 * PGI M1 (R3-05 confirmation kernel): the bearer handle-flow cone of one proof probe. Decides whether any value the
 * prober's principal state presented could have been handed over by another principal's response: an invite / share
 * token, a capability URL, a relayed credential. It replaces run-wide `hops x issuers` co-occurrence with four wire
 * axioms over one run axis (the proof round and `priorRunGrants`, stamped by the host on one `OriginDispatchLedger`):
 *
 * B1 order: exchange `X` follows `A` only when both carry sealed host spans and `A` completed before `X` was sent. An
 *    unstamped, mixed or straddling pair never orders, so it fails closed (the issuer may still have reached the hop).
 * B2 cone `ReachesProbe(P)`: the probe plus every non-refused hop not provably after it that rides the prober's
 *    principal state (its persona, or any of the probe's credential atoms), over ALL methods: a body-only `200 GET`
 *    invite acceptance with no cookie and no redirect is in the cone.
 * Carriers: a credential carrier `(carrier, name)` leaves a hop's presented values only when the broker attested that
 *    EVERY atom the hop sent on it is the prober persona's own `pre_run_vault` atom, and no such atom rode any other
 *    persona's vault, any non-prober request, or any non-prober `Set-Cookie` transition.
 * Issuers: every exchange outside the prober's principal state. A complete issuer response vetoes a hop that presented
 *    one of its values; a blind issuer response vetoes every hop still presenting any value; a blind hop request vetoes
 *    whenever an issuer may have reached it.
 *
 * Discharges (pure wire invariants): `hop_precedes_issuer` (B1; `sent_after_probe` for the probe itself), a clean
 * denial issuer (complete 401 / 403 / 404 envelope, no `Set-Cookie`: a denial page grants nothing), the vault carrier
 * rule above, and the control-ablated token invariant: ONE complete, cleanly denied, authenticated third-tenant
 * control, sent after the issuer completed, presented every matched value at the same plane coordinate. Knowing those
 * values did not confer access, so they are not a bearer capability. One control must cover the whole match, so two
 * values that are a capability only together are never discharged piecemeal by two controls.
 *
 * W1.5 ruling (b2) refinements, each a wire fact:
 *  - R1 order axis: `unstampedAxis: 'single_timeline'` (host-attested: every exchange's `seq` is its fact-log sequence)
 *    lets two UNSTAMPED exchanges order by the view's completion sequence; a mixed pair still never orders.
 *  - R2 subject: the probe's bound target ids the anchor's planes carry leave the probe's `path` / `query` /
 *    `request_body` tokens, and a cone hop's request-path segments `1..k` that byte-match the anchor's own request
 *    path prefix leave its path tokens (the claimed object address is the contract violation, not a relay; never a credential
 *    plane). The anchor stays an issuer of every other value.
 *  - R3 prior knowledge: a matched token a cone hop or credential-less anonymous hop presented on a whole request
 *    strictly before the issuer was sent was not handed over by that issuer (seen or blind).
 *  - R4 issuer haystack: decoded `value` + `key` roles only (never `raw` source text).
 *  - R6 credential carriers: a `cookie` or RFC 9110 `authorization` / `proxy-authorization` value presents its whole
 *    value and the scheme-stripped reading only (never its unreserved runs).
 *  - R7 `publicBeforeIssue` (`./handle-flow-discharges.ts`).
 *
 * W1.6 ruling (R8, R2 b'), each a wire fact:
 *  - R8 RFC framing headers: a request's `content-type` / `accept` stop presenting an exact codec-named media type
 *    (`codecNamedMediaType`) and any `charset` parameter (`boundary`, `q` and vendor types / parameters stay);
 *    `content-length` stops presenting its value iff it equals the sealed request body's octet length (`0` with no
 *    body, never for a lossy or unobserved body); `accept-encoding` / `te` / `transfer-encoding` / `content-encoding`
 *    stop presenting registered coding tokens and `q` weights. A quoted value is never split (every reading stays).
 *    `host`, `origin`, `referer`, `user-agent`, `via` and every other header keep every reading.
 *  - R2 b' anchor segments: the probe, on the anchor's origin, stops presenting a `path` reading byte-equal to any raw
 *    or decoded segment of the anchor's own request path, except a probed object id (which leaves only prefix-aligned).
 *    Every other cone hop is a relay and keeps every such reading (a keyed parent's code redeemed elsewhere vetoes).
 *
 * W1.7 ruling (PGI W2 R4): the probe orders on sealed host spans only (`followsStamped`, never fact-log order);
 * `occursHandle` (`.` / `-` edges for handle-shaped tokens); R7′ target URL (`./handle-flow-discharges.ts`); the
 * anonymous redeemer cone; iterative percent-decoded issuer readings (veto side); alias first sight and naive controls;
 * A-1 `Location` bound ids. Each rule's wire fact is documented at its definition below.
 *
 * Scope: bearer flow only. A grant bound to the prober's identity (an owner write naming the prober) is the causal
 * authority edge's burden; a composed isolation verdict requires both.
 *
 * Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
import type { WireBindingHmac, WireCredentialCarrier } from '../../core/ports/kernel-host-ports.ts'
import { sealFactCustodyView, type FactCustodyView } from '../evidence-view/custody-view.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import { isCleanWireRefusal, type ResponseEnvelope } from '../support/clean-wire-refusal.ts'
import { publicBeforeIssue, type DischargeReads } from './handle-flow-discharges.ts'
import type { PresentedToken } from './handle-flow-types.ts'
import {
  codecNamedMediaType,
  exchangeValuePlanes,
  type ExchangeValuePlanes,
  type WirePlane,
  type WirePlaneValue,
} from './wire-value-planes.ts'

/**
 * Host attestation of the credential atoms each persona's pre-run broker vault holds (`vaultOrigin: 'pre_run_vault'`).
 * `unattested`: no per-persona vault custody reached the kernel, so no carrier is ever subtracted.
 */
export type PreRunVaultCustody =
  | {
      readonly kind: 'attested'
      readonly atomsByPersona: ReadonlyMap<string, readonly WireBindingHmac[]>
    }
  | { readonly kind: 'unattested'; readonly reason: string }

/**
 * R1: how two unstamped exchanges order. `single_timeline` only when the host attested one sequence axis (no
 * `priorRunGrants`, or every exchange's `seq` is its host fact-log sequence); `none` never orders an unstamped pair.
 */
export type UnstampedAxis = 'single_timeline' | 'none'

/** R2: the claimed contract violation's subject (the anchor stays an issuer of every other value). */
export interface HandleFlowSubject {
  readonly anchor: FactExchange
  /** Leaf target object id(s) the probe directly addresses (its bound slot). */
  readonly probedObjectIds: ReadonlySet<string>
}

export interface HandleFlowInput {
  readonly probe: FactExchange
  /** Tenant whose object the probe claims to reach (its controls are never third-tenant). */
  readonly victimTenant: string
  /** Every other exchange of the proof round and of the run (`priorRunGrants`), on the one run axis. */
  readonly exchanges: readonly FactExchange[]
  readonly vault: PreRunVaultCustody
  readonly unstampedAxis: UnstampedAxis
  readonly subject: HandleFlowSubject
}

export type HandleFlowVeto =
  /** The custody seal refused the exchanges (duplicate / empty id, unsequenced exchange). */
  | { readonly kind: 'unsealed' }
  /** A complete issuer response carries a value the cone hop presented. */
  | {
      readonly kind: 'issued_handle'
      readonly issuer: string
      readonly hop: string
      readonly token: PresentedToken
    }
  /** The issuer response is not whole and the cone hop still presents an undischarged value. */
  | {
      readonly kind: 'blind_issuer'
      readonly issuer: string
      readonly hop: string
      readonly token: PresentedToken
    }
  /** The cone hop's request is not whole and an undischarged issuer may have reached it. */
  | { readonly kind: 'blind_hop'; readonly issuer: string; readonly hop: string }

export type HandleFlowVerdict =
  | { readonly kind: 'clear'; readonly cone: readonly string[] }
  | { readonly kind: 'veto'; readonly veto: HandleFlowVeto }

/** RFC 3986 `unreserved`: the characters a token run is made of. */
const isUnreserved = (c: string | undefined): boolean =>
  c !== undefined &&
  ((c >= 'a' && c <= 'z') ||
    (c >= 'A' && c <= 'Z') ||
    (c >= '0' && c <= '9') ||
    c === '-' ||
    c === '.' ||
    c === '_' ||
    c === '~')

/** R6: RFC 9110 credential header fields (`authorization` §11.6.2, `proxy-authorization` §11.7.2). */
// @syntactic-regex: RFC 9110 credential header field names (protocol syntax, not app vocabulary).
const CREDENTIAL_HEADERS: ReadonlySet<string> = new Set(['authorization', 'proxy-authorization'])

/** R6: a credential carrier presents its whole value (and, via the planes, its scheme-stripped reading) only. */
const isCredentialCarrier = (v: WirePlaneValue): boolean =>
  v.plane === 'cookie' || (v.plane === 'request_header' && CREDENTIAL_HEADERS.has(v.key))

/** A presented value's readings: the whole value plus, when it holds other characters, each maximal unreserved run. */
function tokenReadings(value: string): readonly string[] {
  const out = new Set([value])
  let run = ''
  for (const c of `${value} `) {
    if (isUnreserved(c)) {
      run += c
    } else if (run.length > 0) {
      out.add(run)
      run = ''
    }
  }
  return [...out]
}

/** `token` occurs in `hay` with no character `extends` accepts extending it on either side. */
function occursEdged(
  token: string,
  hay: string,
  extendsRun: (c: string | undefined) => boolean,
): boolean {
  for (let at = hay.indexOf(token); at >= 0; at = hay.indexOf(token, at + 1)) {
    const left = at === 0 || !extendsRun(hay[at - 1]) || !extendsRun(token[0])
    const end = at + token.length
    const right = end === hay.length || !extendsRun(hay[end]) || !extendsRun(token.at(-1))
    if (left && right) return true
  }
  return false
}

/** `token` occurs in `hay` with no unreserved character extending it on either side. */
const occursBounded = (token: string, hay: string): boolean => occursEdged(token, hay, isUnreserved)

const isDigit = (c: string): boolean => c >= '0' && c <= '9'
const isLower = (c: string | undefined): boolean => c !== undefined && c >= 'a' && c <= 'z'
const isUpper = (c: string): boolean => c >= 'A' && c <= 'Z'

/** W1.7 handle floor: `>= 6` characters holding a digit or an internal capital (a lower-to-upper case step). */
const isHandleShaped = (t: string): boolean =>
  t.length >= 6 && [...t].some((c, i) => isDigit(c) || (isUpper(c) && isLower(t[i - 1])))

/** W1.7 `occursHandle`: {@link occursBounded}, or a handle-shaped token bounded where `.` / `-` also count as edges
 * (a build hash inside `app.<hash>.js`, a code inside `p-<code>-x`). */
const occursHandle = (token: string, hay: string): boolean =>
  occursBounded(token, hay) ||
  (isHandleShaped(token) && occursEdged(token, hay, c => isUnreserved(c) && c !== '.' && c !== '-'))

const isHex = (c: string | undefined): boolean =>
  c !== undefined && (isDigit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))
/** A strict one-pass percent decode (`null` on a malformed escape: the raw text is then the only reading). */
function percentDecodedOnce(raw: string): string | null {
  try {
    return decodeURIComponent(raw)
  } catch (err) {
    if (err instanceof URIError) return null
    throw err
  }
}

/** One lenient pass: every maximal `%XX` run that decodes as UTF-8 is decoded; any other text stays verbatim. */
function percentStep(s: string): string {
  let out = ''
  for (let i = 0, j = 0; i < s.length; i = Math.max(j, i + 1)) {
    for (j = i; s[j] === '%' && isHex(s[j + 1]) && isHex(s[j + 2]);) j += 3
    out += j === i ? s[i] : (percentDecodedOnce(s.slice(i, j)) ?? s.slice(i, j))
  }
  return out
}

/** W1.7: iterative percent-decoding steps of one issuer value (a redirect-wrapped double-encoded handle). */
const PCT_DECODE_DEPTH = 4
/** Up to {@link PCT_DECODE_DEPTH} successive lenient percent-decoded readings of `value` (none without a `%XX`). */
function percentReadings(value: string): readonly string[] {
  const out: string[] = []
  for (let cur = value, next = percentStep(cur); next !== cur && out.length < PCT_DECODE_DEPTH;) {
    out.push(next)
    cur = next
    next = percentStep(cur)
  }
  return out
}

/** R8: `content-type` / `accept` (RFC 9110 §8.3 / §12.5.1) media-type framing fields. */
// @syntactic-regex: RFC 9110 framing header field names (protocol syntax, not app vocabulary).
const MEDIA_FRAMING_HEADERS: ReadonlySet<string> = new Set(['content-type', 'accept'])
/** R8: RFC 9110 §8.4 / §12.5.3 / §10.1.4 and RFC 9112 §6.1 coding header fields. */
// @syntactic-regex: RFC 9110 / 9112 coding header field names (protocol syntax, not app vocabulary).
const CODING_FRAMING_HEADERS: ReadonlySet<string> = new Set([
  'accept-encoding',
  'te',
  'transfer-encoding',
  'content-encoding',
])
/** R8: IANA HTTP content / transfer coding registry tokens, `trailers` (RFC 9110 §10.1.4) and the `q` weight name. */
// @syntactic-regex: IANA registered HTTP coding tokens (protocol syntax, not app vocabulary).
const FRAMING_CODINGS: ReadonlySet<string> = new Set([
  'gzip',
  'x-gzip',
  'deflate',
  'br',
  'compress',
  'identity',
  'zstd',
  'chunked',
  'trailers',
  'q',
])

/** One media-range / coding list part's name: the whole head, or a parameter's name before `=`. */
const partName = (part: string, head: boolean): string => {
  const eq = part.indexOf('=')
  return (head || eq < 0 ? part : part.slice(0, eq)).trim().toLowerCase()
}

/**
 * R8: the readings a framing request header keeps once its framing parts leave, or `null` when no part leaves (every
 * reading stays, the whole value included). `bodyOctets`: the sealed request body's octet length (`null`: lossy or
 * unobserved, so `content-length` never leaves).
 */
function framingResidual(
  name: string,
  value: string,
  bodyOctets: number | null,
): ReadonlySet<string> | null {
  if (name === 'content-length')
    return bodyOctets !== null && value.trim() === `${bodyOctets}` ? new Set() : null
  const media = MEDIA_FRAMING_HEADERS.has(name)
  if ((!media && !CODING_FRAMING_HEADERS.has(name)) || value.includes('"')) return null
  const kept: string[] = []
  let dropped = false
  for (const element of value.split(','))
    for (const [i, raw] of element.split(';').entries()) {
      const part = raw.trim()
      if (part === '') continue
      const n = partName(part, i === 0)
      const framing = media
        ? i === 0
          ? codecNamedMediaType(n)
          : n === 'charset'
        : FRAMING_CODINGS.has(n)
      if (framing) dropped = true
      else kept.push(part)
    }
  return dropped ? new Set(kept.flatMap(tokenReadings)) : null
}

/** UTF-8 octet length of sealed wire text (a lone surrogate counts as its 3-octet replacement). */
function utf8Octets(text: string): number {
  let n = 0
  for (const ch of text) {
    const c = ch.codePointAt(0)!
    n += c < 0x80 ? 1 : c < 0x800 ? 2 : c < 0x10000 ? 3 : 4
  }
  return n
}

/** R8: the request body's octet length as the sealed view shows it (`null`: lossy or unobserved). */
function requestOctets(view: FactCustodyView, f: FactExchange): number | null {
  const body = view.requestPayload(f)
  switch (body.kind) {
    case 'wire':
      return utf8Octets(body.text)
    case 'none':
      return 0
    case 'lossy':
    case 'unobserved':
      return null
    default: {
      const unhandled: never = body
      throw new TypeError(`unhandled sealed body ${JSON.stringify(unhandled)}`)
    }
  }
}

/** R8: per request header name, the readings it keeps (a header absent from the map keeps every reading). */
type RequestFraming = ReadonlyMap<string, ReadonlySet<string>>

function requestFraming(view: FactCustodyView, f: FactExchange): RequestFraming {
  const out = new Map<string, ReadonlySet<string>>()
  const octets = requestOctets(view, f)
  for (const [name, value] of Object.entries(f.requestHeaders)) {
    const kept = framingResidual(name.toLowerCase(), value, octets)
    if (kept !== null) out.set(name, kept)
  }
  return out
}

/** A presented token; `asKey` when it rode only as a field name at its coordinate. */
interface Presented extends PresentedToken {
  readonly asKey: boolean
}

const SEP = '\u0000'
const coordinate = (t: PresentedToken): string => `${t.plane}${SEP}${t.key}${SEP}${t.token}`
const carrierAt = (plane: WirePlane, key: string): string => `${plane}${SEP}${key}`

/** Request plane a credential carrier's atoms ride on. */
const CARRIER_PLANE: Readonly<Record<WireCredentialCarrier, WirePlane>> = {
  header: 'request_header',
  cookie: 'cookie',
  query: 'query',
}

const atomHmacsOf = (f: FactExchange): readonly WireBindingHmac[] =>
  f.wireAuthCustody?.wireCredentialAtoms.map(a => a.valueHmac) ?? []

const mintedHmacsOf = (f: FactExchange): readonly WireBindingHmac[] =>
  f.wireAuthCustody?.setCookieTransitions.flatMap(t =>
    t.kind === 'minted' ? [t.valueHmac] : [],
  ) ?? []

function envelopeOf(view: FactCustodyView, f: FactExchange): ResponseEnvelope {
  const body = view.responsePayload(f)
  switch (body.kind) {
    case 'wire':
      return 'complete'
    case 'none':
      return 'absent'
    case 'lossy':
      return 'pre_parsed_lossy'
    case 'unobserved':
      return 'unobserved'
    default: {
      const unhandled: never = body
      throw new TypeError(`unhandled sealed body ${JSON.stringify(unhandled)}`)
    }
  }
}

/** Issuer haystacks: decoded values only (matched by field names), every decoded value and key (R4), each with its W1.7
 * percent readings, and `served` (verbatim, no percent readings: the R7 haystack, so decoding only ever adds a veto). */
interface IssuerHay {
  readonly blind: boolean
  readonly values: string
  readonly all: string
  readonly served: string
}

/** Run-wide memoized reads shared by every (hop, issuer) pair of one evaluation. */
interface FlowRun {
  readonly probe: FactExchange
  /** B1: `a` completed before `b` was sent, both on sealed host spans (R1: or both unstamped on one attested axis). */
  readonly follows: (a: FactExchange, b: FactExchange) => boolean
  /** W1.7: `a` completed before `b` was sent, both on sealed host spans only (never fact-log order). */
  readonly followsStamped: (a: FactExchange, b: FactExchange) => boolean
  /** A complete clean refusal under `scope` that set no cookie: it handed nothing over and changed no state. */
  readonly refusal: (f: FactExchange, scope: 'denied_or_not_found' | 'client_rejection') => boolean
  readonly planes: (f: FactExchange) => ExchangeValuePlanes
  /** R8: the request's framing header readings that stay presented. */
  readonly framing: (f: FactExchange) => RequestFraming
  readonly hay: (issuer: FactExchange) => IssuerHay
  readonly controlCoordinates: (control: FactExchange) => ReadonlySet<string>
  /** R3: every token the exchange presented on a whole request (no carrier subtracted); `null` when not whole. */
  readonly presentedTokens: (f: FactExchange) => ReadonlySet<string> | null
  /** R7′: GET / HEAD with an empty sealed request body on a read operation. */
  readonly safeRead: (f: FactExchange) => boolean
  /** R7′: a whole response value of `u` is exactly `hop`'s request target (raw or decoded; path or absolute URL). */
  readonly linksTarget: (u: FactExchange, hop: FactExchange) => boolean
}

function memo<T>(read: (f: FactExchange) => T): (f: FactExchange) => T {
  const cache = new Map<string, T>()
  return f => {
    if (!cache.has(f.exchangeId)) cache.set(f.exchangeId, read(f))
    return cache.get(f.exchangeId)!
  }
}

function sealRun(view: FactCustodyView, probe: FactExchange, axis: UnstampedAxis): FlowRun {
  const planes = memo(f => exchangeValuePlanes(view, f))
  const framing = memo(f => requestFraming(view, f))
  // An unstamped prior-run exchange orders only on the attested `single_timeline` axis; under `none` it never orders
  // (its own epoch, `prior-run:<exchangeId>`), and a mixed pair never orders on either axis (`view.before`).
  const followsStamped = (a: FactExchange, b: FactExchange): boolean =>
    a.hostOrder !== null && b.hostOrder !== null && view.before(a, b)
  return {
    probe,
    follows: (a, b) =>
      followsStamped(a, b) ||
      (axis === 'single_timeline' &&
        a.hostOrder === null &&
        b.hostOrder === null &&
        view.before(a, b)),
    followsStamped,
    refusal: (f, scope) =>
      isCleanWireRefusal(f, scope, envelopeOf(view, f)) &&
      (f.responseHeaders['set-cookie'] ?? '') === '' &&
      mintedHmacsOf(f).length === 0,
    planes,
    framing,
    hay: memo(f => {
      const response = planes(f).response
      const decoded = response.values.filter(v => v.role !== 'raw')
      const readings = (v: WirePlaneValue) => [v.value, ...percentReadings(v.value)]
      return {
        blind: response.kind === 'blind',
        values: decoded.flatMap(v => (v.role === 'value' ? readings(v) : [])).join(SEP),
        all: decoded.flatMap(readings).join(SEP),
        served: decoded.map(v => v.value).join(SEP),
      }
    }),
    // A control is not the prober: none of its carriers is ever subtracted.
    controlCoordinates: memo(
      c => new Set((presented(planes(c), framing(c), new Set()) ?? []).map(coordinate)),
    ),
    presentedTokens: memo(f => {
      const tokens = presented(planes(f), framing(f), new Set())
      return tokens === null ? null : new Set(tokens.map(t => t.token))
    }),
    safeRead: f => {
      const method = f.method.toUpperCase()
      const body = view.requestPayload(f)
      const empty = body.kind === 'none' || (body.kind === 'wire' && body.text === '')
      return (method === 'GET' || method === 'HEAD') && f.isReadOperation && empty
    },
    linksTarget: (u, hop) => {
      const response = planes(u).response
      if (response.kind !== 'complete') return false
      const pq = hop.pathAndQuery
      const decoded = percentDecodedOnce(pq)
      const paths = decoded === null ? [pq] : [pq, decoded]
      const targets = new Set([
        ...paths.map(p => `${hop.origin}${p}`),
        ...(u.origin === hop.origin ? paths : []),
      ])
      return response.values.some(v => v.role === 'value' && targets.has(v.value))
    },
  }
}

/** R2 subtraction of one presented token (the claimed object address: never a relay, never a credential plane). */
type SubjectDrop = (v: WirePlaneValue, token: string) => boolean
const NO_DROP: SubjectDrop = () => false

/** The request's presented tokens minus R8 framing and the subtracted `carriers` (`null`: the request is not whole). */
function presented(
  planes: ExchangeValuePlanes,
  framing: RequestFraming,
  carriers: ReadonlySet<string>,
  drop: SubjectDrop = NO_DROP,
): readonly Presented[] | null {
  if (planes.request.kind === 'blind') return null
  const out = new Map<string, Presented>()
  for (const v of planes.request.values) {
    if (v.role === 'raw' || carriers.has(carrierAt(v.plane, v.key))) continue
    const kept = v.plane === 'request_header' ? framing.get(v.key) : undefined
    for (const token of isCredentialCarrier(v) ? [v.value] : tokenReadings(v.value)) {
      if ((kept !== undefined && !kept.has(token)) || drop(v, token)) continue
      const t = { plane: v.plane, key: v.key, token }
      const at = coordinate(t)
      out.set(at, { ...t, asKey: (out.get(at)?.asKey ?? true) && v.role === 'key' })
    }
  }
  return [...out.values()]
}

/**
 * Carriers of `hop` whose every atom is the prober persona's own `pre_run_vault` atom and rode nowhere else on the run
 * (no other persona's vault, no non-prober request atom, no non-prober `Set-Cookie` transition).
 */
function vaultCarriers(
  input: HandleFlowInput,
  hop: FactExchange,
  foreign: ReadonlySet<WireBindingHmac>,
): ReadonlySet<string> {
  const { vault, probe } = input
  const persona = probe.actorPersona
  const custody = hop.wireAuthCustody
  if (vault.kind !== 'attested' || persona === null || custody === null) return new Set()
  const binding = custody.hostPersonaBinding
  if (binding.kind !== 'persona' || binding.personaHandle !== persona) return new Set()
  const own = new Set(vault.atomsByPersona.get(persona) ?? [])
  const otherVaults = new Set(
    [...vault.atomsByPersona].flatMap(([p, atoms]) => (p === persona ? [] : atoms)),
  )
  const byCarrier = new Map<string, WireBindingHmac[]>()
  for (const a of custody.wireCredentialAtoms) {
    const at = carrierAt(CARRIER_PLANE[a.carrier], a.name)
    byCarrier.set(at, [...(byCarrier.get(at) ?? []), a.valueHmac])
  }
  const out = new Set<string>()
  for (const [at, hmacs] of byCarrier)
    if (hmacs.every(h => own.has(h) && !otherVaults.has(h) && !foreign.has(h))) out.add(at)
  return out
}

/** A third-tenant control: authenticated, another tenant than victim and prober, cleanly denied, whole request. */
const isThirdTenantControl = (run: FlowRun, victimTenant: string, c: FactExchange): boolean =>
  !c.isAnonymous &&
  c.actorPersona !== null &&
  c.actorPersona !== run.probe.actorPersona &&
  c.tenant !== null &&
  c.tenant !== victimTenant &&
  c.tenant !== run.probe.tenant &&
  run.refusal(c, 'denied_or_not_found') &&
  run.planes(c).request.kind === 'complete'

/** A total order independent of input order (order itself is read only through the custody seal). */
const byExchangeId = (a: FactExchange, b: FactExchange): number =>
  a.exchangeId < b.exchangeId ? -1 : a.exchangeId > b.exchangeId ? 1 : 0

/** R2: the planes the probe's bound target ids leave (never a credential plane). */
const SUBJECT_PLANES: ReadonlySet<WirePlane> = new Set(['path', 'query', 'request_body'])
/** W1.7: the planes an anonymous redeemer hop presents a handle on (its request target and its cookie jar). */
const isRedeemPlane = (p: WirePlane): boolean => SUBJECT_PLANES.has(p) || p === 'cookie'

/** Raw request-path segments, split exactly as the value planes key them (index 0 precedes the leading `/`). */
const rawPathSegments = (f: FactExchange): readonly string[] => {
  const q = f.pathAndQuery.indexOf('?')
  return (q < 0 ? f.pathAndQuery : f.pathAndQuery.slice(0, q)).split('/')
}

/** R2: the path keys `1..k` where `hop`'s raw segments byte-match the anchor's own request path prefix. */
function anchorPathPrefix(hop: FactExchange, anchor: FactExchange): ReadonlySet<string> {
  const out = new Set<string>()
  if (hop.origin !== anchor.origin) return out
  const [a, h] = [rawPathSegments(anchor), rawPathSegments(hop)]
  if (a[0] !== h[0]) return out
  for (let i = 1; i < a.length && i < h.length && a[i] === h[i]; i++) out.add(`${i}`)
  return out
}

/** W1.7 A-1: RFC 9110 response fields naming the created / represented resource (§10.2.2, §8.7). */
// @syntactic-regex: RFC 9110 response header field names (protocol syntax, not app vocabulary).
const TARGET_HEADERS: readonly string[] = ['location', 'content-location']

/** W1.7 A-1: the last segment (raw, decoded) of the anchor's one same-origin `Location` / `Content-Location` value on a
 * complete response whose path (no query / fragment) byte-equals the probe's request path: it carried the target id. */
function anchorTargetSegments(
  run: FlowRun,
  anchor: FactExchange,
  probe: FactExchange,
): ReadonlySet<string> {
  const out = new Set<string>()
  if (run.planes(anchor).response.kind !== 'complete' || probe.origin !== anchor.origin) return out
  const probePath = rawPathSegments(probe).join('/')
  const headers = Object.entries(anchor.responseHeaders)
  for (const name of TARGET_HEADERS) {
    const values = headers.filter(([k]) => k.toLowerCase() === name).map(([, v]) => v)
    const value = values.length === 1 ? values[0]! : ''
    const path =
      value.startsWith('/') && !value.startsWith('//')
        ? value
        : value.startsWith(`${anchor.origin}/`)
          ? value.slice(anchor.origin.length)
          : null
    if (path === null || path.includes(',') || path.includes('?') || path.includes('#')) continue
    const last = path.split('/').at(-1) ?? ''
    if (path !== probePath || last === '') continue
    out.add(last)
    const decoded = percentDecodedOnce(last)
    if (decoded !== null && decoded !== '') out.add(decoded)
  }
  return out
}

/**
 * R2 b': every raw and decoded segment reading of the anchor's own request path, minus the probed object ids (those
 * leave a hop's path only prefix-aligned, {@link anchorPathPrefix}). Read off the wire path itself.
 */
function anchorPathSegments(
  planes: ExchangeValuePlanes,
  probedObjectIds: ReadonlySet<string>,
): ReadonlySet<string> {
  const out = new Set<string>()
  for (const v of planes.request.values)
    if (v.plane === 'path' && !probedObjectIds.has(v.value)) out.add(v.value)
  return out
}

/** Every exact decoded value of an exchange's whole sides (a blind side credits none: exemption polarity). */
function wholeValues(planes: ExchangeValuePlanes): ReadonlySet<string> {
  const out = new Set<string>()
  for (const side of [planes.request, planes.response])
    if (side.kind === 'complete')
      for (const v of side.values) if (v.role !== 'raw') out.add(v.value)
  return out
}

/**
 * The bearer handle-flow verdict of `input.probe`: `clear` (with the cone's exchange ids) when no issuer may have handed
 * the prober's principal state any value it presented, else the first veto in exchange-id order. `exchanges` must not repeat
 * the probe: a repeated exchange id makes the custody seal refuse (`unsealed`).
 */
export function traceCausalHandleFlow(input: HandleFlowInput): HandleFlowVerdict {
  const { probe, victimTenant, subject } = input
  const view = sealFactCustodyView([probe, ...input.exchanges])
  if (view === null) return { kind: 'veto', veto: { kind: 'unsealed' } }
  const run = sealRun(view, probe, input.unstampedAxis)
  const others = [...input.exchanges].sort(byExchangeId)
  const proberAtoms = new Set(atomHmacsOf(probe))
  const credentialLess = (f: FactExchange): boolean => f.isAnonymous && atomHmacsOf(f).length === 0
  // An anonymous probe's principal state is the credential-less jar (W1.5 b1.4).
  const principal = (f: FactExchange): boolean =>
    probe.isAnonymous
      ? f.isAnonymous
      : (probe.actorPersona !== null && f.actorPersona === probe.actorPersona) ||
        atomHmacsOf(f).some(h => proberAtoms.has(h))
  const issuers = others.filter(f => !principal(f))
  // W1.7 anonymous redeemer cone: an authenticated probe's cone also holds every credential-less hop not refused and
  // not provably after the probe (a fulfilled anonymous GET of a capability URL may bind the invitee sessionlessly).
  const anonRedeemers = probe.isAnonymous
    ? []
    : issuers.filter(
        f =>
          credentialLess(f) &&
          !run.refusal(f, 'client_rejection') &&
          !run.refusal(f, 'denied_or_not_found') &&
          !run.follows(probe, f),
      )
  const cone = [
    probe,
    ...others.filter(
      f => principal(f) && !run.refusal(f, 'client_rejection') && !run.follows(probe, f),
    ),
    ...anonRedeemers,
  ]
  const foreign = new Set(issuers.flatMap(f => [...atomHmacsOf(f), ...mintedHmacsOf(f)]))
  const controls = issuers.filter(c => isThirdTenantControl(run, victimTenant, c))
  // R2: the subject anchor counts only when it is one of the sealed exchanges (else no subtraction: fail closed).
  const anchor = others.find(f => f === subject.anchor) ?? null
  // W1.7 alias first sight: a bound id another non-principal exchange not provably after the anchor served (case-folded),
  // or may have served (a blind response), is not the anchor's own first-sight mint: it stays a presented value.
  const sightedElsewhere = (v: string, a: FactExchange): boolean =>
    issuers.some(e => {
      if (e === a || run.follows(a, e)) return false
      const hay = run.hay(e)
      return hay.blind || occursHandle(v.toLowerCase(), hay.all.toLowerCase())
    })
  const anchorIds =
    anchor === null
      ? new Set<string>()
      : (() => {
          const carried = new Set([
            ...wholeValues(run.planes(anchor)),
            ...anchorTargetSegments(run, anchor, probe),
          ])
          return new Set(
            [...subject.probedObjectIds].filter(
              v => carried.has(v) && !sightedElsewhere(v, anchor),
            ),
          )
        })()
  const anchorSegments =
    anchor === null
      ? new Set<string>()
      : anchorPathSegments(run.planes(anchor), subject.probedObjectIds)
  const dropOf = (hop: FactExchange): SubjectDrop => {
    if (anchor === null) return NO_DROP
    const prefix = anchorPathPrefix(hop, anchor)
    // R2 b' and the bound ids address the claimed object on the probe only: any other cone hop is a relay, so an
    // anchor-path value it presents (a keyed parent's join code redeemed at `/join/<code>`) stays presented.
    const onProbe = hop === probe
    const segments = onProbe && hop.origin === anchor.origin ? anchorSegments : new Set<string>()
    const ids = onProbe ? anchorIds : new Set<string>()
    return (v, token) =>
      (v.plane === 'path' && (prefix.has(v.key) || segments.has(token))) ||
      (SUBJECT_PLANES.has(v.plane) && ids.has(token))
  }
  // R3: whoever may have presented a token before an issuer acted (the cone and the credential-less jar).
  const presenters = [...cone, ...others.filter(f => credentialLess(f) && !cone.includes(f))]
  const knownBefore = (token: string, issuer: FactExchange): boolean =>
    presenters.some(
      x =>
        (x === probe ? run.followsStamped : run.follows)(x, issuer) &&
        run.presentedTokens(x)?.has(token) === true,
    )
  const reads: DischargeReads = {
    follows: run.follows,
    refused: f => run.refusal(f, 'denied_or_not_found'),
    credentialLess,
    servedWhole: (f, token) => {
      const hay = run.hay(f)
      return !hay.blind && occursHandle(token, hay.served)
    },
    safeRead: run.safeRead,
    linksTarget: run.linksTarget,
  }
  // W1.7 naive control: a control whose own tenant was (or may have been) served a matched value (case-folded) by an
  // exchange not provably after the control already knew it, so its denial says nothing about that value.
  const sealed = [probe, ...others]
  const naive = (c: FactExchange, matched: readonly Presented[]): boolean =>
    !sealed.some(e => {
      if (e === c || e.tenant !== c.tenant || run.follows(c, e)) return false
      const hay = run.hay(e)
      const all = hay.all.toLowerCase()
      return hay.blind || matched.some(t => occursHandle(t.token.toLowerCase(), all))
    })
  const anon = new Set(anonRedeemers)
  for (const hop of cone) {
    const all = presented(
      run.planes(hop),
      run.framing(hop),
      vaultCarriers(input, hop, foreign),
      dropOf(hop),
    )
    // An anonymous redeemer presents only handle-shaped values on its request-target and cookie planes.
    const tokens = anon.has(hop)
      ? (all?.filter(t => isRedeemPlane(t.plane) && isHandleShaped(t.token)) ?? null)
      : all
    const discharged = (token: Presented, issuer: FactExchange): boolean =>
      knownBefore(token.token, issuer) || publicBeforeIssue(reads, token, hop, issuers)
    const eligible = (issuer: FactExchange, matched: readonly Presented[]) =>
      controls.filter(c => run.follows(issuer, c) && naive(c, matched)).map(run.controlCoordinates)
    const veto = hopVeto(run, hop, tokens, issuers, eligible, discharged)
    if (veto !== null) return { kind: 'veto', veto }
  }
  return { kind: 'clear', cone: cone.map(f => f.exchangeId) }
}

/** The first issuer whose response may have handed `hop` a presented value no discharge clears. */
function hopVeto(
  run: FlowRun,
  hop: FactExchange,
  tokens: readonly Presented[] | null,
  issuers: readonly FactExchange[],
  controlsFor: (issuer: FactExchange, matched: readonly Presented[]) => ReadonlySet<string>[],
  discharged: (token: Presented, issuer: FactExchange) => boolean,
): HandleFlowVeto | null {
  // W1.7: `sent_after_probe` orders the probe on sealed host spans only (never by raw fact-log order).
  const precedes = hop === run.probe ? run.followsStamped : run.follows
  for (const issuer of issuers) {
    // `hop_precedes_issuer` / `sent_after_probe`, the clean-denial issuer, and an anonymous redeemer's own response.
    if (issuer === hop || precedes(hop, issuer) || run.refusal(issuer, 'denied_or_not_found'))
      continue
    const ids = { issuer: issuer.exchangeId, hop: hop.exchangeId }
    if (tokens === null) return { kind: 'blind_hop', ...ids }
    const hay = run.hay(issuer)
    const matched = (
      hay.blind ? tokens : tokens.filter(t => occursHandle(t.token, t.asKey ? hay.values : hay.all))
    ).filter(t => !discharged(t, issuer))
    if (matched.length === 0) continue
    // `control_ablated_token`: ONE naive control sent after the issuer presented the whole match.
    const eligible = controlsFor(issuer, matched)
    if (eligible.some(at => matched.every(t => at.has(coordinate(t))))) continue
    // Cite the first matched value no eligible control presented (else the first matched value).
    const unablated = matched.find(t => !eligible.some(at => at.has(coordinate(t))))
    const { plane, key, token } = unablated ?? matched[0]!
    return {
      kind: hay.blind ? 'blind_issuer' : 'issued_handle',
      ...ids,
      token: { plane, key, token },
    }
  }
  return null
}
