/**
 * Pure protocol-decoded readback views shared by the `protocol-state` oracles (sync, zero-I/O, fail-closed).
 *
 * C60-S5B: an arm's request body, response body and host order stamps are read only through one sealed `EvidenceView`
 * (`protocol_state_arms`). Raw wire text wins over the host's pre-parsed records, so a readback body cut at the capture
 * boundary (declared `Content-Length` exceeds the kept bytes), a body repeating a JSON key, or a request body whose
 * folded record hides a second operation reading never decodes: it is unobserved, never credited.
 */
import type { AttestedExchangeRef } from '../../../shared/brands.ts'
import type { HostArmIdentity } from '../../core/ports/arm-identity-port.ts'
import { decodeHtmlCharRefs } from '../../core/http/html-char-refs.ts'
import { htmlAttributeOf, htmlTokens } from '../../core/http/html-wire-codec.ts'
import { extractNextActionFlightData } from '../../core/http/next-flight.ts'
import {
  decodeProtocolResponse,
  isBatchOperation,
  type DecodedOperation,
} from '../../protocol/operation-ir.ts'
import { sealLiveEvidenceView } from '../evidence-view/seal.ts'
import type {
  EvidenceView,
  ResponseHeaderCutCustody,
  TimelineEpoch,
} from '../evidence-view/types.ts'
import { armIdentityOfRecord } from '../support/arm-identity-relation.ts'
import { DENIED_BODY_EQUAL, type DeniedControlBody } from '../support/request-plane-diffs.ts'
import {
  foldUnreservedEscapes,
  sameTargetExceptValue,
  type EvidenceBindingRequirement,
  type SealedRequestPlanes,
} from '../support/evidence-binding.ts'
import { isObservedOperation, requestOperation } from '../support/observed-operation.ts'
import { envelopeReadingAdmits, readEnvelope } from '../support/protocol-state-arms-view.ts'
import { exchangeIsPostRedirectGet, type OutcomePolarity } from '../support/typed-outcome.ts'
import * as H from './protocol-state-helpers.ts'
import { decodeOp } from './protocol-state-mass-premise.ts'

/** Readback arm + wire headers, lossless raw bodies and host order stamps for the sealed view (tRPC, GraphQL, Flight). */
export interface ProtocolReadArm extends H.ProtocolExchange, ResponseHeaderCutCustody {
  /** The recorded request header plane; absent = unrecorded (an unobserved plane, never an empty one). */
  readonly requestHeaders?: Readonly<Record<string, string>>
  readonly responseHeaders?: Readonly<Record<string, string>>
  /** The wire request body as sent (repeated JSON keys intact); it wins over the folded `requestJson` record. */
  readonly requestBody?: string
  readonly responseBody?: string
  /** Prove-host event-order stamps (`prove-host-order.ts`); absent or `null` = unstamped (never fabricated). */
  readonly sentOrder?: number | null
  readonly doneOrder?: number | null
  /**
   * Host-attested factor carrier header name(s) this arm presents beyond its probe (a step-up wrong-factor control's
   * one wire-attested factor header, `stepUpFactorTwinOf`); absent = none. They ride this arm's credential plane as
   * attested custody, the only header a `denied_control` may add (`credentialPlaneMatch` `control_subset`).
   */
  readonly attestedFactorHeaders?: readonly string[]
  /**
   * Host-attested factor body field(s) (RFC 6901 pointers) a step-up wrong-factor control presents beyond its probe
   * (`stepUpFactorTwinOf` `field`); absent = none. The only body fields a `factor_added` denied control may add.
   */
  readonly attestedFactorFields?: readonly string[]
  /**
   * The broker's sealed egress identity of the arm (arm-identity W1 R3 Part B: required). `null` = the host recorded
   * none (never binds); only the KIS decoder's version-gated `legacy_pre_w1` marker reads as a pre-W1 legacy record.
   */
  readonly armIdentity: Readonly<HostArmIdentity> | null
}
export type ReadArm = ProtocolReadArm | null | undefined

/** An arm's own wire planes without its egress identity: the decode / seal readers that never pair two arms. */
type WireReadArm = Omit<ProtocolReadArm, 'armIdentity'>

/** Same-operation identity + decoded data body. */
export interface ReadView {
  readonly key: string
  readonly payload: unknown
}

/** Canonical raw query of a request target: pairs stably sorted by key (duplicates and their order kept), `''` if none. */
function canonicalQuery(pathAndQuery: string): string {
  const q = pathAndQuery.indexOf('?')
  if (q < 0) return ''
  const pairs = pathAndQuery
    .slice(q + 1)
    .split('&')
    .map(foldUnreservedEscapes)
  const key = (p: string) => p.split('=', 1)[0]!
  return pairs.sort((a, b) => (key(a) < key(b) ? -1 : key(a) > key(b) ? 1 : 0)).join('&')
}

/**
 * C-BIND-2 shared-mapper operation rejects, spread into each control-binding oracle's table: a decoded contradiction
 * refutes, an undecoded (sentinel / repeated-key) operation is missing evidence.
 */
export const OPERATION_REJECTS = {
  operation_unbound: ['bound_operation', 'A control ran a different decoded operation.'],
  operation_unobserved: ['observed_operation_fact', 'A control operation was not decoded.'],
} as const

const OTHER_BODY = Object.freeze({ kind: 'other_body' } as const)

/**
 * c60-fce987ea7f G3: `ctrl` is a control arm of `probe` (`denied_control`: same origin, method, path and query; every
 * non-credential header the probe carries; for a `same`-principal control every credential and selector cookie too,
 * an anonymous control dropping them), neither a batch. c60-8c7ee98750: its body and decoded arguments are the probe's
 * by `body` (default `equal`: every key and value, nothing added, whatever its credential custody). The decoded
 * operation binds separately (`armOperation`); a route match alone never binds.
 */
export function controlArmBound(
  probe: ProtocolReadArm,
  ctrl: ProtocolReadArm,
  principal: 'same' | 'credential_free' | 'other' | 'caller_bound',
  body: DeniedControlBody = DENIED_BODY_EQUAL,
): boolean {
  if (decodeOp(probe).isBatch || decodeOp(ctrl).isBatch) return false
  return sameTargetExceptValue(armPlanes(probe), armPlanes(ctrl), {
    kind: 'denied_control',
    principal,
    body,
  })
}

/**
 * `ctrl` is the accepted same-origin `validCsrfControl` of the cross-origin `probe` (`csrf_valid_control`: the
 * `controlArmBound` `same` pairing with the browser-ambient framing a same-origin page adds left free). Never for a
 * denied control.
 */
export function csrfValidControlBound(probe: ProtocolReadArm, ctrl: ProtocolReadArm): boolean {
  if (decodeOp(probe).isBatch || decodeOp(ctrl).isBatch) return false
  return sameTargetExceptValue(armPlanes(probe), armPlanes(ctrl), CSRF_VALID_CONTROL)
}

const CSRF_VALID_CONTROL = Object.freeze({ kind: 'csrf_valid_control' } as const)

/**
 * c60-8c7ee98750: `unauth` is the CSRF unauth control of `probe`: a credential-free arm (`anonymous`: a sealed session
 * never binds) sending the probe's own body apart from its `canary` slots (`canary_leaves`), plus only the additions
 * the anonymous replay of the accepted `valid` control keeps verbatim.
 */
export function csrfUnauthControlBound(
  probe: ProtocolReadArm,
  unauth: ProtocolReadArm,
  valid: ProtocolReadArm,
  canary: string,
): boolean {
  const replayOf = armPlanes(valid).body
  return controlArmBound(probe, unauth, 'credential_free', {
    kind: 'canary_leaves',
    canary,
    replayOf,
  })
}

/** c60-fce987ea7f G2: `benign` writes `probe`'s exact target (every plane, credentials included) with another body. */
export const benignWriteBound = (probe: ProtocolReadArm, benign: ProtocolReadArm): boolean =>
  sameTargetExceptValue(armPlanes(probe), armPlanes(benign), OTHER_BODY)

/** BH51 `operation` requirement: the control decodes, from its sealed raw request body, to the probe's own operation. */
export const armOperation = (
  probe: WireReadArm,
  ctrl: WireReadArm,
): EvidenceBindingRequirement => ({
  dimension: 'operation',
  claim: sealedOperation(probe, sealArm(probe)),
  citation: sealedOperation(ctrl, sealArm(ctrl)),
})

const ARM_EPOCH: TimelineEpoch = Object.freeze({ id: 'protocol-state-arm' })

/** One arm sealed in its own view. */
interface SealedArm {
  readonly view: EvidenceView
  readonly ref: AttestedExchangeRef
}

/** One arm sealed alone (`null` = unsealable: unsequenced, status-less, or an id the sealer rejects). */
function sealArm(ex: WireReadArm): SealedArm | null {
  let view: EvidenceView
  try {
    view = sealLiveEvidenceView({
      kind: 'protocol_state_arms',
      epoch: ARM_EPOCH,
      custody: 'legacy_host_window',
      exchanges: [ex],
    })
  } catch (err) {
    if (err instanceof TypeError) return null
    throw err
  }
  const ref = view.ref(ex.exchangeId)
  return 'kind' in ref ? null : { view, ref }
}

/** The arm's operation decoded from its sealed raw request body (`null` = unobserved: unsealable or a lossy body). */
function sealedOperation(ex: WireReadArm, s: SealedArm | null): DecodedOperation | null {
  const body = s ? s.view.rawBodyText(s.ref, 'request') : null
  if (!s || !body || ('kind' in body && body.suffix !== 'envelope_absent')) return null
  return requestOperation({
    origin: ex.origin,
    method: ex.method,
    pathAndQuery: ex.pathAndQuery,
    requestHeaders: ex.requestHeaders ?? null,
    ...('kind' in body ? {} : { requestBody: s.view.read(body) }),
  })
}

/** The sealed response: complete raw text plus its JSON (`undefined` = not JSON); `null` = unobserved or two readings. */
function sealedResponse(s: SealedArm): { readonly text: string; readonly json: unknown } | null {
  const raw = s.view.rawBodyText(s.ref, 'response')
  if ('kind' in raw) return null
  const walk = s.view.walkPayload(s.ref, 'response', null)
  if (walk.kind === 'unwalked' && walk.fact.kind === 'contradicted') return null
  const json = s.view.responseJson(s.ref)
  return { text: s.view.read(raw), json: 'kind' in json ? undefined : s.view.read(json) }
}

/**
 * Read view: REST GET (keyed by path plus canonical query, so every readback reads the same object; JSON or Flight row)
 * or non-batch tRPC / GraphQL `query` `dataPayload` (keyed by operation plus canonical args).
 */
function readView(ex: WireReadArm, t: H.Target): ReadView | null {
  const s = sealArm(ex)
  const d = sealedOperation(ex, s)
  if (!s || !isObservedOperation(d) || !d.isReadOperation || isBatchOperation(d)) return null
  const res = sealedResponse(s)
  if (d.transport === 'rest') {
    if (!H.isGet(t)) return null
    const flight =
      res && res.json === undefined
        ? extractNextActionFlightData(ex.responseHeaders, res.text, t.origin)
        : undefined
    const key = `rest\u0001${t.origin}\u0001${t.path}\u0001${canonicalQuery(ex.pathAndQuery)}`
    return { key, payload: res?.json ?? flight }
  }
  if (d.transport !== 'graphql' && d.transport !== 'trpc') return null
  const decoded =
    res &&
    decodeProtocolResponse(d, {
      status: s.view.read(s.view.status(s.ref)),
      headers: ex.responseHeaders ?? {},
      body: res.text,
      ...(res.json !== undefined ? { json: res.json } : {}),
    })
  const key = `${d.transport}\u0001${t.origin}\u0001${d.operationKey}\u0001${H.canonicalJson(d.args)}`
  return { key, payload: decoded?.outcome === 'ok' ? decoded.dataPayload : undefined }
}

/**
 * Every sealed request plane of one arm: its sealed raw request body (`''` = none on the wire, `null` = cut / lossy /
 * unsealable), its header plane (c60-fce987ea7f G5 / c60-cd586bcd7f: a `null` or absent header record is unobserved,
 * `null`, never an empty plane), and its recorded broker egress identity.
 */
function armPlanes(ex: ProtocolReadArm): SealedRequestPlanes {
  const s = sealArm(ex)
  const raw = s ? s.view.rawBodyText(s.ref, 'request') : null
  const body =
    !s || !raw
      ? null
      : 'kind' in raw
        ? raw.suffix === 'envelope_absent'
          ? ''
          : null
        : s.view.read(raw)
  return {
    origin: ex.origin,
    method: ex.method,
    pathAndQuery: ex.pathAndQuery,
    // r305-pmr-6e0df3405a6e review / c60-cd586bcd7f: a `null` or absent header record is an unobserved plane (fails
    // closed), never an empty one. c60-96d53360f6: only host-attested factor carriers are custody; any other added
    // header stays a selector mismatch.
    headers:
      ex.requestHeaders === undefined || (ex.requestHeaders as unknown) === null
        ? null
        : {
            requestHeaders: ex.requestHeaders,
            attestedAuthHeaders: ex.attestedFactorHeaders ?? [],
          },
    body,
    // Every live arm builder stamps the arm's recorded identity; only an identity-less record format (a corpus
    // fixture predating W1) reads as its explicit pre-W1 record (`armIdentityOfRecord`).
    armIdentity: armIdentityOfRecord(ex.armIdentity),
  }
}

/**
 * Same-operation, same-origin readback views keyed on the decoded read (`null` otherwise). The key is no request
 * binding on its own: {@link readGroupBinding}, the one exported reader, binds every arm's planes.
 */
function readViews(
  arms: readonly ProtocolReadArm[],
  targets: readonly H.Target[],
  origin: string,
): ReadView[] | null {
  const views = arms.map((a, i) =>
    targets[i]!.origin === origin ? readView(a, targets[i]!) : null,
  )
  if (views.some(v => !v || v.key !== views[0]!.key)) return null
  return views as ReadView[]
}

/**
 * Who reads a readback group: `one_principal` (every arm the first arm's principal: `none`), or `session_transition`
 * (a login-stage group straddling a host-attested session transition whose oracle binds each reader's session itself:
 * `transition_read`).
 */
export type ReadGroupReaders = 'one_principal' | 'session_transition'

/**
 * Keyed readback views (`null` = not one decoded read) plus whether every arm repeats the first arm's read on every
 * sealed request plane (`bound`). An oracle may report an unbound group at its own pinned stage; it never credits one.
 */
export function readGroupBinding(
  arms: readonly ProtocolReadArm[],
  targets: readonly H.Target[],
  origin: string,
  readers: ReadGroupReaders,
): { readonly views: ReadView[]; readonly bound: boolean } | null {
  const views = readViews(arms, targets, origin)
  const first = armPlanes(arms[0]!)
  const variation = readers === 'one_principal' ? REPEATED_READ : TRANSITION_READ
  // pmr-6e0df3405a6e: every arm binds on its own recorded planes; a selector header seen on one side only never binds.
  const bound = arms.every(a => sameTargetExceptValue(first, armPlanes(a), variation))
  return views && { views, bound }
}

const REPEATED_READ = Object.freeze({ kind: 'none' } as const)
const TRANSITION_READ = Object.freeze({ kind: 'transition_read' } as const)

/** {@link readGroupBinding} whose every arm is plane-bound (`null` otherwise). */
export function readGroup(
  arms: readonly ProtocolReadArm[],
  targets: readonly H.Target[],
  origin: string,
  readers: ReadGroupReaders,
): ReadView[] | null {
  const g = readGroupBinding(arms, targets, origin, readers)
  return g?.bound ? g.views : null
}

/**
 * The decoded data payload one readback arm exposes to the oracles (the coordinate space every read path param is
 * resolved in: REST JSON body, GraphQL `data`, tRPC `result.data`); `undefined` when it is not a decodable read.
 */
export function readbackPayloadOf(ex: WireReadArm | null | undefined): unknown {
  const t = H.targetOf(ex)
  return ex && t ? readView(ex, t)?.payload : undefined
}

/** Trims RFC 9110 optional whitespace (`SP` / `HTAB`) at edges only, leaving `\r` / `\n` visible to URI validation. */
function trimHttpOws(s: string): string {
  let [l, r] = [0, s.length]
  while (l < r && (s[l] === ' ' || s[l] === '\t')) l += 1
  while (r > l && (s[r - 1] === ' ' || s[r - 1] === '\t')) r -= 1
  return s.slice(l, r)
}

/** A UTF-16 unit outside whitespace / controls / DEL, comma (folded header list) and backslash. */
const isLocationUriUnit = (c: number): boolean => c > 0x20 && c !== 0x7f && c !== 0x2c && c !== 0x5c
/** Single URI-reference: non-empty and every UTF-16 unit passes `isLocationUriUnit`. */
const isSingleLocationUri = (loc: string): boolean =>
  loc !== '' &&
  Array.from({ length: loc.length }, (_, i) => loc.charCodeAt(i)).every(isLocationUriUnit)

/** Strips Next.js's optional trailing `;push` / `;replace` mode suffix from `x-action-redirect` (zero regexes). */
function stripActionRedirectMode(raw: string): string {
  const trimmed = trimHttpOws(raw)
  const lower = trimmed.toLowerCase()
  if (lower.endsWith(';replace')) return trimHttpOws(trimmed.slice(0, -';replace'.length))
  if (lower.endsWith(';push')) return trimHttpOws(trimmed.slice(0, -';push'.length))
  return trimmed
}

/** Resolves one single-URI redirect target against the exchange's effective request URI on its own http(s) origin. */
function resolveSameOriginLocation(
  raw: string,
  originRaw: string,
  pathAndQuery: string,
): string | null {
  const loc = trimHttpOws(raw)
  if (!isSingleLocationUri(loc) || !pathAndQuery.startsWith('/')) return null
  let origin: URL, request: URL, target: URL
  try {
    origin = new URL(originRaw.trim())
    request = new URL(pathAndQuery, origin)
    target = new URL(loc, request)
  } catch {
    return null
  }
  if (
    (origin.protocol !== 'http:' && origin.protocol !== 'https:') ||
    request.origin !== origin.origin ||
    target.origin !== origin.origin
  )
    return null
  return target.href
}

/**
 * ORACLE-SHAPE-B2 accepted write: a folded-`ok` exchange without a failure envelope, or a Post-Redirect-Get bounce
 * (`exchangeIsPostRedirectGet`: same-origin `302` / `303`, never a login / SSO sink) read from its ONE sealed
 * `Location` value resolved against the effective request URI (a repeated / comma-folded / control-char / unrecorded
 * `Location`, a structured failure body, a conflicting auth `x-action-redirect`, or an unsealable arm is not accepted).
 * Acceptance never proves persistence: every caller still demands the strictly-ordered before-absent -> write ->
 * after-present readback delta. `credit` needs a body that reads clean; `veto` ("may have been accepted") refuses only a
 * body that is an exact data-free refusal.
 */
export function writeAccepted(ex: H.ProtocolExchange, polarity: OutcomePolarity): boolean {
  if (H.accepted(ex, polarity)) return true
  if (!envelopeReadingAdmits(readEnvelope(ex.responseJson), polarity)) return false
  const s = sealArm(ex)
  const location = s ? s.view.wireHeaders(s.ref, 'response', 'location') : null
  const actionRedirect = s ? s.view.wireHeaders(s.ref, 'response', 'x-action-redirect') : null
  if (
    !s ||
    !location ||
    'kind' in location ||
    location.length !== 1 ||
    !actionRedirect ||
    'kind' in actionRedirect ||
    actionRedirect.length > 1
  )
    return false
  const raw = s.view.rawBodyText(s.ref, 'response')
  if ('kind' in raw) {
    if (raw.suffix !== 'envelope_absent') return false
  } else {
    const walk = s.view.walkPayload(s.ref, 'response', null)
    if (walk.kind === 'unwalked' && walk.fact.kind === 'contradicted') return false
    const json = s.view.responseJson(s.ref)
    if (!('kind' in json) && !envelopeReadingAdmits(readEnvelope(s.view.read(json)), polarity))
      return false
  }
  const resolved = resolveSameOriginLocation(s.view.read(location[0]!), ex.origin, ex.pathAndQuery)
  if (resolved === null) return false
  const status = s.view.read(s.view.status(s.ref))
  const isPrg = (href: string) =>
    exchangeIsPostRedirectGet({
      status,
      origin: ex.origin,
      pathAndQuery: ex.pathAndQuery,
      responseHeaders: { location: href },
    })
  if (!isPrg(resolved)) return false
  if (actionRedirect.length === 1) {
    const actionHref = resolveSameOriginLocation(
      stripActionRedirectMode(s.view.read(actionRedirect[0]!)),
      ex.origin,
      ex.pathAndQuery,
    )
    if (actionHref === null || !isPrg(actionHref)) return false
  }
  return true
}

/** Sentinel start tag spliced into a COPY of a body: the shared tokenizer emits it as a tag only from the data state. */
const PROBE_TAG = 'kovo-readback-text-probe'
const isHtmlSpace = (c: string | undefined): boolean =>
  c === ' ' || c === '\t' || c === '\n' || c === '\r' || c === '\f'
const isAsciiLetter = (c: string | undefined): boolean =>
  c !== undefined && ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'))
const isAsciiDigit = (c: string | undefined): boolean => c !== undefined && c >= '0' && c <= '9'
const isPlainCanaryChar = (c: string): boolean =>
  isAsciiLetter(c) || isAsciiDigit(c) || c === '-' || c === '_'

/**
 * Canary-check decode for plain `[A-Za-z0-9_-]` canaries: the canonical WHATWG decoder's single browser pass (exact
 * named references incl. `&lowbar;` / `&UnderBar;`, numeric references with any leading zeros, `;` optional). Exactly
 * one pass: a double-encoded `&amp;#...;` renders literally in a browser, so it never hides (or vetoes) a canary.
 */
const decodeHtmlCanaryRefs = (raw: string): string => decodeHtmlCharRefs(raw, 'attribute')

/** Where a sentinel spliced at `at` tokenizes (`html-wire-codec.ts`): `data` (outside `<template>`), `inert`, `none`. */
function probeAt(html: string, at: number): 'data' | 'inert' | 'none' {
  const spliced = `${html.slice(0, at)}<${PROBE_TAG}>${html.slice(at)}`
  const hit = htmlTokens(spliced).find(t => t.kind === 'tag' && t.name === PROBE_TAG)
  return !hit ? 'none' : hit.inTemplate ? 'inert' : 'data'
}

/** `at` sits inside an unclosed or enclosing foreign-content `<![CDATA[...]]>` span. */
function inCdata(html: string, at: number): boolean {
  const cdata = html.lastIndexOf('<![CDATA[', at)
  if (cdata === -1) return false
  const cdataEnd = html.indexOf(']]>', cdata + 9)
  return cdataEnd === -1 || cdataEnd > at
}

/** `gt` (`html[gt] === '>'`) closes a real non-template HTML start tag (never a comment / bogus comment / PI / CDATA). */
function closesStartTag(html: string, gt: number): boolean {
  const spliced = `${html.slice(0, gt)} "" ${PROBE_TAG}${html.slice(gt)}`
  return htmlTokens(spliced).some(t => !t.inTemplate && htmlAttributeOf(t, PROBE_TAG) !== undefined)
}

/** `gt` (`html[gt] === '>'`) closes a real HTML end tag (`</name>`) opened in the data state outside CDATA. */
function closesEndTag(html: string, gt: number): boolean {
  let k = gt - 1
  while (k >= 0 && isHtmlSpace(html[k])) k -= 1
  const nameEnd = k + 1
  while (k >= 0 && !isHtmlSpace(html[k]) && html[k] !== '/' && html[k] !== '<' && html[k] !== '>')
    k -= 1
  const nameStart = k + 1
  return (
    nameEnd > nameStart &&
    k >= 1 &&
    html[k] === '/' &&
    html[k - 1] === '<' &&
    isAsciiLetter(html[nameStart]) &&
    !inCdata(html, k - 1) &&
    probeAt(html, k - 1) === 'data'
  )
}

/**
 * One raw occurrence of `canary` is a WHOLE WHATWG text node: it sits in the data state outside `<template>` and
 * foreign-content `<![CDATA[...]]>`, and only HTML whitespace separates it from a real HTML start/end tag `>` before
 * it (never a comment `<!-- -->`, bogus comment, PI, or CDATA `]]>`, and never literal text) and a tag open (`<` +
 * letter, or `</` + letter) after it. Attribute values, comments, RCDATA / RAWTEXT bodies and a canary inside a
 * longer text run (including React SSR comment-split flash sentences) never count.
 */
function wholeTextNodeAt(html: string, at: number, end: number): boolean {
  if (inCdata(html, at)) return false
  let [l, r] = [at, end]
  while (l > 0 && isHtmlSpace(html[l - 1])) l -= 1
  while (isHtmlSpace(html[r])) r += 1
  const next = html[r + 1] === '/' ? html[r + 2] : html[r + 1]
  const tagOpen = html[r] === '<' && isAsciiLetter(next)
  return (
    l > 0 &&
    html[l - 1] === '>' &&
    tagOpen &&
    probeAt(html, at) === 'data' &&
    probeAt(html, l - 1) === 'none' &&
    (closesStartTag(html, l - 1) || closesEndTag(html, l - 1))
  )
}

/**
 * ORACLE-SHAPE-B2 HTML readback canary (`[]` = not credited): the raw offsets of the first whole text node holding
 * `canary` ({@link wholeTextNodeAt}). Fails closed when the canary is not plain `[A-Za-z0-9_-]` (raw text would differ
 * from decoded text), the body already names the sentinel, a char-referenced spelling hides an occurrence, or any form
 * control echoes it (`value` attribute / `<textarea>` body: reflected old input, never persisted state).
 */
function htmlTextNodeCanary(html: string, canary: string): string[] {
  if (![...canary].every(isPlainCanaryChar) || html.toLowerCase().includes(PROBE_TAG)) return []
  const raw = html.split(canary).length
  if (decodeHtmlCanaryRefs(html).split(canary).length !== raw) return []
  const echo = htmlTokens(html).some(t =>
    [htmlAttributeOf(t, 'value'), t.kind === 'rawText' && t.name === 'textarea' ? t.text : ''].some(
      v => v !== undefined && decodeHtmlCanaryRefs(v).includes(canary),
    ),
  )
  if (echo) return []
  for (let at = html.indexOf(canary); at !== -1; at = html.indexOf(canary, at + 1))
    if (wholeTextNodeAt(html, at, at + canary.length)) return [`html_text_node@${at}`]
  return []
}

/** A sealed readback response: complete raw text (`''` = no body), its JSON (`undefined` = not JSON), and `text/html`. */
interface ReadbackBody {
  readonly text: string
  readonly json: unknown
  readonly isHtml: boolean
}

/**
 * K3: no object anywhere in `json` is a structured-failure envelope (`{"success":false}`, a nested `error`, ...), walked
 * with an explicit stack so the whole decoded tree is read (no depth ceiling: a parsed document is finite).
 */
function failureFree(json: unknown): boolean {
  const stack: unknown[] = [json]
  while (stack.length > 0) {
    const node = stack.pop()
    if (node === null || typeof node !== 'object') continue
    if (!envelopeReadingAdmits(readEnvelope(node), 'credit')) return false
    for (const v of Object.values(node)) stack.push(v)
  }
  return true
}

/**
 * ORACLE-SHAPE-B2 canary delta of a strictly-ordered before / after readback pair on one reader: the after canary
 * coordinates (JSON leaf paths; when BOTH bodies are non-blank non-JSON `text/html`, one whole HTML text node), else
 * the reject code. K3: a JSON array readback credits only when BOTH bodies are non-HTML JSON arrays, the after one
 * non-empty, and no nested object is a failure envelope; its canary must be an exact leaf (never a substring). The
 * before body never carries the canary (raw, char-referenced or in its JSON) and a JSON pair must change. Reflection
 * by the readbacks' own requests stays the caller's veto.
 */
export function canaryReadbackDelta(
  before: ReadbackBody,
  after: ReadbackBody,
  canary: string,
): readonly string[] | 'readback_failed' | 'canary_preexisting' | 'state_not_persisted' {
  const html = [before, after].every(r => r.isHtml && r.json === undefined && r.text.trim() !== '')
  const list =
    !html &&
    [before, after].every(r => !r.isHtml && Array.isArray(r.json) && failureFree(r.json)) &&
    (after.json as readonly unknown[]).length > 0
  if (
    !html &&
    !list &&
    (!H.isSubstantiveObject(after.json) ||
      before.isHtml ||
      after.isHtml ||
      (before.json === undefined && before.text.trim() !== ''))
  )
    return 'readback_failed'
  const beforeJson = H.canonicalJson(before.json)
  const carried = [beforeJson, before.text, decodeHtmlCanaryRefs(before.text)]
  if (carried.some(t => t.includes(canary))) return 'canary_preexisting'
  const paths = html ? htmlTextNodeCanary(after.text, canary) : H.leafPathsEqual(after.json, canary)
  const changed = html || beforeJson !== H.canonicalJson(after.json)
  return paths.length > 0 && changed ? paths : 'state_not_persisted'
}
