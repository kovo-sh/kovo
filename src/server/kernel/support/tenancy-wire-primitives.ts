/**
 * Tenancy wire primitives (k2): the sealed-view reads every tenancy oracle shares. A fact transcript is sealed once
 * ({@link sealFactTranscript}); request bodies, address surfaces and object touches are read only through that view; and
 * {@link exchangeMentions} / {@link exchangeShowsMention} scan an exchange's host-recorded planes for an id under the custody
 * matching documented on them (veto vs. credit reading). Pure, deterministic, zero I/O; never imports a k3 oracle.
 */
import { sealLiveEvidenceView } from '../evidence-view/seal.ts'
import type { EvidenceView } from '../evidence-view/types.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import { victimPrivateObjectHandle } from './entity-handle.ts'
import type { RecordedRequest } from './evidence-binding.ts'
import type { PrincipalCustodyKey } from './first-sight.ts'
import { extractRequestAddressSurface, touchOf, type ObjectTouch } from './object-address.ts'
import { foldRequestHeaders, type AddressRequest } from './object-address-planes.ts'
import { readRequestWireBody, requestWireJson } from './typed-outcome.ts'
import { MAX_WIRE_BODY_CHARS } from '../wire-leaves.ts'

const CUSTODY_EPOCH = Object.freeze({ id: 'tenancy-fact-transcript' })
/**
 * C60-S6G: one legacy host-window EvidenceView of `fs` (`null` when the seal refuses it: an empty, duplicate or
 * unsequenced id). Raw bodies and order are read only through it, never from raw custody fields.
 */
export function sealFactTranscript(fs: readonly FactExchange[]): EvidenceView | null {
  try {
    return sealLiveEvidenceView({
      kind: 'fact_exchanges',
      epoch: CUSTODY_EPOCH,
      custody: 'legacy_host_window',
      exchanges: fs,
    })
  } catch (err) {
    if (err instanceof TypeError) return null
    throw err
  }
}
/** A sealed request body: wire text (`''` = none sent) and its JSON decode as the fact graph decodes it. */
export interface SealedRequestBody {
  readonly text: string
  readonly json: unknown
}
const NO_REQUEST_BODY: SealedRequestBody = Object.freeze({ text: '', json: undefined })
/** `f`'s request body through view `v` (`null` = unobservable: a body kept only pre-parsed, or an unsealed exchange). */
export function sealedRequestBody(v: EvidenceView, f: FactExchange): SealedRequestBody | null {
  const r = v.ref(f.exchangeId)
  if ('kind' in r) return null
  const t = v.rawBodyText(r, 'request')
  if ('kind' in t) return t.suffix === 'envelope_absent' ? NO_REQUEST_BODY : null
  const text = v.read(t)
  return { text, json: requestWireJson(readRequestWireBody(text, undefined), MAX_WIRE_BODY_CHARS) }
}
const LOSSY_REQUEST_BODY = Object.freeze({ kind: 'pre_parsed_lossy' } as const)
/**
 * C84-W2 (M4): `f`'s request as host custody sealed it, the k2 address-surface input. The body is read only through `v`:
 * an unsealed exchange or a body the seal cannot hand back verbatim (pre-parsed only, cut) is `pre_parsed_lossy`, which
 * never decodes (`undecidable`, fail closed in both polarities).
 */
export function sealedAddressRequest(v: EvidenceView, f: FactExchange): AddressRequest {
  const r = v.ref(f.exchangeId)
  const t = 'kind' in r ? null : v.rawBodyText(r, 'request')
  const body =
    t === null
      ? LOSSY_REQUEST_BODY
      : 'kind' in t
        ? t.suffix === 'envelope_absent'
          ? null
          : LOSSY_REQUEST_BODY
        : v.read(t)
  return {
    method: f.method,
    target: f.pathAndQuery,
    headers: foldRequestHeaders(f.requestHeaders),
    attestedAuthHeaders: f.attestedAuthHeaders,
    body,
  }
}
/**
 * C84-W2 (M4): how `f`'s sealed request touches the wire-minted object `id` (k2 `touchOf`). An exchange the seal refuses
 * is `undecidable` (never credit, never lifts a veto).
 */
export function exchangeTouch(f: FactExchange, id: string): ObjectTouch {
  const v = sealFactTranscript([f])
  if (!v) return { kind: 'undecidable', gap: 'unreadable_plane' }
  return touchOf(
    extractRequestAddressSurface(sealedAddressRequest(v, f)),
    victimPrivateObjectHandle(id),
  )
}
/**
 * Host custody key of `f`'s principal for first sight: `null` only for a credential-free exchange; a credentialed
 * exchange with no attested actor gets its own key (it can never merge with, or stand in for, another principal).
 */
export const factPrincipalKey = (f: FactExchange): PrincipalCustodyKey | null =>
  f.isAnonymous ? null : (f.canonicalActor ?? `unattributed:${f.exchangeId}`)
/**
 * The bodies of `f` as the sealed view shows them: request / response wire text (`''` = none sent, or a response kept
 * only pre-parsed whose JSON the response plane still scans; `null` = unobservable: a lossy request, a cut response, an
 * unsealed exchange, which counts as a mention), and the request JSON decoded from that text as the fact graph does.
 */
export interface SealedBodies {
  readonly request: string | null
  readonly requestDecoded: unknown
  readonly response: string | null
  /** The response wire text only: like `response`, but a body kept only pre-parsed is `null` (no lossless text). */
  readonly responseWire: string | null
}
export function sealedBodies(f: FactExchange): SealedBodies {
  const v = sealFactTranscript([f]),
    r = v?.ref(f.exchangeId)
  if (!v || !r || 'kind' in r)
    return { request: null, requestDecoded: undefined, response: null, responseWire: null }
  const req = sealedRequestBody(v, f),
    res = v.rawBodyText(r, 'response')
  const response =
    'kind' in res
      ? res.suffix === 'envelope_absent' || res.suffix === 'pre_parsed_lossy'
        ? ''
        : null
      : v.read(res)
  const responseWire = 'kind' in res && res.suffix === 'pre_parsed_lossy' ? null : response
  return { request: req?.text ?? null, requestDecoded: req?.json, response, responseWire }
}
/**
 * The exchanges of `exchanges` other than `ex` recorded at or before it: every one host order cannot place strictly
 * after `ex` (`view.order`). A tie, straddle, mixed-stamp, duplicate-id or unsealed pair counts (fail closed).
 */
export function recordedAtOrBefore(
  ex: FactExchange,
  exchanges: readonly FactExchange[],
): FactExchange[] {
  const others = exchanges.filter(p => p !== ex && p.exchangeId !== ex.exchangeId),
    first = new Map<string, FactExchange>()
  for (const p of others) if (!first.has(p.exchangeId)) first.set(p.exchangeId, p)
  const v = sealFactTranscript([ex, ...first.values()]),
    rx = v?.ref(ex.exchangeId)
  return others.filter(p => {
    const rp = first.get(p.exchangeId) === p ? v?.ref(p.exchangeId) : undefined
    return !v || !rx || 'kind' in rx || !rp || 'kind' in rp || v.order(rx, rp) !== 'before'
  })
}

const asciiChar = (code: number, whole: string): string =>
  code < 0x80 ? String.fromCharCode(code) : whole
type EscapeStep = (text: string) => string
const percentEscapes: EscapeStep = t =>
  t.replace(/%([0-7][0-9A-Fa-f])/g, (m, hex: string) => asciiChar(Number.parseInt(hex, 16), m))
const jsonUnicodeEscapes: EscapeStep = t =>
  t.replace(/\\u00([0-7][0-9A-Fa-f])/g, (m, hex: string) => asciiChar(Number.parseInt(hex, 16), m))
/** Script string escapes (`\xHH`, `\u{H..}`, `\/`); a script escape after a backslash is an escaped backslash (`\\/` stays raw). */
const scriptEscapes: EscapeStep = t =>
  t
    .replace(
      // @syntactic-regex: ECMAScript string escape grammar (`\xHH`, `\u{H..}`)
      /(?<!\\)\\(?:x([0-7][0-9A-Fa-f])|u\{0*([0-9A-Fa-f]{1,2})\})/g,
      (m, x?: string, u?: string) => asciiChar(Number.parseInt(x ?? u ?? '', 16), m),
    )
    // @syntactic-regex: JSON / ECMAScript solidus escape (`\/`)
    .replace(/(?<!\\)\\\//g, '/')
// @syntactic-regex: HTML named character reference for U+002F
const solidusReference: EscapeStep = t => t.replace(/&sol;/g, '/')
const numericReferences: EscapeStep = t =>
  t
    .replace(/&#0*(\d{1,3});/g, (m, dec: string) => asciiChar(Number.parseInt(dec, 10), m))
    .replace(/&#[xX]0*([0-9A-Fa-f]{1,2});/g, (m, hex: string) =>
      asciiChar(Number.parseInt(hex, 16), m),
    )
/**
 * The escape grammars one decode layer is read under, each one left-to-right pass of ASCII-range escapes. No context-free
 * pass is right everywhere: inside an HTML URL attribute a backslash is a path separator to the browser URL parser
 * (`&#x2f;lead&#x2f;3\x41` lands on `/lead/3/x41`), inside a script or JSON string it opens an escape (`/lead/3A`). R3-05
 * review: the first grammar is the decoder every caller read before the script grammar landed, so a veto reading over every
 * grammar only ever adds vetoes.
 */
const DECODE_GRAMMARS: readonly (readonly EscapeStep[])[] = [
  [percentEscapes, jsonUnicodeEscapes, numericReferences],
  [percentEscapes, jsonUnicodeEscapes, scriptEscapes, solidusReference, numericReferences],
  [percentEscapes, solidusReference, numericReferences],
]
const decodePass = (steps: readonly EscapeStep[], text: string): string =>
  steps.reduce((t, step) => step(t), text)
/**
 * The ASCII decoding of `text` under every escape grammar ({@link DECODE_GRAMMARS}; candidates are ASCII-only, so non-ASCII
 * escapes stay raw), or `null` when one pass of some grammar still leaves an escape it decodes: nested escape layers are
 * opaque (fail closed). R3-05 review: decoding layer by layer to a fixpoint was quadratic in a target-controlled body
 * (`%252525...`), stalling the pure kernel. Linear time.
 */
export function asciiDecodings(text: string): string[] | null {
  const out: string[] = []
  for (const steps of DECODE_GRAMMARS) {
    const once = decodePass(steps, text)
    if (decodePass(steps, once) !== once) return null
    out.push(once)
  }
  return out
}

/** Host placeholder for a non-UTF-8 recorded request / earlier response body: bytes unobserved, so it is a mention (fail closed). */
const OPAQUE_BODY_RE = /^\[binary sha256:[0-9a-f]{64} bytes:\d+\]$/

/** JSON text of a recorded value; `null` (fail closed: treated as a mention) when it cannot be serialized. */
export function jsonText(val: unknown): string | null {
  if (val === undefined || val === null) return ''
  try {
    return JSON.stringify(val) ?? ''
  } catch {
    return null
  }
}

/** A sealed body plane: unobservable or an opaque binary placeholder is `null` (a mention: fail closed). */
export const bodyPlane = (text: string | null): string | null =>
  text === null || OPAQUE_BODY_RE.test(text.trim()) ? null : text

/** Every host-recorded request plane (plus the parsed JSON body, which decodes `\u` escapes the raw text hides). */
export function requestPlanes(r: RecordedRequest, b: SealedBodies): (string | null)[] {
  return [
    r.pathAndQuery,
    bodyPlane(b.request),
    jsonText(b.requestDecoded),
    ...Object.entries(r.requestHeaders ?? {}).flat(),
  ]
}

function responsePlanes(f: FactExchange, b: SealedBodies): (string | null)[] {
  return [
    bodyPlane(b.response),
    jsonText(f.responseJson),
    ...Object.entries(f.responseHeaders).flat(),
  ]
}

/** Substring match (default) or whole-id-token match (`boundedContains`) of a lowercased needle in lowercased text. */
export type Contains = (hay: string, needle: string) => boolean
const substring: Contains = (hay, needle) => hay.includes(needle)
/** A character that extends a host authority (`127.0.0.1:4411` is not stripped out of `127.0.0.1:44110` or `a.127.0.0.1:4411`). */
const AUTHORITY_CHAR_RE = /[A-Za-z0-9_.:-]/
/**
 * Lowercased host authority (`host[:port]`) of the exchange's own origin, plus its `%3a`-escaped spelling (inside an escaped
 * URL, `%2f` before it is a boundary); `[]` when unparsed.
 */
function ownAuthorities(origin: string): string[] {
  if (!URL.canParse(origin)) return []
  const host = new URL(origin).host.toLowerCase()
  return host ? [...new Set([host, host.replace(':', '%3a')])] : []
}
/** {@link ownAuthorities} of `f`'s own origin: the host authorities blanked from every plane scanned for `f`. */
export const exchangeAuthorities = (f: FactExchange): string[] => ownAuthorities(f.origin)
/**
 * Lowercased `text` with every bounded occurrence of the exchange's own host authority blanked (the host origin plane: a
 * `Host` / `Origin` / `Referer` value or an absolute same-origin URL never mentions an object, so `127.0.0.1:4411` cannot
 * collide with id `1` or `4411`). Only the exact authority goes; the path after it stays scanned. Linear per authority.
 */
function withoutAuthority(text: string, authorities: readonly string[]): string {
  let out = text.toLowerCase()
  for (const a of authorities) {
    let from = 0
    for (let i = out.indexOf(a); i >= 0; i = out.indexOf(a, from)) {
      const bounded =
        (!AUTHORITY_CHAR_RE.test(out[i - 1] ?? ' ') || out.slice(i - 3, i) === '%2f') &&
        !AUTHORITY_CHAR_RE.test(out[i + a.length] ?? ' ')
      if (bounded) out = `${out.slice(0, i)}${' '.repeat(a.length)}${out.slice(i + a.length)}`
      from = i + a.length
    }
  }
  return out
}
/**
 * How an unobservable plane reads (`null`: a cut, lossy or unsealed body, an opaque binary body, an unserializable value)
 * and a nested escape layer: `mention` for callers that reject on a mention, `no_mention` for callers that credit on one
 * or reject on its absence (only a mention the sealed view shows counts). Each reading fails closed for its own callers.
 */
type UnobservedReading = 'mention' | 'no_mention'
/** Case-insensitive (a server may fold a client-chosen id's case): only ever removes binds. */
export const mentions = (
  planes: readonly (string | null)[],
  id: string,
  contains: Contains = substring,
  authorities: readonly string[] = [],
  unobserved: UnobservedReading = 'mention',
): boolean => {
  const needle = id.toLowerCase(),
    unknown = unobserved === 'mention'
  return planes.some(t => {
    if (t === null) return unknown
    if (contains(withoutAuthority(t, authorities), needle)) return true
    const decoded = asciiDecodings(t),
      shows = (d: string): boolean => contains(withoutAuthority(d, authorities), needle)
    return decoded === null ? unknown : unknown ? decoded.some(shows) : decoded.every(shows)
  })
}

/**
 * Markup attributes that address a URL target (`href`, `action`, and spellings embedding them such as `formaction`), with the
 * quoted or bare value captured. Linear: no nested quantifier.
 */
const HTML_TARGET_RE = /(?:href|action)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'<>`=]+))/gi
/**
 * The URL-target planes of `f`: its request target (path + query) and client-sent body (raw + parsed JSON: a client that
 * already sent the id knew the object), its `Location` header values, parsed JSON response values, and every HTML `href` /
 * `action` attribute value of a text response body. Free text, form option values and CSS (`<option value="100">`,
 * `width: 100%`) are not URL targets. An opaque binary response body counts as a mention.
 */
function urlTargetPlanes(f: FactExchange, b: SealedBodies): (string | null)[] {
  const body = bodyPlane(b.response)
  return [
    ...requestPlanes(f, b).slice(0, 3),
    ...locationValues(f),
    jsonText(f.responseJson),
    ...(body === null ? [null] : htmlTargets(body)),
  ]
}
/** Every HTML `href` / `action` attribute value of a text body ({@link HTML_TARGET_RE}). */
export const htmlTargets = (body: string): string[] =>
  Array.from(body.matchAll(HTML_TARGET_RE), m => m[1] ?? m[2] ?? m[3] ?? '')

/**
 * Host-recorded planes `exchangeMentions` scans: the request planes, the response planes, both, or only the URL-target
 * planes ({@link urlTargetPlanes}).
 */
export type MentionPlanes = 'request' | 'response' | 'all' | 'url_targets'
function planeMentions(
  f: FactExchange,
  id: string,
  planes: MentionPlanes,
  contains: Contains,
  unobserved: UnobservedReading,
): boolean {
  const b = sealedBodies(f)
  return mentions(
    planes === 'url_targets'
      ? urlTargetPlanes(f, b)
      : [
          ...(planes === 'response' ? [] : requestPlanes(f, b)),
          ...(planes === 'request' ? [] : responsePlanes(f, b)),
        ],
    id,
    contains,
    ownAuthorities(f.origin),
    unobserved,
  )
}
/**
 * Whether `id` appears in `f`'s chosen planes under the custody matching above: case-insensitive, raw or with one layer of
 * ASCII URL / JSON / HTML escapes decoded, with `f`'s own host authority blanked ({@link withoutAuthority}). Veto reading:
 * an unobservable body (cut, lossy, unsealed), an opaque binary body, an unserializable value or a nested escape layer
 * counts as a mention, so use it only where a mention rejects. Linear time in the recorded bytes.
 */
export const exchangeMentions = (
  f: FactExchange,
  id: string,
  planes: MentionPlanes,
  contains: Contains = substring,
): boolean => planeMentions(f, id, planes, contains, 'mention')
/**
 * Credit reading of {@link exchangeMentions}: only a mention the sealed view shows counts, and an unobservable plane or
 * nested escape layer never does. Use it where a mention credits (an owner page echoing the canary) or where its
 * ABSENCE rejects (`response mentions H && !request mentions H`): R3-05 review, C60-S6G.
 */
export const exchangeShowsMention = (
  f: FactExchange,
  id: string,
  planes: MentionPlanes,
  contains: Contains = substring,
): boolean => planeMentions(f, id, planes, contains, 'no_mention')
/** Every raw `Location` response header value of `f` (any status). */
export const locationValues = (f: FactExchange): string[] =>
  Object.entries(f.responseHeaders)
    .filter(([k]) => k.trim().toLowerCase() === 'location')
    .map(([, v]) => v)
