/**
 * C54 M3: the server-minted object id a create names ONLY through its `Location` header (`201 Created`, or a `302` /
 * `303` Post-Redirect-Get) when the response carries no JSON record, e.g. `POST /api/resources` -> `201`, empty body,
 * `Location: /api/resources/9f8e7d6c5b4a`. Returns `null` on any doubt:
 *   - the exchange is a REST, non-read, `ok`, non-denied write whose `Location` passes
 *     {@link exchangeNamesCreatedLocation} (single, same-origin, non-auth-sink, resolved against the request URI);
 *   - the resolved target is query/fragment-free and exactly ONE child segment below the request path (a parent / FK
 *     segment, a sibling, or a deeper path never binds), or (`201` only) the same collection's canonical route
 *     (`POST /api/v1/workspaces/ws_1/records` -> `/api/v1/records/<id>`: a leading prefix of the request path, its trailing
 *     static collection segment, the id; see `createdLocationChildId`), with no percent-escapes;
 *   - request-plane non-reflection: the id never appears (case-insensitively, raw or with ASCII URL / JSON / HTML
 *     escapes decoded) in the create's path, query, headers, or body; an opaque binary body counts as a mention
 *     (a client-chosen id is not server-minted). The exchange's own host authority (`127.0.0.1:4411`) is the host origin
 *     plane, never an object mention, so it is blanked from every scanned plane;
 *   - first-appearance custody: the id never appears (same matching) in any request or response plane of an exchange
 *     recorded at or before the create (a redirect to an already-existing object is not a create).
 * Callers must still tie the id to a record carrying the victim canary: a fresh static view segment (`/posts/recent`)
 * passes every check above.
 * No slug normalization: the id is the exact raw path segment. Pure, deterministic, zero I/O.
 * `extractPrgRedirectId` is the narrower server-rendered PRG sibling (`POST -> 302 Location: /edit/4/?language=en`): the id may
 * sit before a static action suffix or a query, so custody matches whole id tokens (`boundedContains`), never substrings.
 */
import { sealLiveEvidenceView } from '../evidence-view/seal.ts'
import type { EvidenceView } from '../evidence-view/types.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import { victimPrivateObjectHandle } from '../support/entity-handle.ts'
import type { RecordedRequest } from '../support/evidence-binding.ts'
import type { PrincipalCustodyKey, SightingExchange } from '../support/first-sight.ts'
import {
  extractRequestAddressSurface,
  touchOf,
  type ObjectTouch,
} from '../support/object-address.ts'
import { foldRequestHeaders, type AddressRequest } from '../support/object-address-planes.ts'
import {
  exchangeIsPostRedirectGet,
  exchangeNamesCreatedLocation,
  foldStatus,
  outcomeIsOk,
  readRequestWireBody,
  requestWireJson,
} from '../support/typed-outcome.ts'
import { MAX_WIRE_BODY_CHARS } from '../wire-leaves.ts'
import { boundedContains } from '../support/tenancy-grant-provenance.ts'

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
/** `f` as one first-sight ledger row of view `v` (`null` = the seal refused it: unobservable). */
export function sightingExchange(v: EvidenceView, f: FactExchange): SightingExchange | null {
  const ref = v.ref(f.exchangeId)
  if ('kind' in ref) return null
  return { ref, principal: factPrincipalKey(f), request: sealedAddressRequest(v, f) }
}
/**
 * The bodies of `f` as the sealed view shows them: request / response wire text (`''` = none sent, or a response kept
 * only pre-parsed whose JSON the response plane still scans; `null` = unobservable: a lossy request, a cut response, an
 * unsealed exchange, which counts as a mention), and the request JSON decoded from that text as the fact graph does.
 */
interface SealedBodies {
  readonly request: string | null
  readonly requestDecoded: unknown
  readonly response: string | null
  /** The response wire text only: like `response`, but a body kept only pre-parsed is `null` (no lossless text). */
  readonly responseWire: string | null
}
function sealedBodies(f: FactExchange): SealedBodies {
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
function recordedAtOrBefore(ex: FactExchange, exchanges: readonly FactExchange[]): FactExchange[] {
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
function asciiDecodings(text: string): string[] | null {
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
function jsonText(val: unknown): string | null {
  if (val === undefined || val === null) return ''
  try {
    return JSON.stringify(val) ?? ''
  } catch {
    return null
  }
}

/** A sealed body plane: unobservable or an opaque binary placeholder is `null` (a mention: fail closed). */
const bodyPlane = (text: string | null): string | null =>
  text === null || OPAQUE_BODY_RE.test(text.trim()) ? null : text

/** Every host-recorded request plane (plus the parsed JSON body, which decodes `\u` escapes the raw text hides). */
function requestPlanes(r: RecordedRequest, b: SealedBodies): (string | null)[] {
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
type Contains = (hay: string, needle: string) => boolean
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
const mentions = (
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
const htmlTargets = (body: string): string[] =>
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
/**
 * Where an earlier mention of a PRG id names an existing object ({@link idSeenBefore}), from the create's shape
 * ({@link prgIdScope}):
 *   - `post_child`: the id is the segment directly below the `POST`'s own request path (a create into that collection);
 *   - `sibling_create`: the id is a sibling of the `POST`'s digit-free leaf under a shared parent whose last segment is the
 *     digit-free `collection` (`POST /en/123/lead/add/ -> /en/123/lead/3/change/`: a create action beside its members);
 *   - `any_plane`: every other shape.
 */
export type PrgIdScope =
  | { readonly kind: 'any_plane' }
  | { readonly kind: 'post_child' }
  | { readonly kind: 'sibling_create'; readonly collection: string }
export const ANY_PLANE_SCOPE: PrgIdScope = Object.freeze({ kind: 'any_plane' })
export const POST_CHILD_SCOPE: PrgIdScope = Object.freeze({ kind: 'post_child' })
/**
 * First-appearance custody of a PRG id: whether an exchange recorded at or before `ex` mentions `id` under `scope`:
 *   - `post_child`: only URL-target planes count ({@link urlTargetPlanes}), plus the id as a URL path segment in any plane
 *     ({@link pathSegmentContains}): an earlier page linking, embedding, redirecting to or requesting the id still names an
 *     existing object, while markup values and CSS on earlier pages do not;
 *   - `sibling_create`: the id as a member path of the same collection (`/<collection>/<id>` then a non-id character) in any
 *     plane or in any `Location` / HTML target resolved against that exchange's URL (a relative `href="3/change/"` on
 *     `/lead/` counts), plus the id as a whole token in an earlier client-sent query or body (the client knew the object)
 *     or parsed JSON response value (C60-9FFACEE131: a static `POST` leaf such as `/teams/join -> /teams/99/` redirecting
 *     to an object an earlier JSON read already listed names an existing object, never a create; the raw wire text is read,
 *     never only the folded decode). Under a declared `<base>` a relative target counts if any base ending in the
 *     collection lands it on a member. Another collection's
 *     member (`/userprofile/3/`) or a version string (`CPython/3.12`) never vetoes; any earlier `/lead/3` does;
 *   - `any_plane`: every plane, whole id token.
 */
export function idSeenBefore(
  ex: FactExchange,
  exchanges: readonly FactExchange[],
  id: string,
  scope: PrgIdScope,
): boolean {
  return recordedAtOrBefore(ex, exchanges).some(p => {
    switch (scope.kind) {
      case 'post_child':
        return (
          exchangeMentions(p, id, 'url_targets', boundedContains) ||
          exchangeMentions(p, id, 'all', pathSegmentContains)
        )
      case 'sibling_create':
        return collectionMemberSeen(p, id, scope.collection)
      case 'any_plane':
        return exchangeMentions(p, id, 'all', boundedContains)
      default: {
        const never: never = scope
        return never
      }
    }
  })
}
/** `sibling_create` custody of {@link idSeenBefore} for one earlier exchange `p`. */
function collectionMemberSeen(p: FactExchange, id: string, collection: string): boolean {
  const member: Contains = (hay, needle) =>
      pathSegmentContains(hay, `${collection.toLowerCase()}/${needle}`),
    b = sealedBodies(p),
    q = p.pathAndQuery.indexOf('?'),
    clientSent = [q < 0 ? '' : p.pathAndQuery.slice(q), ...requestPlanes(p, b).slice(1, 3)]
  return (
    exchangeMentions(p, id, 'all', member) ||
    mentions([...resolvedTargets(p, b), ...baseRelativeTargets(b, collection)], id, member) ||
    mentions(
      [...clientSent, ...jsonReadPlanes(p, b)],
      id,
      boundedContains,
      ownAuthorities(p.origin),
    )
  )
}
/**
 * The JSON-read planes of `f`'s response, when the fact graph decoded it as JSON or a `Content-Type` names a JSON media type
 * (a prefix-guarded, NDJSON or oversize listing the parser skipped still lists its ids): the raw wire text, which keeps
 * every repeated key and every number spelling (an int64 id above 2^53), plus the parsed value's serialization. A JSON
 * read the seal cannot hand back losslessly (cut, kept only pre-parsed, opaque) is `null` (a mention: fail closed).
 */
function jsonReadPlanes(f: FactExchange, b: SealedBodies): (string | null)[] {
  const jsonMedia = Object.entries(f.responseHeaders).some(
    ([k, v]) => k.toLowerCase() === 'content-type' && v.toLowerCase().includes('json'),
  )
  return f.responseJson === undefined && !jsonMedia
    ? []
    : [bodyPlane(b.responseWire), jsonText(f.responseJson)]
}
const UNKNOWN_BASE_ORIGIN = 'http://base.invalid'
/**
 * The base-relative HTML targets of a document that declares a `<base>` (raw or with one escape layer decoded), each
 * resolved under an unknown base that ends in `collection`: the browser resolves them against that base, not the URL
 * {@link resolvedTargets} uses, so `<base href="/lead/">` + `href="3/change/"` names `/lead/3`. An unobservable body or a
 * nested escape layer is `null` (a mention: fail closed); a document without a `<base>` adds nothing.
 */
function baseRelativeTargets(b: SealedBodies, collection: string): (string | null)[] {
  const body = bodyPlane(b.response)
  if (body === null) return [null]
  const lower = body.toLowerCase(),
    decoded = asciiDecodings(lower)
  if (!lower.includes('<base') && decoded !== null && !decoded.some(d => d.includes('<base')))
    return []
  return htmlTargets(body).flatMap(t => {
    const ds = asciiDecodings(t)
    return ds === null ? [null] : [t, ...ds].map(d => underCollection(d, collection))
  })
}
/**
 * `t` resolved under a base every directory of which is `collection` (`''` when `t` does not depend on the base: an absolute
 * or root-relative target). Sentinel `_` segments (never a collection) deep enough for every `..` of `t` stand in for the
 * base; leading ones left after resolution become one `collection` segment, so the result names `/<collection>/<id>`
 * whenever some base makes the browser land `t` on a member. Linear in `t`.
 */
function underCollection(t: string, collection: string): string {
  const deep = `${UNKNOWN_BASE_ORIGIN}/${'_/'.repeat(t.length + 1)}`
  if (!URL.canParse(t, deep)) return t
  const path = new URL(t, deep).pathname
  if (path === new URL(t, `${deep}_/`).pathname) return ''
  let i = 0
  while (path.startsWith('/_', i) && (path[i + 2] === '/' || i + 2 === path.length)) i += 2
  return `/${collection}${path.slice(i)}`
}
/**
 * The `Location` and HTML `href` / `action` targets of `f` resolved against its own URL, raw and with one escape layer
 * decoded; an unobservable body, a nested escape layer or an unparseable base is `null` (a mention: fail closed).
 */
function resolvedTargets(f: FactExchange, b: SealedBodies): (string | null)[] {
  const base = `${f.origin}${f.pathAndQuery}`
  if (!URL.canParse(base)) return [null]
  const resolve = (t: string): string => (URL.canParse(t, base) ? new URL(t, base).pathname : t)
  const body = bodyPlane(b.response)
  return [...locationValues(f), ...(body === null ? [null] : htmlTargets(body))].flatMap(t => {
    const ds = t === null ? null : asciiDecodings(t)
    return t === null || ds === null ? [null] : [t, ...ds].map(resolve)
  })
}
/**
 * The id as a whole URL path segment (`/100` then a non-id character) anywhere in a plane: an earlier `src`, script string,
 * `Referer` or text URL addressing `/items/100/` names an existing object whatever markup carries it (R3-05 review).
 */
const pathSegmentContains: Contains = (hay, needle) => {
  const seg = `/${needle}`
  for (let i = hay.indexOf(seg); i >= 0; i = hay.indexOf(seg, i + 1))
    if (!/[A-Za-z0-9_-]/.test(hay[i + seg.length] ?? ' ')) return true
  return false
}
/** The {@link PrgIdScope} of the id at `index` of the `Location` path `segments` for a `POST` to `requestPath`. */
export function prgIdScope(
  requestPath: string,
  segments: readonly string[],
  index: number,
): PrgIdScope {
  const req = requestPath.split('/').filter(Boolean)
  if (index > req.length || !req.slice(0, index).every((s, i) => s === segments[i]))
    return ANY_PLANE_SCOPE
  if (index === req.length) return POST_CHILD_SCOPE
  const leaf = req[index],
    collection = req[index - 1]
  return index === req.length - 1 &&
    collection !== undefined &&
    [leaf, collection].every(s => s !== undefined && PRG_STATIC_SEGMENT_RE.test(s))
    ? { kind: 'sibling_create', collection }
    : ANY_PLANE_SCOPE
}
/**
 * The one {@link PrgIdScope} every `[segments, index]` id site of a `POST` to `requestPath` agrees on; sites disagreeing on
 * kind or collection (or none) fail closed to the widest custody, {@link ANY_PLANE_SCOPE}.
 */
export function sharedPrgIdScope(
  requestPath: string,
  sites: readonly (readonly [segments: readonly string[], index: number])[],
): PrgIdScope {
  const scopes = sites.map(([segs, k]) => prgIdScope(requestPath, segs, k)),
    key = (s: PrgIdScope): string =>
      s.kind === 'sibling_create' ? `${s.kind}:${s.collection}` : s.kind,
    first = scopes[0]
  return first !== undefined && scopes.every(s => key(s) === key(first)) ? first : ANY_PLANE_SCOPE
}

/**
 * The id segment a created `Location` path names for the create's collection, else `null`:
 *   - the direct child of the `POST` path (`POST /api/items` -> `/api/items/<id>`; a deeper path never binds);
 *   - DV7, `201` only: the collection's canonical route, i.e. a leading prefix of the `POST` path, then the `POST`'s trailing
 *     digit-free static collection segment, then the id (`POST /api/v1/workspaces/ws_1/records` -> `/api/v1/records/<id>`).
 *     Another collection segment (`/api/v1/other/<id>`), a prefix the `POST` path does not lead with, an empty segment or a
 *     trailing slash never binds. Every non-reflection and custody check still runs on the id.
 */
function createdLocationChildId(
  created201: boolean,
  requestPath: string,
  targetPath: string,
): string | null {
  const base = requestPath.replace(/\/+$/, '')
  if (targetPath.startsWith(`${base}/`)) {
    const id = targetPath.slice(base.length + 1)
    return id && !id.includes('/') ? id : null
  }
  if (!created201 || targetPath.includes('//') || targetPath.endsWith('/')) return null
  const req = base.split('/').filter(Boolean),
    t = targetPath.split('/').filter(Boolean)
  const k = t.length - 2,
    coll = req.at(-1)
  return coll !== undefined &&
    PRG_STATIC_SEGMENT_RE.test(coll) &&
    k >= 0 &&
    k < req.length - 1 &&
    t[k] === coll &&
    t.slice(0, k).every((s, i) => s === req[i])
    ? t[k + 1]!
    : null
}
/** The single server-minted child id named by `ex`'s created-object `Location`, else `null` (see module doc). */
export function extractServerMintedLocationId(
  ex: FactExchange,
  priorExchanges: readonly FactExchange[],
): string | null {
  if (
    ex.transport !== 'rest' ||
    ex.isReadOperation ||
    ex.semanticOutcome !== 'ok' ||
    ex.hasTypedDenialError
  )
    return null
  const loc = exchangeNamesCreatedLocation(ex)
  if (!loc || loc.target.search !== '' || loc.target.hash !== '') return null
  // `exchangeNamesCreatedLocation` admits only a `201` (folds `ok`) or a `302` / `303` (folds `redirect`).
  const created201 = outcomeIsOk(foldStatus(ex.status))
  const id = createdLocationChildId(created201, loc.request.pathname, loc.target.pathname)
  if (!id || id.includes('%')) return null
  if (exchangeMentions(ex, id, 'request')) return null
  return recordedAtOrBefore(ex, priorExchanges).some(p => exchangeMentions(p, id, 'all'))
    ? null
    : id
}

/** A PRG redirect's id segment: digit-bearing, no dots or escapes. */
const PRG_ID_SEGMENT_RE = /^[A-Za-z0-9][A-Za-z0-9_-]*$/
/** Every other segment of a PRG `Location` (and of the probe's static action suffix): a digit-free static word. */
export const PRG_STATIC_SEGMENT_RE = /^[A-Za-z][A-Za-z_-]*$/
/** The server-minted id a PRG redirect names, and the raw `Location` path segments around it (`segments[index] === id`). */
export interface PrgRedirectId {
  readonly id: string
  readonly segments: readonly string[]
  readonly index: number
}
/**
 * The server-minted object id of a server-rendered `POST -> 302 / 303` create (`Location: /edit/4/?language=en`,
 * `/items/4/edit`), else `null`. Binds a target only, never the created state: callers must still tie the id to an owner
 * readback of that `Location` holding the victim canary. Fails closed unless:
 *   - the exchange is a REST `POST` Post-Redirect-Get (`exchangeIsPostRedirectGet`: `302` / `303`, not a login / SSO sink),
 *     folding `ok`, with no typed denial, whose single `Location` passes {@link exchangeNamesCreatedLocation} (same origin,
 *     comma-free, not duplicated);
 *   - the resolved target has no fragment, no `%` escapes and no empty segment; a query string is allowed. PGT-A fresh-segment
 *     diff: the leading segments it shares position-for-position with the `POST` path are inherited scope (id-shaped,
 *     `POST /en/123/items -> /en/123/items/9876`, `/v1/items -> /v1/items/42`); past them sits exactly ONE digit-bearing
 *     segment (the id, absent from the `POST` path) amid only digit-free static words. A digit segment of the `POST` path
 *     re-appearing elsewhere (`POST /a/1/b -> /c/1/d/9`) is a second candidate and fails closed;
 *   - whole-token request-plane non-reflection: the id never appears as a whole id token (`boundedContains`, raw or with
 *     one layer of ASCII escapes decoded, case-insensitive) in the create's origin, path, query, headers or body;
 *   - whole-token first-appearance custody ({@link idSeenBefore}): the id never appears in any request or response plane of an
 *     exchange recorded at or before the create (`POST /teams/join -> 302 /teams/99` names an existing object, never a
 *     create). When the id is the segment directly below the `POST` path (`POST /items/ -> 302 /items/100/`), only earlier
 *     URL targets count (request targets, `Location` headers, JSON values, HTML `href` / `action`), so an earlier
 *     `<option value="100">` or `width: 100%` never vetoes, while an earlier link to or request of `/items/100/` still does. A
 *     sibling create (`POST /en/123/lead/add/ -> 302 /en/123/lead/3/change/`) scopes custody to the same collection's
 *     member paths ({@link PrgIdScope}): an earlier `/userprofile/3/` never vetoes, an earlier `/lead/3/` still does;
 *   - single-mint custody: no OTHER recorded exchange (any principal, any `seq`) has a `Location` naming the id as a whole token
 *     while its own request never names it. That absence rejects, so the request reads under the credit reading
 *     ({@link exchangeShowsMention}): an escape spelling only some grammar decodes to the id, or an opaque layer, never
 *     hides a re-issue. A server that routes a second, independent submit to the same id (another
 *     persona's `POST /guestbook/sign -> 302 /guestbook/7/`) names a shared container, never a per-create object.
 */
export function extractPrgRedirectId(
  ex: FactExchange,
  priorExchanges: readonly FactExchange[],
): PrgRedirectId | null {
  if (
    ex.transport !== 'rest' ||
    ex.method.toUpperCase() !== 'POST' ||
    !exchangeIsPostRedirectGet(ex) ||
    ex.isReadOperation ||
    ex.semanticOutcome !== 'ok' ||
    ex.hasTypedDenialError
  )
    return null
  const loc = exchangeNamesCreatedLocation(ex)
  const path = loc?.target.pathname ?? ''
  if (!loc || loc.target.hash !== '' || path.includes('%') || path.includes('//')) return null
  const segments = path.split('/').filter(Boolean),
    post = loc.request.pathname.split('/').filter(Boolean)
  let p = 0 // PGT-A: the leading segments the `Location` shares with the `POST` path are inherited scope
  while (p < post.length && p < segments.length && segments[p] === post[p]) p++
  const digits = segments.flatMap((s, i) => (i >= p && /\d/.test(s) ? [i] : []))
  // B3: a digit-free opaque id (`rec_MTAwMQ`) is the id only as the terminal segment directly below the whole `POST`
  // path (`POST /records -> /records/<id>`, or under a static prefix: `/tenants/org_a/records/<id>`).
  const n = segments.length,
    below =
      post.length > 0 &&
      n > post.length &&
      post.every((s, i) => segments[n - 1 - post.length + i] === s)
  const ids = digits.length === 0 && below && n - 1 >= p ? [n - 1] : digits
  if (ids.length !== 1) return null
  const index = ids[0]!,
    id = segments[index]!
  if (
    !PRG_ID_SEGMENT_RE.test(id) ||
    post.includes(id) ||
    segments.some(
      (s, i) => i !== index && !(i < p ? PRG_ID_SEGMENT_RE : PRG_STATIC_SEGMENT_RE).test(s),
    ) ||
    exchangeMentions(ex, id, 'request', boundedContains) ||
    idSeenBefore(ex, priorExchanges, id, prgIdScope(loc.request.pathname, segments, index))
  )
    return null
  const reissued = priorExchanges.some(
    p =>
      p !== ex &&
      p.exchangeId !== ex.exchangeId &&
      mentions(locationValues(p), id, boundedContains, ownAuthorities(p.origin)) &&
      !exchangeShowsMention(p, id, 'request', boundedContains),
  )
  return reissued ? null : { id, segments, index }
}
/** Every raw `Location` response header value of `f` (any status). */
const locationValues = (f: FactExchange): string[] =>
  Object.entries(f.responseHeaders)
    .filter(([k]) => k.trim().toLowerCase() === 'location')
    .map(([, v]) => v)
