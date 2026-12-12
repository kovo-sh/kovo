/**
 * C54 M3: the server-minted object id a create names ONLY through its `Location` header (`201 Created`, or a `302` /
 * `303` Post-Redirect-Get) when the response carries no JSON record, e.g. `POST /api/resources` -> `201`, empty body,
 * `Location: /api/resources/9f8e7d6c5b4a`. Returns `null` on any doubt:
 *   - the exchange is a REST, non-read, `ok`, non-denied write whose `Location` passes
 *     {@link exchangeNamesCreatedLocation} (single, same-origin, non-auth-sink, resolved against the request URI);
 *   - the resolved target is query/fragment-free and exactly ONE child segment below the request path (a parent / FK
 *     segment, a sibling, or a deeper path never binds), with no percent-escapes;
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
import type { FactExchange } from '../fact-graph/types.ts'
import type { RecordedRequest } from '../support/evidence-binding.ts'
import {
  exchangeIsPostRedirectGet,
  exchangeNamesCreatedLocation,
} from '../support/typed-outcome.ts'
import { boundedContains } from './tenancy-visibility.ts'

const asciiChar = (code: number, whole: string): string =>
  code < 0x80 ? String.fromCharCode(code) : whole
/** One left-to-right pass decoding ASCII-range escapes (`%XX`, JSON `\u00XX`, HTML `&#NN;` / `&#xNN;`). Linear time. */
const decodePass = (text: string): string =>
  text
    .replace(/%([0-7][0-9A-Fa-f])/g, (m, hex: string) => asciiChar(Number.parseInt(hex, 16), m))
    .replace(/\\u00([0-7][0-9A-Fa-f])/g, (m, hex: string) => asciiChar(Number.parseInt(hex, 16), m))
    .replace(/&#0*(\d{1,3});/g, (m, dec: string) => asciiChar(Number.parseInt(dec, 10), m))
    .replace(/&#[xX]0*([0-9A-Fa-f]{1,2});/g, (m, hex: string) =>
      asciiChar(Number.parseInt(hex, 16), m),
    )
/**
 * ASCII-decoded text (candidates are ASCII-only, so non-ASCII escapes stay raw), or `null` when one pass still leaves a
 * decodable escape: nested escape layers are opaque and count as a mention (fail closed). R3-05 review: decoding layer by
 * layer to a fixpoint was quadratic in a target-controlled body (`%252525...`), stalling the pure kernel.
 */
function asciiDecoded(text: string): string | null {
  const once = decodePass(text)
  return decodePass(once) === once ? once : null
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

/** Every host-recorded request plane (plus the parsed JSON body, which decodes `\u` escapes the raw text hides). */
function requestPlanes(r: RecordedRequest, requestJson: unknown): (string | null)[] {
  return [
    r.pathAndQuery,
    typeof r.requestBody !== 'string'
      ? jsonText(r.requestBody)
      : OPAQUE_BODY_RE.test(r.requestBody.trim())
        ? null
        : r.requestBody,
    jsonText(requestJson),
    ...Object.entries(r.requestHeaders ?? {}).flat(),
  ]
}

function responsePlanes(f: FactExchange): (string | null)[] {
  return [
    f.responseBody !== null && OPAQUE_BODY_RE.test(f.responseBody.trim())
      ? null
      : (f.responseBody ?? ''),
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
/** Case-insensitive (a server may fold a client-chosen id's case): only ever removes binds. */
const mentions = (
  planes: readonly (string | null)[],
  id: string,
  contains: Contains = substring,
  authorities: readonly string[] = [],
): boolean => {
  const needle = id.toLowerCase()
  return planes.some(t => {
    if (t === null) return true
    const decoded = asciiDecoded(t)
    return (
      contains(withoutAuthority(t, authorities), needle) ||
      decoded === null ||
      contains(withoutAuthority(decoded, authorities), needle)
    )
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
function urlTargetPlanes(f: FactExchange): (string | null)[] {
  const body = f.responseBody ?? ''
  if (OPAQUE_BODY_RE.test(body.trim())) return [null]
  return [
    ...requestPlanes(f, f.requestJson).slice(0, 3),
    ...locationValues(f),
    jsonText(f.responseJson),
    ...Array.from(body.matchAll(HTML_TARGET_RE), m => m[1] ?? m[2] ?? m[3] ?? ''),
  ]
}

/**
 * Host-recorded planes `exchangeMentions` scans: the request planes, the response planes, both, or only the URL-target
 * planes ({@link urlTargetPlanes}).
 */
export type MentionPlanes = 'request' | 'response' | 'all' | 'url_targets'
/**
 * Whether `id` appears in `f`'s chosen planes under the custody matching above: case-insensitive, raw or with one layer of
 * ASCII URL / JSON / HTML escapes decoded, with `f`'s own host authority blanked ({@link withoutAuthority}); an opaque binary
 * body, an unserializable value or a nested escape layer counts as a mention (fail closed). Linear time in the recorded bytes.
 */
export const exchangeMentions = (
  f: FactExchange,
  id: string,
  planes: MentionPlanes,
  contains: Contains = substring,
): boolean =>
  mentions(
    planes === 'url_targets'
      ? urlTargetPlanes(f)
      : [
          ...(planes === 'response' ? [] : requestPlanes(f, f.requestJson)),
          ...(planes === 'request' ? [] : responsePlanes(f)),
        ],
    id,
    contains,
    ownAuthorities(f.origin),
  )
/**
 * First-appearance custody of a PRG id: whether an exchange recorded at or before `ex` mentions `id` as a whole token. When
 * `childOfPost` (the id is the path segment directly below the `POST`'s own request path: a create into that collection),
 * only URL-target planes count ({@link urlTargetPlanes}), plus the id as a URL path segment in any plane
 * ({@link pathSegmentContains}): an earlier page linking, embedding, redirecting to or requesting the id still names an
 * existing object, while markup values and CSS on earlier pages do not. Every other shape scans all planes.
 */
export function idSeenBefore(
  ex: FactExchange,
  exchanges: readonly FactExchange[],
  id: string,
  childOfPost: boolean,
): boolean {
  return exchanges.some(
    p =>
      p !== ex &&
      p.exchangeId !== ex.exchangeId &&
      p.seq <= ex.seq &&
      (childOfPost
        ? exchangeMentions(p, id, 'url_targets', boundedContains) ||
          exchangeMentions(p, id, 'all', pathSegmentContains)
        : exchangeMentions(p, id, 'all', boundedContains)),
  )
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
/** The id at `index` of `segments` sits directly below the `POST`'s own request path segments `requestPath`. */
export const isChildOfPostPath = (
  requestPath: string,
  segments: readonly string[],
  index: number,
): boolean => {
  const req = requestPath.split('/').filter(Boolean)
  return index === req.length && req.every((s, i) => s === segments[i])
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
  const base = loc.request.pathname.replace(/\/+$/, '')
  if (!loc.target.pathname.startsWith(`${base}/`)) return null
  const id = loc.target.pathname.slice(base.length + 1)
  if (!id || id.includes('/') || id.includes('%')) return null
  if (exchangeMentions(ex, id, 'request')) return null
  const earlier = priorExchanges.filter(
    p => p !== ex && p.exchangeId !== ex.exchangeId && p.seq <= ex.seq,
  )
  return earlier.some(p => exchangeMentions(p, id, 'all')) ? null : id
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
 *   - the resolved target has no fragment, no `%` escapes and no empty segment, exactly ONE digit-bearing path segment
 *     (the id) and only digit-free static words around it; a query string is allowed;
 *   - whole-token request-plane non-reflection: the id never appears as a whole id token (`boundedContains`, raw or with
 *     one layer of ASCII escapes decoded, case-insensitive) in the create's origin, path, query, headers or body;
 *   - whole-token first-appearance custody ({@link idSeenBefore}): the id never appears in any request or response plane of an
 *     exchange recorded at or before the create (`POST /teams/join -> 302 /teams/99` names an existing object, never a
 *     create). When the id is the segment directly below the `POST` path (`POST /items/ -> 302 /items/100/`), only earlier
 *     URL targets count (request targets, `Location` headers, JSON values, HTML `href` / `action`), so an earlier
 *     `<option value="100">` or `width: 100%` never vetoes, while an earlier link to or request of `/items/100/` still does;
 *   - single-mint custody: no OTHER recorded exchange (any principal, any `seq`) has a `Location` naming the id as a whole token
 *     while its own request never names it. A server that routes a second, independent submit to the same id (another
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
  const segments = path.split('/').filter(Boolean)
  const ids = segments.flatMap((s, i) => (/\d/.test(s) ? [i] : []))
  if (ids.length !== 1) return null
  const index = ids[0]!,
    id = segments[index]!
  if (
    !PRG_ID_SEGMENT_RE.test(id) ||
    segments.some((s, i) => i !== index && !PRG_STATIC_SEGMENT_RE.test(s)) ||
    exchangeMentions(ex, id, 'request', boundedContains) ||
    idSeenBefore(ex, priorExchanges, id, isChildOfPostPath(loc.request.pathname, segments, index))
  )
    return null
  const reissued = priorExchanges.some(
    p =>
      p !== ex &&
      p.exchangeId !== ex.exchangeId &&
      mentions(locationValues(p), id, boundedContains, ownAuthorities(p.origin)) &&
      !exchangeMentions(p, id, 'request', boundedContains),
  )
  return reissued ? null : { id, segments, index }
}
/** Every raw `Location` response header value of `f` (any status). */
const locationValues = (f: FactExchange): string[] =>
  Object.entries(f.responseHeaders)
    .filter(([k]) => k.trim().toLowerCase() === 'location')
    .map(([, v]) => v)
