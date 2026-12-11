/**
 * C54 M3: the server-minted object id a create names ONLY through its `Location` header (`201 Created`, or a `302` /
 * `303` Post-Redirect-Get) when the response carries no JSON record, e.g. `POST /api/resources` -> `201`, empty body,
 * `Location: /api/resources/9f8e7d6c5b4a`. Returns `null` on any doubt:
 *   - the exchange is a REST, non-read, `ok`, non-denied write whose `Location` passes
 *     {@link exchangeNamesCreatedLocation} (single, same-origin, non-auth-sink, resolved against the request URI);
 *   - the resolved target is query/fragment-free and exactly ONE child segment below the request path (a parent / FK
 *     segment, a sibling, or a deeper path never binds), with no percent-escapes;
 *   - request-plane non-reflection: the id never appears (case-insensitively, raw or with ASCII URL / JSON / HTML
 *     escapes decoded) in the create's origin, path, query, headers, or body; an opaque binary body counts as a mention
 *     (a client-chosen id is not server-minted);
 *   - first-appearance custody: the id never appears (same matching) in any request or response plane of an exchange
 *     recorded at or before the create (a redirect to an already-existing object is not a create).
 * Callers must still tie the id to a record carrying the victim canary: a fresh static view segment (`/posts/recent`)
 * passes every check above.
 * No slug normalization: the id is the exact raw path segment. Pure, deterministic, zero I/O.
 */
import type { FactExchange } from '../fact-graph/types.ts'
import type { RecordedRequest } from '../support/evidence-binding.ts'
import { exchangeNamesCreatedLocation } from '../support/typed-outcome.ts'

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
    r.origin,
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

/** Case-insensitive (a server may fold a client-chosen id's case): only ever removes binds. */
const mentions = (planes: readonly (string | null)[], id: string): boolean => {
  const needle = id.toLowerCase()
  return planes.some(
    t =>
      t === null ||
      t.toLowerCase().includes(needle) ||
      (asciiDecoded(t)?.toLowerCase().includes(needle) ?? true),
  )
}

/** Host-recorded planes `exchangeMentions` scans: the request planes, the response planes, or both. */
export type MentionPlanes = 'request' | 'response' | 'all'
/**
 * Whether `id` appears in `f`'s chosen planes under the custody matching above: case-insensitive, raw or with one layer of
 * ASCII URL / JSON / HTML escapes decoded; an opaque binary body, an unserializable value or a nested escape layer counts as a
 * mention (fail closed). Linear time in the recorded bytes.
 */
export const exchangeMentions = (f: FactExchange, id: string, planes: MentionPlanes): boolean =>
  mentions(
    [
      ...(planes === 'response' ? [] : requestPlanes(f, f.requestJson)),
      ...(planes === 'request' ? [] : responsePlanes(f)),
    ],
    id,
  )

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
