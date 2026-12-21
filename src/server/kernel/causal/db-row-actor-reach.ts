/**
 * DBOP M5 (seam edge E5): where an exchange's wire reaches a judged row's key (`layer: kernel`; pure, sync, zero-I/O,
 * zero-LLM, zero header-name vocabulary). The sealer's prior-grant premise scan (`actorReadsRow`) asks it of every
 * actor exchange of the run:
 *  - a high-entropy key (`isValidBaselineObjectId`) cannot collide by coincidence: every plane of the whole wire counts;
 *  - a small integer key counts only on a decoded address slot or a structured body leaf (`smallIntAddressLeafMatches`):
 *    the request target (path segments, query), the request and response bodies, and every request target a header
 *    value spells, each URI reference (an RFC 8288 `<uri-reference>`, else the whole value) resolved against the
 *    exchange's own request URL and kept when same-origin. A relative reference addresses too (`Content-Location: 5`,
 *    `Location: ../notes/5`), and without header-name vocabulary `Age: 5` or `Keep-Alive: timeout=5` is the same
 *    relative reference, so it counts (fail closed). RFC 3986 grammar alone narrows it: a URI reference never holds
 *    whitespace or a control character, so a value spelling one (`Date: Mon, 21 Dec 2026 05:21:05 GMT`,
 *    `Keep-Alive: timeout=1, max=11`, `Cache-Control: private, max-age=11`) is no reference, read as its whole field
 *    value (never the codec's `scheme params` remainder past the first space). Only a cross-origin
 *    absolute URL names no row of this app; a reference that never resolves keeps its raw spelling. Cookies and
 *    `Set-Cookie` are the sender's credential, never an address.
 * Fail closed: a side that is not whole reaches every key.
 */
import type { CustodyArm } from '../support/typed-outcome.ts'
import { isValidBaselineObjectId } from '../support/value-provenance.ts'
import { decodeComponentOrNull } from '../wire-leaves.ts'
import { wholeWire } from './db-row-diff-parties.ts'
import { carriesToken } from './db-row-ownership.ts'
import type { WirePlane, WirePlaneValue } from './wire-value-planes.ts'

/** How a plane's values may address an object. */
type PlaneReach = 'leaf' | 'header' | 'credential'

function reachOf(plane: WirePlane): PlaneReach {
  switch (plane) {
    case 'path':
    case 'query':
    case 'request_body':
    case 'response_body':
      return 'leaf'
    case 'request_header':
    case 'response_header':
      return 'header'
    case 'cookie':
    case 'set_cookie':
      return 'credential'
    default: {
      const unreachable: never = plane
      throw new TypeError(`unknown wire plane ${JSON.stringify(unreachable)}`)
    }
  }
}

/** The URI references a header value spells: RFC 8288 `<uri-reference>`s, else the whole trimmed value. */
function headerReferences(value: string): readonly string[] {
  const t = value.trim()
  if (!t.startsWith('<')) return [t]
  const refs: string[] = []
  for (let i = t.indexOf('<'); i >= 0; i = t.indexOf('<', i + 1)) {
    const end = t.indexOf('>', i + 1)
    if (end < 0) break
    refs.push(t.slice(i + 1, end).trim())
  }
  return refs
}

/** RFC 3986 admits no whitespace or control character (US-ASCII `0x00`-`0x20`, `0x7F`) in a URI reference. */
function uriReferenceSyntax(ref: string): boolean {
  for (let i = 0; i < ref.length; i++) {
    const c = ref.charCodeAt(i)
    if (c <= 0x20 || c === 0x7f) return false
  }
  return true
}

/** The raw and percent-decoded spellings of `parts`. */
const spellings = (parts: readonly string[]): readonly string[] => [
  ...parts,
  ...parts.map(r => decodeComponentOrNull(r) ?? r),
]

/**
 * The decoded path and query of every same-origin request target a header value spells: each URI reference resolved
 * against `request` (the exchange's own request URL), a cross-origin one dropped, and none for a spelling RFC 3986
 * never admits as a reference (`uriReferenceSyntax`). A reference that does not resolve,
 * or any reference when the request URL does not parse, keeps its raw spelling (fail closed), bar an absolute URL with
 * an opaque origin (`mailto:`, `data:`), which no request targets.
 */
function headerTargets(value: string, request: URL | null): readonly string[] {
  return headerReferences(value).flatMap(ref => {
    if (!uriReferenceSyntax(ref)) return []
    const u = request === null ? URL.parse(ref) : URL.parse(ref, request)
    if (u === null) return spellings([ref])
    if (request === null ? u.origin === 'null' : u.origin !== request.origin) return []
    return spellings([u.pathname, u.search])
  })
}

/**
 * `arm`'s request URL: its recorded path and query resolved on its origin; `null` when either does not parse or the
 * resolution leaves the origin (a `//host/...` pathname reads as a network-path reference), so the same-origin filter
 * never compares against a foreign origin (fail closed).
 */
function requestUrlOf(arm: CustodyArm): URL | null {
  const origin = URL.parse(arm.fact.origin)
  const request = origin === null ? null : URL.parse(arm.fact.pathAndQuery, origin)
  return request !== null && request.origin === origin!.origin ? request : null
}

/**
 * The whole field value of header reading `v` on `arm` (`v.value` itself when the fact records no such field, e.g. a
 * `Set-Cookie` attribute). A header reference is spelled by its whole field value: the codec's second reading past
 * the first space (RFC 9110 §11.4 `scheme params`) is a credential reading, never an address
 * (`Keep-Alive: timeout=1, max=11` never addresses through `max=11`).
 */
function headerFieldOf(arm: CustodyArm, v: WirePlaneValue): string {
  const fields = v.plane === 'request_header' ? arm.fact.requestHeaders : arm.fact.responseHeaders
  return (
    (fields !== null && fields !== undefined && Object.hasOwn(fields, v.key)
      ? fields[v.key]
      : undefined) ?? v.value
  )
}

/** The readings of `v` on `arm` through which it may address an object (module doc). */
function addressReadings(
  arm: CustodyArm,
  v: WirePlaneValue,
  request: URL | null,
): readonly string[] {
  const reach = reachOf(v.plane)
  switch (reach) {
    case 'leaf':
      return [v.value]
    case 'header':
      return headerTargets(headerFieldOf(arm, v), request)
    case 'credential':
      return []
    default: {
      const unreachable: never = reach
      throw new TypeError(`unknown plane reach ${JSON.stringify(unreachable)}`)
    }
  }
}

/** `arm` names small integer `pk` as a whole token on a decoded address slot or body leaf (a non-whole side: `true`). */
export function smallIntAddressLeafMatches(arm: CustodyArm, pk: string): boolean {
  const w = wholeWire(arm)
  if (w === null) return true
  const request = requestUrlOf(arm)
  return [...w.request, ...w.response].some(v =>
    addressReadings(arm, v, request).some(r => carriesToken(r, pk)),
  )
}

/** `arm`'s wire reaches `pk` (module doc): any plane for a high-entropy key, address slots / body leaves otherwise. */
export function actorWireReachesKey(arm: CustodyArm, pk: string): boolean {
  if (!isValidBaselineObjectId(pk)) return smallIntAddressLeafMatches(arm, pk)
  const w = wholeWire(arm)
  return w === null || [...w.request, ...w.response].some(v => carriesToken(v.value, pk))
}
