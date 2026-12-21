/**
 * DBOP M5 (seam edge E5): where an exchange's wire reaches a judged row's key (`layer: kernel`; pure, sync, zero-I/O,
 * zero-LLM, zero header-name vocabulary). The sealer's prior-grant premise scan (`actorReadsRow`) asks it of every
 * actor exchange of the run:
 *  - a high-entropy key (`isValidBaselineObjectId`) cannot collide by coincidence: every plane of the whole wire counts;
 *  - a small integer key collides with transport metadata (`Date: ... 05:21:00 GMT`, `Keep-Alive: timeout=5`, `Age: 5`,
 *    `Content-Length: 21`), so it counts only on a decoded address slot or a structured body leaf
 *    (`smallIntAddressLeafMatches`): the request target (path segments, query), the request and response bodies, and a
 *    header value only when it decodes as a same-origin request target (`Location: /notes/5`, a same-origin
 *    `Referer`, an RFC 8288 `<uri-reference>`). Cookies and `Set-Cookie` are the sender's credential, never an address.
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

/**
 * The decoded path and query of every same-origin request target a header value spells (a path-absolute reference,
 * or an absolute URL on `origin`); none for a non-URI value. An origin that does not parse keeps any absolute URL.
 */
function headerTargets(value: string, origin: string): readonly string[] {
  const base = URL.canParse(origin) ? new URL(origin).origin : null
  return headerReferences(value).flatMap(ref => {
    const pathAbsolute = ref.startsWith('/') && !ref.startsWith('//')
    if (!pathAbsolute && !URL.canParse(ref)) return []
    if (pathAbsolute && base === null) return [ref]
    const u = pathAbsolute ? new URL(ref, base!) : new URL(ref)
    if (base !== null && u.origin !== base) return []
    if (base === null && u.origin === 'null') return []
    const raw = [u.pathname, u.search]
    return [...raw, ...raw.map(r => decodeComponentOrNull(r) ?? r)]
  })
}

/** The readings of `v` through which it may address an object (module doc). */
function addressReadings(v: WirePlaneValue, origin: string): readonly string[] {
  const reach = reachOf(v.plane)
  switch (reach) {
    case 'leaf':
      return [v.value]
    case 'header':
      return headerTargets(v.value, origin)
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
  return [...w.request, ...w.response].some(v =>
    addressReadings(v, arm.fact.origin).some(r => carriesToken(r, pk)),
  )
}

/** `arm`'s wire reaches `pk` (module doc): any plane for a high-entropy key, address slots / body leaves otherwise. */
export function actorWireReachesKey(arm: CustodyArm, pk: string): boolean {
  if (!isValidBaselineObjectId(pk)) return smallIntAddressLeafMatches(arm, pk)
  const w = wholeWire(arm)
  return w === null || [...w.request, ...w.response].some(v => carriesToken(v.value, pk))
}
