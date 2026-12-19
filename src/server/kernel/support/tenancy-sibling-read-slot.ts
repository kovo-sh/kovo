/**
 * TENANCY-SIBLING-READ-SLOT (pure, zero I/O): the sibling-slot read exemption core (FIX-TENANCY-SIBLING-SLOT-READ), moved
 * out of `victimIssuedHandle` (`oracles/tenancy-handle-veto.ts`) behind a FactExchange-only {@link SlotActor} view so the
 * bearer handle-flow cone can read the same slot facts without an oracle exchange.
 *
 * A short decimal victim id names the victim object on any bare body token, so a prober's earlier read of a sibling the
 * victim created (round 1: `POST /p/7/c` issuing `9093001`, then `GET /p/7/c/9093001`) read as a redeemer. Sibling id `x`
 * is exempt for that one hop iff it is the probe's own REST op on a sibling: same prober persona + tenant + credential
 * fingerprint + origin ({@link sameSlotProber}), no share / grant flag, a plain read on both (no query / fragment / matrix
 * `;`, empty body, no override, consistent `path` / `pathAndQuery`), segments equal except the probe's unique victim-id
 * slot, canonical decimal `x` distinct from `vid` and absent from request headers, an integer 2xx naming no denial, no
 * cookie / authorization / redirect / refresh header, a complete unambiguous sealed wire JSON object serving `x`
 * ({@link servedRoot}), and zero non-short `vid` refs or marks outside `x`'s own direct non-JSON canary string members
 * ({@link marksOwnedBy}). A non-decimal `vid` admits only a run-wide hop whose `x` `role` proves a strictly earlier object
 * id of `vid`'s role (`priorRoundIdSlot`). Else the hop redeems as before.
 */
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import { safeSerialize } from '../fact-graph/oracle-fact-adapter.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import { bindEvidence, operationRequirement } from './evidence-binding.ts'
import { isDeniedOrNotFoundFact } from './tenancy-visibility-helpers.ts'
import { respHdr } from './tenancy-static-media.ts'
import { foldStatus, outcomeIsOk } from './typed-outcome.ts'

/** One exchange's actor facts as a sibling slot reads them (actor strings already normalized by the caller). */
export interface SlotActor {
  readonly f: FactExchange
  /** The request path the actor's record spells (checked against `f.pathAndQuery`). */
  readonly path: string
  readonly anonymous: boolean
  readonly persona: string
  readonly tenant: string
  readonly credentialFingerprint: string
  readonly origin: string
  readonly shareOrGrant: 'share_or_grant' | 'not_share_or_grant'
}

/** `hop` is the probe's own principal: bound custody, authenticated, same persona, tenant, credential and origin. */
export const sameSlotProber = (hop: SlotActor, probe: SlotActor, ownBound: boolean): boolean =>
  ownBound &&
  !hop.anonymous &&
  hop.persona === probe.persona &&
  hop.tenant === probe.tenant &&
  hop.credentialFingerprint === probe.credentialFingerprint &&
  hop.origin === probe.origin

/** The caller's sealed custody and token reads of one evaluation. */
export interface ReadSlotReads {
  /** Complete response wire text (`null`: blind / cut). */
  readonly resp: (f: FactExchange) => string | null
  /** The response is kept only pre-parsed (never decoded from the wire). */
  readonly respLossy: (f: FactExchange) => boolean
  /** A plain read (replay-safe read with no query) on `f.pathAndQuery` and every recorded spelling `paths`. */
  readonly plainRead: (f: FactExchange, ...paths: readonly string[]) => boolean
  /** The caller's lower-cased token reading of one wire string. */
  readonly toks: (s: string) => readonly string[]
  /** The caller's issuer-side JS / JSON escape reading (the raw text plus its unescaped spelling). */
  readonly unesc: (s: string) => string
  /** A short `n` as a bare token of a body (its wire text, or its JSON serialization). */
  readonly bodyNamesShort: (json: unknown, raw: string, n: string) => boolean
}

const isDecimal = (s: string): boolean => s.length > 0 && [...s].every(c => c >= '0' && c <= '9')
const isCanonicalDecimal = (s: string): boolean => isDecimal(s) && (s.length === 1 || s[0] !== '0')
const isHex = (c: string | undefined): boolean =>
  c !== undefined && ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))
/** One pass of `%XX` escapes to their code units, left to right (a malformed escape stays verbatim). */
const pctDecode = (s: string): string => {
  let out = ''
  for (let i = 0; i < s.length; i += 1) {
    if (s[i] === '%' && isHex(s[i + 1]) && isHex(s[i + 2])) {
      out += String.fromCharCode(parseInt(s.slice(i + 1, i + 3), 16))
      i += 2
    } else out += s[i]!
  }
  return out
}
const plainSegs = (p: string): string[] => p.split('/').map(s => pctDecode(s).toLowerCase())
const sameSegs = (a: readonly string[], b: readonly string[]): boolean =>
  a.length === b.length && a.every((s, i) => s === b[i])
const escapeJsonPtr = (k: string): string => k.replaceAll('~', '~0').replaceAll('/', '~1')
const scalarMatchesDecimal = (v: unknown, t: string, exact?: string): boolean => {
  if (exact !== undefined && exact.trim().toLowerCase() === t) return true
  if (typeof v !== 'string' && typeof v !== 'number') return false
  const s = String(v).trim().toLowerCase()
  return s === t || (isDecimal(s) && isDecimal(t) && BigInt(s) === BigInt(t))
}

/** R3-05 review: the JSON of a hop's own sealed response wire text, never its pre-parsed record (a body kept only pre-parsed is
 * blind, and a host decode of a framed non-JSON body may drop what the wire answered). Blind / empty / non-JSON => `undefined`. */
export function wireJson(raw: string | null): unknown {
  try {
    return raw ? (JSON.parse(raw) as unknown) : undefined
  } catch {
    return undefined
  }
}

/** A sealed wire JSON body served object `x`: complete, unambiguous (zero duplicate keys anywhere via `parseWireJsonText`)
 * single JSON object holding `x`, never `vid` (incl. zero-padded or exact 64-bit spellings), as a direct scalar member.
 * Non-JSON (HTML / text / XSSI-prefixed / clipped), duplicate keys, lists, or records naming `vid` fail closed (`null`). */
export function servedRoot(raw: string, x: string, vid: string): readonly [string, unknown][] | null {
  const wj = parseWireJsonText(raw)
  if (wj.kind !== 'unique') return null
  const root = wj.value
  if (!root || typeof root !== 'object' || Array.isArray(root)) return null
  const own = Object.entries(root as Record<string, unknown>)
  const exactOf = (k: string) => wj.exactNumerals.get(`/${escapeJsonPtr(k)}`)
  return own.some(([k, v]) => scalarMatchesDecimal(v, x, exactOf(k))) &&
    !own.some(([k, v]) => scalarMatchesDecimal(v, vid, exactOf(k)))
    ? own
    : null
}

/** Object `x` owns every canary mark (`canaryMarked`): never a non-short `vid` (`vidMarked`) anywhere (including direct
 * string members), never a JSON key, never a stringified JSON container, never a header, never nested, and each direct
 * canary string spelled once verbatim on the wire. */
export function marksOwnedBy(
  f: FactExchange,
  raw: string,
  own: readonly [string, unknown][],
  canaryMarked: (s: string) => boolean,
  vidMarked: (s: string) => boolean,
): boolean {
  const anyMarked = (s: string) => canaryMarked(s) || vidMarked(s)
  if (vidMarked(raw) || (f.responseJson !== undefined && vidMarked(safeSerialize(f.responseJson))))
    return false
  if (Object.values(f.responseHeaders).some(anyMarked)) return false
  if (own.some(([k]) => anyMarked(k))) return false
  const isJsonContainer = (s: string) => {
    const p = wireJson(s)
    return !!p && typeof p === 'object'
  }
  const mine = (v: unknown) =>
    typeof v === 'string' && canaryMarked(v) && !vidMarked(v) && !isJsonContainer(v)
  const lits = own.flatMap(([, v]) => (mine(v) ? [JSON.stringify(v)] : []))
  return (
    !anyMarked(safeSerialize(Object.fromEntries(own.filter(([, v]) => !mine(v))))) &&
    !anyMarked(lits.reduce((r, l) => r.replace(l, '""'), raw))
  )
}

/** The sibling id `x` the prober's earlier plain read `hop` carries in the probe's victim-id slot, or `null` (module doc). */
export function siblingReadSlotToken(
  reads: ReadSlotReads,
  hop: SlotActor,
  probe: SlotActor,
  vid: string,
  ownBound: boolean,
  marks: readonly string[],
  short: boolean,
  role: ((x: string) => boolean) | null,
): string | null {
  const { f } = hop,
    pf = probe.f
  const canaryMarked = (s: string) => {
    const g = new Set(reads.toks(reads.unesc(s)))
    return marks.some(t => g.has(t))
  }
  const vidMarked = (s: string) => !short && vid !== '' && reads.toks(reads.unesc(s)).includes(vid)
  const raw = reads.resp(f),
    dec = isDecimal(vid)
  if (!sameSlotProber(hop, probe, ownBound) || raw === null || reads.respLossy(f) || (!dec && !role))
    return null
  if (hop.shareOrGrant === 'share_or_grant' || f.transport !== 'rest' || pf.transport !== 'rest')
    return null
  if (!reads.plainRead(f, hop.path) || !reads.plainRead(pf, probe.path) || !Number.isInteger(f.status))
    return null
  if ([f.pathAndQuery, hop.path, pf.pathAndQuery, probe.path].some(p => p.includes('#') || p.includes(';')))
    return null
  if (!outcomeIsOk(foldStatus(f.status)) || f.hasTypedDenialError || isDeniedOrNotFoundFact(f))
    return null
  if (['set-cookie', 'authorization', 'location', 'refresh'].some(n => respHdr(f, n).length))
    return null
  const a = plainSegs(pf.pathAndQuery),
    b = plainSegs(f.pathAndQuery),
    diff = a.flatMap((s, i) => (s === b[i] ? [] : [i]))
  const x =
    bindEvidence([operationRequirement(pf, f)]).bound &&
    sameSegs(a, plainSegs(probe.path)) &&
    sameSegs(b, plainSegs(hop.path)) &&
    diff.length === 1 &&
    a.length === b.length &&
    a[diff[0]!] === vid &&
    a.filter(s => s === vid).length === 1
      ? b[diff[0]!]!
      : ''
  if (dec ? !isCanonicalDecimal(x) || BigInt(x) === BigInt(vid) : !role?.(x)) return null
  if (dec && !reads.bodyNamesShort(f.responseJson, raw, x)) return null
  if (
    Object.entries(f.requestHeaders).some(
      ([k, v]) => reads.toks(k).includes(x) || reads.toks(v).includes(x),
    )
  )
    return null
  const own = servedRoot(raw, x, vid)
  return own !== null && marksOwnedBy(f, raw, own, canaryMarked, vidMarked) ? x : null
}
