/**
 * TENANCY-SIBLING-SLOT-WRITE (`victimIssuedHandle`, pure, zero I/O): the write-operation twin of the sibling-slot read
 * exemption (`siblingSlotToken`, FIX-TENANCY-SIBLING-SLOT-READ).
 *
 * An earlier round of the SAME cross-tenant write (round 1: principal_b mints `x` with `POST /c`, the prober writes
 * `POST /c/x`; round 2: principal_b mints `vid` with the same `POST /c`, the probe writes `POST /c/vid`) read as a redeemer
 * of `x`, which principal_b's round-1 create issued. The kernel's own premise is that the probe's `vid` is an object
 * address, not a capability (`bound` tokens never redeem). A sibling `x` minted by a byte-identical principal_b operation
 * (modulo host canaries) is the same kind of value, and a hop that is byte-identical to the probe's request (modulo the
 * slot and host canaries) performs the same operation on it: if writing `x` redeemed a grant, writing `vid` would redeem
 * the same one by itself. Only `x`, only for that one hop, is exempt; every other token of the hop, any relayed hop
 * (`slotRelays`) and any other hop redeem as before.
 *
 * Same kind of value (R3-05 post-merge P0 3386e6aea0): byte-identical mint REQUESTS do not make every value their responses
 * issue an object address (a create also issues share codes, invite numbers, counters). `x` must sit in the x-mint's response
 * exactly where `vid` sits in the vid-mint's ({@link slotShapeOf}): a capability field of the same create stays a redeemer.
 */
import type { FactExchange } from '../fact-graph/types.ts'
import type { OracleExchangeLike } from '../fact-graph/oracle-fact-adapter.ts'
import { isAnonExchange, normStr } from './tenant-identity.ts'
import { bindEvidence, operationRequirement } from './evidence-binding.ts'
import { boundedContains } from './tenancy-grant-provenance.ts'
import { isHighEntropyTenancyCanary } from './entity-id-floors.ts'
import { respHdr } from './tenancy-static-media.ts'

/** One principal_b response's issued tokens (`null` = blind) as `victimIssuedHandle` reads them. */
export interface SlotIssuer {
  readonly f: FactExchange
  readonly got: ReadonlySet<string> | null
}
/** The caller's sealed custody reads: request and complete response wire text (`null` = blind, cut or kept only
 * pre-parsed), the verb-override reader (`_method` / override header: verb unknowable) and principal_b's share / grant flag. */
export interface SlotCustody {
  readonly reqText: (f: FactExchange) => string | null
  readonly respText: (f: FactExchange) => string | null
  readonly overridden: (f: FactExchange) => boolean
  readonly isShare: (f: FactExchange) => boolean
}

const isDecimal = (s: string): boolean => s.length > 0 && [...s].every(c => c >= '0' && c <= '9')
const isCanonicalDecimal = (s: string): boolean => isDecimal(s) && (s.length === 1 || s[0] !== '0')
const isSafeMethod = (f: FactExchange): boolean => {
  const m = f.method.toUpperCase()
  return m === 'GET' || m === 'HEAD' || m === 'OPTIONS'
}
/** Wire text with every host-format canary run (`isHighEntropyTenancyCanary`) blanked: the operation's shape. */
const isWordChar = (c: string): boolean =>
  (c >= 'A' && c <= 'Z') ||
  (c >= 'a' && c <= 'z') ||
  (c >= '0' && c <= '9') ||
  c === '_' ||
  c === '-'
const shapeOf = (
  text: string,
  run2 = (r: string): string => (isHighEntropyTenancyCanary(r) ? '\u0000' : r),
): string => {
  let out = '',
    run = ''
  const flush = (): void => {
    out += run.length > 0 ? run2(run) : run
    run = ''
  }
  for (const c of text) {
    if (isWordChar(c)) run += c
    else {
      flush()
      out += c
    }
  }
  flush()
  return out
}
const SLOT_MARK = '\u0001'
/** Response wire text (body, then every response header naming `tok`, keyed by its lower-cased name) with each word run that
 * is `tok` marked and each host canary blanked: WHERE the response carries `tok`. Every other run, decimals included, stays
 * verbatim: a numeric kind / type / field code labels which entry is the object id, so any app-issued value that differs
 * between the two mints is slot ambiguity and fails closed (R3-05 post-merge P0 c29114c84e). `null` when blind, when the wire
 * already holds a marker byte, or when the response never carries `tok` as a whole word run. */
const slotShapeOf = (cx: SlotCustody, f: FactExchange, tok: string): string | null => {
  const body = cx.respText(f),
    hdrs = Object.entries(f.responseHeaders)
  if (
    body === null ||
    [body, ...hdrs.flat()].some(s => s.includes('\u0000') || s.includes(SLOT_MARK))
  )
    return null
  const mark = (s: string): string =>
    shapeOf(s, r => (r === tok ? SLOT_MARK : isHighEntropyTenancyCanary(r) ? '\u0000' : r))
  const named = hdrs
    .map(([k, v]) => `${k.trim().toLowerCase()}:${mark(v)}`)
    .filter(h => h.includes(SLOT_MARK))
    .sort()
  const shaped = mark(body)
  return shaped.includes(SLOT_MARK) || named.length > 0 ? JSON.stringify([shaped, named]) : null
}

/** A path with no query, fragment, matrix or percent escape (fail closed on any alternate spelling). */
const plainPath = (p: string): boolean => !['?', '#', ';', '%'].some(c => p.includes(c))
/** Request-header keys and values. */
const hdrText = (f: FactExchange): string[] =>
  Object.entries(f.requestHeaders).flatMap(([k, v]) => [k, v])

/** `i` and `j` are the same principal_b mint operation: same method, origin and path, readable byte-identical requests
 * modulo host canaries, both non-safe, neither flagged share / grant. */
const sameMint = (cx: SlotCustody, i: FactExchange, j: FactExchange): boolean => {
  const a = cx.reqText(i),
    b = cx.reqText(j)
  return (
    bindEvidence([operationRequirement(i, j)]).bound &&
    a !== null &&
    b !== null &&
    !isSafeMethod(i) &&
    !cx.overridden(i) &&
    !cx.overridden(j) &&
    i.method.toUpperCase() === j.method.toUpperCase() &&
    normStr(i.origin) === normStr(j.origin) &&
    i.pathAndQuery === j.pathAndQuery &&
    shapeOf(a) === shapeOf(b) &&
    !cx.isShare(i) &&
    !cx.isShare(j)
  )
}

/**
 * The sibling id `x` hop `f` carries in the probe's victim-id slot, or `null`. Requires: the hop is the probe's own non-safe
 * REST operation (same prober persona + tenant + credential fingerprint and origin, same method, no override, neither
 * flagged share / grant, `bindEvidence` operation agreement), plain paths (`ex.path` / `pathAndQuery` consistent) equal on
 * every segment but the probe's unique `vid` slot, canonical decimal `x` numerically distinct from decimal `vid`, readable
 * request bodies byte-identical modulo host canaries, `x` absent from the hop's headers and body and from the probe's
 * request, `vid` absent from the hop's request, equal integer statuses, no response `Authorization` / `Refresh` on either,
 * `Set-Cookie` presence parity, and `Location` absent on both or equal once the hop's `x` segments read `vid`. Then the
 * same-mint witness: two distinct readable principal_b issuers of one {@link sameMint} operation, one issuing `x` (never
 * `vid`) and one issuing `vid` (never `x`), with `x` in exactly `vid`'s response slot ({@link slotShapeOf}); every other
 * non-safe principal_b request is readable and never names `x`, and every non-safe principal_b issuer of `x` (or blind
 * response) is such a sibling mint.
 */
export function siblingWriteSlotToken(
  cx: SlotCustody,
  ex: OracleExchangeLike,
  f: FactExchange,
  probe: OracleExchangeLike,
  pf: FactExchange,
  vid: string,
  ownBound: boolean,
  issuers: readonly SlotIssuer[],
): string | null {
  const sameProber =
    ownBound &&
    !isAnonExchange(ex) &&
    normStr(ex.actorPersona) === normStr(probe.actorPersona) &&
    normStr(ex.actorTenant) === normStr(probe.actorTenant) &&
    normStr(ex.credentialFingerprint) === normStr(probe.credentialFingerprint) &&
    normStr(ex.origin) === normStr(probe.origin)
  const a = pf.pathAndQuery.split('/'),
    b = f.pathAndQuery.split('/'),
    diff = a.flatMap((s, i) => (s === b[i] ? [] : [i]))
  const x =
    bindEvidence([operationRequirement(pf, f)]).bound &&
    sameProber &&
    isDecimal(vid) &&
    ex.isShareOrGrantMutation !== true &&
    probe.isShareOrGrantMutation !== true &&
    f.transport === 'rest' &&
    pf.transport === 'rest' &&
    !isSafeMethod(pf) &&
    f.method.toUpperCase() === pf.method.toUpperCase() &&
    !cx.overridden(f) &&
    !cx.overridden(pf) &&
    ex.path === f.pathAndQuery &&
    probe.path === pf.pathAndQuery &&
    plainPath(f.pathAndQuery) &&
    plainPath(pf.pathAndQuery) &&
    a.length === b.length &&
    diff.length === 1 &&
    a[diff[0]!] === vid &&
    a.filter(s => s === vid).length === 1
      ? b[diff[0]!]!
      : ''
  if (x === '') return null
  if (!isCanonicalDecimal(x) || BigInt(x) === BigInt(vid)) return null
  const hopReq = cx.reqText(f),
    probeReq = cx.reqText(pf)
  if (hopReq === null || probeReq === null || shapeOf(hopReq) !== shapeOf(probeReq)) return null
  if ([hopReq, ...hdrText(f)].some(s => boundedContains(s, x) || boundedContains(s, vid)))
    return null
  if ([probeReq, ...hdrText(pf)].some(s => boundedContains(s, x))) return null
  if (!Number.isInteger(f.status) || f.status !== pf.status) return null
  if ([f, pf].some(g => respHdr(g, 'authorization').length || respHdr(g, 'refresh').length))
    return null
  if (respHdr(f, 'set-cookie').length > 0 !== respHdr(pf, 'set-cookie').length > 0) return null
  const hopLoc = respHdr(f, 'location'),
    probeLoc = respHdr(pf, 'location')
  if (hopLoc.length > 1 || probeLoc.length !== hopLoc.length) return null
  if (
    hopLoc.length === 1 &&
    (hopLoc[0]!
      .split('/')
      .map(s => (s === x ? vid : s))
      .join('/') !== probeLoc[0] ||
      boundedContains(probeLoc[0]!, x))
  )
    return null
  const mintsX = issuers.filter(i => i.got?.has(x) === true && !i.got.has(vid)),
    mintsVid = issuers.filter(i => i.got?.has(vid) === true && !i.got.has(x))
  // `i` minted `x` as the sibling of `j`'s `vid`: the same operation, issuing `x` exactly where `j` issues `vid`.
  const siblingMint = (i: FactExchange, j: FactExchange): boolean => {
    if (i === j || !sameMint(cx, i, j)) return false
    const xs = slotShapeOf(cx, i, x)
    return xs !== null && xs === slotShapeOf(cx, j, vid)
  }
  const witnessed = mintsX.some(i => mintsVid.some(j => siblingMint(i.f, j.f)))
  // principal_b touched `x` only through its own mint and safe reads: no other non-safe request names it (or is blind), and
  // every non-safe issuer of `x` (or blind response) is a sibling mint of `vid`.
  const clean = issuers.every(({ f: i, got }) => {
    if (isSafeMethod(i)) return true
    const body = cx.reqText(i)
    if (body === null || [i.pathAndQuery, body, ...hdrText(i)].some(s => boundedContains(s, x)))
      return false
    return (got !== null && !got.has(x)) || mintsVid.some(j => siblingMint(i, j.f))
  })
  return witnessed && clean ? x : null
}
