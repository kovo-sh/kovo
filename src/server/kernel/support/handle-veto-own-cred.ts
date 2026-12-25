/**
 * EP-W1 (Move M2b, R3-05): own-credential and prober-custody provenance for the tenancy handle veto (pure k2 support leaf).
 *
 * The veto pairs a token a redeemer hop carried with a principal_b hop that may have issued it. Two facts clear a pair. Both are
 * read only from the oracle's sealed wire reads ({@link CustodyReads}), never from names, shapes or wordlists:
 *   - {@link classifyOwnCredOnly}: the token rides ONLY inside the probe's broker-attested credential header values
 *     (`attestedAuthHeaders`, never caller-supplied). A copy on any other request plane is never own. It is decoupled from
 *     the probed object id: whether principal_b read names a short id says nothing about where the prober's credential came from.
 *   - {@link sealProberCustody}: the prober provably held the token BEFORE a blind principal_b issuer was sent. It sent the token
 *     (`sent`), or the token was first seen in a complete response to the prober's own jar (`own_mint`). Separately, on a
 *     blind plain read, the token was public at first sighting (`public_first_sight`).
 *     Fail closed: the issuer's own request never carries the token, its effect is `inert` (never `committed` /
 *     `session_effect`), it has no query on any spelling, and every order is host-proven (`precedes`).
 * A host-minted ledger value never reaches these predicates (the oracle skips it as a bound value), so it has no source arm.
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */
import { createHash } from 'node:crypto'
import type { KernelHandleToken } from '../primitives/index.ts'
import { isValidBaselineObjectId } from './value-provenance.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import type { SealedRequestBody } from '../evidence-view/custody-view.ts'
import { mutationMayHaveCommitted } from '../fact-graph/builder.ts'
import type { TenancyCanaryExchange } from './tenancy-types.ts'
import { isAnonExchange, normStr, PUBLIC_TENANTS } from './tenant-identity.ts'
import { respHdr } from './tenancy-static-media.ts'
import { foldStatus, outcomeIsRedirect } from './typed-outcome.ts'
import type { ResponseEnvelope } from './clean-wire-refusal.ts'

/** A recorded hop: its exchange, fact and host fact-log stamp (`undefined` = unstamped, never ordered). */
export interface CustodyHop {
  readonly ex: TenancyCanaryExchange
  readonly f: FactExchange
  readonly fl: number | undefined
}
/**
 * One request as the veto reads it. `planes` is the whole raw request: an `empty` body still leaves a request line and headers that can
 * carry a handle, so that arm holds them too. The other two arms are blind (they may carry any token) and hold nothing to read:
 * `opaque_binary` = bytes the host kept only as a digest or pre-parsed; `unobserved` = a cut, ambiguous or unadmitted capture.
 */
export type RequestPlaneReading =
  | { readonly kind: 'empty'; readonly planes: readonly string[] }
  | { readonly kind: 'decoded'; readonly planes: readonly string[] }
  | { readonly kind: 'opaque_binary' }
  | { readonly kind: 'unobserved' }
const assertNeverReading = (r: never): never => {
  throw new Error(`unhandled request reading ${JSON.stringify(r)}`)
}
/** Tags `planes`, the oracle's fail-closed reading of the request (`null` = it admits none), by the sealed body it was read from. */
export function requestPlaneOf(
  body: SealedRequestBody,
  planes: readonly string[] | null,
): RequestPlaneReading {
  switch (body.kind) {
    case 'none':
      return planes ? { kind: 'empty', planes } : { kind: 'unobserved' }
    case 'wire':
      if (!planes) return { kind: 'unobserved' }
      return { kind: body.text === '' ? 'empty' : 'decoded', planes }
    case 'lossy':
      // Readable only where the oracle proved the unread bytes cannot matter (a confined foreign-fork upload).
      return planes ? { kind: 'decoded', planes } : { kind: 'opaque_binary' }
    case 'unobserved':
      return { kind: 'unobserved' }
    default:
      return assertNeverReading(body)
  }
}
/** Every plane to match tokens against; `null` = blind, so each caller must fail closed. */
export function readablePlanes(r: RequestPlaneReading): readonly string[] | null {
  switch (r.kind) {
    case 'empty':
    case 'decoded':
      return r.planes
    case 'opaque_binary':
    case 'unobserved':
      return null
    default:
      return assertNeverReading(r)
  }
}
/** The oracle's sealed reads. Every `null` is a blind plane: it may carry any token. */
export interface CustodyReads {
  /** Case-folded tokens of `s` (`floor`: probe-handle grade). */
  readonly toks: (s: string, floor?: boolean) => readonly string[]
  /** The whole raw request (path, query, body, header names + values). */
  readonly rawReq: (ex: TenancyCanaryExchange, f: FactExchange) => RequestPlaneReading
  /** Response value + header-value tokens. */
  readonly respToks: (f: FactExchange) => ReadonlySet<string> | null
  readonly envelope: (f: FactExchange) => ResponseEnvelope
  /** A replay-safe read (GET / HEAD, Operation-IR read, no verb override, empty body). */
  readonly safeRead: (f: FactExchange) => boolean
  /** `a` provably completed before `b` was sent (host order over fact-log stamps and the sealed view). */
  readonly precedes: (a: CustodyHop, b: CustodyHop) => boolean
}

/** R3-05 review: non-scheme `Authorization` credential values (`>= 6` chars, lowercased; zero regexes). */
export function relAuthVals(headers: Readonly<Record<string, string>>): string[] {
  const out: string[] = []
  for (const [k, raw] of Object.entries(headers)) {
    if (k.trim().toLowerCase() !== 'authorization') continue
    const trimmed = raw.trim()
    let ws = -1
    for (let i = 0; i < trimmed.length; i += 1) {
      const c = trimmed.charCodeAt(i)
      if (c === 32 || c === 9) {
        ws = i
        break
      }
    }
    const val = (ws >= 0 ? trimmed.slice(ws + 1).trim() : trimmed).toLowerCase()
    if (val.length >= 6) out.push(val)
  }
  return out
}
/** Tokens a bound probe carries ONLY in attested credential header values, with each whole credential value. */
export type OwnCred =
  | { readonly kind: 'none' }
  | {
      readonly kind: 'auth_header_only'
      readonly own: ReadonlySet<string>
      readonly whole: readonly string[]
    }
export const NO_OWN_CRED: OwnCred = Object.freeze({ kind: 'none' })
/**
 * FIX-HANDLE-VETO-RUN-READ-OWN-CRED: each attested slot leaves `raw` once (multiset), so a copy on any other plane is never own;
 * a blind request or a slot missing from `raw` owns nothing. `whole(k, v)`: slot `k`'s whole credential values.
 */
export function classifyOwnCredOnly(
  pf: FactExchange,
  request: RequestPlaneReading,
  toks: CustodyReads['toks'],
  whole: (k: string, v: string) => readonly string[],
): OwnCred {
  const raw = readablePlanes(request),
    at = new Set(pf.attestedAuthHeaders),
    rest = [...(raw ?? [])],
    slots = Object.entries(pf.requestHeaders).filter(
      ([k, v]) => at.has(k.toLowerCase()) && v.trim(),
    )
  if (!raw || !slots.length) return NO_OWN_CRED
  for (const [, v] of slots) {
    const i = rest.indexOf(v)
    if (i < 0) return NO_OWN_CRED
    rest.splice(i, 1)
  }
  const elsewhere = new Set(rest.flatMap(s => toks(s)))
  const own = new Set(slots.flatMap(([, v]) => toks(v)).filter(t => !elsewhere.has(t)))
  return own.size
    ? { kind: 'auth_header_only', own, whole: slots.flatMap(([k, v]) => whole(k, v)) }
    : NO_OWN_CRED
}

/** What a principal_b hop may have done beyond answering: stored state (`committed`) or set / moved a session (`session_effect`). */
export type IssuerEffect = 'inert' | 'committed' | 'session_effect'
function issuerEffect(r: CustodyReads, h: CustodyHop): IssuerEffect {
  const { ex, f } = h
  if (ex.isShareOrGrantMutation === true || (!r.safeRead(f) && mutationMayHaveCommitted(f)))
    return 'committed'
  return outcomeIsRedirect(foldStatus(f.status)) ||
    ['set-cookie', 'authorization', 'location', 'refresh'].some(n => respHdr(f, n).length > 0)
    ? 'session_effect'
    : 'inert'
}

/** How the prober held a token before a blind issuer was sent. */
export type ProberCustodySource = 'sent' | 'own_mint'
export type CustodyCredit =
  | { readonly kind: 'prober'; readonly source: ProberCustodySource }
  | { readonly kind: 'public_first_sight' }
export interface ProberCustody {
  /** Why blind principal_b issuer `i` handed the prober nothing in `t`, or `null` (the pair vetoes). */
  readonly credit: (i: CustodyHop, t: string) => CustodyCredit | null
}
/** A token plane of one hop: request and response tokens (`null` = blind). */
interface Plane {
  readonly h: CustodyHop
  readonly req: ReadonlySet<string> | null
  readonly resp: ReadonlySet<string> | null
}
const sameHop = (a: CustodyHop, b: CustodyHop): boolean =>
  a.f === b.f || (a.fl !== undefined && a.fl === b.fl && a.f.exchangeId === b.f.exchangeId)
const complete = (e: ResponseEnvelope): boolean => e === 'complete' || e === 'absent'

/**
 * `hops`: every recorded hop of the round and run log, the probe included (a hop without a fact is blind and voids every
 * first-sight credit). `prober(h)`: hop `h` was sent from the prober's own jar. `owner(h)`: a principal_b-side hop. `plain(f)`:
 * a plain read (safe, no query on any recorded spelling), the only shape the public credit applies to.
 */
export function sealProberCustody(
  r: CustodyReads,
  hops: readonly (CustodyHop | null)[],
  probe: CustodyHop,
  prober: (h: CustodyHop) => boolean,
  owner: (h: CustodyHop) => boolean,
  plain: (h: CustodyHop) => boolean,
): ProberCustody {
  const tokSet = (q: RequestPlaneReading) => {
    const ss = readablePlanes(q)
    return ss && new Set(ss.flatMap(s => r.toks(s, true)))
  }
  const blindHop = hops.some(h => h === null)
  const planes: Plane[] = hops.flatMap(h =>
    h ? [{ h, req: tokSet(r.rawReq(h.ex, h.f)), resp: r.respToks(h.f) }] : [],
  )
  const carries = (p: Plane, t: string) => !p.req || p.req.has(t) || !p.resp || p.resp.has(t)
  // The probe never counts, including a run-wide copy carrying another seq.
  const isProbe = (h: CustodyHop) =>
    h.f.exchangeId === probe.f.exchangeId || h.ex.exchangeId === probe.ex.exchangeId
  const anonProber = isAnonExchange(probe.ex)
  const unauthed = (h: CustodyHop) =>
    PUBLIC_TENANTS.has(normStr(h.ex.actorPersona)) &&
    !normStr(h.ex.credentialFingerprint) &&
    !h.f.hasAuthHeaders
  // `t` is first seen at sighting `s`: `s` provably precedes every other hop `must(p)` names (an unstamped one never qualifies).
  const firstAt = (s: Plane, t: string, must: (p: Plane) => boolean) =>
    !blindHop &&
    s.h.fl !== undefined &&
    !!s.req &&
    !s.req.has(t) &&
    complete(r.envelope(s.h.f)) &&
    !!s.resp?.has(t) &&
    planes.every(p => sameHop(p.h, s.h) || !must(p) || r.precedes(s.h, p.h))
  const source = (i: CustodyHop, t: string): ProberCustodySource | null => {
    const mine = planes.filter(
      p => prober(p.h) && !isProbe(p.h) && p.h.fl !== undefined && r.precedes(p.h, i),
    )
    if (mine.some(p => p.req?.has(t))) return 'sent'
    // own_mint: a complete response to the prober's own (named) jar showed `t` before any other hop carried it.
    return !anonProber && mine.some(p => firstAt(p, t, q => carries(q, t))) ? 'own_mint' : null
  }
  // A blind plain read: `t` was public at first sighting, a complete anonymous response that precedes every principal_b-side hop
  // and every non-public hop carrying `t` (a blind plane carries it). Visibility flips and owner hand-offs stay vetoed.
  const publicFirst = (i: CustodyHop, t: string) =>
    !anonProber &&
    plain(i) &&
    planes.some(
      s =>
        unauthed(s.h) &&
        r.precedes(s.h, i) &&
        firstAt(
          s,
          t,
          q => owner(q.h) || (carries(q, t) && (!unauthed(q.h) || !q.req || q.req.has(t))),
        ),
    )
  return {
    credit: (i, t) => {
      const req = tokSet(r.rawReq(i.ex, i.f))
      if (!req || req.has(t) || i.fl === undefined || issuerEffect(r, i) !== 'inert') return null
      if ([i.f.pathAndQuery, i.ex.path].some(p => p.includes('?'))) return null
      const s = source(i, t)
      if (s) return { kind: 'prober', source: s }
      return publicFirst(i, t) ? { kind: 'public_first_sight' } : null
    },
  }
}

/*
 * P48 handle-veto telemetry: describes the token a veto already rests on. Output only, nothing here feeds a verdict. The raw
 * token is never emitted; its fingerprint correlates equal tokens and does not hide a guessable low-entropy value.
 */
const FINGERPRINT_HEX_CHARS = 16

/** `handleGrade`: the veto's own `isHandleGradeToken` reading, so the class never restates that rule. */
function tokenClassOf(t: string, handleGrade: boolean): KernelHandleToken['tokenClass'] {
  if (!handleGrade) return 'sub_handle_grade'
  const digits = [...t].filter(c => c >= '0' && c <= '9').length
  if (digits === t.length) return 'decimal'
  if (isValidBaselineObjectId(t)) return 'object_id'
  return digits > 0 ? 'digit_bearing' : 'long_opaque'
}

export const handleTokenOf = (
  t: string,
  plane: KernelHandleToken['plane'],
  handleGrade: boolean,
): KernelHandleToken => ({
  fingerprint: `sha256:${createHash('sha256').update(t, 'utf8').digest('hex').slice(0, FINGERPRINT_HEX_CHARS)}`,
  byteLength: Buffer.byteLength(t, 'utf8'),
  tokenClass: tokenClassOf(t, handleGrade),
  plane,
})
