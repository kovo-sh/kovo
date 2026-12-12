/**
 * R305-GRANT-01/02 run-wide owner-tenant grant veto, scoped to the prober and the proof resource (pure, fail-closed).
 *
 * A sibling worker's effective owner-tenant grant vetoes a confirmed tenancy / RBAC proof only when it can reach it.
 * Every fact is host-stamped (recorded wire path, method, bodies, persona/tenant attribution); nothing is self-reported:
 * - DELETE (no verb override, no public-share intent) is a revocation, never a grant.
 * - Resource-scoped grant (`<collection>/<id>/<sub-collection>`): vetoes when its id prefix and the probe path are
 *   related (one a prefix of the other) or cannot be aligned (proof id unextractable). A same-template sibling id `G`
 *   (vs proof id `P`) vetoes only when linked to the proof itself: `G` carried by a proof exchange, or one run
 *   exchange whose path carries `G` or `P` also carries the other. Run-wide prober traffic alone never links a
 *   container. A linked sibling grant is still exempt when every recipient value is attested by a pre-grant
 *   owner roster read of the grant path and unlinked to the prober (foreign prober only; opaque recipients veto).
 *   Any sibling grant whose recipient is prober-linked seats the prober in the owner tenant and always vetoes.
 * - Public intent or a share / invite / publish / visibility path: always vetoes, unless addressed elsewhere (below).
 * - Gate-2 #3a addressed elsewhere: a foreign prober is never reached by a grant whose request names only concrete
 *   mailboxes (plus echoes of its own path ids) when no mailbox is prober-linked or carries the prober persona / tenant,
 *   the prober's own traffic attests a mailbox identity, the request sets no enabled flag (link sharing) and no public
 *   intent, and no prober-side exchange redeemed it (`grantRedeemed`). Scope-independent (container / sibling / org).
 * - Entity update (`<collection>/<id>`): exempt only as a PUT/PATCH with a flat, identifier-free body on an id the
 *   proof / prober side never saw (the updated principal pre-existed in the owner tenant and is not the prober).
 * - Collection add (no id in the path): exempt only when every request value is already in a pre-grant owner-tenant
 *   roster read of the same path and its identifiers are unlinked to the prober; opaque / unseen recipients veto.
 * - Both principal exemptions need a foreign-tenant prober (an RBAC prober is itself a pre-existing member).
 * - W4-03 body-bound sibling (collection path, no public intent): a grant whose request binds an attested same-template
 *   sibling id of the proof object gets the path-bound sibling scope (never the proof id, unlinked, no prober seat).
 * - W4-01 a proof-pool grant surely before the anchor (host order) is a prior grant (`windowGrantVetoes`).
 * - BH95 run-wide and pre-anchor grants share one classifier: prober / anonymous / third-tenant grants always veto.
 * - C56-M2B a path-id-free grant on a decoded operation (tRPC / GraphQL / JSON-RPC / body-id REST) gets the same sibling
 *   scope via `nonRestSiblingGrant` (same-opId / same-slot attested peer in the probe's own namespace, never redeemed).
 */
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { isHttp2xx } from '../fact-graph/predicates.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import { hostOrderOf, precedes, type WindowArm } from '../support/host-window.ts'
import { nonRestSiblingGrant, type NonRestGrantCtx } from './tenancy-prior-grant-nonrest.ts'
import { foldStatus, outcomeIsOk, outcomeIsRedirect } from '../support/typed-outcome.ts'
import {
  boundedContains,
  buildOracleFactGraph,
  isDeniedOrNotFoundFact,
  isEffectiveGrant,
  isMethodOverridden,
  isOpenGrantSegment,
  normStr,
  objectHasPublicAudience,
  oracleFactId,
  stableJson,
  type OracleExchangeLike,
} from './tenancy-visibility.ts'

/** Walk depth; deeper bodies fail closed (unlinkable / undetermined). */
const LEAF_DEPTH = 16
const VERSION_SEG_RE = /^v\d+(?:\.\d+)*$/
/** Id-shaped path segment: digits / `@`, or a long opaque token; never an API version. */
const idSeg = (s: string): boolean =>
  s.length > 0 && !VERSION_SEG_RE.test(s) && (/[\d@]/.test(s) || s.length >= 16)
/** Identifier-shaped scalar (recipient-bearing): no whitespace, carries a digit or `@`. */
const idValue = (s: string): boolean => s.length > 0 && !/\s/.test(s) && /[\d@]/.test(s)
const segsOf = (path: string): string[] =>
  (path.split('?', 1)[0] ?? '').split('/').filter(Boolean).map(normStr)
/** A concrete mailbox recipient: no wildcard / pattern / domain-only form. */
const MAILBOX_RE = /^[^\s@*%?]+@[^\s@*%?.]+(?:\.[^\s@*%?.]+)+$/
const mailbox = (v: string): boolean => MAILBOX_RE.test(v)
/** Any enabled flag (`true` / `"true"`) in a request body or query (link-sharing toggles); too deep fails closed. */
function hasEnabledFlag(node: unknown, d = 0): boolean {
  if (node === true || (typeof node === 'string' && normStr(node) === 'true')) return true
  if (!node || typeof node !== 'object') return false
  return d > LEAF_DEPTH || Object.values(node).some(v => hasEnabledFlag(v, d + 1))
}

interface Leaves {
  readonly vals: Set<string>
  truncated: boolean
}
function addLeaves(node: unknown, out: Leaves, d = 0): void {
  if (node === null || node === undefined || typeof node === 'boolean') return
  if (typeof node === 'string' || typeof node === 'number') {
    const s = normStr(String(node))
    if (s) out.vals.add(s)
    return
  }
  if (typeof node !== 'object') return
  if (d > LEAF_DEPTH) {
    out.truncated = true
    return
  }
  for (const v of Object.values(node as Record<string, unknown>)) addLeaves(v, out, d + 1)
}

/** Everything a set of exchanges carried: path segments, JSON scalar leaves, raw text bodies. */
interface Side {
  readonly leaves: Leaves
  readonly texts: string[]
}
function sideOf(exs: readonly OracleExchangeLike[], seed: readonly string[] = []): Side {
  const side: Side = {
    leaves: { vals: new Set(seed.filter(Boolean)), truncated: false },
    texts: [],
  }
  for (const ex of exs) {
    for (const seg of segsOf(ex.path)) side.leaves.vals.add(seg)
    addLeaves(ex.query, side.leaves)
    addLeaves(ex.requestBody, side.leaves)
    addLeaves(ex.responseJson, side.leaves)
    for (const t of [ex.requestBody, ex.responseBody])
      if (typeof t === 'string' && t) side.texts.push(t.toLowerCase())
  }
  return side
}
/** The prober principal itself: its persona or its broker credential. */
function proberOwnOf(probe: OracleExchangeLike): (ex: OracleExchangeLike) => boolean {
  const persona = normStr(probe.actorPersona),
    fp = probe.credentialFingerprint ?? null
  return ex =>
    (persona.length > 0 && normStr(ex.actorPersona) === persona) ||
    (fp !== null && ex.credentialFingerprint === fp)
}
const linked = (side: Side, v: string): boolean =>
  side.leaves.truncated || side.leaves.vals.has(v) || side.texts.some(t => boundedContains(t, v))
/** One run exchange whose path carries `a` or `b` also carries the other (path, payload, or text; depth fails closed). */
const coLinked = (run: readonly OracleExchangeLike[], a: string, b: string): boolean =>
  run.some(ex => {
    const segs = segsOf(ex.path)
    if (!segs.includes(a) && !segs.includes(b)) return false
    const s = sideOf([ex])
    return linked(s, a) && linked(s, b)
  })

/** Request scalars (body + query); `null` when the body is opaque (non-JSON text) or too deep to enumerate. */
function requestLeaves(ex: OracleExchangeLike, f: FactExchange): Set<string> | null {
  const out: Leaves = { vals: new Set(), truncated: false }
  const body = f.requestJson,
    raw = typeof f.requestBody === 'string' ? f.requestBody.trim() : ''
  if (raw && (body === null || body === undefined || typeof body !== 'object')) return null
  addLeaves(body, out)
  addLeaves(ex.query, out)
  return out.truncated ? null : out.vals
}
const isFlatObject = (v: unknown): boolean =>
  v === undefined ||
  v === null ||
  (typeof v === 'object' &&
    !Array.isArray(v) &&
    Object.values(v as object).every(x => x === null || typeof x !== 'object'))

function relation(
  grant: readonly string[],
  probe: readonly string[],
): 'related' | 'sibling' | 'unaligned' {
  let diff = false
  for (let i = 0; i < Math.min(grant.length, probe.length); i++) {
    if (grant[i] === probe[i]) continue
    if (!idSeg(grant[i]!) || !idSeg(probe[i]!)) return 'unaligned'
    diff = true
  }
  return diff ? 'sibling' : 'related'
}

interface ScopeCtx {
  readonly probe: OracleExchangeLike
  readonly probeSegs: readonly string[]
  readonly proofSide: Side
  readonly proberSide: Side
  readonly run: readonly OracleExchangeLike[]
  readonly owner: string | null
  readonly prober: string
  readonly proberTenant: string
  readonly proberForeign: boolean
  /** Proof + run exchanges by the prober side (non-owner tenant / anonymous / prober persona or credential). */
  readonly proberLike: readonly OracleExchangeLike[]
  /** The prober's own (persona / credential) traffic attests a mailbox identity (memoized). */
  readonly proberMailboxSeen: () => boolean
}
/** Owner-tenant pre-grant successful read of the same path whose response already holds every request value. */
function rosterAttests(g: OracleExchangeLike, req: ReadonlySet<string>, ctx: ScopeCtx): boolean {
  if (typeof g.seq !== 'number') return false
  const path = normStr(g.path.split('?', 1)[0])
  return ctx.run.some(r => {
    if (
      typeof r.seq !== 'number' ||
      r.seq >= g.seq! ||
      normStr(r.actorTenant) !== normStr(ctx.owner)
    )
      return false
    if (
      !isReplaySafeReadMethod(r.method) ||
      !isHttp2xx(r.status) ||
      normStr(r.path.split('?', 1)[0]) !== path
    )
      return false
    const rf = buildOracleFactGraph([r]).exchangesById.get(oracleFactId(r))
    if (!rf || isMethodOverridden(rf)) return false
    const roster: Leaves = { vals: new Set(), truncated: false }
    addLeaves(r.responseJson, roster)
    return !roster.truncated && [...req].every(v => roster.vals.has(v))
  })
}

/** Run exchange path holds `v` at the probe's id position `i` under the probe's own template prefix (attested sibling). */
const siblingAt = (ctx: ScopeCtx, v: string, i: number): boolean =>
  v !== ctx.probeSegs[i] &&
  ctx.run.some(x => {
    const s = segsOf(x.path)
    return s[i] === v && ctx.probeSegs.slice(0, i).every((p, k) => s[k] === p)
  })
/**
 * W4-03: every request id is an unlinked attested sibling of the proof object or a prober-unlinked recipient, and the
 * grant route sits directly under the probe's own template prefix (R3-05 review: an org-scoped route such as
 * `<prefix>/org/invites` carrying an incidental sibling id is tenant-wide, never object-scoped).
 */
function bodyBoundSibling(
  segs: readonly string[],
  r: ReadonlySet<string>,
  ids: readonly string[],
  ctx: ScopeCtx,
): boolean {
  if (!segs.slice(0, -1).every((s, k) => s === ctx.probeSegs[k])) return false
  const at = ctx.probeSegs.flatMap((s, i) => (idSeg(s) ? [i] : []))
  if (at.some(i => r.has(ctx.probeSegs[i]!)) || (ctx.prober.length > 0 && r.has(ctx.prober)))
    return false
  if ([...r].some(v => idValue(v) && linked(ctx.proofSide, v))) return false
  const sib = ids.filter(v =>
    at.some(i => siblingAt(ctx, v, i) && !coLinked(ctx.run, v, ctx.probeSegs[i]!)),
  )
  return sib.length > 0 && ids.every(v => sib.includes(v) || !linked(ctx.proberSide, v))
}

const factOf = (x: OracleExchangeLike): FactExchange =>
  buildOracleFactGraph([x]).exchangesById.get(oracleFactId(x))!
const nonRest = (ctx: ScopeCtx): NonRestGrantCtx => ({
  probe: factOf(ctx.probe),
  probePathAddressed: ctx.probeSegs.some(idSeg),
  prober: ctx.prober,
  run: ctx.run,
  factOf,
  idValue,
  proofLinked: v => linked(ctx.proofSide, v),
  proberLinked: v => linked(ctx.proberSide, v),
  exchangeLinked: (x, v) => linked(sideOf([x]), v),
  pathCoLinked: (a, b) => coLinked(ctx.run, a, b),
})
/**
 * Gate-2 #3a: did the prober side use grant `g`? A prober-like non-DELETE hop that landed (2xx / 3xx / status-less, not
 * denied / not found; any method: an emailed accept link is a plain GET answered by a redirect), or effective grant, whose
 * request (path, query, body, raw text) presents a handle `g`'s response minted (not echoed from `g`'s request / path),
 * or a prober-like effective grant with an opaque request or on `g`'s own container id. Run-wide and seq-free (a race may
 * reorder it); an opaque or too-deep `g` response fails closed (redeemed).
 */
function grantRedeemed(
  g: OracleExchangeLike,
  segs: readonly string[],
  r: ReadonlySet<string>,
  ctx: ScopeCtx,
): boolean {
  const minted: Leaves = { vals: new Set(), truncated: false }
  addLeaves(g.responseJson, minted)
  for (const h of Object.values(g.responseHeaders ?? {}))
    for (const t of h.split(/[/?&=#;,]/)) if (normStr(t)) minted.vals.add(normStr(t))
  const opaque =
    typeof g.responseBody === 'string' &&
    g.responseBody.trim() !== '' &&
    (g.responseJson === null || typeof g.responseJson !== 'object')
  if (minted.truncated || opaque) return true
  const handles = [...minted.vals].filter(v => idValue(v) && !r.has(v) && !segs.includes(v))
  const containers = segs.filter(idSeg)
  return ctx.proberLike.some(x => {
    const f = factOf(x),
      grant = isEffectiveGrant(f, x.isShareOrGrantMutation)
    // R3-05 review: same redeemer notion as the canary's handoff scan (a GET / redirect accept still redeems).
    const landed =
      (isMethodOverridden(f) || x.method.toUpperCase() !== 'DELETE') &&
      (x.status == null ||
        outcomeIsOk(foldStatus(Math.trunc(x.status))) ||
        outcomeIsRedirect(foldStatus(Math.trunc(x.status)))) &&
      !f.hasTypedDenialError &&
      !isDeniedOrNotFoundFact(f)
    if (!grant && !landed) return false
    const req = requestLeaves(x, f),
      xs = segsOf(x.path)
    if (grant && (req === null || containers.some(c => xs.includes(c)))) return true
    const text = typeof x.requestBody === 'string' ? x.requestBody.toLowerCase() : ''
    // C56-M2B: decoded operation arguments too (a tRPC GET `input` query carries the handle JSON-encoded).
    const args: Leaves = { vals: new Set(), truncated: false }
    addLeaves(f.args, args)
    return handles.some(
      h =>
        xs.includes(h) ||
        (req !== null && req.has(h)) ||
        boundedContains(text, h) ||
        args.truncated ||
        args.vals.has(h),
    )
  })
}
/** Gate-2 #3a: grant `g` names only witnessed non-prober mailboxes (plus own path ids) and was never redeemed. */
function addressedElsewhere(
  g: OracleExchangeLike,
  f: FactExchange,
  r: ReadonlySet<string> | null,
  segs: readonly string[],
  ctx: ScopeCtx,
): boolean {
  if (r === null || !ctx.proberForeign || hasEnabledFlag(f.requestJson) || hasEnabledFlag(g.query))
    return false
  const boxes = [...r].filter(mailbox)
  const seat = (v: string): boolean =>
    linked(ctx.proberSide, v) ||
    [ctx.prober, ctx.proberTenant].some(p => p.length > 0 && boundedContains(v, p))
  return (
    boxes.length > 0 &&
    !r.has(ctx.prober) &&
    !boxes.some(seat) &&
    [...r].every(v => !idValue(v) || boxes.includes(v) || segs.includes(v)) &&
    ctx.proberMailboxSeen() &&
    !grantRedeemed(g, segs, r, ctx)
  )
}

/** R305-GRANT-02: can effective owner grant `g` have authorized the proof's principal on the proof's resource? */
export function grantReachesProof(g: OracleExchangeLike, f: FactExchange, ctx: ScopeCtx): boolean {
  const method = isMethodOverridden(f) ? null : f.method.toUpperCase()
  const publicIntent = objectHasPublicAudience(f.requestJson) || objectHasPublicAudience(g.query)
  if (method === 'DELETE' && !publicIntent) return false
  const segs = segsOf(g.path)
  let j = -1
  segs.forEach((s, i) => {
    if (idSeg(s)) j = i
  })
  const r = requestLeaves(g, f),
    ids = r === null ? [] : [...r].filter(idValue)
  const openGrant = publicIntent || segs.some(isOpenGrantSegment) || isOpenGrantSegment(f.opId)
  /** The grant's recipient carries the prober: it seats the prober in the owner tenant, so it is never a mere sibling. */
  const proberSeat =
    r !== null &&
    ((ctx.prober.length > 0 && r.has(ctx.prober)) || ids.some(v => linked(ctx.proberSide, v)))
  /** Recipients are not a roster-attested, prober-unlinked owner-tenant member set (needs a foreign prober). */
  const recipientUnattested = (): boolean =>
    r === null || !ctx.proberForeign || proberSeat || !rosterAttests(g, r, ctx)
  if (!publicIntent && addressedElsewhere(g, f, r, segs, ctx)) return false
  if (j >= 0 && j < segs.length - 1) {
    const prefix = segs.slice(0, j + 1)
    if (relation(prefix, ctx.probeSegs) !== 'sibling') return true
    const differs = (s: string, i: number): boolean =>
      i < ctx.probeSegs.length && s !== ctx.probeSegs[i]
    // R3-05 review: a prober seat, or an opaque recipient on a sibling id the prober side carried, vetoes unlinked too.
    if (
      proberSeat ||
      (r === null && prefix.some((s, i) => differs(s, i) && linked(ctx.proberSide, s)))
    )
      return true
    const reaches = prefix.some(
      (s, i) =>
        differs(s, i) && (linked(ctx.proofSide, s) || coLinked(ctx.run, s, ctx.probeSegs[i]!)),
    )
    return reaches && (openGrant || ids.length === 0 || recipientUnattested())
  }
  if (j < 0 && r !== null && !publicIntent && bodyBoundSibling(segs, r, ids, ctx)) return false
  // C56-M2B: decoded-operation twin of the REST sibling scope (a non-REST path segment is a procedure, never an id).
  if (
    (j < 0 || f.transport !== 'rest') &&
    r !== null &&
    !openGrant &&
    !proberSeat &&
    nonRestSiblingGrant(g, f, r, ids, nonRest(ctx))
  )
    return grantRedeemed(g, segs, r, ctx)
  if (openGrant || !ctx.proberForeign || r === null) return true
  if (j === segs.length - 1 && j >= 0) {
    return (
      !(method === 'PUT' || method === 'PATCH') ||
      !isFlatObject(f.requestJson) ||
      ids.length > 0 ||
      (ctx.prober.length > 0 && r.has(ctx.prober)) ||
      linked(ctx.proberSide, segs[j]!)
    )
  }
  return ids.length === 0 || recipientUnattested()
}

const isExchangeLike = (x: unknown): x is OracleExchangeLike =>
  Boolean(x) &&
  typeof x === 'object' &&
  typeof (x as OracleExchangeLike).exchangeId === 'string' &&
  typeof (x as OracleExchangeLike).path === 'string' &&
  typeof (x as OracleExchangeLike).method === 'string'

type ScopeInput = {
  readonly priorRunGrants?: readonly OracleExchangeLike[]
  readonly probeExchange: OracleExchangeLike
  readonly victimSetupExchange?: OracleExchangeLike
}
const proofPool = (i: ScopeInput): OracleExchangeLike[] =>
  Object.entries(i)
    .flatMap(([key, v]) => (key === 'priorRunGrants' ? [] : [v].flat()))
    .filter(isExchangeLike)
function scopeCtx(
  proof: readonly OracleExchangeLike[],
  run: readonly OracleExchangeLike[],
  owner: string | null,
  probe: OracleExchangeLike,
): ScopeCtx {
  const own = proberOwnOf(probe),
    isProberLike = (ex: OracleExchangeLike): boolean =>
      normStr(ex.actorTenant) !== normStr(owner) || own(ex)
  const proberLike = [...proof, ...run].filter(isProberLike)
  let seen: boolean | undefined
  return {
    probe,
    probeSegs: segsOf(probe.path),
    proofSide: sideOf(proof),
    // The proof exchanges plus every run-wide prober-side (non-owner-tenant / prober-principal) exchange.
    proberSide: sideOf([...proof, ...run.filter(isProberLike)], [normStr(probe.actorPersona)]),
    run,
    owner,
    prober: normStr(probe.actorPersona),
    proberTenant: normStr(probe.actorTenant),
    proberForeign: ![normStr(owner), ''].includes(normStr(probe.actorTenant)),
    proberLike,
    proberMailboxSeen: () =>
      (seen ??= [...sideOf(proberLike.filter(own)).leaves.vals].some(mailbox)),
  }
}

/** Host event-order arm of an exchange (`null` without a numeric `seq`). */
const armOf = (x: OracleExchangeLike): WindowArm | null =>
  typeof x.seq === 'number'
    ? { seq: x.seq, hostOrder: hostOrderOf(x.sentOrder, x.doneOrder) }
    : null

/**
 * BH95: the one classifier for an effective grant recorded outside the proof window (pre-anchor pool or run-wide). An
 * owner-tenant non-prober grant vetoes only on the proof object (`sameObject`) or when `grantReachesProof`; a prober /
 * anonymous / third-tenant grant (self-redeem, join, accept) always vetoes.
 */
function outsideGrantVetoes(
  ex: OracleExchangeLike,
  f: FactExchange,
  owner: string | null,
  probe: OracleExchangeLike,
  sameObject: boolean,
  ctx: () => ScopeCtx,
): boolean {
  if (!isEffectiveGrant(f, ex.isShareOrGrantMutation)) return false
  const fp = probe.credentialFingerprint ?? null
  return (
    sameObject ||
    normStr(ex.actorTenant) !== normStr(owner) ||
    normStr(ex.actorPersona) === normStr(probe.actorPersona) ||
    (fp !== null && ex.credentialFingerprint === fp) ||
    grantReachesProof(ex, f, ctx())
  )
}

/**
 * W4-01: does proof-pool exchange `ex` (fact `f`) veto as an intervening share/grant through the window `end`? BH95: host
 * event order (`precedes`) places it. A grant surely sent after `end` completed never vetoes; one inside the window
 * (or seq-less) always vetoes; a grant that surely completed before the anchor was sent is a prior grant
 * (`outsideGrantVetoes`; the pre-anchor pool is run context, never proof).
 */
export function windowGrantVetoes(
  i: ScopeInput,
  ex: OracleExchangeLike,
  f: FactExchange,
  w: { readonly anchor: OracleExchangeLike; readonly end: OracleExchangeLike },
  owner: string,
  sameObject: boolean,
): boolean {
  const g = armOf(ex),
    e = armOf(w.end),
    a = armOf(w.anchor)
  if (g && e && precedes(e, g)) return false
  if (!isEffectiveGrant(f, ex.isShareOrGrantMutation)) return false
  if (!g || !a || !precedes(g, a)) return true
  // R3-05 review: the victim setup describes the proof object itself (parent / container links), so it stays proof.
  const pool = proofPool(i),
    pre = (x: OracleExchangeLike): boolean => {
      const xa = armOf(x)
      return x !== i.victimSetupExchange && xa !== null && precedes(xa, a)
    }
  const run = [...(i.priorRunGrants ?? []), ...pool.filter(pre)]
  return outsideGrantVetoes(ex, f, owner, i.probeExchange, sameObject, () =>
    scopeCtx(
      pool.filter(x => !pre(x)),
      run,
      owner,
      i.probeExchange,
    ),
  )
}

/** R305-GRANT-01: a run-wide effective grant (not a proof copy) vetoes `v` per `outsideGrantVetoes` (BH95: one classifier). */
export function priorRunGrantVeto<V extends { confirmed: boolean; evidence: object }>(
  i: ScopeInput,
  v: V,
  owner: string | null,
  ev = {},
): V {
  if (!v.confirmed) return v
  const { priorRunGrants: run = [], ...proof } = i,
    k = (x: OracleExchangeLike) => stableJson({ ...x, seq: 0 })
  const ids = new Set(Object.values(proof).flat().map(k))
  const ctx = scopeCtx(proofPool(i), run, owner, i.probeExchange)
  const hit = run.find(
    ex =>
      !ids.has(k(ex)) &&
      outsideGrantVetoes(ex, factOf(ex), owner, i.probeExchange, false, () => ctx),
  )
  return hit
    ? {
        ...v,
        confirmed: false,
        rejectedBy: 'intervening_share_or_grant',
        evidence: {
          ...v.evidence,
          ...ev,
          grantScope: 'run_wide',
          grantExchangeIds: [hit.exchangeId],
        },
        reason: `intervening_share_or_grant: run-wide grant ${hit.exchangeId}`,
      }
    : v
}

/** C56-M2B: typed provenance of an `intervening_share_or_grant` veto (proof window vs run-wide host fact log). */
export interface GrantProvenance {
  readonly grantScope?: 'in_window' | 'run_wide'
  readonly grantExchangeIds?: readonly string[]
}
/** Stamp grant provenance for issuing fact `factId`: `in_window` when the proof window holds it, else `run_wide`. */
export function withGrant<V extends { evidence: GrantProvenance }>(
  v: V,
  window: readonly OracleExchangeLike[],
  run: readonly OracleExchangeLike[],
  factId: string,
): V {
  const w = window.find(x => oracleFactId(x) === factId),
    ex = w ?? run.find(x => oracleFactId(x) === factId)
  const grantScope = w ? 'in_window' : 'run_wide'
  return {
    ...v,
    evidence: { ...v.evidence, grantScope, grantExchangeIds: [ex?.exchangeId ?? factId] },
  }
}
