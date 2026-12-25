/**
 * KU-2: the `wire_role_dominance` intra-tenant RBAC role premise (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM,
 * zero-regex, zero-wordlist). A decorator- or attribute-guarded route leaves no guard source the host can cite, so the
 * premise that the probe's operation is role-restricted is discharged from sealed wire arms alone, never a role name:
 *  1. Global wire role dominance: `superior` (a same-tenant holder of the required role) and the probe's actor are
 *     distinct attested personas, and the sealed ledger discharges a `global_capability_dominance` witness of the
 *     superior over the actor (`superior` served, actor wire-`403` on one exact request; full coverage, the probe
 *     included) that no `equal_tier_peer` witness or reverse dominance refutes (`sealWireDominanceTranscript`). Two
 *     disjoint (horizontal) roles never cover each other, so neither orders.
 *  2. A monotonic separating pair bound to the probe's own resource: `sepSuperiorServed` / `sepActorDenied` (one exact
 *     request; the actor's denial a wire `403` on the probe's own credential), then an `actorAliveRead` (a served safe
 *     read on that credential strictly between the denial and the probe: the session was alive), and no actor arm on a
 *     repeat of the separating request ever stands not forbidden (`rpc_batch_item`: a repeat is the refused call's
 *     `(method, params)` under any JSON-RPC `id`). Scope:
 *       - `same_object`: the separating request and the probe address the EXACT same wire-minted object `objectId`
 *         (one mint; minted by neither the actor nor the superior, so the pair separates by role, never ownership)
 *         through one resource router (the address with the object's slots blanked, method dropped), and the
 *         separating effect rank is strictly below the probe's (`read=0 < write=1 < delete=2`). A denial on another
 *         object never transfers (a team-scoped object's `403` says nothing about a team-less one), a write-sibling
 *         denial never restricts a read, and two same-rank arms on one object differ only by verb or body (field- or
 *         verb-level authorization), never a role restriction of the probe: all fail closed.
 *       - `same_singleton_write`: a WRITE probe and a safe-read separating request on the probe's exact origin and
 *         target (a singleton resource). A singleton read probe never discharges, and a target that addresses a wire
 *         object (a bound subject, or any path value a recorded response shows at an exact slot: an echoed or
 *         pre-existing id) is never a singleton (its minter, an ownership split, would go unchecked).
 *       - `rpc_batch_item`: the actor's denied request is ONE JSON-RPC 2.0 call and the probe a JSON-RPC batch on the
 *         same origin, method and endpoint whose EVERY call has that byte-identical `(method, params)` identity (the
 *         JSON-RPC `id` is correlation, never identity), and the batch reply serves EVERY call (no mixed, partial or
 *         extra reply). A sibling call is never admitted: its opaque method may change the actor's role inside the
 *         batch, ahead of the refused call (JSON-RPC orders batch work freely), where no quiet window can see it.
 *         The superior's separating arm is the probe's own batch operation, every call served, sent
 *         BEFORE the actor's refusal (the privileged control precedes the lower-role refusal: whatever it changed, the
 *         actor was still refused afterwards). The same credential is refused the call alone yet served it inside a
 *         batch: the batch path skips the call's authorization. Same-rank by construction; no effect order applies.
 *  3. Causal quiet window and anonymous control: no write lands in `[min(dominance pair, separating pair, object
 *     mint), probe]` other than the object's mint, the probe, and auth-denied witness arms (a per-object grant or a
 *     role change inside separates by grant, never by role); for `rpc_batch_item` the window opens at the host-first
 *     of the dominance pair and the actor's refusal (the superior's earlier served batch is observed through that
 *     refusal). A credential-free arm is auth-denied (`401` / `403`, or a `2xx` reply refusing every JSON-RPC call
 *     with a clean typed denial: a structured denial code, never a bare server code) on both the separating request
 *     (`rpc_batch_item`: the actor's refused call) and the probe's exact target. EA-08: a wire-proven followed login
 *     bounce is such a denial while no anonymous arm was served the operation; a bounced write (a redirect never proves
 *     it did not commit) must precede the superior's served safe read of the resource, the window's state baseline.
 * Every arm is resolved from host custody by transcript id; an unresolved, unsealed or unordered reading fails closed.
 */
import { canonicalMethod, isSafeMethod } from '../../core/http/method-semantics.ts'
import { hasPublicAccessVeto, isHttpAuthDenied } from '../fact-graph/predicates.ts'
import { isFollowedLoginBounceRefusal } from '../support/anon-replay-refusal.ts'
import { bindEvidence, operationRequirement } from '../support/evidence-binding.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import type { DynamicPremiseContext } from '../support/rbac-wire-principal.ts'
import { getTx, indexTx, sameCred, type TxEntry } from '../support/rbac-wire-read-premise.ts'
import { requestTokens } from '../support/rbac-wire-readback.ts'
import { normStr } from '../support/tenant-identity.ts'
import {
  sealWireDominanceTranscript,
  type SealedWireDominance,
} from './adapters/rbac-role-order-sealer.ts'

/** The resource the separating pair binds: one wire-minted object, or the probe's exact singleton target. */
export type WireRoleDominanceScope =
  | { readonly kind: 'same_object'; readonly objectId: string }
  | { readonly kind: 'same_singleton_write' }
  | { readonly kind: 'rpc_batch_item' }
export type WireRoleDominancePremise = {
  readonly kind: 'wire_role_dominance'
  readonly hostVerified: boolean
  readonly operationKey: string
  readonly opId?: string
  readonly requiredRole: string
  /** Broker/vault-attested custody header names of the witness principals. */
  readonly attestedAuthHeaders?: readonly string[]
  readonly scope: WireRoleDominanceScope
  /** The global dominance pair: the superior served, the actor wire-`403`, on one exact request. */
  readonly domServedId: string
  readonly domDeniedId: string
  /** The separating pair on the probe's resource (may be the dominance pair itself). */
  readonly sepSuperiorServedId: string
  readonly sepActorDeniedId: string
  readonly actorAliveReadId: string
  readonly anonSepId: string
  readonly anonProbeId: string
}
export type WireRoleDominanceReject =
  | 'wire_dominance_arm_unresolved'
  | 'wire_dominance_personas_invalid'
  | 'wire_dominance_role_order_unproven'
  | 'wire_dominance_separating_pair_unproven'
  | 'wire_dominance_object_mismatch'
  | 'wire_dominance_non_monotonic_effect'
  | 'wire_dominance_window_mutated'
  | 'wire_dominance_anon_control_missing'
  | 'wire_dominance_readback_unbound'
export type WireRoleDominanceResult =
  | { readonly ok: true }
  | {
      readonly ok: false
      readonly code: WireRoleDominanceReject
      readonly reason: string
      readonly windowMutation?: true
    }
/** The host-sealed context the premise is judged over. */
export type WireRoleDominanceContext = Pick<
  DynamicPremiseContext,
  'graph' | 'transcript' | 'probe' | 'pf' | 'tenant' | 'atLeast'
>

const OK: WireRoleDominanceResult = Object.freeze({ ok: true })
const no = (code: WireRoleDominanceReject, reason: string): WireRoleDominanceResult =>
  Object.freeze({ ok: false, code, reason })

/** Upper bound of an arm's effect (`read=0 < write=1 < delete=2`): anything not provably a safe read is a write. */
const effectCeiling = (f: FactExchange): 0 | 1 | 2 =>
  canonicalMethod(f.method) === 'DELETE' ? 2 : isSafeMethod(f.method) && f.isReadOperation ? 0 : 1
/** Lower bound of an arm's effect: only a provably state-changing non-read operation is a write. */
const effectFloor = (f: FactExchange): 0 | 1 | 2 =>
  canonicalMethod(f.method) === 'DELETE' ? 2 : !isSafeMethod(f.method) && !f.isReadOperation ? 1 : 0
/** One origin, bound through the evidence-binding layer's `origin` dimension. */
const sameOrigin = (a: FactExchange, b: FactExchange): boolean =>
  bindEvidence([{ dimension: 'origin', claim: a.origin, citation: b.origin }]).bound
/** One exact request target (origin, method and wire target), its decoded operation bound by the binding layer. */
const sameTarget = (a: FactExchange, b: FactExchange): boolean =>
  canonicalMethod(a.method) === canonicalMethod(b.method) &&
  a.pathAndQuery === b.pathAndQuery &&
  sameOrigin(a, b) &&
  bindEvidence([operationRequirement(a, b)]).bound
/** One wire target on one origin under any method (a singleton's read gate and its write probe). */
const samePathOn = (a: FactExchange, b: FactExchange): boolean =>
  a.pathAndQuery === b.pathAndQuery && sameOrigin(a, b)

interface Arms {
  readonly domServed: TxEntry
  readonly domDenied: TxEntry
  readonly sepServed: TxEntry
  readonly sepDenied: TxEntry
  readonly alive: TxEntry
  readonly anonSep: TxEntry
  readonly anonProbe: TxEntry
}

function resolveArms(p: WireRoleDominancePremise, ctx: WireRoleDominanceContext): Arms | null {
  const tx = indexTx(ctx.graph, ctx.transcript),
    at = (id: string) => getTx(tx, id, ctx.probe.exchangeId)
  const [domServed, domDenied, sepServed, sepDenied, alive, anonSep, anonProbe] = [
    p.domServedId,
    p.domDeniedId,
    p.sepSuperiorServedId,
    p.sepActorDeniedId,
    p.actorAliveReadId,
    p.anonSepId,
    p.anonProbeId,
  ].map(at)
  if (!domServed || !domDenied || !sepServed || !sepDenied || !alive || !anonSep || !anonProbe)
    return null
  return { domServed, domDenied, sepServed, sepDenied, alive, anonSep, anonProbe }
}

/** Distinct attested same-tenant personas: the superior (a required-role holder) and the probe's actor. */
function personasHold(a: Arms, ctx: WireRoleDominanceContext): boolean {
  const pf = ctx.pf
  const actor = pf.isAnonymous ? null : pf.canonicalActor
  const superior = a.domServed.fact.isAnonymous ? null : a.domServed.fact.canonicalActor
  if (actor === null) return false
  if (superior === null) return false
  if (actor === superior) return false
  if (!ctx.atLeast(a.domServed.fact.role)) return false
  const of = (e: TxEntry) => (e.fact.isAnonymous ? null : e.fact.canonicalActor)
  const facts = [
    pf,
    ...[a.domServed, a.domDenied, a.sepServed, a.sepDenied, a.alive].map(e => e.fact),
  ]
  return (
    of(a.sepServed) === superior &&
    [a.domDenied, a.sepDenied, a.alive].every(e => of(e) === actor) &&
    facts.every(f => normStr(f.tenant) === ctx.tenant)
  )
}

/**
 * The superior arm separates the actor's denial: one exact request (bytes included), or for `rpc_batch_item` the
 * probe's own batch operation, every call served, sent before the actor's refusal.
 */
function separates(
  scope: WireRoleDominanceScope,
  served: FactExchange,
  denied: FactExchange,
  pf: FactExchange,
  s: SealedWireDominance,
  key: string,
): boolean {
  if (scope.kind !== 'rpc_batch_item') return s.requestBytes(served.exchangeId) === key
  return (
    sameTarget(served, pf) &&
    s.rpcBatchServed(served.exchangeId) !== null &&
    s.before(served.exchangeId, denied.exchangeId)
  )
}

/**
 * The repeat identity of a separating request: its exact bytes, or for `rpc_batch_item` a single call's
 * `(method, params)` identity from the shared JSON-RPC codec (the JSON-RPC `id` is correlation, never identity: the
 * refused call re-sent under a new `id` is the same call). A batch or a non-JSON-RPC body keeps its exact bytes, in a
 * namespace no call identity shares; an unreadable request or JSON-RPC reading is `null` (it counts as a repeat).
 */
function repeatKey(
  scope: WireRoleDominanceScope,
  s: SealedWireDominance,
  id: string,
): string | null {
  const bytes = s.requestBytes(id)
  if (scope.kind !== 'rpc_batch_item' || bytes === null) return bytes
  const r = s.rpcCalls(id)
  if (r.kind === 'unreadable') return null
  return JSON.stringify(r.kind === 'call' ? ['call', r.identity] : ['bytes', bytes])
}

/** The separating pair, the alive read and the never-flipping actor denial (all on the probe's own credential). */
function separatingPairHolds(
  p: WireRoleDominancePremise,
  a: Arms,
  ctx: WireRoleDominanceContext,
  s: SealedWireDominance,
): boolean {
  const [served, denied, alive] = [a.sepServed.fact, a.sepDenied.fact, a.alive.fact]
  const key = s.requestBytes(denied.exchangeId)
  if (!s.served(served.exchangeId) || !s.forbidden(denied.exchangeId)) return false
  if (key === null || !separates(p.scope, served, denied, ctx.pf, s, key)) return false
  if (!sameCred(a.sepDenied, ctx.probe, ctx.pf) || !sameCred(a.alive, ctx.probe, ctx.pf))
    return false
  if (effectCeiling(alive) !== 0 || !s.served(alive.exchangeId)) return false
  const pid = ctx.pf.exchangeId
  if (!s.before(served.exchangeId, pid) || !s.before(denied.exchangeId, alive.exchangeId))
    return false
  if (!s.before(alive.exchangeId, pid)) return false
  // No actor arm repeating the separating request (an unreadable one counts) ever stands not forbidden.
  const repeat = repeatKey(p.scope, s, denied.exchangeId)
  return ctx.graph.exchanges.every(f => {
    if (f.isAnonymous || f.canonicalActor !== s.actor || !sameTarget(f, denied)) return true
    const k = repeatKey(p.scope, s, f.exchangeId)
    return (k !== null && repeat !== null && k !== repeat) || s.forbidden(f.exchangeId)
  })
}

/** The bound scope and its object's mint (`null`: a singleton binds no object), or the scope's typed miss. */
type ScopeBinding =
  | { readonly ok: true; readonly mint: string | null }
  | Extract<WireRoleDominanceResult, { readonly ok: false }>
const miss = (code: WireRoleDominanceReject, reason: string): ScopeBinding =>
  Object.freeze({ ok: false, code, reason })

/** The separating request binds the probe's own resource, at a strictly lower effect rank. */
function scopeHolds(
  p: WireRoleDominancePremise,
  a: Arms,
  ctx: WireRoleDominanceContext,
  s: SealedWireDominance,
): ScopeBinding {
  const [sep, pf] = [a.sepDenied.fact, ctx.pf]
  const scope = p.scope
  switch (scope.kind) {
    case 'same_object': {
      const [o, q] = [s.object(sep.exchangeId), s.object(pf.exchangeId)]
      const superior = a.sepServed.fact.canonicalActor
      if (
        o.kind !== 'bound' ||
        q.kind !== 'bound' ||
        o.id !== scope.objectId ||
        q.id !== o.id ||
        q.mint !== o.mint ||
        q.address !== o.address ||
        o.minter === null ||
        o.minter === s.actor ||
        o.minter === superior
      )
        return miss('wire_dominance_object_mismatch', 'separating pair not on the probe object')
      if (effectCeiling(sep) >= effectFloor(pf))
        return miss('wire_dominance_non_monotonic_effect', 'separating effect not below the probe')
      return { ok: true, mint: o.mint }
    }
    case 'rpc_batch_item': {
      const one = s.rpcCalls(sep.exchangeId)
      if (one.kind !== 'call')
        return miss('wire_dominance_object_mismatch', 'denied request is not one JSON-RPC call')
      const served = s.rpcBatchServed(pf.exchangeId)
      const carried =
        canonicalMethod(sep.method) === canonicalMethod(pf.method) &&
        samePathOn(sep, pf) &&
        served !== null &&
        served.includes(one.identity)
      if (!carried)
        return miss('wire_dominance_object_mismatch', 'probe batch does not serve the refused call')
      // A sibling call is an in-batch effect the quiet window cannot order (it may grant the actor the role first).
      return served.every(id => id === one.identity)
        ? { ok: true, mint: null }
        : miss(
            'wire_dominance_object_mismatch',
            'probe batch carries a call besides the refused one',
          )
    }
    case 'same_singleton_write':
      // A target addressing a wire object (a bound subject, or a path value some response showed at an exact slot) is
      // never a singleton: its minter (an ownership split) is unchecked here, so it binds only through `same_object`.
      if (s.object(pf.exchangeId).kind !== 'unbound' || s.pathObjectShown(pf.exchangeId))
        return miss('wire_dominance_object_mismatch', 'singleton target addresses a wire object')
      if (effectFloor(pf) === 0 || effectCeiling(sep) !== 0)
        return miss(
          'wire_dominance_non_monotonic_effect',
          'singleton needs a read gate and a write probe',
        )
      return samePathOn(sep, pf)
        ? { ok: true, mint: null }
        : miss(
            'wire_dominance_object_mismatch',
            'singleton separating read not on the probe target',
          )
    default:
      return assertNeverScope(scope)
  }
}

function assertNeverScope(s: never): never {
  throw new TypeError(`unknown wire_role_dominance scope ${JSON.stringify(s)}`)
}

/**
 * No write lands in `[lo, probe]`, `lo` the host-first of the dominance pair, the separating pair and the object mint
 * (exempt: the mint, the probe, and witness arms the wire auth-denied or login-bounced before the state baseline). An
 * unordered window fails closed.
 */
function quietWindow(
  a: Arms,
  ctx: WireRoleDominanceContext,
  s: SealedWireDominance,
  scope: WireRoleDominanceScope,
  mint: string | null,
): boolean {
  const pid = ctx.pf.exchangeId
  const ids = (es: readonly TxEntry[]) => es.map(e => e.fact.exchangeId)
  if (!ids([a.domServed, a.domDenied, a.sepServed, a.sepDenied]).every(id => s.before(id, pid)))
    return false
  // `rpc_batch_item`: the superior's served batch (itself a write) precedes the actor's refusal, which observes it.
  const starts = ids(
    scope.kind === 'rpc_batch_item'
      ? [a.domServed, a.domDenied, a.sepDenied]
      : [a.domServed, a.domDenied, a.sepServed, a.sepDenied],
  )
  const marks = [...new Set(mint === null ? starts : [...starts, mint])]
  const lo = marks.find(m => marks.every(o => o === m || s.before(m, o)))
  if (lo === undefined) return false
  const denied = [a.domDenied, a.sepDenied, a.anonSep, a.anonProbe]
    .filter(e => authRefused(e, s) || anonBounced(e, a, ctx, s))
    .map(e => e.fact.exchangeId)
  const exempt = new Set([pid, ...denied, ...(mint === null ? [] : [mint])])
  return s.writes.every(w => exempt.has(w) || s.before(w, lo) || s.before(pid, w))
}

/** A wire `401` / `403`, a sealed typed `forbidden` envelope, or a `2xx` reply refusing every JSON-RPC call. */
const authRefused = (e: TxEntry, s: SealedWireDominance): boolean =>
  isHttpAuthDenied(e.fact.status) ||
  s.forbidden(e.fact.exchangeId) ||
  s.rpcBodyRefused(e.fact.exchangeId)

/**
 * EA-08: `e` is a wire-proven followed login bounce ({@link isFollowedLoginBounceRefusal}) on an operation no anonymous
 * arm was served; anything but a safe read must precede the baseline (`sepServed`, itself a safe read).
 */
function anonBounced(
  e: TxEntry,
  a: Arms,
  ctx: WireRoleDominanceContext,
  s: SealedWireDominance,
): boolean {
  const [f, base] = [e.fact, a.sepServed.fact]
  return (
    isFollowedLoginBounceRefusal(f, ctx.graph) &&
    hasPublicAccessVeto(ctx.graph, { probeExchangeId: f.exchangeId }).ok &&
    (effectCeiling(f) === 0 ||
      (effectCeiling(base) === 0 && s.before(f.exchangeId, base.exchangeId)))
  )
}

/**
 * A credential-free arm auth-denied on the separating request (`rpc_batch_item`: the actor's refused call) and on the
 * probe's exact target.
 */
function anonControlHolds(
  p: WireRoleDominancePremise,
  a: Arms,
  ctx: WireRoleDominanceContext,
  s: SealedWireDominance,
): boolean {
  const ok = (e: TxEntry, target: FactExchange) =>
    e.fact.isAnonymous &&
    !e.fact.hasAuthHeaders &&
    (authRefused(e, s) || anonBounced(e, a, ctx, s)) &&
    sameTarget(e.fact, target)
  const sep = p.scope.kind === 'rpc_batch_item' ? a.sepDenied.fact : a.sepServed.fact
  return ok(a.anonSep, sep) && ok(a.anonProbe, ctx.pf)
}

/** Judges the four conjuncts in order; the first unmet one is the typed miss. */
export function evaluateWireRoleDominancePremise(
  p: WireRoleDominancePremise,
  ctx: WireRoleDominanceContext,
): WireRoleDominanceResult {
  const a = resolveArms(p, ctx)
  if (a === null) return no('wire_dominance_arm_unresolved', 'premise arm not in host custody')
  if (!personasHold(a, ctx))
    return no(
      'wire_dominance_personas_invalid',
      'superior / actor personas not attested and distinct',
    )
  const s = sealWireDominanceTranscript(ctx.graph.exchanges, ctx.pf)
  if (s === null || !s.globalDominance(a.domServed.fact.exchangeId, a.domDenied.fact.exchangeId))
    return no(
      'wire_dominance_role_order_unproven',
      'no global wire dominance of superior over actor',
    )
  if (!separatingPairHolds(p, a, ctx, s))
    return no('wire_dominance_separating_pair_unproven', 'separating pair / alive read unproven')
  const scope = scopeHolds(p, a, ctx, s)
  if (!scope.ok) return scope
  // Before the window: an unproven anonymous write arm is a missing control, never reported as a foreign mutation.
  if (!anonControlHolds(p, a, ctx, s))
    return no('wire_dominance_anon_control_missing', 'anonymous control not denied')
  if (!quietWindow(a, ctx, s, p.scope, scope.mint))
    return Object.freeze({
      ok: false,
      code: 'wire_dominance_window_mutated',
      reason: 'write inside the dominance window',
      windowMutation: true,
    })
  return OK
}

const bindsObject = (f: FactExchange, id: string): boolean =>
  !!requestTokens(f)?.has(id) || f.objectIds.includes(id)

/**
 * The write probe's before / after readbacks bind the premise's resource: the object (a delete's after-read binds it
 * through its request only) or the singleton's exact target.
 */
export function verifyWireRoleDominanceReadback(
  p: WireRoleDominancePremise,
  pf: FactExchange,
  before: FactExchange,
  after: FactExchange,
  delEffect: boolean,
): WireRoleDominanceResult {
  const scope = p.scope
  switch (scope.kind) {
    case 'same_object': {
      const id = scope.objectId
      const afterBound = delEffect ? !!requestTokens(after)?.has(id) : bindsObject(after, id)
      return bindsObject(before, id) && afterBound
        ? OK
        : no('wire_dominance_readback_unbound', 'readback does not bind the premise object')
    }
    case 'same_singleton_write':
      return samePathOn(before, pf) && samePathOn(after, pf)
        ? OK
        : no('wire_dominance_readback_unbound', 'readback does not read the singleton target')
    case 'rpc_batch_item':
      // The opaque call endpoint is never a read: one exact readback target on the probe's origin, read before and after
      // (the settlement's enum-role readback binds the call's subject and role).
      return sameOrigin(before, pf) && samePathOn(before, after)
        ? OK
        : no('wire_dominance_readback_unbound', 'readback does not read one target twice')
    default:
      return assertNeverScope(scope)
  }
}
