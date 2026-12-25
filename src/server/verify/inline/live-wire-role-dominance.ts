/**
 * KU-2 live producer of the `wire_role_dominance` intra-tenant RBAC role premise (`layer: verify`, selection only).
 *
 * A decorator- or attribute-guarded write route leaves no guard source and often no sibling-route witness the older
 * live tiers bind, yet the proof round itself can carry the whole wire argument: a superior persona served (and the
 * probe's actor wire-`403`) on one exact request, an actor-alive read between that denial and the probe, credential-free
 * controls auth-denied on the separating request and on the probe's exact target, and the superior's byte-identical
 * mirror of every request the actor was served. This module seals the round's complete host-recorded transcript with
 * the kernel's own sealer (`sealWireDominanceTranscript`) and names the arms by host exchange id; the untouched kernel
 * re-derives every conjunct (`kernel/causal/wire-role-dominance-premise.ts`) from the transcript it is handed.
 *
 * Arms are cited ONLY from the round (never a pre-round ledger hop): the round's transcript is complete by construction,
 * so no write the kernel's quiet window must see can sit outside it. Selection is deterministic and verdict-free (the
 * kernel judges, the host only proposes): pairs rank by a safe-read served arm first (a superior write is itself a state
 * change), then a served arm the host orders after its denial (the tightest witness span), then the latest. The
 * dominance pair is the best-ranked pair; the separating pair is the lowest-effect best-ranked pair on the probe's
 * wire-minted object (the kernel sealer's object reading: a create mint a served read merely echoes back to its
 * requester still binds, CE-01), else a safe read of the probe's exact target (a singleton), else the dominance pair
 * itself. A JSON-RPC batch probe binds the `rpc_batch_item` scope: the actor's latest pre-probe refusal of ONE call of a
 * `(method, params)` identity the batch carries, paired with the latest superior batch of the probe's own operation
 * (every call served) sent before that refusal (else the dominance pair, which the kernel then rejects). A structurally complete arm set is always handed to the kernel, so a refuted premise surfaces its typed
 * `wire_dominance_*` reject, never a silent miss (a singleton whose target addresses a wire object rejects
 * `wire_dominance_object_mismatch`: its minter would go unchecked).
 */
import { attestHostVerifiedPremise } from '../../core/host-verified-premise.ts'
import { canonicalMethod, isSafeMethod } from '../../core/http/method-semantics.ts'
import {
  sealWireDominanceTranscript,
  type SealedWireDominance,
} from '../../kernel/causal/adapters/rbac-role-order-sealer.ts'
import type {
  WireRoleDominancePremise,
  WireRoleDominanceScope,
} from '../../kernel/causal/wire-role-dominance-premise.ts'
import { isFollowedLoginBounceRefusal } from '../../kernel/support/anon-replay-refusal.ts'
import { oracleFactId } from '../../kernel/fact-graph/oracle-fact-adapter.ts'
import type { EvidenceFactGraph, FactExchange } from '../../kernel/fact-graph/types.ts'
import type { IntraTenantRbacExchange } from '../../kernel/index.ts'
import { buildOracleFactGraph } from '../../kernel/oracles/tenancy-visibility.ts'
import { isHttpAuthDenied } from '../../kernel/fact-graph/predicates.ts'
import { normStr } from '../../kernel/support/tenant-identity.ts'

/** The first structural arm the round lacks (host telemetry; never a verdict input). */
export type WireRoleDominanceUnresolved =
  | 'wire_dominance_seal_refused'
  | 'wire_dominance_no_separating_pair'
  | 'wire_dominance_no_alive_read'
  | 'wire_dominance_no_anon_control'
  | 'wire_dominance_superior_unroled'

export type WireRoleDominanceOutcome =
  | { readonly kind: 'bound'; readonly premise: WireRoleDominancePremise }
  | { readonly kind: 'unresolved'; readonly reason: WireRoleDominanceUnresolved }

export interface WireRoleDominanceInput {
  /** The round's write probe (kernel view). */
  readonly probe: IntraTenantRbacExchange
  /** The probe's decoded operation key (the premise binds it; the kernel re-checks it against the probe fact). */
  readonly operationKey: string
  /** Every host-recorded exchange of the round, the probe included (kernel views). */
  readonly round: readonly IntraTenantRbacExchange[]
  /** The probe persona's tenant (case-folded by the kernel). */
  readonly tenant: string
}

const unresolved = (reason: WireRoleDominanceUnresolved): WireRoleDominanceOutcome => ({
  kind: 'unresolved',
  reason,
})

/** `read=0 < write=1 < delete=2`, the kernel's effect ceiling of an arm (selection order only). */
const effectRank = (f: FactExchange): 0 | 1 | 2 =>
  canonicalMethod(f.method) === 'DELETE' ? 2 : isSafeMethod(f.method) && f.isReadOperation ? 0 : 1

interface Pair {
  readonly served: FactExchange
  readonly denied: FactExchange
}

/** Every pre-probe (superior served, actor wire-`403`) pair on one exact request, same tenant, distinct personas. */
function separatingPairs(
  facts: readonly FactExchange[],
  pf: FactExchange,
  s: SealedWireDominance,
  tenant: string,
): readonly Pair[] {
  const pre = facts.filter(
    f => f.exchangeId !== pf.exchangeId && s.before(f.exchangeId, pf.exchangeId),
  )
  const denied = pre.filter(f => f.canonicalActor === s.actor && s.forbidden(f.exchangeId))
  const pairs = denied.flatMap(d => {
    const key = s.requestBytes(d.exchangeId)
    if (key === null) return []
    return pre
      .filter(
        f =>
          !f.isAnonymous &&
          f.canonicalActor !== null &&
          f.canonicalActor !== s.actor &&
          normStr(f.tenant) === tenant &&
          s.served(f.exchangeId) &&
          s.requestBytes(f.exchangeId) === key,
      )
      .map(served => ({ served, denied: d }))
  })
  // Rank: a safe-read served arm, then one ordered after its denial, then the latest (host order: graph position).
  const at = new Map(facts.map((f, i) => [f.exchangeId, i] as const))
  const rank = (p: Pair): readonly number[] => [
    effectRank(p.served) === 0 ? 0 : 1,
    s.before(p.denied.exchangeId, p.served.exchangeId) ? 0 : 1,
    -(at.get(p.served.exchangeId) ?? 0),
  ]
  const cmp = (a: Pair, b: Pair): number => {
    const [x, y] = [rank(a), rank(b)]
    return x.reduce((d, v, i) => d || v - (y[i] ?? 0), 0)
  }
  return pairs.slice().sort(cmp)
}

/**
 * `rpc_batch_item`: the actor's latest pre-probe refusal of the one call EVERY batch item carries (a sibling call never
 * binds: the kernel admits no in-batch effect it cannot order), and the latest superior batch of the probe's own
 * operation (every call served) before it; `null` when the round holds no such pair.
 */
function batchItemPair(
  facts: readonly FactExchange[],
  pf: FactExchange,
  s: SealedWireDominance,
  tenant: string,
  identities: readonly string[],
): Pair | null {
  const pre = facts.filter(f => f !== pf && s.before(f.exchangeId, pf.exchangeId))
  const denied = pre.findLast(f => {
    const one = s.rpcCalls(f.exchangeId)
    return (
      f.canonicalActor === s.actor &&
      s.forbidden(f.exchangeId) &&
      one.kind === 'call' &&
      identities.every(i => i === one.identity)
    )
  })
  const served =
    denied &&
    pre.findLast(
      f =>
        !f.isAnonymous &&
        f.canonicalActor !== null &&
        f.canonicalActor !== s.actor &&
        normStr(f.tenant) === tenant &&
        canonicalMethod(f.method) === canonicalMethod(pf.method) &&
        f.pathAndQuery === pf.pathAndQuery &&
        f.operationKey === pf.operationKey &&
        s.rpcBatchServed(f.exchangeId) !== null &&
        s.before(f.exchangeId, denied.exchangeId),
    )
  return denied && served ? { served, denied } : null
}

/** The separating pair on the probe's own resource (lowest effect first), else the dominance pair (kernel names it). */
function separatingPairFor(
  facts: readonly FactExchange[],
  pairs: readonly Pair[],
  dom: Pair,
  pf: FactExchange,
  s: SealedWireDominance,
  tenant: string,
): { readonly pair: Pair; readonly scope: WireRoleDominanceScope } {
  const batch = s.rpcCalls(pf.exchangeId)
  if (batch.kind === 'batch') {
    const item = batchItemPair(facts, pf, s, tenant, batch.identities)
    return { pair: item ?? dom, scope: { kind: 'rpc_batch_item' } }
  }
  const probeObject = s.object(pf.exchangeId)
  if (probeObject.kind === 'bound') {
    const onObject = pairs.filter(p => {
      const o = s.object(p.denied.exchangeId)
      return o.kind === 'bound' && o.id === probeObject.id && o.mint === probeObject.mint
    })
    const lowest = Math.min(...onObject.map(p => effectRank(p.denied)))
    return {
      pair: onObject.find(p => effectRank(p.denied) === lowest) ?? dom,
      scope: { kind: 'same_object', objectId: probeObject.id },
    }
  }
  const gate = pairs.find(
    p => p.denied.pathAndQuery === pf.pathAndQuery && effectRank(p.denied) === 0,
  )
  return { pair: gate ?? dom, scope: { kind: 'same_singleton_write' } }
}

/**
 * A credential-free arm auth-denied (wire `401` / `403`, or a `2xx` reply refusing every JSON-RPC call; else a
 * wire-proven followed login bounce) on `target`'s exact method, wire target and decoded operation (one JSON-RPC endpoint
 * carries many operations). The earliest bounce is cited: the kernel orders a bounced write before its state baseline.
 */
const anonDeniedOn = (
  graph: EvidenceFactGraph,
  target: FactExchange,
  s: SealedWireDominance,
): FactExchange | undefined => {
  const onTarget = graph.exchanges.filter(
    f =>
      f.isAnonymous &&
      !f.hasAuthHeaders &&
      canonicalMethod(f.method) === canonicalMethod(target.method) &&
      f.pathAndQuery === target.pathAndQuery &&
      f.operationKey === target.operationKey,
  )
  return (
    onTarget.find(f => isHttpAuthDenied(f.status) || s.rpcBodyRefused(f.exchangeId)) ??
    onTarget.find(f => isFollowedLoginBounceRefusal(f, graph))
  )
}

/**
 * Propose the `wire_role_dominance` arms of a write probe from its round, or name the first structural arm missing.
 * The caller decides the probe is a write; the kernel re-judges every conjunct of the emitted premise.
 */
export function resolveLiveWireRoleDominance(
  input: WireRoleDominanceInput,
): WireRoleDominanceOutcome {
  const graph = buildOracleFactGraph(input.round)
  const pf = graph.exchangesById.get(oracleFactId(input.probe))
  const s = pf === undefined ? null : sealWireDominanceTranscript(graph.exchanges, pf)
  if (pf === undefined || s === null) return unresolved('wire_dominance_seal_refused')
  const tenant = normStr(input.tenant)
  const rawId = new Map(input.round.map(e => [oracleFactId(e), e.exchangeId] as const))
  const idOf = (f: FactExchange): string => rawId.get(f.exchangeId) ?? f.exchangeId
  const pairs = separatingPairs(graph.exchanges, pf, s, tenant)
  const dom = pairs[0]
  if (dom === undefined) return unresolved('wire_dominance_no_separating_pair')
  const { pair: sep, scope } = separatingPairFor(graph.exchanges, pairs, dom, pf, s, tenant)
  const alive = graph.exchanges.findLast(
    f =>
      f.canonicalActor === s.actor &&
      effectRank(f) === 0 &&
      s.served(f.exchangeId) &&
      s.before(sep.denied.exchangeId, f.exchangeId) &&
      s.before(f.exchangeId, pf.exchangeId),
  )
  if (alive === undefined) return unresolved('wire_dominance_no_alive_read')
  const [anonSep, anonProbe] = [
    anonDeniedOn(graph, scope.kind === 'rpc_batch_item' ? sep.denied : sep.served, s),
    anonDeniedOn(graph, pf, s),
  ]
  if (anonSep === undefined || anonProbe === undefined)
    return unresolved('wire_dominance_no_anon_control')
  const requiredRole = dom.served.role
  if (requiredRole === null || requiredRole.trim() === '')
    return unresolved('wire_dominance_superior_unroled')
  return {
    kind: 'bound',
    premise: {
      kind: 'wire_role_dominance',
      hostVerified: attestHostVerifiedPremise('wire_role_dominance'),
      operationKey: input.operationKey,
      requiredRole,
      scope,
      domServedId: idOf(dom.served),
      domDeniedId: idOf(dom.denied),
      sepSuperiorServedId: idOf(sep.served),
      sepActorDeniedId: idOf(sep.denied),
      actorAliveReadId: idOf(alive),
      anonSepId: idOf(anonSep),
      anonProbeId: idOf(anonProbe),
    },
  }
}
