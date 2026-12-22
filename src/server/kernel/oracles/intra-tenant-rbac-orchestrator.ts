/**
 * V10-P2 intra-tenant RBAC/BFLA oracle entry (strangler split of `intra-tenant-rbac.ts`; pure, sync, fail-closed):
 * `evaluateIntraTenantRbac` and the `rbacCore` shell piping Stage 0 (`admitTranscriptCustody`, with the probe actor's
 * proven `actorRoleOrder`) -> Stage 1 (`admitRbacClaim`) -> Stage 2 (`verifyRbacControls`) -> Stage 3
 * (`settleRbacVerdict`); the first stage to reject settles the verdict, and the prior-run grant veto reads every
 * settled verdict.
 */
import { sealFactCustodyView } from '../evidence-view/custody-view.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import { latticeRoleOrder, roleOrderLattice } from '../support/lattice-role-order.ts'
import { sealWireRoleOrderDominance } from '../causal/adapters/rbac-role-order-sealer.ts'
import {
  assessCapabilityDominance,
  buildCapabilityLattice,
  classifyCapabilityOutcome,
  exactKey,
  unobservedCapabilityLattice,
  type CapabilityLattice,
} from '../support/capability-lattice.ts'
import { principalRelationOf } from './intra-tenant-rbac-twin.ts'
import { NO_ROLE_RE } from '../support/rbac-priv-control.ts'
import { sealFactTranscript } from './tenancy-location-id.ts'
import { priorRunGrantVeto } from './tenancy-prior-grant-scope.ts'
import {
  buildOracleFactGraph,
  isAnonExchange,
  isNamedTenant,
  normStr,
  oracleFactId,
} from './tenancy-visibility.ts'
import {
  assertNeverStage,
  type Ex,
  type IntraTenantRbacInput,
  type IntraTenantRbacVerdict,
  rbacFail,
  rbacVerdict,
  type RbacStageRejected,
  stageExit,
  stageRejected,
} from './intra-tenant-rbac-primitives.ts'
import {
  type ActorRoleOrder,
  admitRbacClaim,
  type RoleOrder,
  type TranscriptCustody,
} from './intra-tenant-rbac-premise.ts'
import { verifyRbacControls } from './intra-tenant-rbac-controls.ts'
import { settleRbacVerdict } from './intra-tenant-rbac-settlement.ts'

/** Intra-tenant RBAC/BFLA proof (member runs owner-only op). */
export function evaluateIntraTenantRbac(input: IntraTenantRbacInput): IntraTenantRbacVerdict {
  const v = rbacCore(input)
  return priorRunGrantVeto(input, v, v.evidence.tenant)
}

function rbacCore(input: IntraTenantRbacInput): IntraTenantRbacVerdict {
  const custody = admitTranscriptCustody(input)
  if (custody.kind === 'rejected') return custody.verdict
  const admitted = admitRbacClaim(custody)
  switch (admitted.kind) {
    case 'rejected':
      return admitted.verdict
    case 'read_probe':
    case 'write_probe': {
      const controlled = verifyRbacControls(admitted)
      switch (controlled.kind) {
        case 'rejected':
          return controlled.verdict
        case 'read_controlled':
        case 'write_controlled':
          return settleRbacVerdict(controlled)
        default:
          return assertNeverStage(controlled)
      }
    }
    default:
      return assertNeverStage(admitted)
  }
}

/** Stage 0: actor attribution and host-complete, sequenced, integrity-checked transcript custody. */
function admitTranscriptCustody(
  input: IntraTenantRbacInput,
): RbacStageRejected | (TranscriptCustody & { readonly kind: 'custody' }) {
  if (!input || typeof input !== 'object' || !input.probeExchange)
    return stageRejected(
      rbacVerdict(false, 'invalid_input', 'invalid_input: probeExchange required'),
    )
  const probe = input.probeExchange,
    probeFact0 = buildOracleFactGraph([probe]).exchangesById.get(oracleFactId(probe))!
  const tenant = normStr(probe.actorTenant),
    actorRole = normStr(probe.actorRole)
  const fail = rbacFail(probeFact0),
    reject = stageExit(fail)
  if (isAnonExchange(probe) || !isNamedTenant(tenant) || NO_ROLE_RE.test(actorRole)) {
    return reject('invalid_actor_attribution', 'authenticated same-tenant actor required', {
      tenant: tenant || null,
      actorRole: actorRole || null,
    })
  }
  const all = [
    probe,
    ...[
      input.beforeReadExchange,
      input.afterReadExchange,
      input.capabilityUnlockBeforeExchange,
      input.capabilityUnlockAfterExchange,
      input.privilegedControlExchange,
    ].flatMap(x => (x ? [x] : [])),
    ...(input.controlExchanges ?? []),
    ...(input.anonExchanges ?? []),
    ...(input.transcript ?? []),
  ]
  // A finite numeric seq is exactly what keys a fact `exchangeId#seq` (an unsequenced id stays bare).
  if (all.some(ex => oracleFactId(ex) === ex.exchangeId))
    return reject('missing_exchange_sequence', 'numeric seq required')
  if (!Array.isArray(input.transcript))
    return reject('missing_host_transcript', 'host-complete transcript required')
  const transcript: readonly Ex[] = input.transcript
  const graph = buildOracleFactGraph(all)
  if (!graph.integrity.ok)
    return reject('transcript_integrity_failed', 'transcript integrity failed')
  const principals = principalRelationOf(graph, all)
  const probeKey = oracleFactId(probe),
    probeFact = graph.exchangesById.get(probeKey)!,
    view = sealFactTranscript(graph.exchanges)
  const roles = actorRoleOrder(graph, probeFact, tenant, actorRole)
  return {
    kind: 'custody',
    input,
    transcript,
    fail,
    probe,
    probeKey,
    probeFact,
    tenant,
    actorRole,
    graph,
    view,
    principals,
    roles,
  }
}
/**
 * C68-W1-K1 / WRU-K4c: the probe actor's order against a required role, read from proof only. `below` only on a
 * behavioral `latticeRoleOrder` domination over an exact holder or a sealed wire dominance witness
 * (`sealWireRoleOrderDominance`) that no lattice counter cell or reverse edge refutes; `not_below` on the actor's own
 * role, an exact holder the actor dominates, or a lattice counter cell / wire refutation, never on a role-name ladder;
 * every pair the lattice and the wire witnesses leave silent is a premise gap (`uncalibrated_opaque`), never a
 * refutation; a lattice the order would read that is past a physical ceiling is `lattice_unobserved` (its empty edge
 * set would silence the veto).
 */
function actorRoleOrder(
  graph: EvidenceFactGraph,
  pf: FactExchange,
  tenant: string,
  role: string,
): ActorRoleOrder {
  // K3: pre-probe lattice; any `>= requiredRole` holder below actor vetoes (matches `verifyPrivilegedControl`).
  // Integrity holds: `graph.exchanges` is strictly seq-sorted, so its prefix is the exact pre-probe set (the
  // lattice both credits and vetoes, so it is never narrowed to host order).
  const prior = graph.exchanges.slice(0, graph.exchanges.indexOf(pf))
  const lat = buildCapabilityLattice(prior),
    gap = unobservedCapabilityLattice(lat, tenant),
    actor = pf.canonicalActor ?? ''
  const holders = (r: string) =>
    graph.exchanges.flatMap(f =>
      f.tenant === tenant && f.role === r && f.canonicalActor ? [f.canonicalActor] : [],
    )
  const dom = (lo: string, hi: string) => assessCapabilityDominance(lat, tenant, lo, hi)
  // WRU-K4c r2: a `below` credit needs the edge on the role-order lattice too (object-ACL cells never rank roles);
  // built once, only when the full lattice already shows the edge.
  let roleLat: CapabilityLattice | null = null
  const rank = (lo: string, hi: string) =>
    dom(lo, hi) &&
    assessCapabilityDominance(
      (roleLat ??= roleOrderLattice(prior, pf.pathAndQuery, sealFactCustodyView(graph.exchanges))),
      tenant,
      lo,
      hi,
    )
  const over = (r: string) => holders(r).some(h => h !== actor && rank(actor, h))
  const roleOrder = (r: string): RoleOrder => {
    if (r === role) return 'not_below'
    if (gap !== null) return 'lattice_unobserved'
    if (holders(r).some(h => dom(h, actor))) return 'not_below'
    // Gen10-W2: the behavioral witness speaks first; a counter cell or reverse edge refutes.
    const w = latticeRoleOrder(lat, tenant, actor, holders(r))
    if (w.kind === 'unobserved') return 'lattice_unobserved'
    if (w.kind === 'refuted') return 'not_below'
    if (w.kind === 'dominated' && over(r)) return 'below'
    // WRU-K2b: over a silent lattice the sealed wire witnesses speak: an equal-tier peer or a reverse dominance
    // refutes; a holder's global / scoped dominance over the actor orders the pair.
    const wire = sealWireRoleOrderDominance(graph.exchanges, pf, holders(r))
    if (wire === 'refuted') return 'not_below'
    if (wire === 'dominated') return 'below'
    return 'uncalibrated_opaque'
  }
  /**
   * C68-W1-K1 / WRU-K4c: one authoritative `>= requiredRole` predicate shared across privileged-control checks, dynamic
   * premises and `lowerRoleControlServed`: the exact attested role, or a role proven on the pre-probe lattice (wire
   * proof, never a role-name ladder) dominating a required-role holder that no required-role holder refutes and served
   * every exact pre-probe request a required-role holder was served (positive coverage: one separating cell, such as an
   * address-free self-scoped read, never ranks a role it never showed holding the required role's capabilities). The
   * probe actor sits below `requiredRole`, so its own role, or any role the actor itself holds, is never credited; a
   * past-ceiling lattice credits only the exact role.
   */
  const unrefuted = (w: ReturnType<typeof latticeRoleOrder>) =>
    w.kind !== 'refuted' && w.kind !== 'unobserved'
  // Veto polarity: `have` credits confirmed `success` serves only; `need` keeps every request the holder MAY have been
  // served, an `unstable` one (ambiguous 2xx GraphQL body, replay disagreement) as the never-covered `null`.
  const servedKeys = (who: readonly string[], side: 'have' | 'need'): ReadonlySet<string | null> =>
    new Set(
      prior.flatMap(f => {
        if (f.tenant !== tenant || f.canonicalActor === null || !who.includes(f.canonicalActor))
          return []
        const o = classifyCapabilityOutcome(f)
        if (o === 'success') return [exactKey(f)]
        return o === 'unstable' && side === 'need' ? [null] : []
      }),
    )
  // An unkeyable or unstable served request (`null`) is never provably covered: fail closed.
  const covers = (above: readonly string[], req: readonly string[]): boolean => {
    const need = servedKeys(req, 'need'),
      have = servedKeys(above, 'have')
    return need.size > 0 && !need.has(null) && [...need].every(k => have.has(k))
  }
  const atLeast = (reqRole: string) => (r: string | null) => {
    const x = normStr(r)
    if (x === reqRole) return true
    if (!x || x === role || gap !== null) return false
    const above = holders(x),
      req = holders(reqRole)
    if (!actor || above.includes(actor)) return false
    if (!req.every(g => unrefuted(latticeRoleOrder(lat, tenant, g, above)))) return false
    if (!covers(above, req)) return false
    return req.some(g => above.some(h => h !== g && rank(g, h)))
  }
  return { actor, over, roleOrder, lat, atLeast }
}
