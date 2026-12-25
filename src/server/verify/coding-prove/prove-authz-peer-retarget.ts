/**
 * C93 M4 tenant-wide `intra_tenant_rbac` round settlement, its closed outcome ADT and the fresh-proof peer retarget
 * (`layer: verify`, selection only; the untouched kernels judge).
 *
 * {@link settleTenantWideRbac} runs `settleProveIntraTenantRbac` over the round and this host's run-scoped inputs (the
 * live denial ledger minus open grant epochs, {@link epochFilteredRoleWitnesses}). Equal ranks never order an RBAC pair,
 * so a premise-gap verdict whose probe persona is paired against an equal-rank same-tenant peer carries the typed
 * `facts.peerPivot` (the tenancy route that settles the horizontal read / write instead). {@link retargetPeerTenancy} upgrades such a rejection to
 * `retarget_peer_tenancy` ONLY when that peer owns the round's host-bound owner canary (bound peer owner custody: the
 * tenancy kernel's peer-isolation claim needs exactly that mint). The current RBAC round is NEVER re-judged under the
 * tenancy kernel (zero in-round oracle shopping): {@link freshPeerTenancyProofOf} hands the proof driver a FRESH proof
 * input whose oracle class and mode are fixed up front for both rounds; the untouched tenancy kernel judges fresh wire.
 */
import { roundRoleWitnessesOf } from './prove-fork-round-ledger.ts'
import type {
  ProofScriptInput,
  RbacPremiseQuery,
  RbacPremiseQueryResult,
} from '../../core/ports/kovo-scan-runtime.ts'
import { assertNever } from '../../run-status.ts'
import { armRbacSmallDomainK6, type CausalDeltaClaim } from './prove-causal-authz-settlement.ts'
import { credentialFingerprintOf, personaInfoOf, type ProveHostCore } from './prove-host-core.ts'
import { roundHostOrder } from './prove-host-order.ts'
import { evidenceFactLog, type ProveRoleWitnessPort } from './prove-host-ports.ts'
import { factLogArmIdentity, factLogWireAuthCustody } from './prove-fact-exchange-views.ts'
import { resolveOracleRoute, settlementOracleName } from './prove-oracle-routing.ts'
import { priorRunGrantEpochFacts } from './prove-origin-state-epoch.ts'
import { roundQuiesceWindowOf } from './prove-quiet-window.ts'
import { probeSlotOf } from './prove-probe-tag.ts'
import { memberAliveProbeOf } from './prove-rbac-alive-send.ts'
import { queryRbacPremise, type RbacPremiseQueryDeps } from './prove-rbac-premise-query.ts'
import {
  settleProveIntraTenantRbac,
  type ProveRbacSettlementResult,
} from './prove-rbac-settlement.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { sealRoundEnvelope } from './prove-round-envelope.ts'
import { sealJudgment, type SettlementPlan } from './projector/sealed-settlement.ts'
import {
  inferPathTemplate,
  type PeerTenancyRetarget,
  type RoundExecutionResult,
  type RoundState,
} from './prove-round-state.ts'
import type { ProveCanaryMint } from './support/prove-exchange-custody-leaves.ts'
import { armPlannedAnonReplay } from './prove-neg-control-planner.ts'

/**
 * Closed RBAC settlement outcome: the kernel verdict as settled (confirmed or rejected, untouched), or a rejection whose
 * peer pivot retargets to a fresh tenancy proof (the verdict still stands for this round; nothing is re-judged).
 */
export type RbacSettlementOutcome =
  | { readonly kind: 'settled'; readonly verdict: ProveRbacSettlementResult }
  | {
      readonly kind: 'retarget_peer_tenancy'
      readonly verdict: ProveRbacSettlementResult
      readonly retarget: PeerTenancyRetarget
    }

const norm = (s: string | null | undefined): string => (s ?? '').trim().toLowerCase()

/** The tenant-wide RBAC round settlement (the dispatch's fallback below every named / scoped sub-oracle). */
export async function settleTenantWideRbac(
  plan: SettlementPlan,
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): Promise<RoundExecutionResult> {
  const deps = {
    ...rbacRunScopedDeps(core, roundRoleWitnessesOf(state.fork, core.roleWitnesses)),
    kernel: core.kernel,
    ensureAnonControl: (probe: RecordedProveExchange) =>
      armPlannedAnonReplay(core, state, input, probe),
    scriptGuardAnchor: state.bindings.guardAnchor ?? null,
    kernelSnapshots: core.kernelSnapshots,
    originQuiesce: (window: readonly RecordedProveExchange[], mode: string) =>
      roundQuiesceWindowOf(core, state, window, mode, 'rbac', []),
    sealEnvelope: (onCounter: ProveHostCore['onCounter']) =>
      sealRoundEnvelope({ ...core, onCounter }, state),
    hostOrder: (id: string) => roundHostOrder(state, id),
    wireAuthCustodyOf: (id: string) => factLogWireAuthCustody(core, id),
    armIdentityOf: (id: string) => factLogArmIdentity(core, id),
    memberAlive: memberAliveProbeOf(core, state),
    smallDomainK6: (claim: CausalDeltaClaim) => armRbacSmallDomainK6(core, state, claim),
  }
  const pathTemplate = inferPathTemplate(input, state)
  const marker = settlementMarkerMintOf(state.canaries, state.exchanges)
  const judge = await settleProveIntraTenantRbac(
    plan,
    deps,
    state.exchanges,
    input,
    pathTemplate,
    marker,
    state.canaries,
  )
  const canaries = [...state.canaries]
  // C93 M4: a peer pivot on bound peer owner custody retargets to a FRESH tenancy proof (never re-judged in-round).
  return sealJudgment(plan, port =>
    rbacRoundResultOf(retargetPeerTenancy(judge(port), canaries, n => port.onCounter?.(n))),
  )
}

/**
 * The round's `mutationCanary` mint the RBAC settlement judges: the sole mint (as before), or, when the round minted a
 * control marker beside the probe's own, the one mint the round's tagged probe carried (none or several, of mints or of
 * tagged probes: no marker).
 */
function settlementMarkerMintOf(
  canaries: readonly ProveCanaryMint[],
  exchanges: readonly RecordedProveExchange[],
): ProveCanaryMint | undefined {
  const mints = canaries.filter(c => c.kind === 'mutationCanary')
  if (mints.length <= 1) return mints[0]
  const slot = probeSlotOf(exchanges)
  if (slot.kind !== 'one') return undefined
  const carried = mints.filter(c => slot.probe.usedHandles.includes(c.handle))
  return carried.length === 1 ? carried[0] : undefined
}

/**
 * The `intra_tenant_rbac` settlement inputs over `roleWitnesses`, the denials of the universe judged (the zero-send
 * premise query reads exactly these, over the live target's).
 */
export function rbacRunScopedDeps(
  core: ProveHostCore,
  roleWitnesses: ProveRoleWitnessPort,
): RbacPremiseQueryDeps {
  return {
    personas: [...core.personaMap.values()],
    personaInfoOf: (p: string) => personaInfoOf(core, p),
    credentialFingerprintOf: (p: string) => credentialFingerprintOf(core, p),
    roleWitnesses: epochFilteredRoleWitnesses(core, roleWitnesses),
    onCounter: (name: string, delta?: number) => core.onCounter?.(name, delta),
    factLogSeqOf: (id: string) => evidenceFactLog(core.evidence)?.getExchange(id)?.seq ?? null,
  }
}

/** `kovo-run --premise`: the settlement's premise cascade over this host's run-scoped inputs (zero requests). */
export function queryRbacPremiseOnHost(
  core: ProveHostCore,
  query: RbacPremiseQuery,
): RbacPremiseQueryResult {
  const scope = { targetOrigin: core.targetOrigin, allowedOrigins: core.allowedOrigins }
  return queryRbacPremise(rbacRunScopedDeps(core, core.roleWitnesses), scope, query)
}

/**
 * `port` (the denial ledger of one universe) minus every witness naming (as owner or member) a principal with an open grant epoch on
 * the witness's origin (pending restore or quarantined): a pre-grant denial of an unrestored grantee is stale. The
 * epoch filter applies to credit witnesses only: the soft-200 veto transcript (`sameOriginExchanges`) is forwarded
 * verbatim and unfiltered (a dropped hop could be the template's refuting receipt).
 */
export function epochFilteredRoleWitnesses(
  core: ProveHostCore,
  port: ProveRoleWitnessPort,
): ProveRoleWitnessPort {
  if (port.kind !== 'bound') return port
  return {
    kind: 'bound',
    aliveProbeTarget: port.aliveProbeTarget,
    dispatchOrderOf: port.dispatchOrderOf,
    sameOriginExchanges: port.sameOriginExchanges,
    witnesses: filter => {
      const all = port.witnesses(filter)
      const open = new Map<string, ReadonlySet<string>>()
      const openOn = (origin: string): ReadonlySet<string> => {
        const hit = open.get(origin)
        if (hit) return hit
        const set = new Set(priorRunGrantEpochFacts(core, origin).map(e => norm(e.principal)))
        open.set(origin, set)
        return set
      }
      const kept = all.filter(w => {
        const o = openOn(w.origin)
        return !o.has(norm(w.ownerExchange.persona)) && !o.has(norm(w.memberExchange.persona))
      })
      if (kept.length < all.length)
        core.onCounter?.('coding_prove.rbac.epoch_open_witness_dropped', all.length - kept.length)
      return kept
    },
  }
}

/**
 * Close a settled verdict into the outcome ADT: a rejection whose typed peer pivot (`facts.peerPivot`) names an
 * equal-rank peer that owns the round's host-bound owner canary (`mints`: owners attributed by the host from 2xx sends
 * only) retargets; anything else stays as settled.
 */
export function retargetPeerTenancy(
  verdict: ProveRbacSettlementResult,
  mints: readonly Pick<ProveCanaryMint, 'kind' | 'ownerPersona'>[],
  onCounter: (name: string) => void,
): RbacSettlementOutcome {
  const pivot =
    !verdict.confirmed && verdict.facts?.kind === 'role_premise_gap'
      ? verdict.facts.peerPivot
      : null
  if (pivot === null) return { kind: 'settled', verdict }
  const peers = new Set(pivot.peers.map(norm))
  const owner = mints.find(
    m =>
      m.kind === 'victimCanary' && m.ownerPersona !== undefined && peers.has(norm(m.ownerPersona)),
  )?.ownerPersona
  if (owner === undefined) return { kind: 'settled', verdict }
  onCounter('coding_prove.rbac.peer_tenancy_retarget_planned')
  const retarget = { route: pivot.route, mode: pivot.mode, peerOwner: owner }
  return { kind: 'retarget_peer_tenancy', verdict, retarget }
}

/** The round result of a closed outcome (a retarget rides `peerRetarget` to the proof driver). */
export function rbacRoundResultOf(outcome: RbacSettlementOutcome): RoundExecutionResult {
  switch (outcome.kind) {
    case 'settled':
      return outcome.verdict
    case 'retarget_peer_tenancy':
      return { ...outcome.verdict, peerRetarget: outcome.retarget }
    default:
      return assertNever(outcome, 'RbacSettlementOutcome')
  }
}

/**
 * The FRESH proof a rejected round-1 RBAC result retargets to: the same script under the pivot's tenancy oracle and
 * mode, fixed for both of its rounds. `null` unless `called` is an `intra_tenant_rbac` proof whose round 1 carried a
 * `peerRetarget` (a tenancy proof never carries one, so a retarget never chains).
 */
export function freshPeerTenancyProofOf(
  called: ProofScriptInput,
  round1: RoundExecutionResult,
  onCounter: (name: string) => void,
): ProofScriptInput | null {
  const retarget = round1.peerRetarget
  if (retarget === undefined || round1.confirmed) return null
  if (resolveOracleRoute(settlementOracleName(called.oracle))?.settlement !== 'intra_tenant_rbac')
    return null
  onCounter('coding_prove.rbac.peer_tenancy_retargeted')
  const { rolePremise: _premise, guardAnchor: _anchor, ...script } = called
  return { ...script, oracle: retarget.route, mode: retarget.mode }
}
