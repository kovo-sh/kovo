/**
 * Tenant-wide `intra_tenant_rbac` choreography (`layer: verify`, selection and host sends only; the untouched kernels
 * judge): the round's settlement and its fresh-proof peer retarget.
 *
 * Privilege is RELATIVE and behavioral (`core/auth/persona-rank.ts`): persona A outranks persona B in a tenant when
 *   - the operator-declared roles order them (ascending kernel-parity `rankRole`, both ranked), or
 *   - a host-recorded same-tenant denial witness (bound `roleWitnesses` ledger: A's request 2xx where B was denied) shows
 *     it and the declared roles do not order them the other way.
 * The probe is the `probe` slot (`role:` tag / `kovo.bind`), else the first same-tenant authenticated exchange some
 * configured persona outranks; the privileged control is the bound `privilegedControl` slot, else a `control` the
 * probe's persona neither sent nor outranks, else the latest earlier same-tenant 2xx call of the probe's own operation +
 * path whose persona outranks the probe's.
 *
 * `AKS-M5-PLAIN-RBAC: a`: a served lower-role probe nobody was refused proves no role boundary on the wire, so it settles
 * `effect_policy_open` and stays an open lead for the Tier 2 review. A role claim confirms only on the wire RBAC core
 * (`projector/authz-core-lane.ts`), the refused-then-done kernel or the K6 transition.
 *
 * Every judgment (tenant-wide here, refused-then-done in `prove-rbac-refused-then-done.ts`) seals one
 * `ProofRoundEnvelope` before anything else it reads, and never holds it across a send.
 *
 * Equal ranks never order an RBAC pair, so a premise-gap verdict whose probe persona is paired against an equal-rank
 * same-tenant peer carries the typed `facts.peerPivot`. {@link retargetPeerTenancy} upgrades it to
 * `retarget_peer_tenancy` ONLY when that peer owns the round's host-bound owner canary. The current round is NEVER
 * re-judged under the tenancy kernel (zero in-round oracle shopping): the proof driver runs a FRESH proof
 * (`oracles/intra-tenant-rbac/tenant-wide.variant.ts`).
 */
import { EFFECT_POLICY_OPEN } from '../../../../core/ports/reject-reason-codes.ts'
import { settleOnAuthzCore } from '../../projector/authz-core-lane.ts'
import { reconfirmRefusal } from '../refusal-reconfirm.ts'
import {
  declaredPersonaRole,
  isDenialWitness,
  rankRole,
} from '../../../../core/auth/persona-rank.ts'
import type {
  ProofScriptInput,
  RbacPremiseQuery,
  RbacPremiseQueryResult,
} from '../../../../core/ports/kovo-scan-runtime.ts'
import { normalizePathTemplate } from '../../../../core/url/path-shape.ts'
import type { BoundKernel } from '../../../../kernel/index.ts'
import { assessPeerTier } from '../../../../kernel/oracles/tenancy-peer-unauth.ts'
import { assertNever } from '../../../../run-status.ts'
import type { TypedPersonaPrivilege } from '../../../../core/auth/persona-rank.ts'
import { norm } from '../../../inline/live-tenancy-baseline-helpers.ts'
import { causalMissRejection } from '../../causal/producer-kit.ts'
import { openJudgeBuffer, type JudgeBuffer } from '../../projector/judge-buffer.ts'
import type { JudgePort } from '../../projector/kernel-kis-judge.ts'
import {
  armRbacSmallDomainK6,
  judgeRbacSmallDomainK6,
  type CausalDeltaClaim,
  type RbacSmallDomainK6,
} from '../../prove-causal-authz-settlement.ts'
import { roundRoleWitnessesOf, type RoundForkLedger } from '../../prove-fork-round-ledger.ts'
import { personaInfoOf, priorRunGrantsOf, type ProveHostCore } from '../../prove-host-core.ts'
import type { ProveRoleWitnessPort } from '../../prove-host-ports.ts'
import { tenancyRouteForOperation } from '../../prove-oracle-routing.ts'
import { priorRunGrantEpochFacts, roundEpochLedgerOf } from '../../prove-origin-state-epoch.ts'
import { quiesceWindowReject, type ProveQuiesceWindow } from '../../prove-prior-run-grants.ts'
import { ambiguousProbeTagRejection, probeSlotOf } from '../../prove-probe-tag.ts'
import { roundQuiesceWindowOf } from '../../prove-quiet-window.ts'
import {
  MISSING_ROLE_PREMISE_CODE,
  probeServedFactOf,
  rbacRejectHintHead,
  writeDenialFactsNote,
  writeDenialFactsOf,
} from '../../prove-rbac-hints.ts'
import { observedServedNote, superiorReadbackRecipe } from '../../prove-rbac-next-witness.ts'
import { recordIntentReviewCell, type IntentReviewOutcome } from '../../prove-rbac-intent-sink.ts'
import {
  ledgerWitnessesOf,
  queryRbacPremise,
  settlementPersonaOrder,
  type RbacPremiseQueryDeps,
} from '../../prove-rbac-premise-query.ts'
import { isTenantWideDenial, RBAC_PROBE_DENIED } from '../../prove-rbac-refusal-class.ts'
import {
  refusalFactOf,
  refusedBesideProbe,
  refusedRerouteNote,
  refusedThenDoneNote,
  settleRefusedThenDone,
  type RbacRefusedThenDone,
  type RbacRefusedThenDoneDeps,
} from '../../prove-rbac-refused-then-done.ts'
import { withRejectFacts, type RoundRejectFacts } from '../../prove-reject-facts-types.ts'
import type { RecordedProveExchange } from '../../prove-rejection-diagnostics.ts'
import { decodedRequestOf } from '../../prove-request-targets.ts'
import { sealRoundEnvelope } from '../../prove-round-envelope.ts'
import {
  inferPathTemplate,
  type PeerTenancyRetarget,
  type RolePremiseGapFacts,
  type RolePremisePeerPivot,
  type RoundExecutionResult,
  type RoundState,
} from '../../prove-round-state.ts'
import { crossTenantDenialPivotOf } from '../../prove-tenancy-reject-facts.ts'
import { machineCode, rejectedSettlement } from '../../prove-terminal-evidence.ts'
import type { ProveCanaryMint } from '../../support/prove-exchange-custody-leaves.ts'
import {
  misorderedControlHint,
  misorderedControlOf,
  selectPrivilegedControl,
} from '../../support/rbac-privileged-control.ts'
import { missingProbeTagHint, selectSettlementProbe } from '../../support/settlement-probe.ts'
import type { JudgedChoreography } from '../contract.ts'
import { armPlannedAnonReplay } from '../neg-controls.ts'

/** A configured persona the settlement orders and pairs (declared role facts; never a credential). */
export interface ProveRbacPersona extends TypedPersonaPrivilege {
  readonly id: string
  readonly tenant: string | null
}

/** The tenant-wide round settlement: the arm's fallback below every named / scoped sub-oracle. */
export const choreography: JudgedChoreography = {
  kind: 'judged',
  settle: async (buffer, { core, state, input }) => {
    await reconfirmRefusal(core, state)
    const pass = openJudgeBuffer(core)
    const standing = await settleTenantWideRbac(pass, core, state, input)
    const priorRun = () => priorRunGrantsOf(core, state.exchanges).priorRunGrants
    const recipe = () => readbackRecipeOf(rbacRunScopedDeps(core, state.fork), state.exchanges)
    return settleOnAuthzCore(buffer, core, state, 'wire_rbac', pass, standing, priorRun, recipe)
  },
}

/** What the tenant-wide settlement reads and sends through. */
export interface ProveRbacSettlementDeps {
  readonly personas: readonly ProveRbacPersona[]
  readonly personaInfoOf: (persona: string) => ProveRbacPersona
  /** The run's live role-denial ledger (`unavailable`: declared roles alone order the personas). */
  readonly roleWitnesses: ProveRoleWitnessPort
  readonly onCounter: (name: string, delta?: number) => void
  readonly kernel: BoundKernel
  readonly ensureAnonControl: (probe: RecordedProveExchange) => Promise<void>
  /**
   * C47 W1-S3b: origin quiescence over the proof window (privileged control / readbacks / probe) off the run fact log. The
   * host fails a minted proof closed with the tenancy window-soundness rule.
   */
  readonly originQuiesce: (
    window: readonly RecordedProveExchange[],
    mode: 'read' | 'write',
  ) => ProveQuiesceWindow
  /**
   * The round as one judgment (tenant-wide or refused-then-done) reads it, sealed on that judgment's own counters: every
   * hop's host order, broker wire-auth custody and egress arm identity.
   */
  readonly sealEnvelope: RbacRefusedThenDoneDeps['sealEnvelope']
  /**
   * Gap 2A W2 (M4c): the round's K6 `small_domain_transition` of a served write, armed for the causal kernel on its
   * outranked-peer `bound_denial` role-differential custody (`armRbacSmallDomainK6`).
   */
  readonly smallDomainK6: (claim: CausalDeltaClaim) => Promise<RbacSmallDomainK6>
}

/** One settled `intra_tenant_rbac` verdict (`retargetPeerTenancy` closes it into the outcome ADT). */
export interface ProveRbacSettlementResult {
  readonly confirmed: boolean
  readonly pathTemplate?: string | undefined
  readonly failedStage?: string | undefined
  readonly reasonCode: string
  readonly hint?: string | undefined
  /**
   * Typed facts carried as the rejection witness: the premise gap a `missing_role_restriction_premise` hint renders
   * (with its advisory peer / cross-tenant pivots), or a misordered control's missing leg.
   */
  readonly facts?: RoundRejectFacts | undefined
  readonly receipt?: Readonly<Record<string, unknown>> | undefined
  /** c88 W0-C: a premise gap's observed allow as an `inconclusive` access review cell (never a finding). */
  readonly intentReview?: IntentReviewOutcome | undefined
}

/** A sealed RBAC round's verdict: a synchronous function of the port (`projector/judge-buffer.ts`), zero sends. */
export type RbacJudge = (port: JudgePort) => ProveRbacSettlementResult

/** The settlement deps as a judge reads them: the kernel and the counters are the port's. */
const depsOn = (deps: ProveRbacSettlementDeps, port: JudgePort): ProveRbacSettlementDeps => ({
  ...deps,
  kernel: port.kernel,
  onCounter: (name, delta) => port.onCounter?.(name, delta),
})

/**
 * The privileged control a script bound by tag: the `privilegedControl` slot, else `kovo.diff`'s `control` arm (the SDK
 * v2 differential binds its control arm to `control`). Never a host-inferred exchange.
 */
export function boundPrivilegedControlOf<E extends { readonly roleTag?: string }>(
  exchanges: readonly E[],
): E | undefined {
  return (
    exchanges.find(e => e.roleTag === 'privilegedControl') ??
    exchanges.find(e => e.roleTag === 'control')
  )
}

/**
 * A kernel-confirmed refused-then-done attempt as the round's settled verdict, labelled with the judged refusal's own
 * route (a premise-gap reroute's refusal may sit on another route than the allowed probe that routed it).
 */
const refusedThenDoneConfirmed = (
  rtd: Extract<RbacRefusedThenDone, { kind: 'confirmed' }>,
): ProveRbacSettlementResult => ({
  confirmed: rtd.confirmed,
  pathTemplate: rtd.pathTemplate,
  reasonCode: rtd.reasonCode,
  receipt: rtd.receipt,
})

/** The paired equal-rank peers of the probe persona plus the typed pivot (route + mode) they settle through. */
export interface PeerWritePivot extends RolePremisePeerPivot {
  readonly probePersona: string
  readonly role: string | null
}

/**
 * Peer pivot of a `missing_role_restriction_premise` gap: the same-tenant personas paired against the probe at the
 * kernel's own equal non-elevated peer tier (`assessPeerTier`). Read vs write comes from the shared protocol decoder's
 * decoded operation (`isReadOperation`: a POST-carried GraphQL query / RPC read is a read), never the raw HTTP verb.
 * `null` when no peer qualifies.
 */
export function peerWritePivotOf(
  probe: {
    readonly method: string
    readonly actorPersona: string | null
    readonly isReadOperation: boolean
  },
  pairedPersonas: readonly (string | null | undefined)[],
  tenant: string | null,
  personaInfoOf: (persona: string) => ProveRbacPersona,
): PeerWritePivot | null {
  if (!probe.actorPersona || !tenant) return null
  const self = personaInfoOf(probe.actorPersona)
  const peers = [...new Set(pairedPersonas)].flatMap(id => {
    if (!id || norm(id) === norm(probe.actorPersona)) return []
    const p = personaInfoOf(id)
    return norm(p.tenant) === norm(tenant) && assessPeerTier(p.role, self.role) ? [p.id] : []
  })
  if (peers.length === 0) return null
  const mode = probe.isReadOperation
    ? 'read'
    : probe.method.toUpperCase() === 'DELETE'
      ? 'delete'
      : 'write'
  const route = tenancyRouteForOperation(probe).canonical
  return { route, mode, probePersona: probe.actorPersona, role: self.role, peers }
}

/**
 * Gap 2A W2 (M4c): a served write's K6 claim, the UNIQUE pre-probe non-read `victimSetup` of another persona with the
 * tagged owner `beforeRead` / `afterRead`, settled by the causal kernel on its `bound_denial` role-differential custody
 * (`deps.smallDomainK6`). The kernel's verdict is the claim's verdict, relayed verbatim (a miss through
 * `causalMissRejection`, its UNSAT witness kept). `null`: no K6 claim, or a producer miss (counted), so the
 * role-premise kernel settles the probe.
 */
async function smallDomainK6Verdict(
  deps: ProveRbacSettlementDeps,
  exchanges: readonly RecordedProveExchange[],
  probe: RecordedProveExchange,
  beforeRead: RecordedProveExchange | undefined,
  afterRead: RecordedProveExchange | undefined,
): Promise<RbacJudge | null> {
  if (decodedRequestOf(probe).isReadOperation || !beforeRead || !afterRead) return null
  const setups = exchanges.filter(
    e =>
      e.roleTag === 'victimSetup' &&
      e.seq < probe.seq &&
      e.actorPersona !== probe.actorPersona &&
      !decodedRequestOf(e).isReadOperation,
  )
  const [create] = setups
  if (create === undefined || setups.length > 1) return null
  const k6 = await deps.smallDomainK6({ probe, create, baseline: beforeRead, readback: afterRead })
  if (k6.kind === 'unarmed')
    deps.onCounter(`coding_prove.rbac.small_domain_k6_unarmed.${k6.reason}`)
  if (k6.kind !== 'armed') return null
  const pathTemplate = normalizePathTemplate(probe.path)
  const { request, exchangeIds } = k6
  return port => {
    const result = judgeRbacSmallDomainK6(port, request)
    if (!result.ok) return causalMissRejection(pathTemplate, result)
    return {
      confirmed: result.verdict.confirmed,
      pathTemplate,
      reasonCode: machineCode('kernel_confirmed', result.verdict.reason),
      receipt: { oracle: 'intra_tenant_rbac', causalFamily: result.family, exchangeIds },
    }
  }
}

/** Whether an equal-rank peer of the probe persona took part in the round (its premise gap carries the tenancy pivot). */
function peerBesideProbe(
  deps: ProveRbacSettlementDeps,
  exchanges: readonly RecordedProveExchange[],
  probe: RecordedProveExchange,
): boolean {
  const { isReadOperation } = decodedRequestOf(probe)
  const senders = exchanges.map(e => e.actorPersona)
  const op = { ...probe, isReadOperation }
  return peerWritePivotOf(op, senders, probe.actorTenant, deps.personaInfoOf) !== null
}

/**
 * A round whose only control is misordered (`misorderedControlOf`) settles before any premise arm is brokered: the kernel
 * confirms no RBAC claim without a privileged control. Two routes need no such control and still run: a refused-then-done
 * choreography beside the probe, and a round an equal-rank peer took part in ({@link peerBesideProbe}).
 */
function misorderedControlRejection(
  deps: ProveRbacSettlementDeps,
  exchanges: readonly RecordedProveExchange[],
  probe: RecordedProveExchange,
  mutationMarker: string | undefined,
  minted: readonly string[],
  hint: string,
): ProveRbacSettlementResult {
  const rtd = refusedBesideProbe(deps, exchanges, probe, mutationMarker, minted)
  if (rtd.kind === 'confirmed') return refusedThenDoneConfirmed(rtd)
  deps.onCounter('coding_prove.rbac.misordered_control_refused')
  const template = normalizePathTemplate(probe.path)
  return withRejectFacts(
    rejectedSettlement(template, 'missing_privileged_control', hint + refusedThenDoneNote(rtd)),
    { kind: 'control_or_budget_gap', gap: { gap: 'missing_leg', leg: 'control' } },
  )
}

/**
 * {@link superiorReadbackRecipe} of the round's one tagged probe. The reader only words a hint, so a declared role above
 * the prober's names one too: a write nobody was refused leaves no denial for the settlement's own order to read.
 */
function readbackRecipeOf(
  deps: RbacPremiseQueryDeps,
  exchanges: readonly RecordedProveExchange[],
): string | null {
  const slot = probeSlotOf(exchanges)
  if (slot.kind !== 'one' || slot.probe.actorTenant === null) return null
  const { probe } = slot
  const order = settlementPersonaOrder(deps)
  const rankOf = (p: TypedPersonaPrivilege): number => rankRole(declaredPersonaRole(p))
  const own = rankOf(deps.personaInfoOf(probe.actorPersona))
  const superiors = deps.personas.filter(
    p =>
      p.tenant === probe.actorTenant &&
      ((own >= 0 && rankOf(p) > own) ||
        order.outranks(p.id, probe.actorPersona, probe.actorTenant)),
  )
  return superiorReadbackRecipe(probe, exchanges, superiors)
}

/**
 * Send every control the tenant-wide RBAC round still needs, then seal its verdict (`retargetPeerTenancy` closes it into
 * the settlement outcome ADT). A verdict that decides whether the host sends more is judged on `buffer` first.
 */
export async function settleProveIntraTenantRbac(
  buffer: JudgeBuffer,
  deps: ProveRbacSettlementDeps,
  exchanges: RecordedProveExchange[],
  input: ProofScriptInput,
  pathTemplate: string | undefined,
  markerMint: ProveCanaryMint | undefined,
  /** Every canary the round minted: a read probe's ledger names the owner canaries planted among them. */
  canaries: readonly ProveCanaryMint[],
): Promise<RbacJudge> {
  const mutationMarker = markerMint?.plaintext
  const minted = canaries.map(c => c.plaintext)
  const order = settlementPersonaOrder(deps)
  const outranked = (e: RecordedProveExchange): boolean =>
    e.actorPersona !== 'anonymous' &&
    deps.personas.some(
      p => p.tenant === e.actorTenant && order.outranks(p.id, e.actorPersona, e.actorTenant),
    )
  const selected = selectSettlementProbe(exchanges, outranked)
  if (selected.kind === 'ambiguous_probe_tag') {
    const ambiguous = ambiguousProbeTagRejection(selected, pathTemplate)
    return () => ambiguous
  }
  if (selected.kind === 'missing_probe_tag') {
    return () => ({
      confirmed: false,
      pathTemplate,
      failedStage: 'missing_member_probe',
      reasonCode: 'missing_member_probe',
      hint: missingProbeTagHint(
        exchanges,
        selected.candidates,
        'outranked same-tenant (declared role order or a recorded denial witness)',
      ),
    })
  }
  const probe = selected.probe

  // A refused write routes to the refused-then-done kernel first, which judges its own refusal / replay / readback. A
  // premise-less refusal that kernel does not confirm settles as the target's denial (`isTenantWideDenial`), never as a
  // premise gap; every other refusal keeps the RBAC kernel's own reject.
  const served = probeServedFactOf(probe)
  const refused = refusalFactOf(probe) !== null
  const probeRtd = refused
    ? buffer.judge(port =>
        settleRefusedThenDone(depsOn(deps, port), [...exchanges], probe, mutationMarker, minted),
      )
    : null
  if (probeRtd?.kind === 'confirmed') return () => refusedThenDoneConfirmed(probeRtd)

  await deps.ensureAnonControl(probe)

  const tenant = probe.actorTenant
  const privControl = selectPrivilegedControl(exchanges, probe, order.outranks)
  const beforeRead = exchanges.find(e => e.roleTag === 'beforeRead')
  const afterRead = exchanges.find(e => e.roleTag === 'afterRead')
  const k6 = await smallDomainK6Verdict(deps, exchanges, probe, beforeRead, afterRead)
  if (k6 !== null) return k6
  const misordered = privControl ? null : misorderedControlOf(exchanges, probe, order.outranks)
  const controlHint = misordered ? misorderedControlHint(misordered, probe) : null
  if (controlHint !== null) {
    const settled = [...exchanges]
    if (!peerBesideProbe(deps, settled, probe))
      return port =>
        misorderedControlRejection(
          depsOn(deps, port),
          settled,
          probe,
          mutationMarker,
          minted,
          controlHint,
        )
  }
  const template = normalizePathTemplate(probe.path)
  // Host-recorded same-tenant denials on the probe's origin: raw facts of the open policy, never a premise.
  const witnesses =
    (tenant && ledgerWitnessesOf(deps.roleWitnesses, { origin: probe.origin, tenant })) || []
  // Same-tenant personas recorded beside a denial of the probe persona + the round's control.
  const pairedPersonas = [
    privControl?.actorPersona,
    ...witnesses
      .filter(w => norm(w.memberExchange.persona) === norm(probe.actorPersona))
      .map(w => w.ownerExchange.persona),
  ]
  const recorded = [...exchanges]
  // C93 M4: read vs write by the shared decoder's decoded operation (a POST-carried read is a read), never the verb.
  const probeOp = { ...probe, isReadOperation: decodedRequestOf(probe).isReadOperation }
  const quiesceMode = probeOp.isReadOperation ? 'read' : 'write'
  const window = [privControl, beforeRead, probe, afterRead].filter(
    (e): e is RecordedProveExchange => e !== undefined,
  )
  const quiesceReject = quiesceWindowReject(deps.originQuiesce(window, quiesceMode), quiesceMode)
  const denied =
    refused && isTenantWideDenial({ probe, privControl, exchanges: recorded, mutationMarker })
  const note = probeRtd ? refusedThenDoneNote(probeRtd) : ''
  return port => {
    const { onCounter } = port
    const count = (name: string): void => onCounter?.(name)
    if (quiesceReject) {
      const code = machineCode('intra_tenant_rbac_rejected', quiesceReject)
      const hint = `${quiesceReject}: origin not quiesced over the proof window (a sibling worker mutated it)`
      return rejectedSettlement(template, code, hint)
    }
    if (denied) {
      count('coding_prove.rbac.probe_denied_pre_settled')
      const why = 'the target refused the lower-role probe of an operation the control opened'
      const hint = rbacRejectHintHead(why, null, probe, template, served)
      const others = observedServedNote(
        probe,
        privControl,
        recorded,
        deps.personas,
        deps.roleWitnesses,
      )
      return rejectedSettlement(template, RBAC_PROBE_DENIED, hint + others + note)
    }
    // A probe the target did not serve is no observed allow: it leaves no policy open and names no pivot.
    const isAllowed = served.served
    if (!isAllowed) count('coding_prove.rbac.probe_not_served')
    // DET-REPLAYS a: the probe persona's host-witnessed wire refusal is the restriction the open policy lacks.
    const rtd = isAllowed
      ? refusedBesideProbe(depsOn(deps, port), recorded, probe, mutationMarker, minted)
      : null
    if (rtd?.kind === 'confirmed') return refusedThenDoneConfirmed(rtd)
    const paired = probeOp.isReadOperation
      ? [...pairedPersonas, ...deps.personas.map(p => p.id)]
      : pairedPersonas
    const pivot = isAllowed ? peerWritePivotOf(probeOp, paired, tenant, deps.personaInfoOf) : null
    if (pivot) count('coding_prove.rbac.peer_write_pivot')
    // Advisory only: tenancy isolation is no role premise, so the pivot rides inside the gap and never replaces it.
    const crossTenantPivot = isAllowed ? crossTenantDenialPivotOf(recorded, probeOp) : null
    if (crossTenantPivot) count(`coding_prove.rbac.topology_pivot.${crossTenantPivot.pivot.oracle}`)
    // The gap's typed facts: the hint renders exactly these, the rejection facts carry them (never the prose).
    const gap: RolePremiseGapFacts = {
      kind: 'role_premise_gap',
      probeMethod: probe.method,
      probeIsReadOperation: probeOp.isReadOperation,
      probePath: template,
      probePersona: probe.actorPersona,
      probeServed: isAllowed,
      denialWitnessCount: witnesses.filter(isDenialWitness).length,
      ...writeDenialFactsOf(witnesses),
      peerPivot: pivot ? { route: pivot.route, mode: pivot.mode, peers: pivot.peers } : null,
      crossTenantPivot,
      wireEffectSealed: false,
    }
    const code = isAllowed ? EFFECT_POLICY_OPEN : MISSING_ROLE_PREMISE_CODE
    const why = isAllowed
      ? gap.denialWitnessCount === 0
        ? 'the target served the lower-role probe and never refused it'
        : 'the target served the lower-role probe; the host also recorded role denials on this origin and tenant'
      : 'no role restriction was observed'
    const hint =
      rbacRejectHintHead(why, gap, probe, template, served) +
      (isAllowed ? writeDenialFactsNote(gap) : '') +
      (controlHint !== null ? ` ${controlHint}` : '') +
      (rtd ? refusedRerouteNote(rtd) : '') +
      note
    return {
      ...withRejectFacts(rejectedSettlement(template, code, hint), gap),
      ...(isAllowed ? { intentReview: recordIntentReviewCell(probe, template, count) } : {}),
    }
  }
}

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

async function settleTenantWideRbac(
  buffer: JudgeBuffer,
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): Promise<RoundExecutionResult> {
  const deps = {
    ...rbacRunScopedDeps(core, state.fork),
    kernel: core.kernel,
    ensureAnonControl: (probe: RecordedProveExchange) =>
      armPlannedAnonReplay(core, state, input, probe),
    originQuiesce: (window: readonly RecordedProveExchange[], mode: string) =>
      roundQuiesceWindowOf(core, state, window, mode, 'rbac', []),
    sealEnvelope: (onCounter: ProveHostCore['onCounter']) =>
      sealRoundEnvelope({ ...core, onCounter }, state),
    smallDomainK6: (claim: CausalDeltaClaim) => armRbacSmallDomainK6(core, state, claim),
  }
  const pathTemplate = inferPathTemplate(input, state)
  const marker = settlementMarkerMintOf(state.canaries, state.exchanges)
  const judge = await settleProveIntraTenantRbac(
    buffer,
    deps,
    state.exchanges,
    input,
    pathTemplate,
    marker,
    state.canaries,
  )
  const canaries = [...state.canaries]
  // C93 M4: a peer pivot on bound peer owner custody retargets to a FRESH tenancy proof (never re-judged in-round).
  return buffer.settle(port =>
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
 * The `intra_tenant_rbac` settlement inputs over the denials and grant epochs of the universe `fork` is committed to
 * (the zero-send premise query reads exactly these, over the live target's).
 */
export function rbacRunScopedDeps(
  core: ProveHostCore,
  fork: Pick<RoundForkLedger, 'universe'>,
): RbacPremiseQueryDeps {
  return {
    personas: [...core.personaMap.values()],
    personaInfoOf: (p: string) => personaInfoOf(core, p),
    roleWitnesses: epochFilteredRoleWitnesses(core, fork),
    onCounter: (name: string, delta?: number) => core.onCounter?.(name, delta),
  }
}

/** `kovo-run --premise`: what the ledger recorded about one operation, over this host's run-scoped inputs (zero requests). */
export function queryRbacPremiseOnHost(
  core: ProveHostCore,
  query: RbacPremiseQuery,
): RbacPremiseQueryResult {
  const scope = { targetOrigin: core.targetOrigin, allowedOrigins: core.allowedOrigins }
  return queryRbacPremise(rbacRunScopedDeps(core, { universe: { kind: 'live' } }), scope, query)
}

/**
 * The denial ledger of the universe `fork` is committed to, minus every witness naming (as owner or member) a principal
 * with an open grant epoch on the witness's origin in that SAME universe (pending restore or quarantined): a pre-grant
 * denial of an unrestored grantee is stale there, while a grant made on another fork never touched this universe. The
 * epoch filter applies to credit witnesses only: the same-origin transcript is forwarded verbatim and unfiltered.
 */
export function epochFilteredRoleWitnesses(
  core: Pick<ProveHostCore, 'roleWitnesses' | 'onCounter'>,
  fork: Pick<RoundForkLedger, 'universe'>,
): ProveRoleWitnessPort {
  const port = roundRoleWitnessesOf(fork, core.roleWitnesses)
  if (port.kind !== 'bound') return port
  const epochs = roundEpochLedgerOf(core, fork)
  return {
    kind: 'bound',
    dispatchOrderOf: port.dispatchOrderOf,
    sameOriginExchanges: port.sameOriginExchanges,
    witnesses: filter => {
      const all = port.witnesses(filter)
      const open = new Map<string, ReadonlySet<string>>()
      const openOn = (origin: string): ReadonlySet<string> => {
        const hit = open.get(origin)
        if (hit) return hit
        const set = new Set(priorRunGrantEpochFacts(epochs, origin).map(e => norm(e.principal)))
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
