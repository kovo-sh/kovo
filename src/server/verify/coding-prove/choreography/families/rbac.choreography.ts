/**
 * Tenant-wide `intra_tenant_rbac` choreography (`layer: verify`, selection and host sends only; the untouched kernels
 * judge): the round's settlement, its fresh-proof peer retarget and the one `memberAlive` port its witness reads ride.
 *
 * Privilege is RELATIVE and behavioral (`core/auth/persona-rank.ts`): persona A outranks persona B in a tenant when
 *   - the operator-declared roles order them (ascending kernel-parity `rankRole`, both ranked), or
 *   - a host-recorded same-tenant denial witness (bound `roleWitnesses` ledger: A's request 2xx where B was denied) shows
 *     it and the declared roles do not order them the other way.
 * The probe is the `probe` slot (`role:` tag / `kovo.bind`), else the first same-tenant authenticated exchange some
 * configured persona outranks; the privileged control is the bound `privilegedControl` slot, else a `control` the
 * probe's persona neither sent nor outranks, else the latest earlier same-tenant 2xx call of the probe's own operation +
 * path whose persona outranks the probe's. The host-verified premise is the live-ledger wire denial witness
 * (`rbac-witnesses.choreography.ts`). The static source guard verifier is retired: a named guard anchor never binds and
 * falls through (`RETIRED_GUARD_ANCHOR`, kept as telemetry).
 *
 * Every judgment (tenant-wide here, refused-then-done in `prove-rbac-refused-then-done.ts`) seals one
 * `ProofRoundEnvelope` before anything else it reads, and never holds it across a send.
 *
 * Equal ranks never order an RBAC pair, so a premise-gap verdict whose probe persona is paired against an equal-rank
 * same-tenant peer carries the typed `facts.peerPivot`. {@link retargetPeerTenancy} upgrades it to
 * `retarget_peer_tenancy` ONLY when that peer owns the round's host-bound owner canary. The current round is NEVER
 * re-judged under the tenancy kernel (zero in-round oracle shopping): the proof driver runs a FRESH proof
 * (`oracles/intra-tenant-rbac/tenant-wide.variant.ts`).
 *
 * The `memberAlive` port ({@link memberAliveProbeOf}) dispatches like any proof hop: the round's held `EXCLUSIVE_PROVE`
 * lease, no redirect following, host order stamps, and `disableAutoReauth`, so a 401 stands as evidence. After a 2xx self
 * read, and only when the round's probe is a replayable read by the same principal, the request's planned denial replays
 * (`completion`) follow under the same signal and budget; a leading denial replay (`lead`) needs no 2xx. Then the host
 * `RoleOrderWitness` arms (`planRoleOrderMirrors`): each separating superior sends the alive read and the probe's request.
 * Counters: `coding_prove.rbac.witness_broker.planned` / `.recorded` / `.replay.<wire_403|structured_2xx>` /
 * `.role_order_mirror`.
 */
import { isDenialWitness } from '../../../../core/auth/persona-rank.ts'
import { framingHeadersOf, type FramingHeaderSet } from '../../../../core/http/framing-headers.ts'
import type {
  ProofScriptGuardAnchor,
  ProofScriptInput,
  RbacPremiseQuery,
  RbacPremiseQueryResult,
} from '../../../../core/ports/kovo-scan-runtime.ts'
import type { RecordedRequestExchange } from '../../../../core/ports/recorded-exchange.ts'
import { normalizePathTemplate } from '../../../../core/url/path-shape.ts'
import type {
  BoundKernel,
  HostCanaryMintRecord,
  IntraTenantRbacExchange,
  IntraTenantRbacInput,
  IntraTenantRolePremise,
} from '../../../../kernel/index.ts'
import { assessPeerTier } from '../../../../kernel/oracles/tenancy-peer-unauth.ts'
import { responseLeaves } from '../../../../kernel/support/response-leaves.ts'
import { assertNever } from '../../../../run-status.ts'
import { norm } from '../../../inline/live-dynamic-role-premises-helpers.ts'
import { findMarkerField } from '../../../inline/live-tenancy-baseline-helpers.ts'
import { causalMissRejection } from '../../causal/producer-kit.ts'
import type { JudgeBuffer } from '../../projector/judge-buffer.ts'
import { judgeKernelWithKis, type JudgePort } from '../../projector/kernel-kis-judge.ts'
import { probeAnonReplayHeaders } from '../../prove-anon-replay-headers.ts'
import {
  armRbacSmallDomainK6,
  judgeRbacSmallDomainK6,
  type CausalDeltaClaim,
  type RbacSmallDomainK6,
} from '../../prove-causal-authz-settlement.ts'
import { kernelOrderOf, toRbacExchange } from '../../prove-exchange-views.ts'
import { roundRoleWitnessesOf, type RoundForkLedger } from '../../prove-fork-round-ledger.ts'
import {
  credentialFingerprintOf,
  personaInfoOf,
  type ProveHostCore,
  type ProveKernelSnapshotPort,
} from '../../prove-host-core.ts'
import { dispatchPreparedExchange, prepareExchange } from '../../prove-host-dispatch.ts'
import { preRoundShift } from '../../prove-host-order.ts'
import { evidenceFactLog, type ProveRoleWitnessPort } from '../../prove-host-ports.ts'
import { formattedDrawOf } from '../../prove-mint-formats.ts'
import { tenancyRouteForOperation } from '../../prove-oracle-routing.ts'
import { priorRunGrantEpochFacts, roundEpochLedgerOf } from '../../prove-origin-state-epoch.ts'
import { quiesceWindowReject, type ProveQuiesceWindow } from '../../prove-prior-run-grants.ts'
import {
  ambiguousProbeTagRejection,
  AMBIGUOUS_PROBE_SLOT_COUNTER,
  probeSlotOf,
} from '../../prove-probe-tag.ts'
import { roundQuiesceWindowOf } from '../../prove-quiet-window.ts'
import {
  interveningExchangeNote,
  MISSING_ROLE_PREMISE_CODE,
  probeServedFactOf,
  rbacRejectHintHead,
  writeDenialFactsNote,
  writeDenialFactsOf,
} from '../../prove-rbac-hints.ts'
import { recordIntentReviewCell, type IntentReviewOutcome } from '../../prove-rbac-intent-sink.ts'
import {
  queryRbacPremise,
  RETIRED_GUARD_ANCHOR,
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
import {
  planRoleOrderMirrors,
  replayableReadOf,
  type AliveProbeRequest,
  type RbacMemberAlivePort,
  type ReplayHop,
} from '../../prove-rbac-replay-peers.ts'
import {
  withRejectFacts,
  type RbacAliveProbeFact,
  type RoundRejectFacts,
} from '../../prove-reject-facts-types.ts'
import type { RecordedProveExchange } from '../../prove-rejection-diagnostics.ts'
import { decodedRequestOf, isTenantAttributedActor } from '../../prove-request-targets.ts'
import {
  sealedFactReader,
  sealedWitnessPlanesOf,
  sealRoundEnvelope,
  type ProofRoundEnvelope,
  type SealedHopPlanes,
} from '../../prove-round-envelope.ts'
import { effectiveRoundSignal } from '../../prove-round-lifecycle.ts'
import {
  inferPathTemplate,
  type PeerTenancyRetarget,
  type RolePremiseGapFacts,
  type RolePremisePeerPivot,
  type RoundExecutionResult,
  type RoundState,
} from '../../prove-round-state.ts'
import { phaseRemainingMs } from '../../prove-settlement-clock.ts'
import { crossTenantDenialPivotOf } from '../../prove-tenancy-reject-facts.ts'
import { machineCode, rejectedSettlement } from '../../prove-terminal-evidence.ts'
import {
  hostMintLedgerOf,
  type ProveCanaryMint,
} from '../../support/prove-exchange-custody-leaves.ts'
import {
  misorderedControlHint,
  misorderedControlOf,
  selectPrivilegedControl,
} from '../../support/rbac-privileged-control.ts'
import { missingProbeTagHint, selectSettlementProbe } from '../../support/settlement-probe.ts'
import type { JudgedChoreography } from '../contract.ts'
import { armPlannedAnonReplay } from '../neg-controls.ts'
import {
  choreography as rbacWitnesses,
  type ProveRbacPersona,
  type RbacArmBrokerDeps,
} from './rbac-witnesses.choreography.ts'

export type { ProveRbacPersona }

/** The tenant-wide round settlement: the arm's fallback below every named / scoped sub-oracle. */
export const choreography: JudgedChoreography = {
  kind: 'judged',
  settle: (buffer, { core, state, input }) => settleTenantWideRbac(buffer, core, state, input),
}

/** The run's live role-denial ledger / `memberAlive` seam (`unavailable` => no wire premise binds). */
export interface ProveRbacSettlementDeps extends RbacArmBrokerDeps {
  readonly kernel: BoundKernel
  readonly ensureAnonControl: (probe: RecordedProveExchange) => Promise<void>
  /** The round's script-named guard anchor, else null (advisory telemetry only: it never binds a premise). */
  readonly scriptGuardAnchor: ProofScriptGuardAnchor | null
  /** KIS tap on the kernel evaluation (the lead tap's `premise_gap` admission replays a rejected round from it). */
  readonly kernelSnapshots: ProveKernelSnapshotPort
  /**
   * C47 W1-S3b: origin quiescence over the proof window (privileged control / readbacks / probe) off the run fact log.
   * The RBAC kernel takes no quiesce proof, so the host fails a minted proof closed with the tenancy window-soundness rule.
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
  readonly citations?: RoundExecutionResult['citations']
  readonly receipt?: Readonly<Record<string, unknown>> | undefined
  /** c88 W0-C: a premise gap's observed allow as an `inconclusive` access review cell (never a finding). */
  readonly intentReview?: IntentReviewOutcome | undefined
}

/** A sealed RBAC round's verdict: a synchronous function of the port (`projector/judge-buffer.ts`), zero sends. */
export type RbacJudge = (port: JudgePort) => ProveRbacSettlementResult

/** The settlement deps as a judge reads them: the kernel, the KIS tap and the counters are the port's. */
const depsOn = (deps: ProveRbacSettlementDeps, port: JudgePort): ProveRbacSettlementDeps => ({
  ...deps,
  kernel: port.kernel,
  kernelSnapshots: port.kernelSnapshots,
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

/** Verdict suffix naming the retired advisory anchor the round fell through (`guard_anchor_<reason>` + its hint). */
const anchorFallthroughNote = (): string =>
  ` guard_anchor_fallthrough=${RETIRED_GUARD_ANCHOR.failedStage} (${RETIRED_GUARD_ANCHOR.hint})`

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

/**
 * CFVC R3 (RBAC Gap 3): the RBAC kernel's host mint ledger: the round's `mutationCanary` marker as an
 * `attacker_mutation` owned by the authenticated named-tenant probe that sent it (a formatted mint stamped with its host
 * draw, which the kernel's seed bar and pre-birth custody read). Empty when the probe never carried the mint.
 */
export function rbacMarkerLedgerOf(
  marker: ProveCanaryMint | undefined,
  probe: RecordedProveExchange,
): HostCanaryMintRecord[] {
  if (!marker || !probe.usedHandles.includes(marker.handle) || !isTenantAttributedActor(probe))
    return []
  const draw = formattedDrawOf(marker)
  return [
    {
      canary: marker.plaintext,
      purpose: 'attacker_mutation',
      ownerPersona: probe.actorPersona,
      ownerTenant: probe.actorTenant!,
      mintedInExchangeId: probe.exchangeId,
      mintedSeq: probe.seq,
      ...(draw ? { draw } : {}),
    },
  ]
}

/**
 * The owner canaries a read probe's sealed capsule names: host-attributed `victimCanary` mints. The RBAC kernel credits
 * none of them; the post-loop review needs them to tell a served counterparty value from an empty or filtered read. A
 * write's capsule is unchanged (its restriction rests on its role premise and anonymous arm, never on a planted value).
 */
const plantedOwnerLedgerOf = (
  canaries: readonly ProveCanaryMint[],
  probe: RecordedProveExchange,
): HostCanaryMintRecord[] =>
  decodedRequestOf(probe).isReadOperation
    ? hostMintLedgerOf(
        canaries.filter(c => c.kind === 'victimCanary'),
        null,
      )
    : []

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
  hint: string,
): ProveRbacSettlementResult {
  const rtd = refusedBesideProbe(deps, exchanges, probe, mutationMarker)
  if (rtd.kind === 'confirmed') return refusedThenDoneConfirmed(rtd)
  deps.onCounter('coding_prove.rbac.misordered_control_refused')
  const template = normalizePathTemplate(probe.path)
  return withRejectFacts(
    rejectedSettlement(template, 'missing_privileged_control', hint + refusedThenDoneNote(rtd)),
    { kind: 'control_or_budget_gap', gap: { gap: 'missing_leg', leg: 'control' } },
  )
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
        settleRefusedThenDone(depsOn(deps, port), [...exchanges], probe, mutationMarker),
      )
    : null
  if (probeRtd?.kind === 'confirmed') return () => refusedThenDoneConfirmed(probeRtd)

  await deps.ensureAnonControl(probe)

  const tenant = probe.actorTenant
  const privControl = selectPrivilegedControl(exchanges, probe, order.outranks)
  let beforeRead = exchanges.find(e => e.roleTag === 'beforeRead')
  let afterRead = exchanges.find(e => e.roleTag === 'afterRead')
  const k6 = await smallDomainK6Verdict(deps, exchanges, probe, beforeRead, afterRead)
  if (k6 !== null) return k6
  const misordered = privControl ? null : misorderedControlOf(exchanges, probe, order.outranks)
  const controlHint = misordered ? misorderedControlHint(misordered, probe) : null
  if (controlHint !== null) {
    const settled = [...exchanges]
    if (!peerBesideProbe(deps, settled, probe))
      return port =>
        misorderedControlRejection(depsOn(deps, port), settled, probe, mutationMarker, controlHint)
  }
  const anonExchanges = exchanges.filter(e => e.actorPersona === 'anonymous')
  const controlExchanges = exchanges.filter(
    e => e.roleTag === 'control' || e.exchangeId === privControl?.exchangeId,
  )

  let premise: IntraTenantRolePremise | null =
    (input.rolePremise as IntraTenantRolePremise | null | undefined) ?? null
  const namedAnchor = input.guardAnchor ?? deps.scriptGuardAnchor
  const arms =
    !premise && tenant
      ? await rbacWitnesses.beforeVerdict(
          deps,
          probe,
          exchanges,
          tenant,
          () => settlementPersonaOrder(deps).outranks,
          mutationMarker ?? null,
        )
      : null
  // Kernel `seq` by host fact-log position once ledger witnesses join the round (else the round's own seqs).
  const live = arms?.live ?? null
  if (live?.kind === 'bound') premise = live.premise
  // A field mask is read back on the probe's exact target, wherever the script's own tagged pair reads.
  if (live?.kind === 'bound' && arms?.readback.kind === 'field_mask') {
    beforeRead = arms.readback.before
    afterRead = arms.readback.after
  }
  const merged = live?.kind === 'bound' ? live.merged : null
  const transcriptMiss = live?.kind === 'unbound' ? live.transcriptMiss : ''
  // Host-recorded same-tenant denial witnesses consulted for the premise (surfaced on a missing-premise rejection).
  // C68: an unproven soft-200 candidate is quarantined out of the denial witness count (still resolver input).
  const witnesses = arms?.witnesses ?? []
  const denialWitnessCount = witnesses.filter(isDenialWitness).length
  const writeDenial = writeDenialFactsOf(witnesses)
  const unresolved = arms?.unresolved ?? null
  const aliveProbe: RbacAliveProbeFact = arms?.aliveProbe ?? { kind: 'not_probed' }
  // Same-tenant personas the premise resolver paired against the probe (witness owners) + the round's control.
  const pairedPersonas = [
    privControl?.actorPersona,
    ...witnesses
      .filter(w => norm(w.memberExchange.persona) === norm(probe.actorPersona))
      .map(w => w.ownerExchange.persona),
  ]

  // A named anchor never binds (retired static verifier): it is superseded by, or falls through to, the wire premise.
  const advisory = !premise && namedAnchor ? RETIRED_GUARD_ANCHOR : null
  if (advisory) deps.onCounter(`coding_prove.rbac.guard_anchor_fallthrough.${advisory.failedStage}`)
  else if (premise && namedAnchor) deps.onCounter('coding_prove.rbac.guard_anchor_superseded')
  // The JSON field / DOM leaf the host-recorded afterRead carries the minted marker in (never script-supplied).
  const readbackField =
    mutationMarker && afterRead
      ? markerReadbackFieldOf(afterRead, beforeRead, mutationMarker)
      : null
  const recorded = [...exchanges]
  const witnessHops = merged?.injected ?? []
  const witnessIds = witnessHops.map(w => w.exchangeId)
  const hostMintLedger = [
    ...rbacMarkerLedgerOf(markerMint, probe),
    ...plantedOwnerLedgerOf(canaries, probe),
  ]
  /**
   * The kernel input over the round as `round` seals it: every arm carries its sealed planes, as its replay does. The
   * transcript (injected ledger witnesses, then the recorded round) holds each exchange once, by id, and a slot reads
   * the transcript's own copy; the tenant claim rides only beside a premise.
   */
  const rbacInputOf = (round: ProofRoundEnvelope): IntraTenantRbacInput => {
    const factOf = sealedFactReader(round)
    const shift = merged?.roundShift ?? preRoundShift([])
    const toKernel = (ex: RecordedProveExchange): IntraTenantRbacExchange & SealedHopPlanes => {
      const fact = factOf(ex.exchangeId)
      return {
        ...toRbacExchange(ex),
        ...(merged ? { seq: merged.seqOf.get(ex.exchangeId) ?? ex.seq } : {}),
        ...kernelOrderOf({ kind: 'shifted_witness', order: fact, shift }, ex.exchangeId),
        wireAuthCustody: fact.wireAuthCustody,
        armIdentity: fact.armIdentity,
      }
    }
    // Injected ledger witnesses are fact-log hops too: the same sealed planes, so no round pair mixes planes.
    const injected = witnessHops.map(w => ({ ...w, ...sealedWitnessPlanesOf(round, w.exchangeId) }))
    const probeExchange = toKernel(probe)
    const privilegedControlExchange = privControl && toKernel(privControl)
    const beforeReadExchange = beforeRead && toKernel(beforeRead)
    const afterReadExchange = afterRead && toKernel(afterRead)
    const controls = controlExchangesFor(premise, controlExchanges).map(toKernel)
    const anons = anonExchanges.map(toKernel)
    const byId = new Map<string, IntraTenantRbacExchange>()
    for (const e of [
      ...injected,
      ...recorded.map(toKernel),
      probeExchange,
      privilegedControlExchange,
      beforeReadExchange,
      afterReadExchange,
      ...controls,
      ...anons,
    ])
      if (e && !byId.has(e.exchangeId)) byId.set(e.exchangeId, e)
    const held = (e: IntraTenantRbacExchange): IntraTenantRbacExchange =>
      byId.get(e.exchangeId) ?? e
    const { actorTenant } = held(probeExchange)
    return {
      ...(mutationMarker ? { readbackMarker: mutationMarker } : {}),
      ...(readbackField ? { readbackField } : {}),
      hostMintLedger,
      ...(premise ? { premise } : {}),
      ...(premise && actorTenant !== null ? { targetTenant: actorTenant } : {}),
      probeExchange: held(probeExchange),
      ...(privilegedControlExchange
        ? { privilegedControlExchange: held(privilegedControlExchange) }
        : {}),
      ...(beforeReadExchange ? { beforeReadExchange: held(beforeReadExchange) } : {}),
      ...(afterReadExchange ? { afterReadExchange: held(afterReadExchange) } : {}),
      controlExchanges: controls.map(held),
      anonExchanges: anons.map(held),
      transcript: [...byId.values()],
      // The round places no sibling worker's prior-run grant, so none can reach the transcript.
      priorRunGrants: [],
    }
  }
  // C93 M4: read vs write by the shared decoder's decoded operation (a POST-carried read is a read), never the verb.
  const probeOp = { ...probe, isReadOperation: decodedRequestOf(probe).isReadOperation }
  const quiesceMode = probeOp.isReadOperation ? 'read' : 'write'
  const window = [privControl, beforeRead, probe, afterRead].filter(
    (e): e is RecordedProveExchange => e !== undefined,
  )
  const quiesceReject = quiesceWindowReject(deps.originQuiesce(window, quiesceMode), quiesceMode)
  const denied =
    premise === null &&
    refused &&
    isTenantWideDenial({ probe, privControl, exchanges: recorded, mutationMarker })
  return port => {
    const { onCounter, sealEnvelope } = depsOn(deps, port)
    // Sealed first, in the judgment's own turn (never at preparation): custody the run refuted since the last send, or a
    // guest cookie it promoted, is read as it stands now, and every branch below stands on one reading of the round.
    const round = sealEnvelope(onCounter, witnessIds)
    onCounter('coding_prove.projector.pure_settled.intra_tenant_rbac')
    if (quiesceReject) {
      const code = machineCode('intra_tenant_rbac_rejected', quiesceReject)
      return {
        confirmed: false,
        pathTemplate: normalizePathTemplate(probe.path),
        failedStage: code,
        reasonCode: code,
        hint: `${quiesceReject}: origin not quiesced over the proof window (a sibling worker mutated it)`,
      }
    }
    if (denied) {
      onCounter('coding_prove.rbac.probe_denied_pre_settled')
      const template = normalizePathTemplate(probe.path)
      const why = 'the target refused the lower-role probe of an operation the control opened'
      const hint = rbacRejectHintHead(why, null, probe, template, served)
      const note = probeRtd ? refusedThenDoneNote(probeRtd) : ''
      return rejectedSettlement(template, RBAC_PROBE_DENIED, hint + note)
    }
    const rbacInput = rbacInputOf(round)
    const { verdict } = judgeKernelWithKis(port, {
      family: 'intra_tenant_rbac',
      evaluate: () => port.kernel.evaluateIntraTenantRbac(rbacInput),
      veto: () => null,
      capture: judged => ({
        kind: 'codec',
        seal: snapshots => snapshots.onRbacKernel(rbacInput, judged.verdict),
      }),
    })
    const resolvedPath = normalizePathTemplate(probe.path)
    if (!verdict.confirmed) {
      const code = machineCode('intra_tenant_rbac_rejected', verdict.rejectedBy)
      // DET-REPLAYS a: the probe persona's host-witnessed wire refusal is the restriction premise the gap lacks. A probe
      // the target did not serve is no observed allow: no premise gap facts, intent-review cell or peer pivot.
      const allowGap = code === MISSING_ROLE_PREMISE_CODE && served.served
      if (!served.served) onCounter('coding_prove.rbac.probe_not_served')
      const rtd = allowGap
        ? refusedBesideProbe(depsOn(deps, port), recorded, probe, mutationMarker)
        : null
      if (rtd?.kind === 'confirmed') return refusedThenDoneConfirmed(rtd)
      const pivot = allowGap
        ? peerWritePivotOf(
            probeOp,
            probeOp.isReadOperation
              ? [...pairedPersonas, ...deps.personas.map(p => p.id)]
              : pairedPersonas,
            tenant,
            deps.personaInfoOf,
          )
        : null
      if (pivot) onCounter('coding_prove.rbac.peer_write_pivot')
      // Advisory only: tenancy isolation is no role premise, so the pivot rides inside the gap and never replaces it.
      const crossTenantPivot = allowGap ? crossTenantDenialPivotOf(recorded, probeOp) : null
      if (crossTenantPivot)
        onCounter(`coding_prove.rbac.topology_pivot.${crossTenantPivot.pivot.oracle}`)
      // The premise gap's typed facts: the hint renders exactly these, the rejection facts carry them (never the prose).
      const gap: RolePremiseGapFacts | null = allowGap
        ? {
            kind: 'role_premise_gap',
            probeMethod: probe.method,
            probeIsReadOperation: probeOp.isReadOperation,
            probePath: resolvedPath,
            probePersona: probe.actorPersona,
            denialWitnessCount,
            unresolved,
            ...writeDenial,
            autoGuardUnresolved: null,
            peerPivot: pivot ? { route: pivot.route, mode: pivot.mode, peers: pivot.peers } : null,
            crossTenantPivot,
            aliveProbe,
          }
        : null
      return {
        confirmed: false,
        pathTemplate: resolvedPath,
        failedStage: code === MISSING_ROLE_PREMISE_CODE && advisory ? advisory.failedStage : code,
        reasonCode: code,
        ...(gap
          ? {
              facts: gap,
              intentReview: recordIntentReviewCell(probe, resolvedPath, onCounter),
            }
          : {}),
        ...(verdict.citations ? { citations: verdict.citations } : {}),
        // W0C: the kernel's typed missing control (role-denial witness + member-alive, or the afterRead).
        ...(verdict.obligationUnsat ? { obligationUnsat: verdict.obligationUnsat } : {}),
        hint:
          rbacRejectHintHead(verdict.reason, gap, probe, resolvedPath, served) +
          (gap ? writeDenialFactsNote(gap) + transcriptMiss : '') +
          interveningExchangeNote(code, verdict, recorded) +
          (advisory ? anchorFallthroughNote() : '') +
          (controlHint !== null ? ` ${controlHint}` : '') +
          (rtd ? refusedRerouteNote(rtd) : '') +
          (probeRtd ? refusedThenDoneNote(probeRtd) : ''),
      }
    }
    return {
      confirmed: verdict.confirmed,
      pathTemplate: resolvedPath,
      ...(advisory ? { hint: anchorFallthroughNote().trim() } : {}),
      reasonCode: machineCode('kernel_confirmed', verdict.reason),
      receipt: {
        oracle: verdict.oracleId,
        operationKey: verdict.operationKey,
        evidence: verdict.evidence,
        exchangeIds: recorded.map(e => e.exchangeId),
      },
    }
  }
}

/**
 * The kernel `controlExchanges` of a round: an H2 `same_handler_read_framing` premise's specificity control (and a
 * DJ-VIS `visibility_item_collection_parity` premise's specificity control and unfiltered member collection read) is
 * the probe principal's own 2xx (a premise leg), never a lower-role control whose 2xx vetoes the probe as a public
 * operation.
 */
export function controlExchangesFor<E extends { readonly exchangeId: string }>(
  premise: IntraTenantRolePremise | null,
  controls: readonly E[],
): readonly E[] {
  const legs =
    premise?.kind === 'same_handler_read_framing'
      ? [premise.specificityControlId]
      : premise?.kind === 'visibility_item_collection_parity'
        ? [premise.specificityControlId, premise.memberCollectionId]
        : []
  return legs.length === 0 ? controls : controls.filter(e => !legs.includes(e.exchangeId))
}

/** The afterRead field (JSON key) or DOM leaf path (markup) newly carrying `marker` vs beforeRead; null when none. */
export function markerReadbackFieldOf(
  afterRead: RecordedProveExchange,
  beforeRead: RecordedProveExchange | undefined,
  marker: string,
): string | null {
  const json = findMarkerField(afterRead.responseJson, beforeRead?.responseJson, marker)
  if (json) return json
  if (afterRead.responseJson !== undefined && afterRead.responseJson !== null) return null
  // Binary custody lets a marker exported inside a ZIP / XLSX / PDF download project as a text leaf.
  const leavesOf = (r: RecordedProveExchange) =>
    responseLeaves({ body: r.responseBody, json: undefined, binary: r.binaryCustody }, 'exact')
  const after = leavesOf(afterRead)
  if (after.kind !== 'markup') return null
  const before = beforeRead ? leavesOf(beforeRead) : null
  const prior = before?.kind === 'markup' ? before.leaves : null
  for (const [path, value] of after.leaves)
    if (value.includes(marker) && !(prior?.get(path) ?? '').includes(marker)) return path
  return null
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
    scriptGuardAnchor: state.bindings.guardAnchor ?? null,
    kernelSnapshots: core.kernelSnapshots,
    originQuiesce: (window: readonly RecordedProveExchange[], mode: string) =>
      roundQuiesceWindowOf(core, state, window, mode, 'rbac', []),
    sealEnvelope: (onCounter: ProveHostCore['onCounter'], witnessIds: readonly string[]) =>
      sealRoundEnvelope({ ...core, onCounter }, state, witnessIds),
    memberAlive: memberAliveProbeOf(core, state),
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
    credentialFingerprintOf: (p: string) => credentialFingerprintOf(core, p),
    roleWitnesses: epochFilteredRoleWitnesses(core, fork),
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
  return queryRbacPremise(rbacRunScopedDeps(core, { universe: { kind: 'live' } }), scope, query)
}

/**
 * The denial ledger of the universe `fork` is committed to, minus every witness naming (as owner or member) a principal
 * with an open grant epoch on the witness's origin in that SAME universe (pending restore or quarantined): a pre-grant
 * denial of an unrestored grantee is stale there, while a grant made on another fork never touched this universe. The
 * epoch filter applies to credit witnesses only: the soft-200 veto transcript (`sameOriginExchanges`) is forwarded
 * verbatim and unfiltered (a dropped hop could be the template's refuting receipt).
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
    aliveProbeTarget: port.aliveProbeTarget,
    dispatchOrderOf: port.dispatchOrderOf,
    attempts: port.attempts,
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

const WITNESS_BROKER = 'coding_prove.rbac.witness_broker'

/** The replay's framing as a request header bag; a repeated name never collapses last-wins (the plan rejects them). */
function framingHeaderBag(pairs: FramingHeaderSet): Record<string, string> {
  const bag: Record<string, string> = {}
  const names = new Set<string>()
  for (const [name, value] of pairs) {
    const folded = name.trim().toLowerCase()
    if (names.has(folded)) throw new Error(`witness completion: repeated framing header ${folded}`)
    names.add(folded)
    bag[name] = value
  }
  return bag
}

/** One brokered read of `hop` with the request's credential, redirect and re-auth policy, recorded as a round hop. */
async function brokeredRead(
  core: ProveHostCore,
  state: RoundState,
  req: AliveProbeRequest,
  hop: ReplayHop,
): Promise<RecordedRequestExchange> {
  const prepared = await prepareExchange(
    core,
    state,
    req.credKey,
    {
      method: hop.method,
      url: `${req.origin}${hop.pathAndQuery}`,
      ...(hop.framingHeaders.length > 0 ? { headers: framingHeaderBag(hop.framingHeaders) } : {}),
      ...(hop.body === null ? {} : { body: hop.body }),
    },
    req.followRedirects,
  )
  const ex = await dispatchPreparedExchange(core, state, {
    ...prepared,
    disableAutoReauth: req.disableAutoReauth,
  })
  core.onCounter?.(`${WITNESS_BROKER}.recorded`)
  return {
    exchangeId: ex.exchangeId,
    origin: ex.origin,
    method: ex.method,
    pathAndQuery: ex.pathAndQuery,
    persona: ex.actorPersona,
    requestHeaders: { ...ex.requestHeaders },
    status: ex.status,
    responseHeaders: { ...ex.responseHeaders },
    responseBody: ex.responseBody,
    responseJson: ex.responseJson,
    timestampMs: Date.now(),
  }
}

/**
 * The round's probe when it is a replayable read by `credKey` (only then may that principal's prior denials be replayed
 * and mirrored), as its exact replay hop: the probe's non-credential framing (`probeAnonReplayHeaders`) and body.
 * Several tagged probes name no one request to replay: `null`, so no replay or mirror is ever sent.
 */
function readProbeHopOf(
  core: ProveHostCore,
  state: RoundState,
  credKey: string,
): { readonly exchangeId: string; readonly hop: ReplayHop } | null {
  const slot = probeSlotOf(state.exchanges)
  if (slot.kind === 'ambiguous') core.onCounter?.(AMBIGUOUS_PROBE_SLOT_COUNTER)
  if (slot.kind !== 'one') return null
  const { probe } = slot
  if (probe.actorPersona.trim().toLowerCase() !== credKey.trim().toLowerCase()) return null
  const read = replayableReadOf(probe)
  if (read.kind !== 'replayable') return null
  const hop: ReplayHop = {
    method: probe.method.toUpperCase(),
    pathAndQuery: probe.pathAndQuery,
    framingHeaders: framingHeadersOf(probeAnonReplayHeaders(core, probe).headers, () => false),
    body: read.body,
  }
  return { exchangeId: probe.exchangeId, hop }
}

/** The round's one port, held on the round: its once-per-port attempt keys span the pre-probe and settlement legs. */
export const memberAliveProbeOf = (core: ProveHostCore, state: RoundState): RbacMemberAlivePort =>
  (state.choreography.memberAlive ??= roundAlivePort(core, state))

function roundAlivePort(core: ProveHostCore, state: RoundState): RbacMemberAlivePort {
  return {
    kind: 'bound',
    budgetMs: () => phaseRemainingMs(state.clock, effectiveRoundSignal(state.signal)) ?? Number.NaN,
    send: async (req, signal) => {
      // The brokered hop rides the round's own signal; a probe already cancelled (budget lapsed) never reaches the wire.
      signal.throwIfAborted()
      const probe = readProbeHopOf(core, state, req.credKey)
      const replays = probe === null ? [] : req.completion
      if (replays.length < req.completion.length)
        core.onCounter?.(`${WITNESS_BROKER}.completion_not_read_probe`, req.completion.length)
      core.onCounter?.(`${WITNESS_BROKER}.planned`, 1 + replays.length)
      const { lead } = req
      const leadHop: ReplayHop = {
        method: req.method,
        pathAndQuery: req.pathAndQuery,
        framingHeaders: req.framingHeaders,
        body: req.body,
      }
      if (lead.kind === 'denial_replay')
        core.onCounter?.(`${WITNESS_BROKER}.replay.${lead.replay.denial}`)
      const led = await brokeredRead(core, state, req, leadHop)
      if (lead.kind === 'read' && (led.status < 200 || led.status >= 300)) return led
      for (const replay of replays) {
        // Every replay re-checks the shared budget signal: a lapsed deadline stops the completion mid-plan.
        signal.throwIfAborted()
        core.onCounter?.(`${WITNESS_BROKER}.replay.${replay.denial}`)
        await brokeredRead(core, state, req, replay)
      }
      // A leading denial replay is a separating pair's refused side, never an actor arm a superior has to cover.
      const [denials, aliveArms] =
        lead.kind === 'denial_replay'
          ? [[lead.replay, ...replays], []]
          : [replays, [{ exchangeId: led.exchangeId, hop: leadHop }]]
      const arms = probe === null ? [] : [...aliveArms, probe]
      const mirrors = planRoleOrderMirrors(req.credKey, denials, arms)
      if (mirrors.length > 0)
        core.onCounter?.(`${WITNESS_BROKER}.role_order_mirror`, mirrors.length)
      for (const mirror of mirrors) {
        signal.throwIfAborted()
        await brokeredRead(core, state, { ...req, credKey: mirror.superiorCredKey }, mirror.hop)
      }
      return led
    },
  }
}
