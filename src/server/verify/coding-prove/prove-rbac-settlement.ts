/**
 * `intra_tenant_rbac` settlement for `CodingProveHost` proof rounds (`layer: verify`, selection only).
 *
 * Privilege is RELATIVE and behavioral (`core/auth/persona-rank.ts`): persona A outranks persona B in a tenant when
 *   - the operator-declared roles order them (ascending kernel-parity `rankRole`, both ranked), or
 *   - a host-recorded same-tenant denial witness (bound `roleWitnesses` ledger: A's request 2xx where B was denied) shows
 *     it and the declared roles do not order them the other way.
 * The probe is the `probe` slot (`role:` tag / `kovo.bind`), else the first same-tenant authenticated exchange some
 * configured persona outranks; the privileged control is the bound `privilegedControl` slot, else a `control` the
 * probe's persona neither sent nor outranks, else the latest earlier same-tenant 2xx call of the probe's own operation + path whose persona outranks the probe's. The
 * host-verified premise is the live-ledger wire denial witness. The static source guard verifier is retired: a
 * named guard anchor never binds and falls through (`RETIRED_GUARD_ANCHOR`, kept as telemetry).
 * The untouched kernel judges premise, control and probe.
 */
import { GENERATED_ORACLE_PROJECTORS } from './oracles/generated-oracle-projectors.ts'
import { liveInputOf, slotFactsOf } from './projector/live-slot-facts.ts'
import { planned, type JudgePort, type SettlementPlan } from './projector/sealed-settlement.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { isDenialWitness } from '../../core/auth/persona-rank.ts'
import type { WireAuthCustodyPlane } from '../../core/ports/kernel-host-ports.ts'
import type {
  ProofScriptGuardAnchor,
  ProofScriptInput,
} from '../../core/ports/kovo-scan-runtime.ts'
import { isStateChangingMethod } from '../../core/http/method-semantics.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import { assessPeerTier } from '../../kernel/oracles/tenancy-peer-unauth.ts'
import type {
  BoundKernel,
  HostCanaryMintRecord,
  IntraTenantRbacExchange,
  IntraTenantRbacInput,
  IntraTenantRolePremise,
} from '../../kernel/index.ts'
import type { DynamicPremiseUnresolvedReason } from '../inline/live-dynamic-role-premises.ts'
import { toRbacExchange } from './prove-exchange-views.ts'
import { recordIntentReviewCell, type IntentReviewOutcome } from './prove-rbac-intent-sink.ts'
import { afterPreRound, preRoundShift, type HostOrderFields } from './prove-host-order.ts'
import { tenancyRouteForOperation } from './prove-oracle-routing.ts'
import { formattedDrawOf } from './prove-mint-formats.ts'
import { decodedRequestOf, isTenantAttributedActor } from './prove-request-targets.ts'
import { buildOracleFactGraph } from '../../kernel/oracles/tenancy-visibility.ts'
import { oracleFactId } from '../../kernel/fact-graph/oracle-fact-adapter.ts'
import {
  interveningIdOf,
  kernelSubReasonNote,
  type RbacTypedReject,
} from './prove-rbac-subreason-hints.ts'
import {
  completeRbacCausalArms,
  type ProveRbacPersona,
  type RbacArmBrokerDeps,
} from './tactics/role-dominance.tactic.ts'
import {
  misorderedControlHint,
  misorderedControlOf,
  selectPrivilegedControl,
} from './support/rbac-privileged-control.ts'
import { controlExchangesFor, markerReadbackFieldOf } from './prove-rbac-cutover-wiring.ts'
import type { ProveKernelSnapshotPort } from './prove-host-core.ts'
import { RETIRED_GUARD_ANCHOR, settlementPersonaOrder } from './prove-rbac-premise-query.ts'
import { quiesceWindowReject, type ProveQuiesceWindow } from './prove-prior-run-grants.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import {
  evaluateCausalProofWithKis,
  type CausalDeltaClaim,
  type RbacSmallDomainK6,
} from './prove-causal-authz-settlement.ts'
import { causalMissRejection } from './prove-causal-veto.ts'
import {
  refusalFactOf,
  refusedBesideProbe,
  refusedRerouteNote,
  refusedThenDoneNote,
  settleRefusedThenDone,
  type RbacRefusedThenDone,
} from './prove-rbac-refused-then-done.ts'
import { ambiguousProbeTagRejection } from './prove-probe-tag.ts'
import {
  withRejectFacts,
  type RbacAliveProbeFact,
  type RoundRejectFacts,
  type TopologyPivot,
} from './prove-reject-facts-types.ts'
import { tenancyTopologyGapOf } from './prove-tenancy-reject-facts.ts'
import type {
  RolePremiseGapFacts,
  RolePremisePeerPivot,
  RoundExecutionResult,
} from './prove-round-state.ts'
import {
  hostMintLedgerOf,
  proveOperationKeyOf,
  type ProveCanaryMint,
} from './support/prove-exchange-custody-leaves.ts'
import { missingProbeTagHint, selectSettlementProbe } from './support/settlement-probe.ts'
import { machineCode, rejectedSettlement } from './prove-terminal-evidence.ts'

export type { ProveRbacPersona }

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
  /** BH83: the round's host event-order stamps of an exchange (kernel readback windows / chronology compare them). */
  readonly hostOrder: (exchangeId: string) => HostOrderFields
  /**
   * The run fact log's broker wire-auth custody plane of an exchange (`wireAuthCustodyPlane`): the kernel's principal /
   * persona axes read it over the scrubbed header plane (slot-delta readback, `D_cal`, principal parity).
   */
  readonly wireAuthCustodyOf: (exchangeId: string) => WireAuthCustodyPlane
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
   * Typed facts carried as the rejection witness: the premise gap a `missing_role_restriction_premise` hint renders,
   * the tenancy pivot of a `cross_tenant_denial_not_role_premise` reject, or a misordered control's missing leg.
   */
  readonly facts?: RoundRejectFacts | undefined
  readonly citations?: RoundExecutionResult['citations']
  readonly receipt?: Readonly<Record<string, unknown>> | undefined
  /** c88 W0-C: a premise gap's observed allow as an `inconclusive` access review cell (never a finding). */
  readonly intentReview?: IntentReviewOutcome | undefined
}

/** A sealed RBAC round's verdict: a synchronous function of the port (`projector/sealed-settlement.ts`), zero sends. */
export type RbacJudge = (port: JudgePort) => ProveRbacSettlementResult

/** The settlement deps as a judge reads them: the kernel, the KIS tap and the counters are the port's. */
const depsOn = (deps: ProveRbacSettlementDeps, port: JudgePort): ProveRbacSettlementDeps => ({
  ...deps,
  kernel: port.kernel,
  kernelSnapshots: port.kernelSnapshots,
  onCounter: (name, delta) => port.onCounter?.(name, delta),
})

/** The origin quiescence of each proof window, read (and counted) once however often a judge asks for it. */
function quiesceOnce(
  read: ProveRbacSettlementDeps['originQuiesce'],
): ProveRbacSettlementDeps['originQuiesce'] {
  const held = new Map<string, ProveQuiesceWindow>()
  return (window, mode) => {
    const key = JSON.stringify([mode, ...window.map(e => e.exchangeId)])
    const quiesce = held.get(key) ?? read(window, mode)
    held.set(key, quiesce)
    return quiesce
  }
}

const MISSING_ROLE_PREMISE_CODE = 'missing_role_restriction_premise'
const CROSS_TENANT_DENIAL_CODE = 'cross_tenant_denial_not_role_premise'

/** The tenancy route + mode of a probe whose only denial witness was cross-tenant (decoded read, DELETE, else write). */
function crossTenantPivotOf(probe: {
  readonly method: string
  readonly isReadOperation: boolean
}): TopologyPivot {
  const gap = CROSS_TENANT_DENIAL_CODE
  if (probe.isReadOperation) return { gap, oracle: 'cross_tenant_read', mode: 'read' }
  const mode = probe.method.toUpperCase() === 'DELETE' ? 'delete' : 'write'
  return { gap, oracle: 'cross_tenant_write', mode }
}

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

/** Raw facts of the settled probe: `probe=<METHOD> <template> status=<n> typedDenial=<bool>`. */
const probeFacts = (
  method: string,
  template: string,
  status: number,
  typedDenial: boolean,
): string => `probe=${method.toUpperCase()} ${template} status=${status} typedDenial=${typedDenial}`

/** The kernel's own fact view of the probe: served (a semantic success with no typed denial) or not, never raw status. */
interface ProbeServedFact {
  readonly served: boolean
  readonly semanticOutcome: string
  readonly typedDenial: boolean
}

function probeServedFactOf(probe: RecordedProveExchange): ProbeServedFact {
  const view = toRbacExchange(probe)
  const fact = buildOracleFactGraph([view]).exchangesById.get(oracleFactId(view))
  if (!fact) return { served: false, semanticOutcome: 'unobserved', typedDenial: false }
  const typedDenial = fact.hasTypedDenialError
  return {
    served: fact.semanticOutcome === 'ok' && !typedDenial,
    semanticOutcome: fact.semanticOutcome,
    typedDenial,
  }
}

/** Raw facts of a probe the target did not serve, beside the kernel's own reject (advisory text only). */
const probeOutcomeFacts = (
  probe: RecordedProveExchange,
  template: string,
  fact: ProbeServedFact,
): string =>
  `probe_outcome=${fact.semanticOutcome} ${probeFacts(probe.method, template, probe.status, fact.typedDenial)}`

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

/** The settled probe as the missing-premise hint reports it (method, path template, recorded status). */
export interface PremiseHintProbe {
  readonly method: string
  readonly template: string
  readonly status: number
}

/**
 * `missing_role_restriction_premise` diagnostic as raw host facts: the veto key, the settled probe
 * (`probe=<METHOD> <template> status=<n> typedDenial=false` — only a probe the kernel's fact view saw served carries
 * these gap facts), the host-recorded denial witness count for the probe's origin + tenant, and the first
 * structural check the live premise resolver failed (`unresolved=`).
 */
export function missingPremiseHint(
  reason: string,
  probe: PremiseHintProbe,
  denialWitnessCount: number,
  unresolved: DynamicPremiseUnresolvedReason | null,
  aliveProbe: RbacAliveProbeFact,
): string {
  return (
    `${reason} veto=${MISSING_ROLE_PREMISE_CODE} ${probeFacts(probe.method, probe.template, probe.status, false)} ` +
    `denialWitnessCount=${denialWitnessCount}${unresolved ? ` unresolved=${unresolved}` : ''}` +
    aliveProbeNote(aliveProbe)
  )
}

/** ` aliveProbe=<kind>[:<reason>|:<status>@<exchangeId>]` when the broker sent (or tried) an alive read, else ''. */
function aliveProbeNote(a: RbacAliveProbeFact): string {
  switch (a.kind) {
    case 'not_probed':
      return ''
    case 'alive':
    case 'not_alive':
      return ` aliveProbe=${a.kind}:${a.status}@${a.exchangeId}`
    case 'unavailable':
    case 'seam_unavailable':
      return ` aliveProbe=${a.kind}:${a.reason}`
    case 'budget_exhausted':
      return ` aliveProbe=${a.kind}`
    default:
      return assertNever(a, 'alive probe fact')
  }
}

const normId = (s: string | null | undefined): string => (s ?? '').trim().toLowerCase()

/** Host-ledger denial witnesses as the write-side facts: the state-changing count and their `METHOD <template>` routes. */
export function writeDenialFactsOf(
  witnesses: readonly { readonly method: string; readonly pathAndQuery: string }[],
): Pick<RolePremiseGapFacts, 'writeDenialWitnesses' | 'writeDenialRoutes'> {
  const writes = witnesses.filter(w => isStateChangingMethod(w.method))
  const routes = new Set(
    writes.map(w => `${w.method.toUpperCase()} ${normalizePathTemplate(w.pathAndQuery)}`),
  )
  return { writeDenialWitnesses: writes.length, writeDenialRoutes: [...routes] }
}

/** ` writeDenialWitnesses=<n>[ writeDenialRoutes=[METHOD /template; ...]]`: the write-side denial witness fact. */
export function writeDenialFactsNote(
  f: Pick<RolePremiseGapFacts, 'writeDenialWitnesses' | 'writeDenialRoutes'>,
): string {
  const routes = f.writeDenialRoutes
  return (
    ` writeDenialWitnesses=${f.writeDenialWitnesses}` +
    (routes.length > 0 ? ` writeDenialRoutes=[${routes.join('; ')}]` : '')
  )
}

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
    if (!id || normId(id) === normId(probe.actorPersona)) return []
    const p = personaInfoOf(id)
    return normId(p.tenant) === normId(tenant) && assessPeerTier(p.role, self.role) ? [p.id] : []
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

/** Kernel code: a non-probe write in the readback (cited `intervening`) or witness->probe (`windowMutation`) window. */
const INTERVENING_ROLE_MUTATION_CODE = 'intervening_role_mutation'
const WITNESS_WINDOW_NOTE = ` rewitness_denial_window: a write (any persona, the actor included) may lie between the denial witnesses \
and the probe; re-witness in ONE round: every setup / role write first, then owner sibling -> member sibling -> probe, no write between`

/**
 * Re-witness guidance for an `intervening_role_mutation` rejection: a write other than the probe landed inside the
 * readback window, so the round's before/after state no longer isolates the probe (setup contamination, not a target
 * refutation). The kernel verdict and code stay untouched (nothing is admitted); the note only names the in-round
 * re-witness the next script needs. `''` for any other code.
 */
export function interveningRoleMutationNote(code: string): string {
  if (code !== INTERVENING_ROLE_MUTATION_CODE) return ''
  return (
    ' rewitness_in_round: a state-changing request other than the probe (the kernel-named intervening exchange) ' +
    'may lie inside the readback window (sent after beforeRead was sent, before afterRead completed), so this round ' +
    'does not isolate the probe (setup contamination, not ' +
    'a target refutation); re-witness in ONE round: every setup / role write BEFORE the privilegedControl, then ' +
    'privilegedControl -> beforeRead -> probe -> afterRead with no other write in between'
  )
}

/** Sorted top-level JSON body field names of a recorded request (`none` for a non-object / absent body). */
const bodyFieldsOf = (e: RecordedProveExchange): string =>
  e.requestJson !== null && typeof e.requestJson === 'object' && !Array.isArray(e.requestJson)
    ? Object.keys(e.requestJson).sort().join(',') || 'none'
    : 'none'

/**
 * Names the kernel's typed intervening citation (`<exchangeId>[#seq]`) as recorded
 * METHOD / path / persona, and — when it is another persona's write on the probe's own operation (a higher-role control
 * the round could not isolate) — that the control must replay the probe's EXACT request body / shape, differing only
 * in the minted canary, sent before beforeRead. Advisory text only; `''` for any other code.
 */
export function interveningExchangeNote(
  code: string,
  kernel: RbacTypedReject,
  exchanges: readonly RecordedProveExchange[],
  probe: RecordedProveExchange,
): string {
  if (code !== INTERVENING_ROLE_MUTATION_CODE) return ''
  const id = interveningIdOf(kernel)
  if (!id) return kernel.windowMutation === true ? WITNESS_WINDOW_NOTE : ''
  const mid =
    exchanges.find(e => e.exchangeId === id) ??
    exchanges.find(e => id.startsWith(`${e.exchangeId}#`))
  if (!mid) return ` intervening_exchange=${id}`
  const head =
    ` intervening_exchange=${mid.exchangeId} ${mid.method.toUpperCase()} ${mid.path} persona=${mid.actorPersona}` +
    (mid.roleTag ? ` role=${mid.roleTag}` : '')
  if (
    proveOperationKeyOf(mid) !== proveOperationKeyOf(probe) ||
    mid.actorPersona === probe.actorPersona
  )
    return `${head}: send this write before the privilegedControl, or drop it`
  const [fields, probeFields] = [bodyFieldsOf(mid), bodyFieldsOf(probe)]
  return (
    `${head}: another persona's write on the probe's own operation inside the readback window` +
    (fields !== probeFields ? ` (body fields [${fields}] vs the probe's [${probeFields}])` : '') +
    "; the higher-role privilegedControl must send the probe's EXACT request body / shape (same method, path and " +
    'fields), differing ONLY in the minted canary value, exactly once, BEFORE beforeRead'
  )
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
    const result = evaluateCausalProofWithKis(port, request)
    port.onCounter?.('coding_prove.rbac.small_domain_k6_settled')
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
 * none of them; the Tier-2 wire gate needs them to tell a served counterparty value from an empty or filtered read. A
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
 * the settlement outcome ADT). A verdict that decides whether the host sends more is read on the plan's muted port first.
 */
export async function sealProveIntraTenantRbac(
  plan: SettlementPlan,
  host: ProveRbacSettlementDeps,
  exchanges: RecordedProveExchange[],
  input: ProofScriptInput,
  pathTemplate: string | undefined,
  markerMint: ProveCanaryMint | undefined,
  /** Every canary the round minted: a read probe's ledger names the owner canaries planted among them. */
  canaries: readonly ProveCanaryMint[],
): Promise<RbacJudge> {
  const deps = { ...host, originQuiesce: quiesceOnce(host.originQuiesce) }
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
    const missing: ProveRbacSettlementResult = {
      confirmed: false,
      pathTemplate,
      failedStage: 'missing_member_probe',
      reasonCode: 'missing_member_probe',
      hint: missingProbeTagHint(
        exchanges,
        selected.candidates,
        'outranked same-tenant (declared role order or a recorded denial witness)',
      ),
    }
    return () => missing
  }
  const probe = selected.probe

  // The kernel's probe gate is the one refusal verdict (no host status short-circuit); a refused write only routes to
  // the refused-then-done kernel first, which judges its own refusal / replay / readback.
  const served = probeServedFactOf(probe)
  const refused = refusalFactOf(probe) !== null
  const scripted = [...exchanges]
  const probeRtdOf = (port: JudgePort): RbacRefusedThenDone | null =>
    refused ? settleRefusedThenDone(depsOn(deps, port), scripted, probe, mutationMarker) : null
  /** The probe's own refused-then-done verdict when it confirms, else what `next` makes of the round beside it. */
  const besideProbeRtd =
    (
      next: (port: JudgePort, rtd: RbacRefusedThenDone | null) => ProveRbacSettlementResult,
    ): RbacJudge =>
    port => {
      const rtd = probeRtdOf(port)
      return rtd?.kind === 'confirmed' ? refusedThenDoneConfirmed(rtd) : next(port, rtd)
    }
  const expectedRtd = planned(plan, probeRtdOf)
  if (expectedRtd?.kind === 'confirmed')
    return besideProbeRtd(() => {
      throw new Error('refused-then-done judgment diverged from its expected confirmation')
    })

  await deps.ensureAnonControl(probe)

  const tenant = probe.actorTenant
  const privControl = selectPrivilegedControl(exchanges, probe, order.outranks)
  let beforeRead = exchanges.find(e => e.roleTag === 'beforeRead')
  let afterRead = exchanges.find(e => e.roleTag === 'afterRead')
  const k6 = await smallDomainK6Verdict(deps, exchanges, probe, beforeRead, afterRead)
  if (k6 !== null) return besideProbeRtd(k6)
  const misordered = privControl ? null : misorderedControlOf(exchanges, probe, order.outranks)
  const controlHint = misordered ? misorderedControlHint(misordered, probe) : null
  if (controlHint !== null) {
    const settled = [...exchanges]
    if (!peerBesideProbe(deps, settled, probe))
      return besideProbeRtd(port =>
        misorderedControlRejection(depsOn(deps, port), settled, probe, mutationMarker, controlHint),
      )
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
      ? await completeRbacCausalArms(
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
      .filter(w => normId(w.memberExchange.persona) === normId(probe.actorPersona))
      .map(w => w.ownerExchange.persona),
  ]

  // A named anchor never binds (retired static verifier): it is superseded by, or falls through to, the wire premise.
  const advisory = !premise && namedAnchor ? RETIRED_GUARD_ANCHOR : null
  if (advisory) deps.onCounter(`coding_prove.rbac.guard_anchor_fallthrough.${advisory.failedStage}`)
  else if (premise && namedAnchor) deps.onCounter('coding_prove.rbac.guard_anchor_superseded')
  const toKernel = (ex: RecordedProveExchange): IntraTenantRbacExchange => ({
    ...toRbacExchange(ex),
    ...(merged ? { seq: merged.seqOf.get(ex.exchangeId) ?? ex.seq } : {}),
    ...afterPreRound(deps.hostOrder(ex.exchangeId), merged?.roundShift ?? preRoundShift([])),
    wireAuthCustody: deps.wireAuthCustodyOf(ex.exchangeId),
  })
  // Injected ledger witnesses are fact-log hops too: the same custody plane, so no round pair mixes planes.
  const injected = (merged?.injected ?? []).map(w => ({
    ...w,
    wireAuthCustody: deps.wireAuthCustodyOf(w.exchangeId),
  }))
  // The JSON field / DOM leaf the host-recorded afterRead carries the minted marker in (never script-supplied).
  const readbackField =
    mutationMarker && afterRead
      ? markerReadbackFieldOf(afterRead, beforeRead, mutationMarker)
      : null
  const { intra_tenant_rbac: projector } = GENERATED_ORACLE_PROJECTORS
  const placed = {
    probeExchange: toKernel(probe),
    privilegedControlExchange: privControl && toKernel(privControl),
    beforeReadExchange: beforeRead && toKernel(beforeRead),
    afterReadExchange: afterRead && toKernel(afterRead),
    controlExchanges: controlExchangesFor(premise, controlExchanges).map(toKernel),
    anonExchanges: anonExchanges.map(toKernel),
  }
  const transcript = [...injected, ...exchanges.map(toKernel)]
  const assembled = projector.assemble({
    facts: slotFactsOf(projector.intentKeys, placed, transcript),
    custody: {
      premiseLedger: premise ? [premise] : [],
      ...(mutationMarker ? { readbackMarker: mutationMarker } : {}),
      ...(readbackField ? { readbackField } : {}),
      hostMintLedger: [
        ...rbacMarkerLedgerOf(markerMint, probe),
        ...plantedOwnerLedgerOf(canaries, probe),
      ],
    },
    anonControls: { kind: 'explicit' },
  })
  const rbacInput: IntraTenantRbacInput = liveInputOf(projector.family, assembled)
  // C93 M4: read vs write by the shared decoder's decoded operation (a POST-carried read is a read), never the verb.
  const probeOp = { ...probe, isReadOperation: decodedRequestOf(probe).isReadOperation }
  const quiesceMode = probeOp.isReadOperation ? 'read' : 'write'
  const window = [privControl, beforeRead, probe, afterRead].filter(
    (e): e is RecordedProveExchange => e !== undefined,
  )
  const quiesceReject = quiesceWindowReject(deps.originQuiesce(window, quiesceMode), quiesceMode)
  const recorded = [...exchanges]
  return besideProbeRtd((port, probeRtd) => {
    const { kernel, kernelSnapshots, onCounter } = depsOn(deps, port)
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
    const verdict = kernel.evaluateIntraTenantRbac(rbacInput)
    if (kernelSnapshots.kind === 'bound') kernelSnapshots.onRbacKernel(rbacInput, verdict)
    else onCounter(`coding_prove.kis_unavailable.${kernelSnapshots.reason}`)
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
      // The premise gap's typed facts: the hint renders exactly these, the rejection facts carry them (never the prose).
      const gap: RolePremiseGapFacts | null = allowGap
        ? {
            kind: 'role_premise_gap',
            probeMethod: probe.method,
            probePath: resolvedPath,
            probePersona: probe.actorPersona,
            denialWitnessCount,
            unresolved,
            ...writeDenial,
            autoGuardUnresolved: null,
            peerPivot: pivot ? { route: pivot.route, mode: pivot.mode, peers: pivot.peers } : null,
            aliveProbe,
          }
        : null
      const topology =
        code === CROSS_TENANT_DENIAL_CODE
          ? tenancyTopologyGapOf(recorded, probe, crossTenantPivotOf(probeOp))
          : null
      if (topology) onCounter(`coding_prove.rbac.topology_pivot.${topology.pivot.oracle}`)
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
          : topology
            ? { facts: topology }
            : {}),
        ...(verdict.citations ? { citations: verdict.citations } : {}),
        // W0C: the kernel's typed missing control (role-denial witness + member-alive, or the afterRead).
        ...(verdict.obligationUnsat ? { obligationUnsat: verdict.obligationUnsat } : {}),
        hint:
          (gap
            ? missingPremiseHint(
                verdict.reason,
                { method: probe.method, template: resolvedPath, status: probe.status },
                gap.denialWitnessCount,
                gap.unresolved,
                gap.aliveProbe,
              ) +
              writeDenialFactsNote(gap) +
              transcriptMiss
            : verdict.reason) +
          (served.served ? '' : ` ${probeOutcomeFacts(probe, resolvedPath, served)}`) +
          (verdict.windowMutation === true ? '' : interveningRoleMutationNote(code)) +
          interveningExchangeNote(code, verdict, recorded, probe) +
          kernelSubReasonNote(code, verdict, recorded) +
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
  })
}
