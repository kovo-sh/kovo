/**
 * The prove choreography spine (`layer: verify`; host steering only, never a verdict input): a declared call's resolved
 * plan (its settlement arm and its anonymous-control gate), the one dispatch of that plan over the arm table, and the
 * `HostGoal` tactic loop that re-settles a round while a host broker can still send what its kernel verdict lacks. What
 * goes on the wire lives beside it: `dischargers.ts` (the lazy brokers), `refuters.ts` (the eager veto reads),
 * `neg-controls.ts` and `anon-control.ts` (the controls), `stored-sink.ts` (the stored re-arm), `universal-set.ts` (the
 * undeclared round) and one `families/<name>.choreography.ts` per family that orders its own sends.
 *
 * Plans: one resolved plan per proof call names
 * the settlement arm its DECLARED oracle + mode dispatch to (the resolved canonical route's settlement kind, never a
 * raw name) and whether that kernel consumes a host anonymous control at all (the registry `+anon` mode contract).
 */
import type { ProveSettlementKind } from '../oracle-spec-registry.ts'
import { assertNever } from '../../../run-status.ts'
import {
  describeOracles,
  oracleModeContractsOf,
  resolveOracleRoute,
  settlementOracleName,
  type ProveOracleDescriptor,
} from '../prove-oracle-routing.ts'
import { HOST_CONTROL_ORIGIN_DOWN_RESENDS } from '../../../core/budgets/run-safety-budgets-workload.ts'
import { type RoundState, subRoundOf, type RoundExecutionResult } from '../prove-round-state.ts'
import type { ArmSettlementTable } from '../oracle-module-contract.ts'
import type { MissingControlArm } from '../../../kernel/primitives/missing-control-unsat.ts'
import type { PersonaPairing } from '../oracle-spec-persona-preamble.ts'
import { roleWitnessCloses } from '../prove-rbac-dominance-pair.ts'
import type { GuardWitnessRefusal } from '../prove-missing-auth-witness.ts'
import type { AnonControlRefusal } from '../support/anon-control-custody.ts'
import type { OwnerReadAnchor } from '../support/prove-armer-helpers.ts'
import type { ForeignPeerControlOutcome } from './neg-controls.ts'

/**
 * Every settlement arm a resolved canonical route dispatches to: its route row's settlement kind. A canonical sub-route
 * whose kernel orders its own choreography inside a shared kind is a variant of that kind's route settlement
 * (`oracles/<variant>.variant.ts`, selected on `plan.route.canonical`), never an arm of its own.
 */
export type SettlementArm = ProveSettlementKind

/** A resolved canonical route and the settlement arm it dispatches to (read from its route row, never hand-keyed). */
export interface ResolvedRoute {
  readonly canonical: string
  readonly settlement: SettlementArm
}

/**
 * Why the host brokers no anonymous control for a call (closed): no `+anon` mode contract of the call
 * (`kernel_consumes_no_anon_control`); a `+anon` contract the script binds itself, on a `script_bound` route or
 * as a `host_role_legs` mode with no host role (`script_binds_anon_control`); or no canonical route at all, so the terminal
 * / kernel v8 family settlement reads only the controls the script binds (`unrouted_script_bound_controls`).
 */
export type AnonControlDeclineReason =
  | 'kernel_consumes_no_anon_control'
  | 'script_binds_anon_control'
  | 'unrouted_script_bound_controls'

/**
 * Whether the host brokers an anonymous control for the call: `armed` names the `+anon` registry modes of the
 * (oracle, mode) contract a `host_replay` route settles; `host_role_legs` names the `+anon` modes of a
 * `host_role_legs` route (`RouteRow.anonControlPolicy`) whose `kovo.diff` round leaves registry host roles
 * (`hostRoles`) to the host (the planner's `protocol_state_diff` legs, sent per unbound role, never a same-operation `anon_replay`); `declined`
 * names why none is ever brokered. The planner reads this same gate before every anonymous replay, so the dry run's
 * advertised gate IS the runtime send decision.
 */
export type AnonControlGate =
  | { readonly kind: 'armed'; readonly modes: readonly string[] }
  | {
      readonly kind: 'host_role_legs'
      readonly modes: readonly string[]
      readonly roles: readonly string[]
    }
  | { readonly kind: 'declined'; readonly reason: AnonControlDeclineReason }

/** A proof call's resolved arm plan (`unrouted`: no canonical route; the terminal / v8 fallback settles it). */
export type AutoArmerPlan =
  | {
      readonly kind: 'resolved'
      readonly route: ResolvedRoute
      readonly mode: string | undefined
      readonly anonControl: AnonControlGate
    }
  | {
      readonly kind: 'unrouted'
      readonly oracle: string
      readonly mode: string | undefined
      readonly anonControl: AnonControlGate
    }

export type ResolvedAutoArmerPlan = Extract<AutoArmerPlan, { readonly kind: 'resolved' }>
export type UnroutedAutoArmerPlan = Extract<AutoArmerPlan, { readonly kind: 'unrouted' }>

/** The dispatch key of a plan: its arm, or `unrouted`. */
export type ArmerDispatchKey = SettlementArm | 'unrouted'

/** A host counter sink (required: plan resolution and dispatch are never silent). */
export type ArmerCounterSink = (name: string, delta?: number) => void

/*
 * Auto-armer plan resolution (`layer: verify`, pure apart from its required counter sink). A proof call's DECLARED
 * oracle resolves to its canonical route (near-miss names to the route-table name their taxonomy class maps to), the
 * route to its settlement-kind arm, and the (oracle, mode) registry contracts (`oracleModeContractsOf`) plus the
 * compiled `anonControlPolicy` of the route declaring them gate the host anonymous control
 * ({@link hostAnonControlGateOf}): a call none of whose mode contracts reads `+anon` is
 * `declined`, so a kernel that consumes no anonymous control (blind-exec sentinel, egress, OOB custody, timing dose,
 * compute expression, query differential) never receives one; a `+anon` call on a `script_bound` route
 * (or an unrouted one) reads its script-bound control, so the host never claims to arm it.
 */

const PLAN_RESOLVED_COUNTER = 'coding_prove.auto_armer.plan_resolved'

/**
 * The anonymous-control gate of an (oracle, mode) call, read from its registry mode contracts and the compiled
 * `anonControlPolicy` of the route declaring them (a sibling route's `--mode` row keeps the sibling's policy). A
 * routed call counts only the rows declared by a route its own kernel class judges: a settlement kind shared across
 * kernels (the `terminal` fallback) lends a sibling's `--mode` row to the preflight, never its `+anon` control to
 * another kernel.
 */
function anonControlGateOf(
  oracle: string,
  mode: string | undefined,
  route: ProveOracleDescriptor | null,
): AnonControlGate {
  if (route === null) return { kind: 'declined', reason: 'unrouted_script_bound_controls' }
  const judged = describeOracles().filter(r => r.kernelVulnClass === route.kernelVulnClass)
  const anon = oracleModeContractsOf(oracle, mode).filter(m => m.requiresAnonControl)
  // The rows of one call share one declaring route: an explicit `--mode` names one row, else all are the route's own.
  const owner = judged.find(r => anon.some(m => r.spec.modes.includes(m)))
  if (owner === undefined) return { kind: 'declined', reason: 'kernel_consumes_no_anon_control' }
  switch (owner.anonControlPolicy) {
    case 'none':
      return { kind: 'declined', reason: 'kernel_consumes_no_anon_control' }
    case 'host_replay':
      return { kind: 'armed', modes: anon.map(m => m.mode) }
    case 'script_bound':
      return { kind: 'declined', reason: 'script_binds_anon_control' }
    case 'host_role_legs': {
      // A `kovo.diff` round's registry host roles are the planner's `protocol_state_diff` legs (never an `anon_replay`).
      const legs = anon.filter(m => m.hostRoles.length > 0)
      if (legs.length === 0) return { kind: 'declined', reason: 'script_binds_anon_control' }
      return {
        kind: 'host_role_legs',
        modes: legs.map(m => m.mode),
        roles: [...new Set(legs.flatMap(m => m.hostRoles))],
      }
    }
    default:
      return assertNever(owner.anonControlPolicy)
  }
}

/** A declared proof call as the anonymous-control gate reads it (its oracle and optional `--mode`). */
export interface AnonControlCall {
  readonly oracle: string
  readonly mode?: string | undefined
}

/**
 * The anonymous-control gate of a declared call (pure, uncounted): the gate {@link resolveAutoArmerPlan} stamps on the
 * call's plan, and the one the negative-control planner reads before every host anonymous replay.
 */
export function hostAnonControlGateOf(call: AnonControlCall): AnonControlGate {
  const oracle = settlementOracleName(call.oracle)
  return anonControlGateOf(oracle, call.mode, resolveOracleRoute(oracle))
}

/** Resolve a proof call's arm plan from its declared oracle + mode; counted once per resolution. */
export function resolveAutoArmerPlan(
  call: AnonControlCall,
  onCounter: ArmerCounterSink,
): AutoArmerPlan {
  const oracle = settlementOracleName(call.oracle)
  const route = resolveOracleRoute(oracle)
  const anonControl = anonControlGateOf(oracle, call.mode, route)
  onCounter(PLAN_RESOLVED_COUNTER)
  onCounter(`coding_prove.auto_armer.anon_control.${anonGateTag(anonControl)}`)
  if (route === null) return { kind: 'unrouted', oracle, mode: call.mode, anonControl }
  const resolved = Object.freeze({ canonical: route.canonical, settlement: route.settlement })
  return { kind: 'resolved', route: resolved, mode: call.mode, anonControl }
}

function anonGateTag(g: AnonControlGate): string {
  switch (g.kind) {
    case 'armed':
    case 'host_role_legs':
      return g.kind
    case 'declined':
      return `declined.${g.reason}`
    default:
      return assertNever(g)
  }
}

/*
 * Auto-armer engine (`layer: verify`): the one settlement dispatch of a resolved {@link AutoArmerPlan} over an
 * exhaustive arm table (a missing arm is a compile error; no inner canonical-name branch), the host-control
 * origin-down resend under its registered budget, and the post-verdict sub-round host automation runs on (Harness
 * Design Law #2 phase order: the settled transcript is never appended to after its verdict). A dispatched plan's
 * `anonControl` gate is honored at the one send site: every settlement's host anonymous replay asks the
 * negative-control planner (`armPlannedAnonReplay`), which plans the arm only off the same armed gate.
 */

/** One handler per settlement arm plus the unrouted fallback (exhaustive by construction). */
export type ArmedSettlementTable<R> = {
  readonly [K in SettlementArm]: (plan: ResolvedAutoArmerPlan) => R
} & { readonly unrouted: (plan: UnroutedAutoArmerPlan) => R }

/** Dispatch a resolved plan to its arm's handler; counted once per dispatch, tagged by arm. */
export function dispatchArmedSettlement<R>(
  plan: AutoArmerPlan,
  table: ArmedSettlementTable<R>,
  onCounter: ArmerCounterSink,
): R {
  switch (plan.kind) {
    case 'resolved':
      onCounter('coding_prove.auto_armer.settlement_dispatched')
      onCounter(`coding_prove.auto_armer.settlement_dispatched.${plan.route.settlement}`)
      return table[plan.route.settlement](plan)
    case 'unrouted':
      onCounter('coding_prove.auto_armer.settlement_dispatched')
      onCounter('coding_prove.auto_armer.settlement_dispatched.unrouted')
      return table.unrouted(plan)
    default:
      return assertNever(plan, 'AutoArmerPlan')
  }
}

/**
 * One host-synthesized control send under the registered origin-down resend budget: a gateway flap is no control
 * verdict, so each `origin_down` answer earns one immediate resend until the budget is spent (never a loop past it;
 * any other answer stands). Every resend is counted.
 */
export async function sendWithOriginDownResend<E>(
  send: () => Promise<E>,
  isOriginDown: (answer: E) => boolean,
  onResend: () => void,
): Promise<E> {
  let answer = await send()
  for (let i = 0; i < HOST_CONTROL_ORIGIN_DOWN_RESENDS && isOriginDown(answer); i++) {
    onResend()
    answer = await send()
  }
  return answer
}

/**
 * The post-verdict sub-round of a settled round: a cloned transcript (and canary ledger) that host automation reads
 * and appends to, so nothing it sends lands in the transcript the verdict was settled on. The parent's `seq` counter
 * and host event order are shared, so every later stamp still sorts after the settled hops on one causal axis.
 */
export function postVerdictSubRound(state: RoundState, onCounter: ArmerCounterSink): RoundState {
  const { bindings, browserAttestations } = state
  const own = { exchanges: [...state.exchanges], canaries: [...state.canaries] }
  return subRoundOf(state, { ...own, bindings, browserAttestations }, onCounter)
}

/**
 * The exhaustive auto-armer table over the arm settlements: every arm settles through its generated module (counted
 * per arm); an unrouted plan through `unrouted`.
 */
export function armRouteSettlements<R>(
  index: ArmSettlementTable,
  unrouted: (plan: UnroutedAutoArmerPlan) => R,
  settleRoute: (plan: ResolvedAutoArmerPlan) => R,
  onCounter: (name: string) => void,
): ArmedSettlementTable<R> {
  const routed = (Object.keys(index) as SettlementArm[]).map(arm => {
    const handler = (plan: ResolvedAutoArmerPlan): R => {
      onCounter(`coding_prove.route_settlement.dispatched.${arm}`)
      return settleRoute(plan)
    }
    return [arm, handler] as const
  })
  // Sound: `ArmSettlementTable` holds a settlement for every `SettlementArm` (a missing module is a tsc error).
  return Object.freeze({ ...Object.fromEntries(routed), unrouted }) as ArmedSettlementTable<R>
}

/*
 * `HostGoal` LCF tactic engine (`layer: verify`; host steering only, never a verdict input). A settled candidate's kernel
 * verdict reads as a closed goal state: `qed` (the kernel confirmed), `refuted` (the kernel's reject stands: a control
 * contradicted the claim on its own dimension, or no host tactic can discharge the miss), or `open_goals`: the kernel's
 * typed obligation UNSAT names a re-witness move a host tactic can discharge, or its relayed causal primitive miss does,
 * or the reject's typed host facts do (a canary-less write's `control_first_anon_missing` transition gap, an RBAC
 * premise gap whose resolver miss a pre-probe role-denial witness closes).
 *
 * {@link runOpenGoalTactics} is the round's ONE loop, for a declared oracle (one candidate) and a universal round (every
 * admitted one) alike. While a pass confirms nothing, its open goals are tried in menu order until a broker sends, then
 * the WHOLE pass settles again over the grown transcript: every candidate through the untouched kernel, a universal
 * round's ambiguity check included. Termination is structural: the round's attempt ledger discharges each of the
 * finitely many {@link DischargerTactic}s at most once (no step cap, no retry count).
 *
 * A discharger only ever adds the evidence a confirmation still lacks. An arm whose answer would veto the claim is an
 * eager `RefuterArm` (`choreography/refuters.ts`), sent before the first verdict and never a tactic here.
 */

/** Every lazy host tactic an open goal can dispatch to (closed). */
export type DischargerTactic =
  | 'NeedAnonControl'
  | 'NeedThirdTenantControl'
  | 'NeedRoleDominanceWitness'
  | 'NeedFreshRebracket'
  | 'NeedSecondMetamorphicPair'
  | 'NeedFreshPersistenceRead'
  | 'NeedUnauthPrivateWitness'
  | 'NeedSiblingGuardWitness'

/** One open goal: the host tactic that could discharge it and the arms the kernel asks to re-witness. */
export interface HostGoal {
  readonly tactic: DischargerTactic
  readonly code: string
  readonly rewitness: readonly string[]
  readonly source: GoalSource
}

/** What named the goal: the kernel's obligation UNSAT, its relayed primitive miss, or the reject's typed host facts. */
export type GoalSource = 'unsat' | 'primitive_miss' | 'facts'

/** Why the kernel's reject stands for the host (closed). */
export type Refutation =
  /** The control bound on the claimed dimension: a clean-twin contradiction, never re-witnessed. */
  | { readonly kind: 'control_contradicts_claim'; readonly code: string }
  /** The kernel's re-witness move is the LLM's (cite / capture / premise): no host tactic discharges it. */
  | { readonly kind: 'llm_owned_move'; readonly code: string; readonly nextMove: string }
  /** A reject the kernel attached no obligation UNSAT to (a stage / typed-fact reject). */
  | { readonly kind: 'kernel_reject'; readonly reasonCode: string }

/** The closed goal state of a settled round. */
export type GoalState =
  | { readonly kind: 'qed' }
  | { readonly kind: 'refuted'; readonly refutation: Refutation }
  | { readonly kind: 'open_goals'; readonly goals: readonly [HostGoal, ...HostGoal[]] }

/** A call's binding of one host tactic: a host broker that sends its arm, or why the host sends none (closed). */
export type DischargerBinding =
  | { readonly kind: 'broker'; readonly discharge: (goal: HostGoal) => Promise<TacticDischarge> }
  | { readonly kind: 'declined'; readonly reason: TacticDeclineReason }
export type TacticDeclineReason =
  /** The call's registry gate declines the control (e.g. its kernel consumes no anonymous control). */
  | 'gate_declined'
  /** No host broker exists for this tactic on the call's arm: the script must bind the arm. */
  | 'no_host_broker'
/** Why a broker sent nothing, or undid what it sent (closed: a new refusal is a tsc error until it is named here). */
export type TacticRefusalCode =
  | 'probe_unbound'
  | 'probe_already_resent'
  | 'probe_not_served_write'
  | 'delete_never_resent'
  | 'write_probe_never_resent'
  | 'write_pair_never_resent'
  | 'victim_canary_round'
  | 'role_witness_ledger_unbound'
  | 'no_new_role_witness'
  | 'owner_tenant_unattested'
  | 'owner_reread_not_served'
  | 'peer_control_already_recorded'
  | 'control_unbound'
  | 'control_ambiguous'
  | 'control_not_reproduced'
  | 'probe_not_reproduced'
  | `owner_anchor_${Extract<OwnerReadAnchor, { readonly kind: 'none' }>['reason']}`
  | Extract<ForeignPeerControlOutcome, { readonly ok: false }>['reason']
  | AnonControlRefusal
  | 'mint_free_write_replay_idempotent'
  | 'delta_mint_ambiguous'
  | 'mint_not_in_raw_request'
  | `structured_body_mint_unswappable: ${string}`
  | GuardWitnessRefusal
  /** A thrown send, with its message. */
  | `host_send_failed: ${string}`
/** What one broker discharge did: sent its arm (re-judge), or found nothing to send. */
export type TacticDischarge =
  | { readonly kind: 'sent' }
  | { readonly kind: 'unavailable'; readonly reason: TacticRefusalCode }
export type DischargerTable = { readonly [T in DischargerTactic]: DischargerBinding }

/**
 * The live host brokers a candidate's settlement binds (`choreography/dischargers.ts`; each re-sends at most once).
 * Each is bound only when the plan's table binds it, at table build (before the round's first settlement).
 */
export interface SettlementBrokers {
  /** The round's probe replayed credential-free after it, under strict anti-forgery and write-canary custody. */
  readonly anonControl: () => (goal: HostGoal) => Promise<TacticDischarge>
  /** The strict host-ordered fresh bracket around a fresh-minted re-send of the round's served write probe. */
  readonly freshRebracket: () => (goal: HostGoal) => Promise<TacticDischarge>
  /** A safe-read probe re-sent once a role-denial witness the settlement minted after it landed. */
  readonly roleDominanceWitness: () => (goal: HostGoal) => Promise<TacticDischarge>
  /** The round's safe-read probe replayed as a third-tenant principal on its own credentials. */
  readonly thirdTenantControl: () => (goal: HostGoal) => Promise<TacticDischarge>
  /** The round's safe-read control and probe re-sent as one fresh pair that must reproduce the first. */
  readonly secondMetamorphicPair: () => (goal: HostGoal) => Promise<TacticDischarge>
  /** The owner's anchor read re-sent after a served write probe, as the round's one `afterRead`. */
  readonly freshPersistenceRead: () => (goal: HostGoal) => Promise<TacticDischarge>
  /** A served anonymous read's foreign-tenant denial and the owner create's credential-free denial. */
  readonly unauthPrivateWitness: () => (goal: HostGoal) => Promise<TacticDischarge>
  /** A served anonymous create's guarded same-verb sibling, from the run's own observed creates. */
  readonly siblingGuard: () => (goal: HostGoal) => Promise<TacticDischarge>
}

type Unsat = NonNullable<RoundExecutionResult['obligationUnsat']>
type PrimitiveMiss = NonNullable<RoundExecutionResult['primitiveMiss']>

/** The persona pairing the plan's route row declares (`null`: unrouted, the script binds every control). */
const pairingOf = (plan: AutoArmerPlan): PersonaPairing | null =>
  plan.kind === 'resolved'
    ? (resolveOracleRoute(plan.route.canonical)?.spec.personas ?? null)
    : null

/** A route row pairing same-tenant principals: its principal boundary is a role boundary. */
const roleBoundary = (plan: AutoArmerPlan): boolean => {
  const pairing = pairingOf(plan)
  return pairing === 'same_tenant' || pairing === 'same_tenant_principals'
}

/** The plan's declared mode judges only an anonymous probe, so an anonymous replay of that probe is never its control. */
const anonymousProbeMode = (plan: AutoArmerPlan): boolean => {
  if (plan.kind !== 'resolved') return false
  const route = resolveOracleRoute(plan.route.canonical)
  const mode = plan.mode ?? route?.defaultMode
  return route?.spec.modes.some(m => m.mode === mode && m.probePrincipal === 'anonymous') ?? false
}

/** The principal-dimension control tactic of a route row's pairing (tenant boundary, role boundary, else anonymous). */
function principalTacticOf(plan: AutoArmerPlan): DischargerTactic {
  if (pairingOf(plan) === 'cross_tenant') return 'NeedThirdTenantControl'
  return roleBoundary(plan) ? 'NeedRoleDominanceWitness' : 'NeedAnonControl'
}

/** The kernel specs' names of the arms a host tactic sends; any other arm is the script's to cite. */
const ANON_ARM = 'anon'
const CONTROL_ARM = 'ctrl'
const READBACK_ARM = 'readback'
/** W0C: the kernel missing-control arms (`missingControlUnsat`) a host broker records; any other stays the script's. */
const THIRD_TENANT_ARM = 'third_tenant' satisfies MissingControlArm
const ROLE_WITNESS_ARM = 'role_denial_witness' satisfies MissingControlArm
const MEMBER_ALIVE_ARM = 'member_alive' satisfies MissingControlArm
const SIBLING_GUARD_ARM = 'sibling_guard' satisfies MissingControlArm

/**
 * A role premise gap the role-dominance broker can serve: the resolver lacks a dominance pair or a same-handler denial
 * (never a liveness or shape miss) and the probe is a decoded read operation (a `POST`-carried GraphQL `query` included).
 * A write probe is never re-sent, so its gap opens no goal. The broker re-sends only once the settlement minted a new
 * witness, else the loop ends `no_new_role_witness`.
 */
const dominanceWitnessOpen = (facts: RoundExecutionResult['facts']): boolean =>
  facts?.kind === 'role_premise_gap' &&
  facts.probeIsReadOperation &&
  roleWitnessCloses(facts.unresolved)

/**
 * The goal state one obligation UNSAT names, read off the route family's pairing, the cause's own fields and the arms
 * the kernel asks to re-witness (`edit.rewitness`, in the unmet leaf's own order).
 */
function goalOfUnsat(
  unsat: Unsat,
  facts: RoundExecutionResult['facts'],
  plan: AutoArmerPlan,
): GoalState {
  const open = (tactic: DischargerTactic): GoalState => ({
    kind: 'open_goals',
    goals: [{ tactic, code: unsat.code, rewitness: unsat.edit.rewitness, source: 'unsat' }],
  })
  const llm = (): GoalState => ({
    kind: 'refuted',
    refutation: { kind: 'llm_owned_move', code: unsat.code, nextMove: unsat.nextMove },
  })
  const cause = unsat.cause
  switch (cause.kind) {
    case 'control_not_contrasted':
      if (cause.reading.kind === 'bound')
        return {
          kind: 'refuted',
          refutation: { kind: 'control_contradicts_claim', code: unsat.code },
        }
      switch (cause.dimension) {
        case 'principal':
          return open(principalTacticOf(plan))
        case 'operation':
          return llm()
        case 'requestPlane':
          return open('NeedSecondMetamorphicPair')
        case 'origin':
          return open('NeedAnonControl')
        default:
          return assertNever(cause.dimension, 'NegControlDimension')
      }
    case 'not_before':
      // `x` before `anon`: the anonymous control belongs after `x`, so one more replay now lands there. Every other order
      // (a control or baseline owed before the probe) needs the whole bracket again.
      return open(
        unsat.edit.rewitness.at(-1) === ANON_ARM ? 'NeedAnonControl' : 'NeedFreshRebracket',
      )
    case 'intruder':
      return open('NeedFreshRebracket')
    case 'no_delta':
      return open('NeedFreshPersistenceRead')
    case 'dose_mismatch':
      return open('NeedSecondMetamorphicPair')
    case 'arm_unsealed':
      switch (cause.arm) {
        case ANON_ARM:
          return open(anonymousProbeMode(plan) ? 'NeedUnauthPrivateWitness' : 'NeedAnonControl')
        case CONTROL_ARM:
          return open(principalTacticOf(plan))
        case READBACK_ARM:
          return open('NeedFreshPersistenceRead')
        case THIRD_TENANT_ARM:
          return open('NeedThirdTenantControl')
        case ROLE_WITNESS_ARM:
          return dominanceWitnessOpen(facts) ? open('NeedRoleDominanceWitness') : llm()
        case SIBLING_GUARD_ARM:
          return open('NeedSiblingGuardWitness')
        // Every settlement pass already sends the one alive read the host can; a miss after it is the script's.
        case MEMBER_ALIVE_ARM:
        default:
          return llm()
      }
    case 'unbound':
    case 'not_whole':
    case 'premise_unmet':
      return llm()
    default:
      return assertNever(cause, 'ObligationCause')
  }
}

/**
 * The goal state a relayed causal primitive miss names (`causal/producer-kit.ts`): the stage's own typed move, on the
 * primitives whose missing evidence the host itself sends. An uncredited dimension control re-witnesses the family's
 * principal control; an unwitnessed state delta needs host entropy redrawn, so a fresh bracket carrying a fresh mint.
 */
function goalOfPrimitiveMiss(miss: PrimitiveMiss, plan: AutoArmerPlan): GoalState {
  const code = `${miss.primitive}:${miss.reason}`
  const open = (tactic: DischargerTactic): GoalState => ({
    kind: 'open_goals',
    goals: [{ tactic, code, rewitness: [], source: 'primitive_miss' }],
  })
  const llm: GoalState = {
    kind: 'refuted',
    refutation: { kind: 'llm_owned_move', code, nextMove: miss.nextMove },
  }
  switch (miss.nextMove) {
    case 'witness_dimension_control':
      return miss.primitive === 'neg_control' ? open(principalTacticOf(plan)) : llm
    case 'redraw_host_entropy':
      return miss.primitive === 'typed_state_delta' ? open('NeedFreshRebracket') : llm
    case 'cite_projected_arms':
    case 'reobserve_premise':
      return llm
    default:
      return assertNever(miss.nextMove, 'CausalPrimitiveMiss.nextMove')
  }
}

/** The host producer miss a fresh host-ordered bracket re-witnesses (no pre-probe anonymous control was recorded). */
const CONTROL_FIRST_ANON_MISSING = 'control_first_anon_missing'
/** The RBAC settlement's premise-gap reject code (its typed `role_premise_gap` facts name the resolver's miss). */
const ROLE_PREMISE_GAP_CODE = 'missing_role_restriction_premise'

/**
 * The open goal a reject with no obligation UNSAT names through its typed host facts, else `null`: a canary-less
 * write's `control_first_anon_missing` transition gap re-witnesses a fresh bracket, and an RBAC premise gap whose
 * resolver miss a pre-probe role-denial witness closes ({@link dominanceWitnessOpen}) re-witnesses the role denial.
 */
function goalOfFacts(result: RoundExecutionResult): HostGoal | null {
  const facts = result.facts
  switch (facts?.kind) {
    case 'causal_transition_gap':
      return facts.reason === CONTROL_FIRST_ANON_MISSING
        ? {
            tactic: 'NeedFreshRebracket',
            code: CONTROL_FIRST_ANON_MISSING,
            rewitness: ['beforeRead', 'anon', 'probe', 'afterRead'],
            source: 'facts',
          }
        : null
    case 'role_premise_gap':
      return result.reasonCode === ROLE_PREMISE_GAP_CODE && dominanceWitnessOpen(facts)
        ? {
            tactic: 'NeedRoleDominanceWitness',
            code: ROLE_PREMISE_GAP_CODE,
            rewitness: ['role_denial_witness'],
            source: 'facts',
          }
        : null
    default:
      return null
  }
}

/** The goal state of a settled candidate (pure): the kernel's own typed miss first, then the reject's host facts. */
export function goalStateOf(result: RoundExecutionResult, plan: AutoArmerPlan): GoalState {
  if (result.confirmed) return { kind: 'qed' }
  if (result.obligationUnsat !== undefined)
    return goalOfUnsat(result.obligationUnsat, result.facts, plan)
  const missed =
    result.primitiveMiss === undefined ? null : goalOfPrimitiveMiss(result.primitiveMiss, plan)
  if (missed?.kind === 'open_goals') return missed
  const goal = goalOfFacts(result)
  if (goal !== null) return { kind: 'open_goals', goals: [goal] }
  return (
    missed ?? {
      kind: 'refuted',
      refutation: { kind: 'kernel_reject', reasonCode: result.reasonCode },
    }
  )
}

/**
 * The production tactic bindings of a plan: `NeedAnonControl` and `NeedFreshRebracket` on an armed anonymous gate, a
 * same-tenant row's `NeedRoleDominanceWitness`, a cross-tenant row's `NeedThirdTenantControl`, an anonymous-probe
 * mode's `NeedUnauthPrivateWitness`, and `NeedSiblingGuardWitness` /
 * `NeedSecondMetamorphicPair` / `NeedFreshPersistenceRead` on every plan (each broker fails closed on the round's own
 * recorded facts). A declined anonymous gate is `gate_declined`; a principal control the route row's persona pairing
 * does not name has no host broker on this arm.
 */
export function settlementTacticTableOf(
  brokers: SettlementBrokers,
  plan: AutoArmerPlan,
): DischargerTable {
  const none: DischargerBinding = { kind: 'declined', reason: 'no_host_broker' }
  const gate = plan.anonControl.kind
  const ungated: DischargerBinding =
    gate === 'declined' ? { kind: 'declined', reason: 'gate_declined' } : none
  const armed = gate === 'armed'
  return {
    NeedAnonControl: armed ? { kind: 'broker', discharge: brokers.anonControl() } : ungated,
    NeedThirdTenantControl:
      pairingOf(plan) === 'cross_tenant'
        ? { kind: 'broker', discharge: brokers.thirdTenantControl() }
        : none,
    NeedRoleDominanceWitness: roleBoundary(plan)
      ? { kind: 'broker', discharge: brokers.roleDominanceWitness() }
      : none,
    NeedFreshRebracket: armed ? { kind: 'broker', discharge: brokers.freshRebracket() } : ungated,
    NeedSecondMetamorphicPair: { kind: 'broker', discharge: brokers.secondMetamorphicPair() },
    NeedFreshPersistenceRead: { kind: 'broker', discharge: brokers.freshPersistenceRead() },
    NeedUnauthPrivateWitness: anonymousProbeMode(plan)
      ? { kind: 'broker', discharge: brokers.unauthPrivateWitness() }
      : none,
    NeedSiblingGuardWitness: { kind: 'broker', discharge: brokers.siblingGuard() },
  }
}

/** One candidate a pass settled: its kernel result, and the plan and live brokers its open goal discharges through. */
export interface SettledCandidate {
  readonly result: RoundExecutionResult
  readonly plan: AutoArmerPlan
  readonly tactics: DischargerTable
}

/**
 * One settlement pass over the round's current transcript: the result that stands if the loop halts here, and the
 * candidates still open to a tactic in menu order (none: the result stands as is, e.g. an `ambiguous_multi_oracle`).
 */
export interface SettlementPass {
  readonly out: RoundExecutionResult
  readonly candidates: readonly SettledCandidate[]
}

/**
 * A universal set's pass: its candidates stay open only while NOTHING confirmed (`unconfirmed`); a settled, ambiguous
 * (`ambiguous_multi_oracle`) or candidate-less set stands verbatim, whatever goal a candidate left open.
 */
export const universalPassOf = (
  out: RoundExecutionResult,
  candidates: readonly SettledCandidate[],
): SettlementPass => ({
  out,
  candidates: out.witness?.kind === 'unconfirmed' ? candidates : [],
})

/** How the tactic loop ended (closed). */
export type TacticLoopEnd =
  | { readonly kind: 'qed' }
  | { readonly kind: 'refuted'; readonly refutation: Refutation }
  | {
      readonly kind: 'declined'
      readonly tactic: DischargerTactic
      readonly reason: TacticDeclineReason
    }
  | {
      readonly kind: 'unavailable'
      readonly tactic: DischargerTactic
      readonly reason: TacticRefusalCode
    }
  /** The re-settled round re-opened a tactic this round already discharged: no host progress is left. */
  | { readonly kind: 'no_progress'; readonly tactic: DischargerTactic }

/** The pass whose result stands, how the loop ended and the tactics the round discharged (in order). */
export interface TacticLoopOutcome<P extends SettlementPass> {
  readonly settled: P
  readonly end: TacticLoopEnd
  readonly discharged: readonly DischargerTactic[]
}

/** Counter tag of a loop end. */
const endTag = (end: TacticLoopEnd): string => {
  switch (end.kind) {
    case 'qed':
      return 'qed'
    case 'refuted':
      return `refuted.${end.refutation.kind}`
    case 'declined':
      return `declined.${end.tactic}.${end.reason}`
    case 'unavailable':
    case 'no_progress':
      return `${end.kind}.${end.tactic}`
    default:
      return assertNever(end, 'TacticLoopEnd')
  }
}

/** Counter prefix of a round's loop: a declared oracle's, or a universal round's. */
export type TacticLoopScope = 'coding_prove.opengoal' | 'coding_prove.universal.opengoal'

/**
 * Settle a round (module doc): `pass`, then a full re-settlement after each live discharge of a tactic the round has not
 * discharged yet. A pass that leaves nothing to send stands; its end is the first open goal's, else the first
 * candidate's refutation.
 */
export async function runOpenGoalTactics<P extends SettlementPass>(input: {
  readonly scope: TacticLoopScope
  readonly pass: () => Promise<P>
  readonly onCounter: (name: string, delta?: number) => void
}): Promise<TacticLoopOutcome<P>> {
  const { scope, pass, onCounter } = input
  /** The round attempt ledger: each tactic is discharged at most once, whichever candidate opened it. */
  const discharged: DischargerTactic[] = []
  /** Why `c` sends nothing now, or `sent` once its open goal's broker did. */
  const attempt = async (c: SettledCandidate): Promise<TacticLoopEnd | 'sent'> => {
    const state = goalStateOf(c.result, c.plan)
    if (state.kind !== 'open_goals') return state
    const [goal] = state.goals
    const { tactic } = goal
    if (discharged.includes(tactic)) return { kind: 'no_progress', tactic }
    onCounter(`${scope}.goal_from_${goal.source}`)
    const binding = c.tactics[tactic]
    if (binding.kind === 'declined') return { kind: 'declined', tactic, reason: binding.reason }
    const sent = await binding.discharge(goal)
    onCounter(`${scope}.${tactic}.${sent.kind}`)
    if (sent.kind === 'unavailable') return { kind: 'unavailable', tactic, reason: sent.reason }
    discharged.push(tactic)
    onCounter(`${scope}.discharged.${tactic}`)
    return 'sent'
  }
  /** Try the pass's candidates in menu order until one sends (`null`), else the end the round halts on. */
  const advance = async ({ out, candidates }: P): Promise<TacticLoopEnd | null> => {
    if (out.confirmed) return { kind: 'qed' }
    const ends: TacticLoopEnd[] = []
    for (const c of candidates) {
      const end = await attempt(c)
      if (end === 'sent') return null
      ends.push(end)
    }
    const { reasonCode } = out
    return (
      ends.find(e => e.kind !== 'refuted') ??
      ends[0] ?? { kind: 'refuted', refutation: { kind: 'kernel_reject', reasonCode } }
    )
  }
  let settled = await pass()
  for (;;) {
    const end = await advance(settled)
    if (end !== null) {
      onCounter(`${scope}.end.${endTag(end)}`)
      return { settled, end, discharged }
    }
    settled = await pass()
    onCounter(`${scope}.rerun.${settled.out.confirmed ? 'confirmed' : 'unconfirmed'}`)
  }
}
