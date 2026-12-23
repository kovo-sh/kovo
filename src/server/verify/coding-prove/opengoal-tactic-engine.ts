/**
 * `OpenGoal` LCF tactic engine (`layer: verify`; host steering only, never a verdict input). A settled round's kernel
 * verdict reads as a closed goal state: `qed` (the kernel confirmed), `refuted` (the kernel's reject stands: a control
 * contradicted the claim on its own dimension, or no host tactic can discharge the miss), or `open_goals` (the
 * kernel's typed obligation UNSAT names a re-witness move a host tactic can discharge, or, with no UNSAT, the reject's
 * typed host facts do: a canary-less write's `control_first_anon_missing` transition gap, or an RBAC premise gap whose
 * resolver miss is a dominance-pair miss).
 *
 * {@link runOpenGoalTactics} dispatches each open goal's host tactic and re-judges ONLY through the caller's
 * `rejudge` (the untouched kernel's own settlement dispatch); it halts at once on `qed` / `refuted`, on a tactic the
 * call's bindings decline, or on a tactic already discharged in this loop. Termination is structural: each of the
 * finitely many {@link HostTactic}s is discharged at most once per settlement (no step cap, no retry count).
 */
import { assertNever } from '../../run-status.ts'
import type { AutoArmerPlan } from './auto-armer/types.ts'
import type { PersonaPairing } from './oracle-spec-persona-preamble.ts'
import { dominancePairScopeOf } from './prove-rbac-dominance-pair.ts'
import { resolveOracleRoute } from './prove-oracle-routing.ts'
import type { RoundExecutionResult } from './prove-round-state.ts'

/** Every host tactic an open goal can dispatch to (closed). */
export type HostTactic =
  | 'NeedAnonControl'
  | 'NeedThirdTenantControl'
  | 'NeedPeerOwnTwin'
  | 'NeedRoleDominanceWitness'
  | 'NeedFreshRebracket'
  | 'NeedSecondMetamorphicPair'
  | 'NeedFreshPersistenceRead'

/** One open goal: the host tactic that could discharge it and the arms the kernel asks to re-witness. */
export interface OpenGoal {
  readonly tactic: HostTactic
  readonly code: string
  readonly rewitness: readonly string[]
}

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
  | { readonly kind: 'open_goals'; readonly goals: readonly [OpenGoal, ...OpenGoal[]] }

/** A call's binding of one host tactic: a host broker that sends its arm, or why the host sends none (closed). */
export type HostTacticBinding =
  | { readonly kind: 'broker'; readonly discharge: (goal: OpenGoal) => Promise<TacticDischarge> }
  | { readonly kind: 'declined'; readonly reason: TacticDeclineReason }
export type TacticDeclineReason =
  /** The settlement arm's own broker already ran this tactic before the verdict (re-sending adds no wire fact). */
  | 'brokered_in_settlement'
  /** The call's registry gate declines the control (e.g. its kernel consumes no anonymous control). */
  | 'gate_declined'
  /** No host broker exists for this tactic on the call's arm: the script must bind the arm. */
  | 'no_host_broker'
  /** A universal-round candidate shares its round's one transcript with its sibling candidates: it re-sends nothing. */
  | 'shared_transcript'
/** What one broker discharge did: sent its arm (re-judge), or found nothing to send. */
export type TacticDischarge =
  | { readonly kind: 'sent' }
  | { readonly kind: 'unavailable'; readonly reason: string }
export type HostTacticTable = { readonly [T in HostTactic]: HostTacticBinding }

/**
 * The live host brokers a declared settlement binds (`opengoal-settlement-brokers.ts`; each re-sends at most once).
 * Each is bound only when the plan's table binds it, at table build (before the round's first settlement).
 */
export interface SettlementBrokers {
  /** The strict host-ordered fresh bracket around a fresh-minted re-send of the round's served write probe. */
  readonly freshRebracket: () => (goal: OpenGoal) => Promise<TacticDischarge>
  /** A safe-read probe re-sent once a role-denial witness the settlement minted after it landed. */
  readonly roleDominanceWitness: () => (goal: OpenGoal) => Promise<TacticDischarge>
  /** The round's safe-read probe replayed as a third-tenant principal on its own credentials. */
  readonly thirdTenantControl: () => (goal: OpenGoal) => Promise<TacticDischarge>
  /** The denied third-tenant peer's own-object read of the probe's operation (its capability twin). */
  readonly peerOwnTwin: () => (goal: OpenGoal) => Promise<TacticDischarge>
  /** The round's safe-read control and probe re-sent as one fresh pair that must reproduce the first. */
  readonly secondMetamorphicPair: () => (goal: OpenGoal) => Promise<TacticDischarge>
  /** The owner's anchor read re-sent after a served write probe, as the round's one `afterRead`. */
  readonly freshPersistenceRead: () => (goal: OpenGoal) => Promise<TacticDischarge>
}

/** What a settlement's tactic table may bind: live brokers, or none (a universal candidate's shared transcript). */
export type SettlementTacticDeps =
  | { readonly kind: 'live'; readonly brokers: SettlementBrokers }
  | { readonly kind: 'shared_transcript' }

type Unsat = NonNullable<RoundExecutionResult['obligationUnsat']>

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

/** The principal-dimension control tactic of a route row's pairing (tenant boundary, role boundary, else anonymous). */
function principalTacticOf(plan: AutoArmerPlan): HostTactic {
  if (pairingOf(plan) === 'cross_tenant') return 'NeedThirdTenantControl'
  return roleBoundary(plan) ? 'NeedRoleDominanceWitness' : 'NeedAnonControl'
}

/** The goal state one obligation UNSAT names (its injective `nextMove`, refined by the cause's own fields). */
function goalOfUnsat(unsat: Unsat, plan: AutoArmerPlan): GoalState {
  const open = (tactic: HostTactic): GoalState => ({
    kind: 'open_goals',
    goals: [{ tactic, code: unsat.code, rewitness: unsat.edit.rewitness }],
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
          return open('NeedPeerOwnTwin')
        case 'requestPlane':
          return open('NeedSecondMetamorphicPair')
        case 'origin':
          return open('NeedAnonControl')
        default:
          return assertNever(cause.dimension, 'NegControlDimension')
      }
    case 'not_before':
    case 'intruder':
      return open('NeedFreshRebracket')
    case 'no_delta':
      return open('NeedFreshPersistenceRead')
    case 'dose_mismatch':
      return open('NeedSecondMetamorphicPair')
    case 'unbound':
      return open('NeedPeerOwnTwin')
    case 'arm_unsealed':
    case 'not_whole':
    case 'premise_unmet':
      return llm()
    default:
      return assertNever(cause, 'ObligationCause')
  }
}

/** The host producer miss a fresh host-ordered bracket re-witnesses (no pre-probe anonymous control was recorded). */
const CONTROL_FIRST_ANON_MISSING = 'control_first_anon_missing'
/** The RBAC settlement's premise-gap reject code (its typed `role_premise_gap` facts name the resolver's miss). */
const ROLE_PREMISE_GAP_CODE = 'missing_role_restriction_premise'

/**
 * The open goal a reject with no obligation UNSAT names through its typed host facts, else `null`: a canary-less
 * write's `control_first_anon_missing` transition gap re-witnesses a fresh bracket, and an RBAC premise gap whose
 * resolver miss is a dominance-pair miss re-witnesses the role-dominance pair.
 */
function goalOfFacts(result: RoundExecutionResult): OpenGoal | null {
  const facts = result.facts
  switch (facts?.kind) {
    case 'causal_transition_gap':
      return facts.reason === CONTROL_FIRST_ANON_MISSING
        ? {
            tactic: 'NeedFreshRebracket',
            code: CONTROL_FIRST_ANON_MISSING,
            rewitness: ['beforeRead', 'anon', 'probe', 'afterRead'],
          }
        : null
    case 'role_premise_gap':
      return result.reasonCode === ROLE_PREMISE_GAP_CODE &&
        dominancePairScopeOf(facts.unresolved) !== null
        ? {
            tactic: 'NeedRoleDominanceWitness',
            code: ROLE_PREMISE_GAP_CODE,
            rewitness: ['role_denial_witness'],
          }
        : null
    default:
      return null
  }
}

/** The goal state of a settled round (pure). */
export function goalStateOf(result: RoundExecutionResult, plan: AutoArmerPlan): GoalState {
  if (result.confirmed) return { kind: 'qed' }
  if (result.obligationUnsat !== undefined) return goalOfUnsat(result.obligationUnsat, plan)
  const goal = goalOfFacts(result)
  return goal === null
    ? { kind: 'refuted', refutation: { kind: 'kernel_reject', reasonCode: result.reasonCode } }
    : { kind: 'open_goals', goals: [goal] }
}

/**
 * The production tactic bindings of a plan. Live: `NeedFreshRebracket` (an armed anonymous gate), a same-tenant row's
 * `NeedRoleDominanceWitness`, a cross-tenant row's `NeedThirdTenantControl`, and `NeedPeerOwnTwin`,
 * `NeedSecondMetamorphicPair` and `NeedFreshPersistenceRead` bind their host brokers (each fails closed on the round's
 * own recorded facts); the armed anonymous replay stays `brokered_in_settlement`, a declined anonymous gate is
 * `gate_declined`, a universal candidate's shared transcript binds no broker, and a principal control the route row's
 * persona pairing does not name has no host broker on this arm.
 */
export function settlementTacticTableOf(
  deps: SettlementTacticDeps,
  plan: AutoArmerPlan,
): HostTacticTable {
  const none: HostTacticBinding = { kind: 'declined', reason: 'no_host_broker' }
  const shared: HostTacticBinding = { kind: 'declined', reason: 'shared_transcript' }
  const gate = plan.anonControl.kind
  const anon: HostTacticBinding =
    gate === 'declined'
      ? { kind: 'declined', reason: 'gate_declined' }
      : gate === 'armed'
        ? { kind: 'declined', reason: 'brokered_in_settlement' }
        : none
  const live = deps.kind === 'live' ? deps.brokers : null
  const rebracket: HostTacticBinding =
    gate !== 'armed'
      ? anon
      : live === null
        ? shared
        : { kind: 'broker', discharge: live.freshRebracket() }
  const role: HostTacticBinding = !roleBoundary(plan)
    ? none
    : live === null
      ? shared
      : { kind: 'broker', discharge: live.roleDominanceWitness() }
  const thirdTenant: HostTacticBinding =
    pairingOf(plan) !== 'cross_tenant'
      ? none
      : live === null
        ? shared
        : { kind: 'broker', discharge: live.thirdTenantControl() }
  return {
    NeedAnonControl: anon,
    NeedThirdTenantControl: thirdTenant,
    NeedPeerOwnTwin: live === null ? shared : { kind: 'broker', discharge: live.peerOwnTwin() },
    NeedRoleDominanceWitness: role,
    NeedFreshRebracket: rebracket,
    NeedSecondMetamorphicPair:
      live === null ? shared : { kind: 'broker', discharge: live.secondMetamorphicPair() },
    NeedFreshPersistenceRead:
      live === null ? shared : { kind: 'broker', discharge: live.freshPersistenceRead() },
  }
}

/** How a tactic loop ended (closed). */
export type TacticLoopEnd =
  | { readonly kind: 'qed' }
  | { readonly kind: 'refuted'; readonly refutation: Refutation }
  | { readonly kind: 'declined'; readonly tactic: HostTactic; readonly reason: TacticDeclineReason }
  | { readonly kind: 'unavailable'; readonly tactic: HostTactic; readonly reason: string }
  /** The re-judged round re-opened a tactic this loop already discharged: no host progress is left. */
  | { readonly kind: 'no_progress'; readonly tactic: HostTactic }

/** The loop's final kernel result, its end state and the tactics it discharged (in order). */
export interface TacticLoopOutcome {
  readonly result: RoundExecutionResult
  readonly end: TacticLoopEnd
  readonly discharged: readonly HostTactic[]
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

/**
 * Run the open-goal tactic loop over a settled round: dispatch each open goal's host tactic, re-judge through
 * `rejudge` (the untouched kernel) after every discharge, and halt immediately on `qed` / `refuted`.
 */
export async function runOpenGoalTactics(input: {
  readonly initial: RoundExecutionResult
  readonly plan: AutoArmerPlan
  readonly tactics: HostTacticTable
  readonly rejudge: () => Promise<RoundExecutionResult>
  readonly onCounter: (name: string, delta?: number) => void
}): Promise<TacticLoopOutcome> {
  const discharged: HostTactic[] = []
  let result = input.initial
  const finish = (end: TacticLoopEnd): TacticLoopOutcome => {
    input.onCounter(`coding_prove.opengoal.end.${endTag(end)}`)
    return { result, end, discharged }
  }
  for (;;) {
    const goal = goalStateOf(result, input.plan)
    switch (goal.kind) {
      case 'qed':
        return finish({ kind: 'qed' })
      case 'refuted':
        return finish({ kind: 'refuted', refutation: goal.refutation })
      case 'open_goals':
        break
      default:
        return assertNever(goal, 'GoalState')
    }
    const [open] = goal.goals
    if (discharged.includes(open.tactic))
      return finish({ kind: 'no_progress', tactic: open.tactic })
    const binding = input.tactics[open.tactic]
    if (binding.kind === 'declined')
      return finish({ kind: 'declined', tactic: open.tactic, reason: binding.reason })
    const sent = await binding.discharge(open)
    if (sent.kind === 'unavailable')
      return finish({ kind: 'unavailable', tactic: open.tactic, reason: sent.reason })
    discharged.push(open.tactic)
    input.onCounter(`coding_prove.opengoal.discharged.${open.tactic}`)
    result = await input.rejudge()
  }
}
