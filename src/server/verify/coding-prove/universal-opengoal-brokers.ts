/**
 * Universal-round `OpenGoal` broker discharge (`layer: verify`; host sends only, never a verdict input).
 *
 * A universal round's candidates (`kovo-run --prove` without `<oracle>`) first settle over the round's ONE shared
 * transcript, so their tactic loops bind no broker (`shared_transcript`). Each candidate still binds its live broker
 * table BEFORE its first settlement (the role-denial ledger snapshot a later witness counts as new against), and a loop
 * that declined a tactic the live table binds a broker for leaves a {@link DeferredOpenGoal}.
 * {@link settleUniversalWithLiveBrokers}: while a pass confirms NOTHING (`unconfirmed`; an `ambiguous_multi_oracle`,
 * `settled` or `no_candidate` pass stands verbatim) its deferred goals are tried in menu order until a broker sends,
 * then the WHOLE universal settlement re-runs over the grown transcript, every candidate again through the untouched
 * kernel and the full ambiguity check. Termination is structural, never a count: each of the finitely many
 * {@link HostTactic}s is discharged at most once per round, and a pass with no tactic left to send stands.
 */
import {
  goalStateOf,
  type HostTactic,
  type HostTacticTable,
  type OpenGoal,
  type TacticDischarge,
  type TacticLoopOutcome,
} from './opengoal-tactic-engine.ts'
import type { AutoArmerPlan } from './auto-armer/types.ts'
import type { RoundExecutionResult } from './prove-round-state.ts'

/** A universal candidate's open goal its shared-transcript loop declined, with the live broker bound for it. */
export interface DeferredOpenGoal {
  readonly oracle: string
  readonly goal: OpenGoal
  readonly discharge: (goal: OpenGoal) => Promise<TacticDischarge>
}

/** One universal settlement pass: its set result and every candidate's deferred goal (menu order). */
export interface UniversalSettlementPass {
  readonly out: RoundExecutionResult
  readonly deferred: readonly DeferredOpenGoal[]
}

/**
 * The deferred goal of a candidate's shared-transcript loop: it ended declining the open goal's tactic as
 * `shared_transcript`, and the candidate's live table binds a host broker for that tactic; else `null`.
 */
export function deferredOpenGoalOf(
  oracle: string,
  outcome: TacticLoopOutcome,
  plan: AutoArmerPlan,
  live: HostTacticTable,
): DeferredOpenGoal | null {
  const { end } = outcome
  if (end.kind !== 'declined' || end.reason !== 'shared_transcript') return null
  const state = goalStateOf(outcome.result, plan)
  if (state.kind !== 'open_goals') return null
  const [goal] = state.goals
  const binding = live[goal.tactic]
  if (goal.tactic !== end.tactic || binding.kind !== 'broker') return null
  return { oracle, goal, discharge: binding.discharge }
}

const COUNTER = 'coding_prove.universal.opengoal'

/**
 * Settle a universal round: the shared pass, then (0 confirmations only) a full re-run after each live discharge of a
 * tactic this round has not discharged yet. Returns the pass whose result stands (the caller merges only that pass's
 * confirmed plaintexts).
 */
export async function settleUniversalWithLiveBrokers<P extends UniversalSettlementPass>(
  pass: () => Promise<P>,
  onCounter: (name: string) => void,
): Promise<P> {
  const discharged = new Set<HostTactic>()
  /** The first undischarged goal, in menu order, whose broker sends; `false`: the pass leaves nothing to send. */
  const dischargeNext = async (deferred: readonly DeferredOpenGoal[]): Promise<boolean> => {
    for (const d of deferred) {
      const { tactic } = d.goal
      if (discharged.has(tactic)) continue
      const sent = await d.discharge(d.goal)
      onCounter(`${COUNTER}.${tactic}.${sent.kind}`)
      if (sent.kind !== 'sent') continue
      discharged.add(tactic)
      return true
    }
    return false
  }
  let current = await pass()
  while (
    !current.out.confirmed &&
    current.out.witness?.kind === 'unconfirmed' &&
    (await dischargeNext(current.deferred))
  ) {
    current = await pass()
    onCounter(`${COUNTER}.rerun.${current.out.confirmed ? 'confirmed' : 'unconfirmed'}`)
  }
  return current
}
