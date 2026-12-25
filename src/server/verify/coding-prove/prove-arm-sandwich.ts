/**
 * Shared causal-arm sandwich executor (`layer: verify`), usable by every settlement family that brokers host arms
 * around a probe (tenancy now; RBAC next). Two structural invariants, no numeric cap:
 *
 * - **One recorded dispatch per demand per probe bracket:** an arm is keyed on `(ArmDemandCode, decoded operation)`; a
 *   repeated demand of the bracket adopts the first dispatch's recorded exchange instead of sending again. A failed send
 *   recorded nothing, so it holds no demand: a later demand of the round (a re-judged settlement) sends the arm anew.
 * - **Strict R1 -> R2 round-local isolation:** the ledger is a field of the round (`RoundState.choreography.armDemands`,
 *   a fresh one per proof round), so R2 re-derives and re-dispatches its own arms and never cites an R1 arm
 *   exchange. An adopted exchange that is not on the round's own transcript fails closed (`foreign_round_exchange`).
 *
 * A universal round hides one candidate's `control` tags from the next (`choreography/transcript-overlay.ts`): the candidate
 * that demands such an arm itself adopts the dispatched original back into its slot, tag included, so a refuter never
 * stops vetoing because a sibling sent it first.
 *
 * A round may re-send its probe (`opengoal-settlement-brokers.ts` `rebracket`), which starts a new bracket: every demand
 * of the earlier one is dropped ({@link resetSandwichLedger}), and a `post_probe` arm adopts only an exchange the host
 * sequenced after the round's current `probe` (an earlier one is refused and the arm is sent anew).
 */
import type { AnyCausalArm, ArmPlan } from './prove-arm-plan.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from './prove-rejection-diagnostics.ts'
import type { RoundState } from './prove-round-state.ts'

/** One arm's outcome: freshly dispatched, adopted from this round's earlier dispatch, or failed (counted). */
export type SandwichArmOutcome<A extends AnyCausalArm = AnyCausalArm> =
  | { readonly kind: 'dispatched'; readonly arm: A; readonly exchange: RecordedRoundExchange }
  | { readonly kind: 'adopted'; readonly arm: A; readonly exchange: RecordedRoundExchange }
  | {
      readonly kind: 'failed'
      readonly arm: A
      readonly reason: 'send_failed' | 'foreign_round_exchange'
      readonly error: unknown
    }

/** The arm's wire send (the round's own dispatch path: persona gate, scope pinning, custody, recording). */
export type ArmDispatch<A extends AnyCausalArm> = (arm: A) => Promise<RecordedRoundExchange>

/** The round an arm is demanded on: its demand ledger, and the transcript an adopted exchange must be on. */
export type ArmRound = Pick<RoundState, 'exchanges' | 'choreography'>

/** Drop every demand `round` holds: the bracket a re-sent probe opens sends its own controls and readbacks. */
export function resetSandwichLedger(round: ArmRound): void {
  round.choreography.armDemands.clear()
}

/** `exchange` cannot fill a `post_probe` slot: the host sequenced it at or before the round's latest tagged probe. */
const precedesCurrentProbe = (
  round: ArmRound,
  arm: AnyCausalArm,
  exchange: RecordedRoundExchange,
): boolean =>
  arm.placement === 'post_probe' &&
  round.exchanges.some(e => e.roleTag === 'probe' && exchange.seq <= e.seq)

const demandIdOf = (arm: AnyCausalArm): string => `${arm.code}\0${arm.demandKey}`

/** Whether the round's current bracket already dispatched `arm`: demanding it again adopts that exchange. */
export const roundHoldsArm = (round: ArmRound, arm: AnyCausalArm): boolean =>
  round.choreography.armDemands.has(demandIdOf(arm))

/**
 * Dispatch `plan`'s arms in order on `round` (sequential: each arm's host order precedes the next). A failed
 * send is counted and reported, never thrown: the caller decides whether its claim can proceed without the arm.
 */
export async function runArmSandwich<A extends AnyCausalArm>(
  round: ArmRound,
  plan: ArmPlan<A>,
  dispatch: ArmDispatch<A>,
): Promise<readonly SandwichArmOutcome<A>[]> {
  const ledger = round.choreography.armDemands
  const outcomes: SandwichArmOutcome<A>[] = []
  for (const arm of plan.arms) {
    const id = demandIdOf(arm)
    const prior = ledger.get(id)
    if (prior !== undefined) {
      const adopted = await adoptedOutcome(round, plan, arm, prior)
      if (adopted !== 'stale_pre_probe') {
        outcomes.push(adopted)
        continue
      }
    }
    const sent = dispatch(arm)
    ledger.set(id, sent)
    try {
      const exchange = await sent
      plan.onCounter(`coding_prove.causal_arm.${arm.placement}.brokered`)
      plan.onCounter(`coding_prove.causal_arm.${arm.code}.sent`)
      outcomes.push({ kind: 'dispatched', arm, exchange })
    } catch (error) {
      if (ledger.get(id) === sent) ledger.delete(id)
      plan.onCounter(`coding_prove.causal_arm.${arm.code}.failed`)
      outcomes.push({ kind: 'failed', arm, reason: 'send_failed', error })
    }
  }
  return outcomes
}

async function adoptedOutcome<A extends AnyCausalArm>(
  round: ArmRound,
  plan: ArmPlan<A>,
  arm: A,
  prior: Promise<RecordedRoundExchange>,
): Promise<SandwichArmOutcome<A> | 'stale_pre_probe'> {
  let exchange: RecordedRoundExchange
  try {
    exchange = await prior
  } catch (error) {
    return { kind: 'failed', arm, reason: 'send_failed', error }
  }
  if (!round.choreography.transcript.adopt(round, exchange)) {
    plan.onCounter('coding_prove.causal_arm.foreign_round_exchange')
    return { kind: 'failed', arm, reason: 'foreign_round_exchange', error: null }
  }
  if (precedesCurrentProbe(round, arm, exchange)) {
    plan.onCounter(`coding_prove.causal_arm.${arm.code}.stale_pre_probe`)
    return 'stale_pre_probe'
  }
  plan.onCounter(`coding_prove.causal_arm.${arm.code}.adopted`)
  return { kind: 'adopted', arm, exchange }
}
