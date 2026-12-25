/**
 * Shared causal-arm sandwich executor (`layer: verify`), usable by every settlement family that brokers host arms
 * around a probe (tenancy now; RBAC next). Two structural invariants, no numeric cap:
 *
 * - **One recorded dispatch per demand per probe bracket:** an arm is keyed on `(ArmDemandCode, decoded operation)`; a
 *   repeated demand of the bracket adopts the first dispatch's recorded exchange instead of sending again. A failed send
 *   recorded nothing, so it holds no demand: a later demand of the round (a re-judged settlement) sends the arm anew.
 * - **Strict R1 -> R2 round-local isolation:** the ledger is keyed on the round's own transcript array (a fresh array
 *   per proof round, `RoundState.exchanges`), so R2 re-derives and re-dispatches its own arms and never cites an R1 arm
 *   exchange. An adopted exchange that is not on the round's own transcript fails closed (`foreign_round_exchange`).
 *
 * A universal round hides one candidate's `control` tags from the next (`prove-candidate-role-slots.ts`): the candidate
 * that demands such an arm itself adopts the dispatched original back into its slot, tag included, so a refuter never
 * stops vetoing because a sibling sent it first.
 *
 * A round may re-send its probe (`opengoal-settlement-brokers.ts` `rebracket`), which starts a new bracket: every demand
 * of the earlier one is dropped ({@link resetSandwichLedger}), and a `post_probe` arm adopts only an exchange the host
 * sequenced after the round's current `probe` (an earlier one is refused and the arm is sent anew).
 */
import type { AnyCausalArm, ArmPlan } from './prove-arm-plan.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from './prove-rejection-diagnostics.ts'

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

/** A round's own transcript (`RoundState.exchanges`): the ledger key and the adopted-exchange membership set. */
export type ArmRoundTranscript = RecordedRoundExchange[]

/** Each round's dispatched demands (dropped with the round's transcript): the structural 1-per-demand bound. */
const LEDGER_BY_ROUND = new WeakMap<
  ArmRoundTranscript,
  Map<string, Promise<RecordedRoundExchange>>
>()

function ledgerOf(round: ArmRoundTranscript): Map<string, Promise<RecordedRoundExchange>> {
  const held = LEDGER_BY_ROUND.get(round)
  if (held) return held
  const fresh = new Map<string, Promise<RecordedRoundExchange>>()
  LEDGER_BY_ROUND.set(round, fresh)
  return fresh
}

/** Drop every demand `round` holds: the bracket a re-sent probe opens sends its own controls and readbacks. */
export function resetSandwichLedger(round: ArmRoundTranscript): void {
  LEDGER_BY_ROUND.delete(round)
}

/** `exchange` cannot fill a `post_probe` slot: the host sequenced it at or before the round's latest tagged probe. */
const precedesCurrentProbe = (
  round: ArmRoundTranscript,
  arm: AnyCausalArm,
  exchange: RecordedRoundExchange,
): boolean =>
  arm.placement === 'post_probe' && round.some(e => e.roleTag === 'probe' && exchange.seq <= e.seq)

const demandIdOf = (arm: AnyCausalArm): string => `${arm.code}\0${arm.demandKey}`

/** Whether the round's current bracket already dispatched `arm`: demanding it again adopts that exchange. */
export const roundHoldsArm = (round: ArmRoundTranscript, arm: AnyCausalArm): boolean =>
  LEDGER_BY_ROUND.get(round)?.has(demandIdOf(arm)) ?? false

/** The round holds `exchange`: as dispatched, or as the untagged copy of a `control` arm, put back as dispatched. */
function heldByRound(
  round: ArmRoundTranscript,
  arm: AnyCausalArm,
  exchange: RecordedRoundExchange,
): boolean {
  if (round.includes(exchange)) return true
  if (arm.role !== 'control') return false
  const at = round.findIndex(e => e.exchangeId === exchange.exchangeId && e.roleTag === undefined)
  if (at < 0) return false
  round[at] = exchange
  return true
}

/**
 * Dispatch `plan`'s arms in order on the round owning `round` (its transcript) (sequential: each arm's host order precedes the next). A failed
 * send is counted and reported, never thrown: the caller decides whether its claim can proceed without the arm.
 */
export async function runArmSandwich<A extends AnyCausalArm>(
  round: ArmRoundTranscript,
  plan: ArmPlan<A>,
  dispatch: ArmDispatch<A>,
): Promise<readonly SandwichArmOutcome<A>[]> {
  const ledger = ledgerOf(round)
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
  round: ArmRoundTranscript,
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
  if (!heldByRound(round, arm, exchange)) {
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
