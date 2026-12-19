/**
 * Shared causal-arm sandwich executor (`layer: verify`), usable by every settlement family that brokers host arms
 * around a probe (tenancy now; RBAC next). Two structural invariants, no numeric cap:
 *
 * - **One dispatch per demand per round:** an arm is keyed on `(ArmDemandCode, decoded operation)`; a repeated demand
 *   in the same round adopts the first dispatch's recorded exchange instead of sending again.
 * - **Strict R1 -> R2 round-local isolation:** the ledger is keyed on the round's own transcript array (a fresh array
 *   per proof round, `RoundState.exchanges`), so R2 re-derives and re-dispatches its own arms and never cites an R1 arm
 *   exchange. An adopted exchange that is not on the round's own transcript fails closed (`foreign_round_exchange`).
 */
import { assertNever } from '../../run-status.ts'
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
export type ArmRoundTranscript = readonly RecordedRoundExchange[]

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

const demandIdOf = (arm: AnyCausalArm): string => `${arm.code}\0${arm.demandKey}`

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
      outcomes.push(await adoptedOutcome(round, plan, arm, prior))
      continue
    }
    const sent = dispatch(arm)
    ledger.set(id, sent)
    try {
      const exchange = await sent
      plan.onCounter(`coding_prove.causal_arm.${arm.placement}.brokered`)
      plan.onCounter(`coding_prove.causal_arm.${arm.code}.sent`)
      outcomes.push({ kind: 'dispatched', arm, exchange })
    } catch (error) {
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
): Promise<SandwichArmOutcome<A>> {
  let exchange: RecordedRoundExchange
  try {
    exchange = await prior
  } catch (error) {
    return { kind: 'failed', arm, reason: 'send_failed', error }
  }
  if (!round.includes(exchange)) {
    plan.onCounter('coding_prove.causal_arm.foreign_round_exchange')
    return { kind: 'failed', arm, reason: 'foreign_round_exchange', error: null }
  }
  plan.onCounter(`coding_prove.causal_arm.${arm.code}.adopted`)
  return { kind: 'adopted', arm, exchange }
}

/** The recorded exchange of an outcome; a failed arm rethrows its send error (callers that require the arm). */
export function requiredArmExchange(outcome: SandwichArmOutcome): RecordedRoundExchange {
  switch (outcome.kind) {
    case 'dispatched':
    case 'adopted':
      return outcome.exchange
    case 'failed':
      if (outcome.error instanceof Error) throw outcome.error
      throw new Error(`causal arm ${outcome.arm.code} failed: ${outcome.reason}`)
    default:
      return assertNever(outcome, 'SandwichArmOutcome')
  }
}
