/**
 * Clean-twin `algebraic_eval` corpus seeds (pure read of the parity corpus, no seam pool): every TP `causalEvalExecPins`
 * round of `tests/parity/corpus/*.json` that credits a `Location` and that the untouched kernel still confirms. Family BU
 * (`clean-twin-mutators-r305-bu-malformed-twin-location.mts`) rewrites them in its scoped lane.
 */
import type { AlgebraicEvalRound } from '../../src/server/kernel/causal/adapters/algebraic-eval-adapter.ts'
import { settleAlgebraicEvalRound } from '../../src/server/kernel/index.ts'
import type { FuzzFixture, FuzzVerdict } from './clean-twin-mutator.mts'
import {
  ALGEBRAIC_EVAL_ORACLE,
  shownBy,
} from './clean-twin-mutators-r305-bu-malformed-twin-location.mts'
import { isRec } from './clean-twin-subject.mts'

/** The corpus text marker a seed file carries (the walker parses only those files). */
export const EVAL_ROUND_PIN_KEY = '"causalEvalExecPins"'

export function judgeEvalRound(round: AlgebraicEvalRound): FuzzVerdict {
  const r = settleAlgebraicEvalRound(round)
  return r.ok
    ? { confirmed: r.verdict.confirmed, rejectedBy: null }
    : { confirmed: false, rejectedBy: r.unsat.reason }
}

/** A challenge of the round is answered with a `Location`. A stored round whose stores only redirect credits its renders instead. */
const creditsLocation = (ledger: readonly unknown[], challenges: readonly unknown[]): boolean => {
  const shown = new Set(challenges.map(ch => (isRec(ch) ? shownBy(ch.delivery) : null)))
  return ledger.some(
    arm =>
      isRec(arm) &&
      shown.has(arm.exchangeId) &&
      isRec(arm.response) &&
      isRec(arm.response.outcome) &&
      arm.response.outcome.kind === 'redirect_location',
  )
}

/** The confirming TP `Location` rounds of one parsed corpus case (pin order). */
export function evalRoundSeedsOf(file: string, parsed: unknown): FuzzFixture[] {
  if (!isRec(parsed) || !Array.isArray(parsed.causalEvalExecPins)) return []
  return parsed.causalEvalExecPins.flatMap((pin: unknown) => {
    if (!isRec(pin) || pin.side !== 'tp' || pin.effect !== ALGEBRAIC_EVAL_ORACLE) return []
    const round: unknown = pin.round
    if (!isRec(round) || !Array.isArray(round.ledger) || !Array.isArray(round.challenges)) return []
    if (!creditsLocation(round.ledger, round.challenges)) return []
    const input = pin.round as AlgebraicEvalRound
    if (!judgeEvalRound(input).confirmed) return []
    const subject = { kind: 'oracle_input', oracle: ALGEBRAIC_EVAL_ORACLE, input } as const
    return [{ fixture: `tests/parity/corpus/${file}#${String(pin.id)}`, subject }]
  })
}
