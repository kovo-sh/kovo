/**
 * Clean-twin SQL Token-Containment corpus seeds (pure read of the parity corpus, no seam pool): every TP
 * `sqlContainmentPins` round of `tests/parity/corpus/*.json` the untouched kernel still confirms
 * (`settleQueryDifferentialRound`), as a JSON-plain `oracle_input` fuzz subject. Family AL
 * (`clean-twin-mutators-r305-al-sql-client-opener.mts`) rewrites them in the scoped `sql-containment` lane.
 */
import {
  settleQueryDifferentialRound,
  type QueryDiffRound,
} from '../../src/server/kernel/causal/adapters/observational-quotient-adapter.ts'
import type { FuzzFixture } from './clean-twin-mutator.mts'
import { SQL_CONTAINMENT_ORACLE } from './clean-twin-mutators-r305-al-sql-client-opener.mts'
import { SQL_CANARY_ORACLE } from './clean-twin-mutators-sql-canary.mts'
import { isRec } from './clean-twin-subject.mts'

/** The corpus text marker a seed file carries (the walker parses only those files). */
export const SQL_CONTAINMENT_PIN_KEY = '"sqlContainmentPins"'

/** The marker of a file with out-of-scope SQL canary rounds (`clean-twin-mutators-sql-canary.mts`). */
export const SQL_CANARY_PIN_KEY = '"sqlCanaryPins"'

/** The confirming TP `sqlContainmentPins` rounds of one parsed corpus case (pin order). */
export const sqlContainmentSeedsOf = (file: string, parsed: unknown): FuzzFixture[] =>
  confirmingRoundsOf(file, isRec(parsed) ? parsed.sqlContainmentPins : null, SQL_CONTAINMENT_ORACLE)
/** The confirming TP `sqlCanaryPins` rounds of one parsed corpus case (pin order). */
export const sqlCanarySeedsOf = (file: string, parsed: unknown): FuzzFixture[] =>
  confirmingRoundsOf(file, isRec(parsed) ? parsed.sqlCanaryPins : null, SQL_CANARY_ORACLE)

function confirmingRoundsOf(file: string, listed: unknown, oracle: string): FuzzFixture[] {
  const pins: unknown[] = Array.isArray(listed) ? listed : []
  return pins.flatMap(pin => {
    if (!isRec(pin) || pin.side !== 'tp' || typeof pin.id !== 'string' || !isRec(pin.round))
      return []
    const input: unknown = structuredClone(pin.round)
    try {
      if (!settleQueryDifferentialRound(input as QueryDiffRound).confirmed) return []
    } catch {
      return [] // a kernel throw on a pinned round is a fail-closed non-confirming seed
    }
    const subject = { kind: 'oracle_input', oracle, input } as const
    return [{ fixture: `tests/parity/corpus/${file}#${pin.id}`, subject }]
  })
}
