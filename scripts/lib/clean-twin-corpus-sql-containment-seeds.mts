/**
 * Clean-twin SQL Token-Containment corpus seeds (pure read of the parity corpus, no seam pool): every TP
 * `sqlContainmentPins` round of `tests/parity/corpus/*.json` the untouched kernel still confirms
 * (`settleQueryDifferentialRound`), as a JSON-plain `oracle_input` fuzz subject. Family AL
 * (`clean-twin-mutators-r305-al-sql-client-opener.mts`) rewrites them in the scoped `sql-containment` lane.
 */
import {
  settleQueryDifferentialRound,
  type SqlContainmentRound,
} from '../../src/server/kernel/causal/adapters/observational-quotient-adapter.ts'
import type { FuzzFixture } from './clean-twin-mutator.mts'
import { SQL_CONTAINMENT_ORACLE } from './clean-twin-mutators-r305-al-sql-client-opener.mts'
import { isRec } from './clean-twin-subject.mts'

/** The corpus text marker a seed file carries (the walker parses only those files). */
export const SQL_CONTAINMENT_PIN_KEY = '"sqlContainmentPins"'

/** The confirming TP `sqlContainmentPins` rounds of one parsed corpus case (pin order). */
export function sqlContainmentSeedsOf(file: string, parsed: unknown): FuzzFixture[] {
  const pins =
    isRec(parsed) && Array.isArray(parsed.sqlContainmentPins) ? parsed.sqlContainmentPins : []
  return pins.flatMap(pin => {
    if (!isRec(pin) || pin.side !== 'tp' || typeof pin.id !== 'string' || !isRec(pin.round))
      return []
    const input: unknown = structuredClone(pin.round)
    try {
      if (!settleQueryDifferentialRound(input as SqlContainmentRound).confirmed) return []
    } catch {
      return [] // a kernel throw on a pinned round is a fail-closed non-confirming seed
    }
    const subject = { kind: 'oracle_input', oracle: SQL_CONTAINMENT_ORACLE, input } as const
    return [{ fixture: `tests/parity/corpus/${file}#${pin.id}`, subject }]
  })
}
