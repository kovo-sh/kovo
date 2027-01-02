/**
 * Clean-twin `forced_session_invalidation` corpus seeds (pure read of the parity corpus, no seam pool): every TP
 * `publicDataPins` input of `tests/parity/corpus/*.json` the untouched kernel still confirms. Families BL
 * (`clean-twin-mutators-r305-bl-partial-null-viewer.mts`) and BN (`clean-twin-mutators-r305-bn-early-anonymous-denial.mts`)
 * rewrite them in their scoped lane.
 */
import {
  evaluateForcedSessionInvalidation,
  type ForcedSessionInvalidationInput,
} from '../../src/server/kernel/oracles/protocol-state-reauth.ts'
import type { FuzzFixture } from './clean-twin-mutator.mts'
import { isRec } from './clean-twin-subject.mts'

/** The corpus text marker a seed file carries (the walker parses only those files). */
export const FORCED_LOGOUT_PIN_KEY = '"publicDataPins"'

/** The confirming TP pin inputs of one parsed corpus case (pin order). */
export function forcedLogoutSeedsOf(file: string, parsed: unknown): FuzzFixture[] {
  if (!isRec(parsed) || !Array.isArray(parsed.publicDataPins)) return []
  return parsed.publicDataPins.flatMap((pin: unknown) => {
    if (!isRec(pin) || pin.side !== 'tp' || typeof pin.id !== 'string') return []
    const { input } = pin
    if (!evaluateForcedSessionInvalidation(input as ForcedSessionInvalidationInput).confirmed)
      return []
    const subject = { kind: 'oracle_input', oracle: 'forced_session_invalidation', input } as const
    return [{ fixture: `tests/parity/corpus/${file}#${pin.id}`, subject }]
  })
}
