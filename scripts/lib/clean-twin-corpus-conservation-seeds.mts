/**
 * Clean-twin `economic_conservation` corpus seeds (pure read of the parity corpus, no seam pool): every TP `c23Pins`
 * input of `tests/parity/corpus/*.json` the untouched kernel still confirms. Family BL
 * (`clean-twin-mutators-r305-bl-transient-400-refusal.mts`) rewrites them in its scoped lane.
 */
import {
  evaluateUniversalImpact,
  type UniversalImpactInput,
  type UniversalImpactVerdict,
} from '../../src/server/kernel/oracles/universal-impact.ts'
import { brandWitnessed } from '../../tests/helpers/parity-universal-impact-pin.ts'
import type { FuzzFixture } from './clean-twin-mutator.mts'
import { isRec } from './clean-twin-subject.mts'

const ORACLE = 'economic_conservation'
/** The corpus text marker a seed file carries (the walker parses only those files). */
export const CONSERVATION_PIN_KEY = '"c23Pins"'

/** The kernel's verdict on one recorded input: its JSON `witness` ids are branded first, as the parity pin does. */
export const evaluateConservationSubject = (input: unknown): UniversalImpactVerdict =>
  evaluateUniversalImpact(brandWitnessed({ oracle: ORACLE, input } as UniversalImpactInput))

/** The confirming TP pin inputs of one parsed corpus case (pin order). */
export function conservationSeedsOf(file: string, parsed: unknown): FuzzFixture[] {
  if (!isRec(parsed) || !Array.isArray(parsed.c23Pins)) return []
  return parsed.c23Pins.flatMap((pin: unknown) => {
    if (!isRec(pin) || pin.side !== 'tp' || typeof pin.id !== 'string') return []
    const { request } = pin
    if (!isRec(request) || request.oracle !== ORACLE) return []
    const { input } = request
    if (!evaluateConservationSubject(input).confirmed) return []
    const subject = { kind: 'oracle_input', oracle: ORACLE, input } as const
    return [{ fixture: `tests/parity/corpus/${file}#${pin.id}`, subject }]
  })
}
