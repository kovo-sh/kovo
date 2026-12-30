/**
 * Clean-twin `cross_account_enrollment` corpus seeds (pure read of the parity corpus, no seam pool): every TP
 * `crossAccountEnrollmentPins` input of `tests/parity/corpus/*.json` the untouched kernel still confirms. The enrollment
 * family (`clean-twin-mutators-enrollment.mts`) rewrites them in its scoped lane.
 */
import {
  evaluateCrossAccountEnrollmentOracle,
  type CrossAccountEnrollmentInput,
} from '../../src/server/kernel/index.ts'
import type { FuzzFixture, FuzzVerdict } from './clean-twin-mutator.mts'
import { ENROLLMENT_ORACLE } from './clean-twin-mutators-enrollment.mts'
import { isRec } from './clean-twin-subject.mts'

/** The corpus text marker a seed file carries (the walker parses only those files). */
export const ENROLLMENT_PIN_KEY = '"crossAccountEnrollmentPins"'

/** The kernel facade's verdict on one recorded input (the kernel reads every arm fail-closed). */
export function judgeEnrollmentRound(input: unknown): FuzzVerdict {
  const { confirmed, rejectedBy } = evaluateCrossAccountEnrollmentOracle(
    input as CrossAccountEnrollmentInput,
  )
  return { confirmed, rejectedBy }
}

/** The confirming TP pin inputs of one parsed corpus case (pin order). */
export function enrollmentSeedsOf(file: string, parsed: unknown): FuzzFixture[] {
  if (!isRec(parsed) || !Array.isArray(parsed.crossAccountEnrollmentPins)) return []
  return parsed.crossAccountEnrollmentPins.flatMap((pin: unknown) => {
    if (!isRec(pin) || pin.side !== 'tp' || typeof pin.id !== 'string') return []
    if (!judgeEnrollmentRound(pin.input).confirmed) return []
    const subject = { kind: 'oracle_input', oracle: ENROLLMENT_ORACLE, input: pin.input } as const
    return [{ fixture: `tests/parity/corpus/${file}#${pin.id}`, subject }]
  })
}
