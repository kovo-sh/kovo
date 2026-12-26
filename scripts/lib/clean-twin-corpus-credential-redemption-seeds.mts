/**
 * Clean-twin `credential_redemption` corpus seeds (pure read of the parity corpus, no seam pool): the confirming base
 * round of every `credentialRedemptionPins` case of `tests/parity/corpus/*.json` the untouched kernel still confirms.
 * Family BO (`clean-twin-mutators-r305-bo-own-client-keys.mts`) rewrites them in its scoped lane.
 */
import {
  evaluateCredentialRedemption,
  type CredentialRedemptionInput,
} from '../../src/server/kernel/oracles/protocol-state-reauth.ts'
import type { FuzzFixture } from './clean-twin-mutator.mts'
import { isExchange, isRec } from './clean-twin-subject.mts'

/** The corpus text marker a seed file carries (the walker parses only those files). */
export const CREDENTIAL_REDEMPTION_PIN_KEY = '"credentialRedemptionPins"'

/** The confirming base round of one parsed corpus case, its transcript the round's own arms in host order. */
export function credentialRedemptionSeedsOf(file: string, parsed: unknown): FuzzFixture[] {
  if (!isRec(parsed) || !isRec(parsed.credentialRedemptionPins)) return []
  const { confirming } = parsed.credentialRedemptionPins
  if (!isRec(confirming)) return []
  const transcript = Object.values(confirming)
    .filter(isExchange)
    .sort((a, b) => Number(a.seq) - Number(b.seq))
  const input: unknown = { ...confirming, transcript }
  if (!evaluateCredentialRedemption(input as CredentialRedemptionInput).confirmed) return []
  const subject = { kind: 'oracle_input', oracle: 'credential_redemption', input } as const
  return [{ fixture: `tests/parity/corpus/${file}#confirming`, subject }]
}
