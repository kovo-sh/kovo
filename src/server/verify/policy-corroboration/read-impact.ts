/**
 * What a conviction on a read has to show: a read changes nothing, so it harms someone only by the data it disclosed. The
 * host finds that evidence in the executable text of a cited span it resolved at the intake commit, or in the recorded body of
 * the probe's own response. When neither holds a single line that says anything, the conviction does not stand.
 *
 * The host reads no meaning into names: that the data is restricted is the reviewer's claim (`executedBranchData`).
 */
import { assertNever } from '../../../shared/run-status.ts'
import type { CaseBody } from './blindness.ts'
import type { SpanVerification } from './span-attestor.ts'
import { citesTellingLine, holdsTellingLine } from './span-claim-quotes.ts'
import type { LiveEffectWitness } from './thin-wire-effect.ts'
import type { ReviewPremise } from './verdict-facts-shared.ts'

/** `evidence_owed`: the only harm is what a read served. `settled_by_wire`: the host itself saw state change or access open. */
export type ReadImpact = 'evidence_owed' | 'settled_by_wire'

/** What the sealed effect of a review leaves to show. A `GET` that changed state or ran a stored script disclosed nothing. */
export function readImpactOf(
  { operation }: Pick<ReviewPremise, 'operation'>,
  effect: Pick<LiveEffectWitness, 'kind'>,
): ReadImpact {
  if (operation.kind !== 'decoded' || operation.effect !== 'read') return 'settled_by_wire'
  switch (effect.kind) {
    case 'disclosure':
      return 'evidence_owed'
    case 'state_delta':
    case 'authority_gain':
    case 'credential_takeover':
    case 'minted_credential_reach':
    case 'stored_sink_execution':
      return 'settled_by_wire'
    default:
      return assertNever(effect.kind, 'LiveEffectWitness')
  }
}

/** The recorded text of a response: of one the broker cut, the part it kept. */
function responseTextsOf(response: CaseBody): readonly string[] {
  switch (response.kind) {
    case 'full':
    case 'cut':
      return [response.text]
    case 'none':
    case 'binary':
      return []
    default:
      return assertNever(response, 'CaseBody')
  }
}

/** Why a conviction about to be minted shows no disclosed data (`null`: it does, or owes none). */
export function readImpactGapOf(
  impact: ReadImpact,
  checks: readonly SpanVerification[],
  response: CaseBody,
): string | null {
  if (impact === 'settled_by_wire') return null
  return citesTellingLine(checks) || holdsTellingLine(responseTextsOf(response))
    ? null
    : "no executable cited line and no line of the PROBE's response body shows disclosed data"
}
