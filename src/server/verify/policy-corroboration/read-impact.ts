/**
 * What a conviction has to show where the host saw no change. A read harms someone only by the data it disclosed: the host
 * finds that in the executable text of a cited span it resolved at the intake commit, or in the recorded body of the probe's
 * own response. A write that was only accepted (`accepted-write.ts`) harms someone only by the change its handler makes: the
 * cited code alone can show one, for a search sent the same way answers with data too. When no line says anything, the
 * conviction does not stand.
 *
 * The host reads no meaning into names: that the data is restricted, or that a cited line changes state, is the reviewer's claim.
 */
import { assertNever } from '../../../shared/run-status.ts'
import type { CaseBody } from './blindness.ts'
import type { SpanVerification } from './span-attestor.ts'
import { citesTellingLine, holdsTellingLine } from './span-claim-quotes.ts'
import type { LiveEffectWitness } from './thin-wire-effect.ts'
import type { ReviewPremise } from './verdict-facts-shared.ts'

/**
 * `evidence_owed`: the only harm is what a read served. `change_evidence_owed`: a write was accepted, and only source can show
 * that it changes anything. `settled_by_wire`: the host itself saw state change or access open.
 */
export type ReadImpact = 'evidence_owed' | 'change_evidence_owed' | 'settled_by_wire'

/**
 * What the sealed effect of a review leaves to show. A cross-site redirect is settled by the wire: the host saw the click
 * change state, or the redemption disclose the data. A `GET` that changed state or ran a stored script disclosed nothing. An
 * accepted write is never settled by the wire, whatever the request says of itself.
 */
export function readImpactOf(
  { operation }: Pick<ReviewPremise, 'operation'>,
  effect: Pick<LiveEffectWitness, 'kind'>,
): ReadImpact {
  switch (effect.kind) {
    case 'accepted_write':
      return 'change_evidence_owed'
    case 'disclosure':
      return operation.kind === 'decoded' && operation.effect === 'read'
        ? 'evidence_owed'
        : 'settled_by_wire'
    case 'state_delta':
    case 'authority_gain':
    case 'credential_takeover':
    case 'minted_credential_reach':
    case 'stored_sink_execution':
    case 'cross_site_redirect_open':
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

/** Why a conviction about to be minted does not show what `impact` owes (`null`: it does, or owes nothing). */
export function readImpactGapOf(
  impact: ReadImpact,
  checks: readonly SpanVerification[],
  response: CaseBody,
): string | null {
  switch (impact) {
    case 'settled_by_wire':
      return null
    case 'evidence_owed':
      return citesTellingLine(checks) || holdsTellingLine(responseTextsOf(response))
        ? null
        : "no executable cited line and no line of the PROBE's response body shows disclosed data"
    case 'change_evidence_owed':
      return citesTellingLine(checks)
        ? null
        : 'the write was only accepted, and no executable cited line can show that its handler changes state'
    default:
      return assertNever(impact, 'ReadImpact')
  }
}
