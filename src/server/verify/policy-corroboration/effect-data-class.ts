/**
 * What data a conviction's effect reached: the one axis of its advisory CVSS score that source code can settle. The
 * reviewer may claim `sensitive`, and it counts only beside an executable line of a span the host resolved at the intake
 * commit. Everything else is `metadata`, the lower arm. The class never decides a verdict.
 *
 * The host reads no meaning into names. It checks that the citation stands; the reviewer judges what the line holds.
 * Pure; neutral by construction: it imports no tier file.
 */
import type { EffectDataClass } from '../../../shared/cvss-v31.ts'
import type { DefenseAttorneyReply } from './reviewer-reply.ts'
import type { SpanVerification } from './span-attestor.ts'
import { citesTellingLine } from './span-claim-quotes.ts'

/** The two values `submit_verdict` offers. */
export const EFFECT_DATA_CLASSES = [
  'sensitive',
  'metadata',
] as const satisfies readonly EffectDataClass[]

/** What counts as sensitive, as the reviewer is told. */
export const SENSITIVE_DATA_TEXT =
  'credentials, SSO or authentication controls, tokens, secrets, personal data, or core customer or financial state'

/** The class one `submit_verdict` call states (`metadata` when it left it out), or `null` when it is neither value. */
export function effectDataClassOf(raw: unknown): EffectDataClass | null {
  switch (raw) {
    case undefined:
    case 'metadata':
      return 'metadata'
    case 'sensitive':
      return 'sensitive'
    default:
      return null
  }
}

/** The class a conviction is scored with: `sensitive` only when claimed beside a cited executable line that says anything. */
export const attestedDataClassOf = (
  { effectDataClass }: Pick<DefenseAttorneyReply, 'effectDataClass'>,
  checks: readonly SpanVerification[],
): EffectDataClass =>
  effectDataClass === 'sensitive' && citesTellingLine(checks) ? 'sensitive' : 'metadata'
