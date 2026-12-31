/**
 * What data a conviction's effect reached: the one axis of its advisory CVSS score that source code can settle. The
 * reviewer may claim `sensitive`, and it counts only when the independent span-claim check copied out the line that shows it
 * and the host finds that quote in the executable text of a span it resolved at the intake commit. Everything else is
 * `metadata`, the lower arm. The class never decides a verdict: no claim, no quote and a wrong quote all leave it standing.
 *
 * The host reads no meaning into names. It checks where the quote stands; the two models judge what the line holds.
 * Pure; neutral by construction: it imports no tier file.
 */
import type { EffectDataClass } from '../../../shared/cvss-v31.ts'
import type { DefenseAttorneyReply } from './reviewer-reply.ts'
import type { SpanVerification } from './span-attestor.ts'
import type { SpanClaimFinding } from './span-claim-check.ts'
import { unheldQuoteOf } from './span-claim-quotes.ts'

/** The two values `submit_verdict` offers. */
export const EFFECT_DATA_CLASSES = [
  'sensitive',
  'metadata',
] as const satisfies readonly EffectDataClass[]

/** What counts as sensitive, stated the same to the reviewer and to the check. */
export const SENSITIVE_DATA_TEXT =
  'credentials, SSO or authentication controls, tokens, secrets, personal data, or core customer or financial state'

/** The key a `consistent` report may add when it was asked about a `sensitive` claim. */
export const SENSITIVE_QUOTE_KEY = 'sensitiveQuote'

/** The check's extra question, in the message of a `sensitive` claim alone: every other check reads as it always did. */
export const SENSITIVE_CLAIM_QUESTION = `\
DATA CLASS: effectDataClass sensitive claims that the fields the probe exposed or changed hold ${SENSITIVE_DATA_TEXT}.
It rates impact and never bears on your verdict: do not list it as contradicted or not established. Settle the verdict on
the other CLAIMS first. If it is consistent, also copy into ${SENSITIVE_QUOTE_KEY} the exact bytes of one executable line of the
CITED SPANS that names such a field the probe exposed or changed: the one key a consistent report may add. Leave it out when no
cited line does.`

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

/** The class the host attests for a conviction: `sensitive` only when claimed, quoted, and held by a cited executable line. */
export function attestedDataClassOf(
  { effectDataClass }: Pick<DefenseAttorneyReply, 'effectDataClass'>,
  checks: readonly SpanVerification[],
  spanClaim: SpanClaimFinding,
): EffectDataClass {
  if (effectDataClass !== 'sensitive' || spanClaim.kind !== 'consistent') return 'metadata'
  const { sensitiveQuote } = spanClaim
  if (sensitiveQuote === undefined) return 'metadata'
  const executable = checks.flatMap(c => (c.kind === 'verified' ? [c.executableText] : []))
  return unheldQuoteOf([sensitiveQuote], executable) === null ? 'sensitive' : 'metadata'
}
