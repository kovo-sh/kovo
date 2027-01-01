/**
 * What a conviction on a read has to show: a read changes nothing, so it harms someone only by the data it disclosed. The
 * independent span-claim check copies that data out, and the host finds the quote in the executable text of a cited span or
 * in the recorded body of the probe's own response. Without one the conviction does not stand.
 *
 * The host reads no meaning into names: it checks where the quote stands, and the check judges whether it is restricted data
 * or interface metadata. `effectDataClass` cannot stand in for it: real disclosures of a configured URL are `metadata` too.
 */
import { assertNever } from '../../../shared/run-status.ts'
import type { CaseBody } from './blindness.ts'
import { ATTRIBUTE_OR_COMMENT_MARK, type SpanVerification } from './span-attestor.ts'
import type { SpanClaimFinding, SpanClaimSpan } from './span-claim-check.ts'
import { quotesMoreThanOneWord, unheldQuoteOf } from './span-claim-quotes.ts'
import type { LiveEffectWitness } from './thin-wire-effect.ts'
import type { ReviewPremise } from './verdict-facts-shared.ts'

/** `quote_owed`: the only harm is what a read served. `settled_by_wire`: the host itself saw state change or access open. */
export type ReadImpact = 'quote_owed' | 'settled_by_wire'

/** What the sealed effect of a review leaves to quote. A `GET` that changed state or ran a stored script disclosed nothing. */
export function readImpactOf(
  { operation }: Pick<ReviewPremise, 'operation'>,
  effect: Pick<LiveEffectWitness, 'kind'>,
): ReadImpact {
  if (operation.kind !== 'decoded' || operation.effect !== 'read') return 'settled_by_wire'
  switch (effect.kind) {
    case 'disclosure':
      return 'quote_owed'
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

/** The key a `consistent` report on a read carries. */
export const DISCLOSED_DATA_QUOTE_KEY = 'disclosedDataQuote'

/** The check's extra question, in the message of a conviction on a read alone. */
export const READ_IMPACT_QUESTION = `\
READ IMPACT: this operation is a read, so the violation stands only on restricted data it disclosed. A consistent report
must also carry ${DISCLOSED_DATA_QUOTE_KEY}: the exact bytes, more than one word, that show one concrete piece of that data. Copy
them from the PROBE's own response body, or from one executable line of the CITED SPANS that returns it on the path the probe
ran. Such data is a record or field of another tenant or user, business or permission state, a configuration value, a webhook or
callback URL, or a secret (a field whose value reads [redacted] counts). Menus, navigation entries, route names, labels and
other interface metadata are never such data. When the evidence shows nothing else, the verdict is not consistent: report
not_established and list executedBranchData.`

/** The parts of a cited span, as the check is shown it, that can hold a quote: no line that may be a comment. */
const executableShownOf = ({ text }: Pick<SpanClaimSpan, 'text'>): string =>
  text
    .split('\n')
    .filter(line => !line.includes(ATTRIBUTE_OR_COMMENT_MARK))
    .join('\n')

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

/** Why `quote` shows no disclosed data (`null`: it does). */
function quoteGapOf(
  quote: string | undefined,
  source: readonly string[],
  response: CaseBody,
): string | null {
  if (quote === undefined) return `consistent carries no ${DISCLOSED_DATA_QUOTE_KEY}`
  if (!quotesMoreThanOneWord(quote)) return `${DISCLOSED_DATA_QUOTE_KEY} is a single word`
  return unheldQuoteOf([quote], [...source, ...responseTextsOf(response)]) === null
    ? null
    : `${DISCLOSED_DATA_QUOTE_KEY} is in no executable cited line and not in the PROBE's response body`
}

/** The gap of a report just read, over the spans the check was shown: it is asked again. */
export const reportedReadGapOf = (
  quote: string | undefined,
  citedSpans: readonly SpanClaimSpan[],
  response: CaseBody,
): string | null => quoteGapOf(quote, citedSpans.map(executableShownOf), response)

/** The gap of a conviction about to be minted, over the spans the host resolved at the intake commit. */
export function readImpactGapOf(
  impact: ReadImpact,
  spanClaim: SpanClaimFinding,
  checks: readonly SpanVerification[],
  response: CaseBody,
): string | null {
  if (impact === 'settled_by_wire') return null
  const quote = spanClaim.kind === 'consistent' ? spanClaim.disclosedDataQuote : undefined
  const executable = checks.flatMap(c => (c.kind === 'verified' ? [c.executableText] : []))
  return quoteGapOf(quote, executable, response)
}
