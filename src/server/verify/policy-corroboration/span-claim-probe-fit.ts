/**
 * Keeps one span-claim check's request under the size the provider transport refuses (`request_size_limit`). The probe
 * repeats every recorded body of the case, so a few whole HTML pages alone can pass it. A probe that fits stays verbatim.
 * Otherwise the run-wide `prior` steps are bounded first, by the longest length that fits, so they shorten neither an
 * exchange the claim rests on nor a read that shows who a party is. Only when the rest alone is too big are the identity
 * reads bounded with them, and only when the claim's own exchanges alone are too big does one length bound every body.
 *
 * The attorney could read what is left out here, so it is evidence the check was not shown, unlike what a recorded `cut`
 * lost for everyone. Each shortened body therefore counts it (`hostOmittedCharacters`), and `noticeOf` has the check
 * report a claim that rests on it: a shortened body can withhold a verdict, never let one through.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { SPAN_CLAIM_REQUEST_MAX_BYTES } from '../../core/budgets/run-safety-budgets-llm.ts'
import type { CaseBody } from './blindness.ts'
import type { SpanClaimProbe } from './span-claim-check.ts'

/** The bytes `text` takes inside a JSON request body: the transport counts the escaped form. */
export const requestBytesOf = (text: string): number => Buffer.byteLength(JSON.stringify(text))

export const probeJsonOf = (probe: SpanClaimProbe): string => JSON.stringify(probe, null, 2)

/** The first `chars` UTF-16 units of `text`, never half of a surrogate pair. */
function prefixOf(text: string, chars: number): string {
  const last = text.charCodeAt(chars - 1)
  return text.slice(0, last >= 0xd800 && last <= 0xdbff ? chars - 1 : chars)
}

/** A recorded body as the check is shown it: a prefix made here counts the characters it leaves out. */
type ShownBody =
  | CaseBody
  | { readonly kind: 'cut'; readonly text: string; readonly hostOmittedCharacters: number }

interface Bodies {
  readonly request: CaseBody
  readonly response: CaseBody
}

/** Which bodies a bound shortens: the `prior` steps, those and the identity reads, or every recorded body. */
type CutScope = 'prior' | 'background' | 'every_body'

function cutBody(body: CaseBody, chars: number): ShownBody {
  switch (body.kind) {
    case 'full':
    case 'cut': {
      if (body.text.length <= chars) return body
      const text = prefixOf(body.text, chars)
      return { kind: 'cut', text, hostOmittedCharacters: body.text.length - text.length }
    }
    case 'none':
    case 'binary':
      return body
    default:
      return assertNever(body, 'CaseBody')
  }
}

const cutSides = <T extends Bodies>(side: T, chars: number) => ({
  ...side,
  request: cutBody(side.request, chars),
  response: cutBody(side.response, chars),
})

function cutProbeJsonOf(probe: SpanClaimProbe, scope: CutScope, chars: number): string {
  const claimChars = scope === 'every_body' ? chars : Infinity
  const identityChars = scope === 'prior' ? Infinity : chars
  return JSON.stringify(
    {
      ...cutSides(probe, claimChars),
      timeline: probe.timeline.map(t =>
        'same_as_top_level_probe' in t ? t : cutSides(t, t.slot === 'prior' ? chars : claimChars),
      ),
      actorIdentity: probe.actorIdentity.map(read => cutSides(read, identityChars)),
      ownerIdentity: probe.ownerIdentity.map(read => cutSides(read, identityChars)),
    },
    null,
    2,
  )
}

/** The probe as the check is shown it: whole, or with the bodies of `scope` bounded to their first `chars` characters. */
export type FittedProbe =
  | { readonly kind: 'whole'; readonly json: string }
  | { readonly kind: 'bodies_cut'; readonly notice: readonly string[]; readonly json: string }

const boundedBodiesOf = (scope: CutScope): string => {
  switch (scope) {
    case 'prior':
      return 'each recorded body of a slot=prior step'
    case 'background':
      return 'each recorded body of a slot=prior step or an actorIdentity or ownerIdentity read'
    case 'every_body':
      return 'each recorded body'
    default:
      return assertNever(scope, 'CutScope')
  }
}

/** What the message says of the bound, beside the PROBE. */
const noticeOf = (scope: CutScope, chars: number): readonly string[] => [
  `The host shows at most the first ${chars} characters of ${boundedBodiesOf(scope)}, so that the PROBE`,
  'fits this request. A body it shortened is marked cut and has hostOmittedCharacters: the reviewer could read those',
  'characters, you cannot. For such a body this replaces the rule that what a cut body leaves out is merely unknown:',
  'report contradicted when a claim states a field, a value or an absence that only the omitted characters could confirm,',
  'and give "not shown: hostOmittedCharacters" as the opposingQuote. A claim the shown bytes confirm is not affected.',
]

/** `probe` in a request whose other text already takes `otherBytes`. */
export function fitProbe(probe: SpanClaimProbe, otherBytes: number): FittedProbe {
  const fits = (json: string): boolean =>
    otherBytes + requestBytesOf(json) <= SPAN_CLAIM_REQUEST_MAX_BYTES
  const whole = probeJsonOf(probe)
  if (fits(whole)) return { kind: 'whole', json: whole }
  const cutTo = (scope: CutScope): FittedProbe => {
    // The longest bound that fits, by bisection: `low` fits (or is 0), `high` never does.
    // A body longer than the whole request can never fit, so the search starts there.
    let low = 0
    let high = SPAN_CLAIM_REQUEST_MAX_BYTES
    while (high - low > 1) {
      const middle = Math.floor((low + high) / 2)
      if (fits(cutProbeJsonOf(probe, scope, middle))) low = middle
      else high = middle
    }
    const json = cutProbeJsonOf(probe, scope, low)
    // A bound inside a surrogate pair shows one unit less, so the notice states that length.
    const shown = low > 0 && cutProbeJsonOf(probe, scope, low - 1) === json ? low - 1 : low
    return { kind: 'bodies_cut', notice: noticeOf(scope, shown), json }
  }
  const prior = cutTo('prior')
  if (fits(prior.json)) return prior
  const background = cutTo('background')
  return fits(background.json) ? background : cutTo('every_body')
}
