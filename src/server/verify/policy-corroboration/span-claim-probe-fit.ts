/**
 * Keeps one span-claim check's request under the size the provider transport refuses (`request_size_limit`). The probe
 * repeats every recorded body of the case, so a few whole HTML pages alone can pass it. A probe that fits stays verbatim.
 * Otherwise the run-wide `prior` steps are bounded first, by the longest length that fits, so they shorten neither an
 * exchange the claim rests on nor a read that shows who a party is. Only when the rest alone is too big are the identity
 * reads bounded with them, and only when the claim's own exchanges alone are too big does one length bound every body.
 *
 * What the reviewer's claims quote of a shortened body stays in it verbatim (`citedExcerpts`), so uncited text goes first.
 * The rest is counted (`hostOmittedCharacters`). The reviewer could read it and the check cannot, so it is unknown: a claim
 * only it could settle is `not_established`, which goes back to the reviewer as a question, never `contradicted`.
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

/** Where a quoted part of a body stands in it, in UTF-16 units. */
interface CitedWindow {
  readonly start: number
  readonly end: number
}

/** The cited windows of a body's text, in order and apart from each other. */
type CitedWindowsOf = (text: string) => readonly CitedWindow[]

/** A recorded body as the check is shown it: a prefix, the cited parts after it, and the count of what neither shows. */
type ShownBody =
  | CaseBody
  | {
      readonly kind: 'cut'
      readonly text: string
      readonly citedExcerpts: readonly { readonly offset: number; readonly text: string }[]
      readonly hostOmittedCharacters: number
    }

const QUOTE_MARKS = '"\'`'

/**
 * Where `body` holds what `claim` quotes, each quote at its first occurrence. A quote is the longest run from one quote mark
 * to another that the body holds with its marks (`"role":"admin"`), or else the text between two equal marks.
 */
function quotedWindowsOf(claim: string, body: string): readonly CitedWindow[] {
  const marks = Array.from({ length: claim.length }, (_, at) => at).filter(at =>
    QUOTE_MARKS.includes(claim[at]!),
  )
  const windows: CitedWindow[] = []
  let open = 0
  while (open < marks.length - 1) {
    const from = marks[open]!
    let close = open
    let start = -1
    while (close + 1 < marks.length) {
      const found = body.indexOf(claim.slice(from, marks[close + 1]! + 1))
      if (found < 0) break
      start = found
      close += 1
    }
    if (close > open) {
      windows.push({ start, end: start + marks[close]! + 1 - from })
      open = close + 1
      continue
    }
    const pair = marks.findIndex((at, i) => i > open && claim[at] === claim[from])
    const quote = pair < 0 ? '' : claim.slice(from + 1, marks[pair])
    const found = quote === '' ? -1 : body.indexOf(quote)
    if (found >= 0) windows.push({ start: found, end: found + quote.length })
    open = found >= 0 ? pair + 1 : open + 1
  }
  return windows
}

/** The windows of every claim, joined where they overlap. Each body is searched once, however many bounds are tried. */
function citedWindowsIn(claims: readonly string[]): CitedWindowsOf {
  const known = new Map<string, readonly CitedWindow[]>()
  return text => {
    const seen = known.get(text)
    if (seen !== undefined) return seen
    const joined: CitedWindow[] = []
    const found = claims.flatMap(claim => quotedWindowsOf(claim, text))
    for (const window of found.sort((a, b) => a.start - b.start)) {
      const last = joined.at(-1)
      if (last === undefined || window.start > last.end) joined.push(window)
      else joined[joined.length - 1] = { ...last, end: Math.max(last.end, window.end) }
    }
    known.set(text, joined)
    return joined
  }
}

interface Bodies {
  readonly request: CaseBody
  readonly response: CaseBody
}

/** Which bodies a bound shortens: the `prior` steps, those and the identity reads, or every recorded body. */
type CutScope = 'prior' | 'background' | 'every_body'

function cutBody(body: CaseBody, chars: number, citedIn: CitedWindowsOf): ShownBody {
  switch (body.kind) {
    case 'full':
    case 'cut': {
      if (body.text.length <= chars) return body
      const text = prefixOf(body.text, chars)
      const citedExcerpts = citedIn(body.text)
        .filter(({ end }) => end > text.length)
        .map(({ start, end }) => {
          const offset = Math.max(start, text.length)
          return { offset, text: body.text.slice(offset, end) }
        })
      const shown = citedExcerpts.reduce((sum, e) => sum + e.text.length, text.length)
      return { kind: 'cut', text, citedExcerpts, hostOmittedCharacters: body.text.length - shown }
    }
    case 'none':
    case 'binary':
      return body
    default:
      return assertNever(body, 'CaseBody')
  }
}

const cutSides = <T extends Bodies>(side: T, chars: number, citedIn: CitedWindowsOf) => ({
  ...side,
  request: cutBody(side.request, chars, citedIn),
  response: cutBody(side.response, chars, citedIn),
})

function cutProbeJsonOf(
  probe: SpanClaimProbe,
  scope: CutScope,
  chars: number,
  citedIn: CitedWindowsOf,
): string {
  const claimChars = scope === 'every_body' ? chars : Infinity
  const identityChars = scope === 'prior' ? Infinity : chars
  return JSON.stringify(
    {
      ...cutSides(probe, claimChars, citedIn),
      timeline: probe.timeline.map(t =>
        'same_as_top_level_probe' in t
          ? t
          : cutSides(t, t.slot === 'prior' ? chars : claimChars, citedIn),
      ),
      actorIdentity: probe.actorIdentity.map(read => cutSides(read, identityChars, citedIn)),
      ownerIdentity: probe.ownerIdentity.map(read => cutSides(read, identityChars, citedIn)),
    },
    null,
    2,
  )
}

/** The probe as the check is shown it: whole, or with the bodies of a scope bounded to a prefix and their cited parts. */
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
  'fits this request. A body it shortened is marked cut: its citedExcerpts are later parts of that body that CLAIMS quote,',
  'verbatim, each at its offset, and its hostOmittedCharacters counts the characters not shown. The reviewer could read',
  'those, you cannot. What they hold is unknown: it refutes no claim, and a claim that states as fact what only they could',
  'show is one the evidence neither shows nor refutes (not_established).',
]

/** `probe` in a request whose other text already takes `otherBytes`; what `claims` quote of its bodies is cut last. */
export function fitProbe(
  probe: SpanClaimProbe,
  otherBytes: number,
  claims: readonly string[],
): FittedProbe {
  const fits = (json: string): boolean =>
    otherBytes + requestBytesOf(json) <= SPAN_CLAIM_REQUEST_MAX_BYTES
  const whole = probeJsonOf(probe)
  if (fits(whole)) return { kind: 'whole', json: whole }
  const cutTo = (scope: CutScope, citedIn: CitedWindowsOf): FittedProbe => {
    // The longest bound that fits, by bisection: `low` fits (or is 0), `high` never does.
    // A body longer than the whole request can never fit, so the search starts there.
    let low = 0
    let high = SPAN_CLAIM_REQUEST_MAX_BYTES
    while (high - low > 1) {
      const middle = Math.floor((low + high) / 2)
      if (fits(cutProbeJsonOf(probe, scope, middle, citedIn))) low = middle
      else high = middle
    }
    const json = cutProbeJsonOf(probe, scope, low, citedIn)
    // A bound inside a surrogate pair shows one unit less, so the notice states that length.
    const shown = low > 0 && cutProbeJsonOf(probe, scope, low - 1, citedIn) === json ? low - 1 : low
    return { kind: 'bodies_cut', notice: noticeOf(scope, shown), json }
  }
  const cited = citedWindowsIn(claims)
  for (const scope of ['prior', 'background', 'every_body'] as const) {
    const fitted = cutTo(scope, cited)
    if (fits(fitted.json)) return fitted
  }
  // The quotes alone, repeated in many bodies, pass the limit: only prefixes are left to show.
  return cutTo('every_body', () => [])
}
