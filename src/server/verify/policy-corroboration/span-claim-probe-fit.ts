/**
 * What of the probe the span-claim check reads. The probe repeats every recorded body of the case, so whole pages would
 * spend the check's output on reading them. Every status, party and short body stays as recorded; a longer body is a
 * prefix and the excerpts around what the reviewer's claims quote of it or the host planted in it (`citedExcerpts`).
 *
 * A probe still over the size the provider transport refuses (`request_size_limit`) is shortened further: first the
 * run-wide `prior` steps and the `omitted` ones the reviewer read,
 * by the longest prefix that fits, so they shorten neither an exchange the claim rests on nor a
 * read that shows who a party is; then the identity reads with them; and only then every body.
 *
 * The rest is counted (`hostOmittedCharacters`), and `read_probe_body` returns it (`fact-check-tools.ts`). What the check has
 * not read is unknown: a claim only it could settle is `not_established`, which goes back to the reviewer as a question,
 * never `contradicted`.
 */
import { assertNever } from '../../../shared/run-status.ts'
import {
  SPAN_CLAIM_EXCERPT_CONTEXT_CHARS,
  SPAN_CLAIM_INLINE_BODY_CHARS,
  SPAN_CLAIM_REQUEST_MAX_BYTES,
} from '../../core/budgets/run-safety-budgets-llm.ts'
import { isShieldableMint } from '../replay/kis-wire-fidelity.ts'
import type { CaseBody } from './blindness.ts'
import type { SpanClaimProbe } from './span-claim-check.ts'

/** The bytes `text` takes inside a JSON request body: the transport counts the escaped form. */
export const requestBytesOf = (text: string): number => Buffer.byteLength(JSON.stringify(text))

/**
 * The probe as a reader is shown it: the list of host mints is the host's own; a sign-in, a token's mint, a
 * gated credential and an access gain are named only when recorded.
 */
function shownProbeOf({
  hostMints: _own,
  credentialSignIn,
  mintedCredential,
  gatedCredential,
  authorityGain,
  ...shown
}: SpanClaimProbe) {
  return {
    ...shown,
    ...(credentialSignIn === 'none' ? {} : { credentialSignIn }),
    ...(mintedCredential === 'none' ? {} : { mintedCredential }),
    ...(gatedCredential === 'none' ? {} : { gatedCredential }),
    ...(authorityGain === 'none' ? {} : { authorityGain }),
  }
}

const probeJsonOf = (probe: SpanClaimProbe): string => JSON.stringify(shownProbeOf(probe), null, 2)

/** How much of each body one request shows: the first request's, or what a check whose output ran out is re-asked with. */
export type ProbeProjection = 'standard' | 'compact'

const inlineCharsOf = (projection: ProbeProjection): number => {
  switch (projection) {
    case 'standard':
      return SPAN_CLAIM_INLINE_BODY_CHARS
    case 'compact':
      return SPAN_CLAIM_EXCERPT_CONTEXT_CHARS
    default:
      return assertNever(projection, 'ProbeProjection')
  }
}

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

/** Where `body` first holds a value the host planted. */
const mintWindowsOf = (mints: readonly string[], body: string): readonly CitedWindow[] =>
  mints.flatMap(mint => {
    const start = body.indexOf(mint)
    return start < 0 ? [] : [{ start, end: start + mint.length }]
  })

/** `window` with its context on both sides, never half of a surrogate pair. */
function withContext({ start, end }: CitedWindow, text: string): CitedWindow {
  const isLow = (at: number): boolean => {
    const unit = text.charCodeAt(at)
    return unit >= 0xdc00 && unit <= 0xdfff
  }
  const from = Math.max(0, start - SPAN_CLAIM_EXCERPT_CONTEXT_CHARS)
  const to = Math.min(text.length, end + SPAN_CLAIM_EXCERPT_CONTEXT_CHARS)
  return { start: isLow(from) ? from + 1 : from, end: isLow(to) ? to + 1 : to }
}

/**
 * The windows of every claim and host mint with their context, joined where they overlap. Each body is searched once,
 * however many bounds are tried.
 */
function citedWindowsIn(claims: readonly string[], mints: readonly string[]): CitedWindowsOf {
  const known = new Map<string, readonly CitedWindow[]>()
  return text => {
    const seen = known.get(text)
    if (seen !== undefined) return seen
    const joined: CitedWindow[] = []
    const found = [
      ...claims.flatMap(claim => quotedWindowsOf(claim, text)),
      ...mintWindowsOf(mints, text),
    ].map(window => withContext(window, text))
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

/**
 * Which bodies a bound below the inline length shortens: the `prior` and `omitted` steps, those and the identity reads, or
 * every recorded body.
 */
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
  { inline, chars }: { readonly inline: number; readonly chars: number },
  citedIn: CitedWindowsOf,
): string {
  const claimChars = scope === 'every_body' ? chars : inline
  const identityChars = scope === 'prior' ? inline : chars
  return JSON.stringify(
    {
      ...cutSides(shownProbeOf(probe), claimChars, citedIn),
      timeline: probe.timeline.map(t =>
        'same_as_top_level_probe' in t
          ? t
          : cutSides(t, t.slot === 'prior' || t.slot === 'omitted' ? chars : claimChars, citedIn),
      ),
      actorIdentity: probe.actorIdentity.map(read => cutSides(read, identityChars, citedIn)),
      ownerIdentity: probe.ownerIdentity.map(read => cutSides(read, identityChars, citedIn)),
    },
    null,
    2,
  )
}

/** The probe as the check is shown it: whole, or with its longer bodies bounded to a prefix and their excerpts. */
export type FittedProbe =
  | { readonly kind: 'whole'; readonly json: string }
  | { readonly kind: 'bodies_cut'; readonly notice: readonly string[]; readonly json: string }

const boundedBodiesOf = (scope: CutScope): string => {
  switch (scope) {
    case 'prior':
      return 'each recorded body of a slot=prior or slot=omitted step'
    case 'background':
      return 'each recorded body of a slot=prior or slot=omitted step or an actorIdentity or ownerIdentity read'
    case 'every_body':
      return 'each recorded body'
    default:
      return assertNever(scope, 'CutScope')
  }
}

/** What the message says of the bound, beside the PROBE. */
const noticeOf = (scope: CutScope, inline: number, chars: number): readonly string[] => [
  `The host shows at most the first ${scope === 'every_body' ? chars : inline} characters of each recorded body` +
    (scope === 'every_body'
      ? '.'
      : `, and at most the first ${chars} of ${boundedBodiesOf(scope)}.`),
  'A body it shortened is marked cut: its citedExcerpts are later parts of that body, around what CLAIMS quote or the',
  'host planted, verbatim, each at its offset, and its hostOmittedCharacters counts the characters not shown. When a claim',
  'turns on those, read_probe_body returns them. What the ones you have not read hold is unknown: it refutes no claim, and',
  'a claim that states as fact what only they could show is one the evidence neither shows nor refutes (not_established).',
]

/** `probe` in a request whose other text already takes `otherBytes`; what `claims` quote of its bodies is cut last. */
export function fitProbe(
  probe: SpanClaimProbe,
  otherBytes: number,
  claims: readonly string[],
  projection: ProbeProjection,
): FittedProbe {
  const inline = inlineCharsOf(projection)
  const fits = (json: string): boolean =>
    otherBytes + requestBytesOf(json) <= SPAN_CLAIM_REQUEST_MAX_BYTES
  const jsonAt = (scope: CutScope, chars: number, citedIn: CitedWindowsOf): string =>
    cutProbeJsonOf(probe, scope, { inline, chars }, citedIn)
  const cutAt = (scope: CutScope, chars: number, citedIn: CitedWindowsOf): FittedProbe => {
    const json = jsonAt(scope, chars, citedIn)
    // A bound inside a surrogate pair shows one unit less, so the notice states that length.
    const shown = chars > 0 && jsonAt(scope, chars - 1, citedIn) === json ? chars - 1 : chars
    return { kind: 'bodies_cut', notice: noticeOf(scope, inline, shown), json }
  }
  const cited = citedWindowsIn(claims, probe.hostMints.filter(isShieldableMint))
  const projected = jsonAt('every_body', inline, cited)
  if (fits(projected))
    return projected === probeJsonOf(probe)
      ? { kind: 'whole', json: projected }
      : cutAt('every_body', inline, cited)
  const cutTo = (scope: CutScope, citedIn: CitedWindowsOf): FittedProbe => {
    // The longest bound that fits, by bisection: `low` fits (or is 0), `high` is never shown.
    let low = 0
    let high = inline + 1
    while (high - low > 1) {
      const middle = Math.floor((low + high) / 2)
      if (fits(jsonAt(scope, middle, citedIn))) low = middle
      else high = middle
    }
    return cutAt(scope, low, citedIn)
  }
  for (const scope of ['prior', 'background', 'every_body'] as const) {
    const fitted = cutTo(scope, cited)
    if (fits(fitted.json)) return fitted
  }
  // The excerpts alone, repeated in many bodies, pass the limit: only prefixes are left to show.
  return cutTo('every_body', () => [])
}
