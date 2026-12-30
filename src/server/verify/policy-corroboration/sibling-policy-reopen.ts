/**
 * The second wave of the post-loop review: what the FIRST reviews of one resource read, pooled, and the one question the
 * host asks of a decided one before it is recorded: did its reviewer read all of it?
 *
 *   - The pool is verdict-blind by construction. It is built from the verified citations of EVERY answered first review on
 *     the resource, the held one's own included, so convictions, acquittals and undecided answers count alike and it is never
 *     the lines of convictions alone. It keeps a path and a line range, no label, role, basis, author or count, and is sorted
 *     by those three fields.
 *   - A conviction or an acquittal that cited every pooled line settles as it is. One that did not earns ONE fresh review,
 *     which is shown the pool, whatever it or its siblings concluded. What that review answers settles the case; there is no
 *     third. An undecided answer settles at once: `attorney-conversation.ts` already asked it again.
 *   - An acquittal that cited lines of the handler its sibling's conviction calls unguarded contradicts it over that handler,
 *     whatever else either cited. The acquittal earns that same one second review, shown the same pool and not told that a
 *     sibling disagreed. The conviction stands: only lines it never read reopen one.
 *   - An acquittal given before the run ended (`first-review.ts`) earns the same one second review when its case has since
 *     gained a sibling fact it was not shown; one whose resource gained neither a fact nor a citation settles as it is.
 *   - A second review that answered nothing leaves the first answer standing, an acquittal unsealed: a resumed run asks again.
 *     One that convicts again with an unreadable span-claim check likewise leaves a checked first conviction standing.
 *
 * Only a `SettledTier2Outcome` can be recorded or sealed (`acquittal-cache.ts`, `attorney-runner.ts`); a
 * `WaveOneReviewOutcome` is another type, so doing either too early does not compile. Pure: no I/O, clock or draw.
 */
import { normalizeOrigin } from '../../core/dedup/finding-fingerprint.ts'
import type {
  CommittedSpanCoord,
  SymmetricSiblingSpanPool,
  WithholdsPriorJudgment,
} from './blindness.ts'
import { namesSameResource } from './denial-object-binding.ts'
import type { DefenseAttorneyReply } from './reviewer-reply.ts'
import type { SpanVerification } from './span-attestor.ts'
import type { Tier2Assessment } from './verdict.ts'

/** One finished review: what the host made of it, and the committed lines its reviewer cited. */
export interface AssessedReview {
  readonly kind: 'assessed'
  readonly verdict: Tier2Assessment
  /** `null`: the reviewer gave no usable answer. */
  readonly reply: DefenseAttorneyReply | null
  readonly inspected: readonly CommittedSpanCoord[]
}

/** A first review. Its answer may still be reopened, so nothing may be recorded of it yet. */
export interface WaveOneReviewOutcome {
  readonly kind: 'wave_one'
  readonly review: AssessedReview
}

/** What a case settles on: no later review can change it. */
export interface SettledTier2Outcome {
  readonly kind: 'settled'
  readonly review: AssessedReview
  /** Whether its reviewers were shown all there was to read; `unanswered`: the second review gave no answer. */
  readonly siblingSpans: 'covered' | 'unanswered'
}

/** The verified citations of one reply as bare coordinates. */
export const inspectedSpansOf = (
  checks: readonly SpanVerification[],
): readonly CommittedSpanCoord[] =>
  checks.flatMap(c =>
    c.kind === 'verified'
      ? [{ path: c.span.path, startLine: c.span.startLine, endLine: c.span.endLine }]
      : [],
  )

const order = (a: CommittedSpanCoord, b: CommittedSpanCoord): number =>
  (a.path < b.path ? -1 : a.path > b.path ? 1 : 0) ||
  a.startLine - b.startLine ||
  a.endLine - b.endLine

/** The one mint of the pool: each coordinate once, in the order of its own fields (every field is named, none is spread). */
export function symmetricSiblingSpanPoolOf(
  reviews: readonly (readonly CommittedSpanCoord[])[],
): SymmetricSiblingSpanPool {
  const distinct = new Map(
    reviews
      .flat()
      .map(({ path, startLine, endLine }) => [
        JSON.stringify([path, startLine, endLine]),
        { path, startLine, endLine },
      ]),
  )
  const pool: readonly CommittedSpanCoord[] & WithholdsPriorJudgment = [
    ...distinct.values(),
  ].toSorted(order)
  return pool as SymmetricSiblingSpanPool
}

/** A case file with nothing pooled: every first review's. */
export const NO_SIBLING_SPANS: SymmetricSiblingSpanPool = symmetricSiblingSpanPoolOf([])

/** Whether every line of `span` is in `inspected`, over as many of its ranges as it takes. */
function isInspected(span: CommittedSpanCoord, inspected: readonly CommittedSpanCoord[]): boolean {
  let next = span.startLine
  for (const { path, startLine, endLine } of inspected.toSorted(order))
    if (path === span.path && startLine <= next && endLine >= next) next = endLine + 1
  return next > span.endLine
}

export const isAcquittal = ({ review: { verdict } }: WaveOneReviewOutcome): boolean =>
  verdict.tier === 'abstain' && verdict.reason === 'label_intentionally_open'

/** A conviction or an acquittal: its siblings may still show it lines it never read. */
export const isDecided = (first: WaveOneReviewOutcome): boolean =>
  first.review.verdict.tier === 'judged' || isAcquittal(first)

/** What a sibling's first review leaves: the lines it cited, and its answer while that is a decided one still held. */
export type SiblingEnd = { readonly inspected: readonly CommittedSpanCoord[] } & (
  | { readonly kind: 'held'; readonly first: WaveOneReviewOutcome }
  | { readonly kind: 'settled' }
)

const overlaps = (a: CommittedSpanCoord, b: CommittedSpanCoord): boolean =>
  a.path === b.path && a.startLine <= b.endLine && b.startLine <= a.endLine

/**
 * An acquittal beside a conviction that share a handler span: lines the conviction cited as the unguarded path, and the
 * acquittal under either role (one that found the handler guarded cites it as the restriction).
 */
function isContradicted(first: WaveOneReviewOutcome, sibling: SiblingEnd): boolean {
  if (!isAcquittal(first) || sibling.kind === 'settled') return false
  const { verdict, reply } = sibling.first.review
  if (verdict.tier !== 'judged' || reply === null) return false
  // Every citation of a conviction is verified (`reviewer-reply.ts`), so these are committed lines.
  const handlers = reply.citations.filter(c => c.role === 'unguarded_path')
  return handlers.some(h => first.review.inspected.some(span => overlaps(h, span)))
}

/**
 * Settle a first review beside what its siblings' first reviews read, or name the pool its one second review is shown.
 * `factsAdded`: its case now shows a sibling fact it did not show its first reviewer.
 */
export function settleWaveOne(
  first: WaveOneReviewOutcome,
  siblings: readonly SiblingEnd[],
  factsAdded = false,
): SettledTier2Outcome | { readonly kind: 'reopen'; readonly pool: SymmetricSiblingSpanPool } {
  const { review } = first
  const pool = symmetricSiblingSpanPoolOf([review.inspected, ...siblings.map(s => s.inspected)])
  return isDecided(first) &&
    (factsAdded ||
      !pool.every(span => isInspected(span, review.inspected)) ||
      siblings.some(s => isContradicted(first, s)))
    ? { kind: 'reopen', pool }
    : { kind: 'settled', review, siblingSpans: 'covered' }
}

/**
 * Whether a second review settles nothing about a first one: its reviewer gave no usable answer, or it convicted again and
 * no report of its span-claim check could be read. The last leaves a conviction whose own check read consistent as it was;
 * a first acquittal it disputes is not kept.
 */
const answeredNothing = (first: AssessedReview, second: AssessedReview): boolean =>
  second.reply === null ||
  (first.verdict.tier === 'judged' &&
    second.verdict.tier === 'abstain' &&
    second.verdict.reason === 'span_claim_decode_failed')

/** Settle a reopened case: its second review, unless that one answered nothing (`null`: the host could not finish it). */
export const settleWaveTwo = (
  { review: first }: WaveOneReviewOutcome,
  second: AssessedReview | null,
): SettledTier2Outcome =>
  second === null || answeredNothing(first, second)
    ? { kind: 'settled', review: first, siblingSpans: 'unanswered' }
    : { kind: 'settled', review: second, siblingSpans: 'covered' }

/** The operation one case reviews. */
interface ReviewedOperation {
  readonly lead: { readonly origin: string; readonly pathTemplate: string }
}

/** The other cases on each case's resource, in order. */
export function sameResourceSiblingsOf<C extends ReviewedOperation>(
  cases: readonly C[],
): ReadonlyMap<C, readonly C[]> {
  const byOrigin = Map.groupBy(cases, ({ lead }) => normalizeOrigin(lead.origin))
  return new Map(
    [...byOrigin.values()].flatMap(peers =>
      peers.map(c => [
        c,
        peers.filter(p => p !== c && namesSameResource(c.lead.pathTemplate, p.lead.pathTemplate)),
      ]),
    ),
  )
}

/** The case file's section on the pool: places to read, and nothing said of who read them or why. */
export const siblingSpanLines = (pool: SymmetricSiblingSpanPool): readonly string[] =>
  pool.length === 0
    ? []
    : [
        '',
        'committed source locations for this resource (sorted by path and line; places to read, never evidence for or against',
        'any label; read each before you decide, and judge it as you judge any other source):',
        ...pool.map(
          ({ path, startLine, endLine }) =>
            `  ${JSON.stringify(path)} lines ${startLine}-${endLine}`,
        ),
      ]
