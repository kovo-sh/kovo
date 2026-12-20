/**
 * Kernel review-lane trailer + post-review primitives (R3-05), shared by `scripts/check-kernel-review.ts` (merge-time
 * gate and the `--fail-on-pending` backlog scan) and `scripts/kernel-review-loop.mjs` (the async closer).
 *
 * One trailer grammar: every review-lane trailer (`Reviewed-by:`, `Author-model:`, `Expedited-kernel-fix:`,
 * `Post-review:`, `Closes-post-review:`, `Supersedes-post-review:`, and the `Kernel-cosmetic:` / `Kernel-move:` inputs) is read ONLY from git
 * trailer paragraphs (`gitTrailerLines`). Indented or body-prose mentions never count.
 *
 * One rejecting-case predicate: `isRejectingFpCase` (`"side": "fp"` AND `"expected": { "confirmed": false }`) is the
 * merge-time negative-control case check, the post-review closure check, and the kernel review loop's approval check.
 */

export const PLACEHOLDER_MODEL_IDS: ReadonlySet<string> = new Set([
  'self',
  'same',
  'none',
  'n/a',
  'na',
  'tbd',
  'todo',
  'unknown',
  'unassigned',
  'auto',
  'null',
  'undefined',
])

const GIT_TRAILER_LINE_RE = /^[A-Za-z0-9][A-Za-z0-9-]*:(?:[ \t]|$)/
const GIT_TRAILER_CONTINUATION_RE = /^[ \t]+\S/

/**
 * Trailer lines of every git trailer paragraph in `commitMessages` (one message, or a range-wide `git log --format=%B`
 * concatenation): a blank-line-separated paragraph counts only when EVERY line is an unindented `Token: value` trailer
 * or an indented continuation, mirroring `git interpret-trailers`. Prose that merely mentions a trailer inside a body
 * paragraph or bullet list is not a trailer. A stray trailer-shaped paragraph is still parsed (fail closed: its
 * malformed value is reported, never ignored).
 */
export function gitTrailerLines(commitMessages: string): string[] {
  const out: string[] = []
  for (const para of commitMessages.replace(/\r\n?/g, '\n').split(/\n[ \t]*\n/)) {
    const lines = para.split('\n').filter(l => l.trim() !== '')
    if (lines.length === 0 || !GIT_TRAILER_LINE_RE.test(lines[0]!)) continue
    if (!lines.every(l => GIT_TRAILER_LINE_RE.test(l) || GIT_TRAILER_CONTINUATION_RE.test(l)))
      continue
    out.push(...lines.filter(l => GIT_TRAILER_LINE_RE.test(l)))
  }
  return out
}

/** Values of every `<key>:` git trailer (case-insensitive key), in order. */
export function trailerValues(commitMessages: string, key: string): string[] {
  const prefix = `${key.toLowerCase()}:`
  return gitTrailerLines(commitMessages)
    .filter(l => l.toLowerCase().startsWith(prefix))
    .map(l => l.slice(prefix.length).trim())
}

export const REVIEW_ID_RE = /^[a-z0-9][a-z0-9._-]{2,63}$/
const PLACEHOLDER_REVIEW_IDS = new Set([
  ...PLACEHOLDER_MODEL_IDS,
  'xxx',
  'tba',
  'fixme',
  'id',
  'review-id',
  'reviewid',
  'pending',
  'placeholder',
  'example',
  'sample',
  'test',
])

/**
 * A post-review ID is concrete when it matches `^[a-z0-9][a-z0-9._-]{2,63}$` and is not a placeholder
 * (`tbd`, `todo`, `none`, `xxx`, `<id>`, `review-id`, ...) or a run of a single repeated character.
 */
export function isConcreteReviewId(reviewId: string): boolean {
  const id = reviewId.trim()
  if (!REVIEW_ID_RE.test(id)) return false
  if (PLACEHOLDER_REVIEW_IDS.has(id)) return false
  return !/^(.)\1*$/.test(id)
}

/**
 * Parses `Post-review: pending <review-id>` git trailers; any other `Post-review:` trailer value is malformed.
 * Prose mentions outside a trailer paragraph are ignored.
 */
export function parsePostReviewPendingTrailers(commitMessages: string): {
  pending: string[]
  malformed: string[]
} {
  const pending: string[] = []
  const malformed: string[] = []
  for (const raw of trailerValues(commitMessages, 'Post-review')) {
    const parts = /^pending\s+(\S+)$/.exec(raw)
    if (parts && isConcreteReviewId(parts[1]!)) {
      if (!pending.includes(parts[1]!)) pending.push(parts[1]!)
    } else {
      malformed.push(raw || '(empty)')
    }
  }
  return { pending, malformed }
}

/** Parses `Closes-post-review: <review-id>` git trailers (one concrete ID per trailer; prose mentions are ignored). */
export function parseClosesPostReviewTrailers(commitMessages: string): {
  ids: string[]
  malformed: string[]
} {
  return parseReviewIdTrailers(commitMessages, 'Closes-post-review')
}

/**
 * Parses `Supersedes-post-review: <old-review-id>` git trailers (same grammar as `Closes-post-review:`); the backlog
 * scan resolves them fail-closed (kernel-post-review-supersession.mts).
 */
export function parseSupersedesPostReviewTrailers(commitMessages: string): {
  ids: string[]
  malformed: string[]
} {
  return parseReviewIdTrailers(commitMessages, 'Supersedes-post-review')
}

function parseReviewIdTrailers(
  commitMessages: string,
  key: string,
): { ids: string[]; malformed: string[] } {
  const ids: string[] = []
  const malformed: string[] = []
  for (const raw of trailerValues(commitMessages, key)) {
    if (isConcreteReviewId(raw)) {
      if (!ids.includes(raw)) ids.push(raw)
    } else {
      malformed.push(raw || '(empty)')
    }
  }
  return { ids, malformed }
}

export interface ExpeditedOverrideTrailer {
  operatorId: string
  reason: string
  raw: string
}

/**
 * Parses the first `Expedited-kernel-fix: <operator-id> <reason>` git trailer (operator id >= 3 chars, reason >= 6).
 * Body-prose / indented mentions are not trailers and never skip review.
 */
export function parseExpeditedOverrideTrailer(commitMessages: string): {
  valid: ExpeditedOverrideTrailer | null
  malformed: string | null
} {
  const raw = trailerValues(commitMessages, 'Expedited-kernel-fix')[0]
  if (raw === undefined) return { valid: null, malformed: null }
  const parts = /^(\S+)\s+(.+)$/.exec(raw)
  if (!parts) return { valid: null, malformed: raw || '(empty)' }
  const operatorId = parts[1]!.trim()
  const reason = parts[2]!.trim()
  if (operatorId.length < 3 || reason.length < 6) return { valid: null, malformed: raw }
  return { valid: { operatorId, reason, raw }, malformed: null }
}

/**
 * Implicit post-review ID every `Expedited-kernel-fix:` commit registers in the `--fail-on-pending` backlog; it
 * closes through the normal `Closes-post-review: <id>` + concrete `Reviewed-by:` + rejecting FP corpus path.
 */
export function expeditedPostReviewId(commitSha: string): string {
  return `expedited-${commitSha.trim().toLowerCase().slice(0, 12)}`
}

/** The single rejecting negative-control case predicate: `"side": "fp"` AND `"expected": { "confirmed": false }`. */
export function isRejectingFpCase(doc: unknown): boolean {
  if (!doc || typeof doc !== 'object') return false
  const { side, expected } = doc as { side?: unknown; expected?: { confirmed?: unknown } | null }
  return (
    typeof side === 'string' && side.trim().toLowerCase() === 'fp' && expected?.confirmed === false
  )
}
