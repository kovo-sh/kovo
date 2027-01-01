/**
 * The `release_exception` ledger record: the owner's decision to ship one release commit although one known P0 is in it.
 * The finding stays as it is, open or closed, and every other commit is judged as before. Only post-merge-review-release-exception.mts makes one. This
 * module reads them back and words their report lines. It loads nothing, because the ledger module reads every ledger
 * through it.
 */

export interface ReleaseExceptionRecord {
  readonly kind: 'release_exception'
  /** The finding. */
  readonly id: string
  /** The one release commit it holds for. */
  readonly release: string
  /** The tag of the decision card. */
  readonly decision: string
  /** Who decided. */
  readonly by: string
  /** One sentence for the release record. */
  readonly reason: string
  readonly ts: string
}

/** An exception for another commit than the one judged now, or any exception when no commit is. */
export interface ExceptionElsewhere extends ReleaseExceptionRecord {
  /** Its finding blocks this run. False: the finding is closed, or git says this commit does not hold it. */
  readonly countsHere: boolean
}

export const FULL_COMMIT_RE = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/
const FIELDS = ['kind', 'id', 'release', 'decision', 'by', 'reason', 'ts'] as const

/** Each exception is one line of the report, so its texts hold no line break. */
export const isOneLine = (v: unknown): v is string =>
  typeof v === 'string' && v.trim() !== '' && !/[\p{Cc}\u2028\u2029]/u.test(v)

/** One parsed ledger line as an exception; null when a field is missing, odd or unknown. */
export function parseReleaseException(line: object): ReleaseExceptionRecord | null {
  if (Object.keys(line).length !== FIELDS.length || !FIELDS.every(k => Object.hasOwn(line, k)))
    return null
  const { kind, id, release, decision, by, reason, ts } = line as Record<
    (typeof FIELDS)[number],
    unknown
  >
  if (kind !== 'release_exception' || !isOneLine(id) || !isOneLine(decision)) return null
  if (!isOneLine(by) || !isOneLine(reason)) return null
  if (typeof release !== 'string' || !FULL_COMMIT_RE.test(release)) return null
  if (!isOneLine(ts) || !Number.isFinite(Date.parse(ts))) return null
  return { kind, id, release, decision, by, reason, ts }
}

/** The exceptions that are not for `release` ('' = no commit is judged); `blocking`: the findings that block this run. */
export const exceptionsElsewhere = (
  exceptions: readonly ReleaseExceptionRecord[],
  release: string,
  blocking: ReadonlySet<string>,
): ExceptionElsewhere[] =>
  exceptions.filter(e => e.release !== release).map(e => ({ ...e, countsHere: blocking.has(e.id) }))

export const exceptedLine = (e: ReleaseExceptionRecord): string =>
  `EXCEPTED ${e.id} in release commit ${e.release} by decision ${e.decision} of ${e.by}: ${e.reason}`

export const elsewhereLine = (e: ExceptionElsewhere): string =>
  `EXCEPTION ${e.id} has an exception for release commit ${e.release} only, by decision ${e.decision} of ${e.by}: ` +
  (e.countsHere ? 'it still counts here' : 'it does not block here')
