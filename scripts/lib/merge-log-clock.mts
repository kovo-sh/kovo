/**
 * Producer-owned time for `<gate state>/merge-logs` lines (SYSTEMATIC-PERF-CADENCE a). Merge-log lines carry no
 * per-line timestamp, so a reader that windows by file mtime counts the whole history of a long-lived, continuously
 * appended log (the standing consumer's systemd `append:` log). Every line gets its time from its producer instead:
 *
 *   - a one-shot log is named `<stem>-<epoch ms>.log` by `mergeLogFileName` (or `<stem>-<YYYYMMDDTHHMMSSZ>-<pid>…`
 *     by merge-stream.sh `setup_quiet_log`): its lines are dated at that start time;
 *   - a long-lived stream gets a `MERGE_LOG_CLOCK at=<ISO>` line from its writer (the standing consumer at startup and
 *     at every train cycle boundary inside `drainRollingTrain`, not once per drain call): each later line is dated at
 *     the latest clock line before it, which never postdates the line itself;
 *   - a log appended across attempts (post-merge-p0-dispatch `<id>.log`) gets the same clock line via
 *     `appendMergeLogClock` before each attempt.
 *
 * A clock line overrides the file-name start. A line with neither has no known time (`null`); readers drop it from
 * windowed counts and report it, never date it by mtime.
 */

import { appendFileSync, mkdirSync } from 'node:fs'
import { dirname } from 'node:path'

export const MERGE_LOG_CLOCK_TAG = 'MERGE_LOG_CLOCK'

export const formatMergeLogClockLine = (nowMs: number): string =>
  `${MERGE_LOG_CLOCK_TAG} at=${new Date(nowMs).toISOString()}`

/**
 * Appends a clock line to an append-across-attempts merge log (its dir created on demand). Best-effort: a failed write
 * (EMFILE, ENOSPC, EACCES, ...) is reported through `say` and ignored, so it never wedges a caller's claim or lock;
 * the lines after it are dated by the previous clock line (never postdating them) or reported undated.
 */
export function appendMergeLogClock(path: string, nowMs: number, say: (m: string) => void): void {
  try {
    mkdirSync(dirname(path), { recursive: true })
    appendFileSync(path, `${formatMergeLogClockLine(nowMs)}\n`)
  } catch (err) {
    const reason = String((err as Error)?.message ?? err).replace(/\s+/g, ' ')
    say(`${MERGE_LOG_CLOCK_TAG}_WRITE_FAILED path=${path} reason=${reason} (ignored)`)
  }
}

/** One-shot merge-log file name: its start time is the producer's clock, recoverable by `mergeLogFileStartMs`. */
export const mergeLogFileName = (stem: string, nowMs: number): string => `${stem}-${nowMs}.log`

const EPOCH_NAME_RE = /-(\d{13})\.log(?:\.shard-\d+)?$/
const COMPACT_ISO_NAME_RE = /-(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z-\d+(?:-retry)?\.log$/
const CLOCK_RE = new RegExp(`(?:^|\\W)${MERGE_LOG_CLOCK_TAG} at=(\\S+)`)

/** The producer start time encoded in a merge-log file name (shard siblings included), else `null`. */
export function mergeLogFileStartMs(name: string): number | null {
  const epoch = EPOCH_NAME_RE.exec(name)
  if (epoch) return Number(epoch[1])
  const iso = COMPACT_ISO_NAME_RE.exec(name)
  if (!iso) return null
  const [, y, mo, d, h, mi, s] = iso
  const ms = Date.parse(`${y}-${mo}-${d}T${h}:${mi}:${s}Z`)
  return Number.isFinite(ms) ? ms : null
}

/**
 * A line's producer time: `at` (dated by a clock line or the file start), `before` (only a later clock line bounds
 * it: the history a restarted stream appended before its first clock) or `unknown` (no producer clock at all).
 */
export type LineTime =
  | { readonly kind: 'at'; readonly ms: number }
  | { readonly kind: 'before'; readonly ms: number }
  | { readonly kind: 'unknown' }

export interface DatedLine {
  readonly line: string
  readonly time: LineTime
}

/** Dates every non-clock line of `text` by the latest preceding clock line, else by the file's start time. */
export function dateMergeLogLines(text: string, fileStartMs: number | null): DatedLine[] {
  let at = fileStartMs
  const rows: { line: string; at: number | null }[] = []
  const clocks: { index: number; ms: number | null }[] = []
  for (const line of text.split('\n')) {
    const clock = CLOCK_RE.exec(line)
    if (clock) {
      const ms = Date.parse(clock[1] ?? '')
      at = Number.isFinite(ms) ? ms : null // an unparseable clock line voids the time; it never keeps a stale one
      clocks.push({ index: rows.length, ms: at })
      continue
    }
    if (line) rows.push({ line, at })
  }
  // An undated line is bounded above by the next valid clock line (a clock never predates the lines before it).
  let next: number | null = null
  const out: DatedLine[] = new Array(rows.length)
  for (let i = rows.length - 1; i >= 0; i--) {
    while (clocks.length && (clocks.at(-1)?.index ?? -1) > i) next = clocks.pop()?.ms ?? next
    const r = rows[i]!
    const time: LineTime =
      r.at !== null
        ? { kind: 'at', ms: r.at }
        : next !== null
          ? { kind: 'before', ms: next }
          : { kind: 'unknown' }
    out[i] = { line: r.line, time }
  }
  return out
}
