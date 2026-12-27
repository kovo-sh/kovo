/**
 * Files that keep causing merge conflicts (perf digest `mergeTrain.conflictHotspots`). Pure: the digest reads the queue
 * file, the standing consumer's log and `main`'s tree, this module turns them into distinct conflict reports.
 *
 * One report = one branch + one message, whatever the retries: the same branch conflicting on the same files again
 * (another main sha, an exhausted re-queue budget, the queue row and the log line of one verdict) is the same report. A
 * conflict message that names no file is an `unknown` report: it counts in `reports`, never against a file.
 *
 * Sources: the ticket's current CONFLICT_DEFERRED verdict and its kept `failure` record (dated by the ticket's `requeues`
 * rows), and the QUEUED_RECHECK / TRAIN_SIBLING_REBASE / MANIFEST_AUTO_REGEN_REJECTED lines (a re-enqueue or landing overwrites the ticket, the log
 * keeps every verdict). A `requeues` row itself carries no message, so it dates a report but never makes one.
 */
import {
  type ConflictMessage,
  parseConflictMessage,
  parseRegenRejectedLine,
  QUEUED_RECHECK_TAG,
  SIBLING_REBASE_TAG,
} from './merge-conflict-message.mts'
import type { DatedLine } from './merge-log-clock.mts'
import { MERGE_STATUS } from './merge-status.mts'
import type { MergeTrainTicket } from './merge-train-queue-store.mts'

const DEFERRED = MERGE_STATUS.CONFLICT_DEFERRED
export const HOTSPOT_DAYS = 7

/** A file alerts at >= `reports` reports that are also >= `sharePct` % of all reports of the last HOTSPOT_DAYS days. */
export const CONFLICT_HOTSPOT_THRESHOLD = { reports: 5, sharePct: 10 } as const

/** One sighting of a conflict verdict; `files: null` = its message names none. */
export interface ConflictSighting {
  readonly branch: string
  readonly atMs: number
  readonly message: string
  readonly files: readonly string[] | null
}

interface FileConflicts {
  readonly file: string
  readonly reports: number
  readonly sharePct: number
  readonly branches: readonly string[]
  /** Still a file of `main` (null: `main` unreadable). A file deleted from `main` never alerts. */
  readonly onMain: boolean | null
}

interface ConflictTally {
  /** Distinct reports, `unknown` included. */
  readonly reports: number
  readonly unknown: number
  /** Every named file, most reports first. */
  readonly files: readonly FileConflicts[]
}

export interface ConflictHotspots {
  readonly window: ConflictTally
  readonly last7d: ConflictTally
  /** Conflict log lines no producer clock dates: in neither tally. */
  readonly undatedLines: number
}

/** A verdict's sighting; a deferred verdict whose text is no known conflict message is an unknown one, never dropped. */
function sighting(
  branch: string,
  message: string,
  m: ConflictMessage,
): Omit<ConflictSighting, 'atMs'> {
  return { branch, message, files: m.kind === 'named' ? m.files : null }
}

/** When a kept failure record was settled: its last conflict re-queue, else no earlier than the ticket's enqueue. */
function keptFailureAt(e: MergeTrainTicket): string | null | undefined {
  const row = e.requeues?.filter(r => r.prevStatus === DEFERRED).at(-1)
  return row ? (row.prevSettledAt ?? row.at) : e.enqueuedAt
}

export function ticketConflicts(entries: readonly MergeTrainTicket[]): ConflictSighting[] {
  return entries.flatMap(e => {
    const seen =
      e.status === DEFERRED
        ? { at: e.updatedAt, text: e.reason }
        : e.failure?.status === DEFERRED
          ? { at: keptFailureAt(e), text: e.failure.summary }
          : null
    const atMs = Date.parse(seen?.at ?? '')
    if (!seen || !Number.isFinite(atMs)) return []
    const text = seen.text ?? ''
    return [{ ...sighting(e.branch, text, parseConflictMessage(text)), atMs }]
  })
}

const LINE_RE = new RegExp(
  `(?:^|\\W)(?:${SIBLING_REBASE_TAG}|${QUEUED_RECHECK_TAG} FAILED) branch=(\\S+) (.*)$`,
)
/** A line that is a conflict verdict even when its message is unreadable. */
const VERDICT_RE = new RegExp(`^outcome=failed |\\bsettled=${DEFERRED}\\b`)
/** A git step that named no verdict: the train retries the branch, whatever its message quotes. */
const FAULT_RE = /^outcome=infra_fault /

/** The branch and message of one conflict verdict line, else null. */
function lineConflict(line: string): Omit<ConflictSighting, 'atMs'> | null {
  const rejected = parseRegenRejectedLine(line)
  if (rejected) return sighting(rejected.branch, rejected.reason, rejected.conflict)
  const m = LINE_RE.exec(line)
  if (!m) return null
  const [, branch = '', rest = ''] = m
  const conflict = parseConflictMessage(rest)
  const verdict = conflict.kind !== 'none' && !FAULT_RE.test(rest)
  return verdict || VERDICT_RE.test(rest) ? sighting(branch, rest, conflict) : null
}

/** Conflict verdicts printed by the standing consumer, and how many of those lines have no known time. */
export function logConflicts(lines: readonly DatedLine[]): {
  readonly sightings: readonly ConflictSighting[]
  readonly undated: readonly DatedLine[]
} {
  const sightings: ConflictSighting[] = []
  const undated: DatedLine[] = []
  for (const l of lines) {
    const seen = lineConflict(l.line)
    if (!seen) continue
    if (l.time.kind === 'at') sightings.push({ ...seen, atMs: l.time.ms })
    else undated.push(l)
  }
  return { sightings, undated }
}

/** Report identity: the branch and what its message says, without the parts a retry changes. */
const reportKey = (s: ConflictSighting): string =>
  JSON.stringify([
    s.branch,
    s.files ?? s.message.replace(/\b[0-9a-f]{7,40}\b/g, '<sha>').replace(/\d+/g, '#'),
  ])

function tally(
  sightings: readonly ConflictSighting[],
  sinceMs: number,
  mainFiles: ReadonlySet<string> | null,
): ConflictTally {
  const reports = new Map<string, ConflictSighting>()
  for (const s of sightings) if (s.atMs >= sinceMs) reports.set(reportKey(s), s)
  const byFile = new Map<string, string[]>()
  for (const { branch, files } of reports.values())
    for (const f of files ?? []) byFile.set(f, [...(byFile.get(f) ?? []), branch])
  return {
    reports: reports.size,
    unknown: [...reports.values()].filter(r => r.files === null).length,
    files: [...byFile]
      .map(([file, branches]) => ({
        file,
        reports: branches.length,
        sharePct: Math.round((branches.length / reports.size) * 1000) / 10,
        branches: [...new Set(branches)].sort(),
        onMain: mainFiles ? mainFiles.has(file) : null,
      }))
      .sort((a, b) => b.reports - a.reports || (a.file < b.file ? -1 : 1)),
  }
}

export interface HotspotInputs {
  readonly sightings: readonly ConflictSighting[]
  readonly undatedLines: number
  readonly windowSinceMs: number
  readonly weekSinceMs: number
  /** The files of `main` (null: unreadable). */
  readonly mainFiles: ReadonlySet<string> | null
}

export const reduceConflictHotspots = (i: HotspotInputs): ConflictHotspots => ({
  window: tally(i.sightings, i.windowSinceMs, i.mainFiles),
  last7d: tally(i.sightings, i.weekSinceMs, i.mainFiles),
  undatedLines: i.undatedLines,
})

/** One alert per hot file: `value` = its reports of the last 7 days. */
export interface ConflictHotspotBreach {
  readonly metric: 'conflictHotspots'
  readonly value: number
  readonly op: '>='
  readonly threshold: number
  readonly file: string
  readonly sharePct: number
  readonly totalReports: number
  readonly windowReports: number
  readonly branches: readonly string[]
}

export function conflictHotspotBreaches(h: ConflictHotspots | null): ConflictHotspotBreach[] {
  if (h === null) return []
  const { reports: min, sharePct: minShare } = CONFLICT_HOTSPOT_THRESHOLD
  const total = h.last7d.reports
  return h.last7d.files
    .filter(f => f.onMain !== false && f.reports >= min && f.reports * 100 >= minShare * total)
    .map(f => ({
      metric: 'conflictHotspots',
      value: f.reports,
      op: '>=',
      threshold: min,
      file: f.file,
      sharePct: f.sharePct,
      totalReports: total,
      windowReports: h.window.files.find(w => w.file === f.file)?.reports ?? 0,
      branches: f.branches,
    }))
}

/** ` file (n of m reports in 7d, p%; k in the window; branches: ...)`: the detail of one alert line. */
export const renderHotspotBreach = (b: ConflictHotspotBreach): string =>
  `${b.file}: ${b.value} of ${b.totalReports} conflict reports in ${HOTSPOT_DAYS}d (${b.sharePct}%), ` +
  `${b.windowReports} in the window; branches: ${b.branches.join(', ')}`

/** Render-only: the top files of a tally, the rest counted (the JSON digest lists them all). */
const RENDER_TOP = 5
function renderTally(t: ConflictTally): string {
  const top = t.files.slice(0, RENDER_TOP) // kovo-cap: render:digest
  const names = top.map(f => `${f.file} (${f.reports}${f.onMain === false ? ', deleted' : ''})`)
  if (t.files.length > top.length) names.push(`+${t.files.length - top.length} more files`)
  return [`${t.reports} reports (${t.unknown} unknown)`, ...names].join(', ')
}

export const renderConflictHotspots = (h: ConflictHotspots): string =>
  `window: ${renderTally(h.window)}; last ${HOTSPOT_DAYS}d: ${renderTally(h.last7d)}; ` +
  `undated lines: ${h.undatedLines}`
