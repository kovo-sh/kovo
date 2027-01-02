/**
 * The orphan-repair brief of a non-gate failure (merge-train-orphan-sweep.mts `prepareJob`): the ticket's status,
 * reason, failing checks / tests / conflict files, its kernel-lane files and a clipped merge-log tail. A head its
 * pre-queue check refused has no merge log: the brief lists that check's ledgered facts (`refusedHeadVerdict`) instead.
 */
import { readFileSync } from 'node:fs'
import { clipBytes } from './kovo-dispatch-compact-output.mts'
import { repairFailureFingerprint } from './kovo-dispatch-repair-brief.mts'
import { withoutInventoryLines } from './merge-gate-phases.mts'
import { redact } from './log-redact.mts'
import { REVERTED_RED_STATUS } from './merge-train-red-revert.mts'
import { generatedRawFactsLine } from './raw-facts-justification.mts'
import type { PreEnqueueFailedVerdict } from './pre-enqueue-deferral.mts'
import { neutralizeBriefWording } from './worker-brief-neutral.mts'
import type { QueueEntry } from './merge-train-orphan-sweep.mts'

const LOG_TAIL_LINES = 60
const clipLine = (line: string) => redact(clipBytes(line))
const errCode = (err: unknown) => (err as NodeJS.ErrnoException).code ?? ''
const errText = (err: unknown) => (err instanceof Error ? err.message : String(err))

/**
 * The repair brief's merge-log excerpt: inventory lines dropped, the last lines each clipped to LINE_MAX_BYTES, then
 * redacted (home paths, secrets, ANSI) so the brief lint's home-path rule never refuses the repair job.
 */
export function orphanRepairLogTail(logPath: string | null): string {
  if (!logPath) return ''
  try {
    // Inventory lines can each be hundreds of KB; clipped lines keep the brief under the dispatcher's prompt cap.
    return withoutInventoryLines(readFileSync(logPath, 'utf8'))
      .split('\n')
      .slice(-LOG_TAIL_LINES)
      .map(clipLine)
      .join('\n')
      .trim()
  } catch (err) {
    return redact(`(merge log unreadable: ${errCode(err) || errText(err)})`)
  }
}

const fenced = (label: string, body: string) => [`${label}:`, '```', body, '```', '']

/** The pre-queue check's log path, first error and output tail, each only when its verdict row has it. */
function preEnqueueSections(v: PreEnqueueFailedVerdict): string[] {
  const error = v.firstError?.trim().split('\n') ?? []
  const more = error.length - LOG_TAIL_LINES
  const shown = [
    ...error.slice(0, LOG_TAIL_LINES).map(clipLine),
    ...(more > 0 ? [`(${more} more lines)`] : []),
  ].join('\n')
  const tail = v.detail?.trim().split('\n').slice(-LOG_TAIL_LINES).map(clipLine).join('\n')
  return [
    ...(v.log ? [`Pre-queue check log: ${redact(v.log.replace(/^log=/, ''))}`, ''] : []),
    ...(shown ? fenced('First error', shown) : []),
    ...(tail ? fenced('Pre-queue check log tail', tail) : []),
  ]
}

/** Repair brief for one orphaned failure record (status, reason, failing tests, conflict files, log tail). */
export function buildOrphanRepairBrief(
  entry: QueueEntry,
  {
    tail,
    kernelFiles,
    preEnqueue,
  }: {
    tail: string
    kernelFiles: readonly string[]
    /** The pre-queue check that refused this head; null for every other failure. */
    preEnqueue: PreEnqueueFailedVerdict | null
  },
): string {
  const summary = redact(entry.failure?.summary || entry.reason || '')
  const fp = repairFailureFingerprint({
    detail: entry.status,
    merge: { line: summary, summary: tail },
  })
  const list = (label: string, xs: readonly string[]) =>
    xs.length ? [`${label}:`, ...xs.map(x => `- ${x}`), ''] : []
  const checks = new Set([...(preEnqueue ? [preEnqueue.reason] : []), ...fp.checks])
  const tests = new Set([...(preEnqueue?.failedFiles.map(redact) ?? []), ...fp.tests])
  const checkSections = preEnqueue ? preEnqueueSections(preEnqueue) : []
  const brief = [
    `# Orphan auto-repair: ${entry.branch} (stream ${entry.stream}) @ ${entry.sha}`,
    '',
    generatedRawFactsLine('repair'),
    '',
    `The merge train marked this branch \`${entry.status}\` and no live dispatcher owns the stream.`,
    `Reason: ${summary || '(none recorded)'}`,
    `Failed on main: ${entry.failedMainSha || '(unknown)'}; merge log: ${entry.logPath ? redact(entry.logPath) : '(none)'}`,
    '',
    ...list('Failing checks', [...checks]),
    ...list('Failing tests', [...tests]),
    ...list('Conflict files', fp.conflicts),
    ...list('Kernel files in diff (R3-05 lane)', kernelFiles),
    ...checkSections,
    ...(tail || checkSections.length === 0
      ? fenced('Merge log tail', tail || '(no log captured)')
      : []),
    "Merge `main` into your assigned branch, fix ONLY what this failure needs (keep the stream's intent and",
    'file lease), re-run the targeted checks locally, then commit. Do not push or merge.',
    ...(entry.status === REVERTED_RED_STATUS
      ? [
          'Main reverted this landing: after merging `main`, re-apply it with `git revert <revert sha>`',
          '(named in the reason above), then fix the failing tests.',
        ]
      : []),
  ].join('\n')
  // The per-job lint allowance only applies inside dispatch: neutralize the log excerpt here.
  return neutralizeBriefWording(brief)
}
