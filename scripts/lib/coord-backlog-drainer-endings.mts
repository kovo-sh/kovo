/**
 * Settle claimed rows from the dispatcher's outcomes. A landed or unnecessary fix closes the row. An empty transient
 * exit reopens it, as do requests for more files and kernel refusals with instructions for the next try.
 */
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import {
  type BacklogItem,
  briefSource,
  doneItems,
  dropItem,
  releaseItems,
} from './coord-backlog.mts'
import { CLAIMED_BY } from './coord-backlog-drainer.mts'
import { briefItem, neutralizeSecurityBriefText } from './coord-backlog-drainer-brief.mts'
import { type DagSummaryRow, neverRan } from './coord-backlog-drainer-requeue.mts'
import { REQUEUE_POLICY } from './coord-backlog-drainer-wait.mts'
import { authorRejectNote } from './kernel-reject-findings.mts'
import { reviewRejectsDir, savedRejects } from './kernel-review-reject-log.mts'
import { fileInLease } from './kovo-dispatch-greening.mjs'
import { parseJobLog, readJobLog, readJobResult } from './kovo-dispatch-job-log.mts'
import { decideLeaseWiden } from './kovo-dispatch-lease-widen.mts'
import { commitInHistory, spawnGitRun } from './landed-on-main.mts'
import { writeGeneratedBrief } from './log-redact.mts'
import { assertNever, INFRA_FAULT_EXIT } from './merge-infra-verdict.mts'
import {
  ALREADY_ON_MAIN_DETAIL,
  citedBeforeBase,
  noCommitsKindOfDetail,
} from './no-commits-outcome.mts'

const REVIEW_MOD = new URL('./kovo-dispatch-kernel-review.mjs', import.meta.url).href
const { KERNEL_REVIEW_FAILED } = (await import(REVIEW_MOD)) as { KERNEL_REVIEW_FAILED: string }

const BRIEFS_DIR = 'coord-backlog-briefs'
const LOG_LINE = /^\[kovo-dispatch\] LOG path=(.+)$/m

/** `log` is the most exact one there is: that of the job, else of its dispatch. */
export type Ending = { readonly log: string } & (
  | { readonly kind: 'nothing_to_change'; readonly reason: string }
  | { readonly kind: 'already_on_main'; readonly sha: string }
  | { readonly kind: 'retry' }
  | { readonly kind: 'needs_files'; readonly added: readonly string[] }
  | { readonly kind: 'kernel_refused'; readonly report: string; readonly brief: NextBrief }
  | { readonly kind: 'needs_person'; readonly reason: string }
)
interface NextBrief {
  readonly path: string
  readonly text: string
}

/** The end of a job as its dispatch tells it: its summary row, and the output with its path. */
export interface JobEnd {
  readonly row: DagSummaryRow
  readonly output: string
  readonly outputPath: string
}
interface Where {
  readonly env: Record<string, string | undefined>
  readonly repoDir: string
  readonly stateDir: string
}

/** The LOG field of the job's last `STREAM | MODE | ... | LOG` row. */
function jobLogIn(text: string, stream: string): string | null {
  const row = text.split('\n').findLast(line => line.startsWith(`${stream} | implement | `))
  const log = row?.split(' | ').at(-1)?.trim()
  return log === undefined || log === '-' ? null : log
}

/** The short output of a dispatch can leave the job's row out; its full transcript never does. */
function jobLogOf(stream: string, output: string): string | null {
  const own = jobLogIn(output, stream)
  const transcript = LOG_LINE.exec(output)?.[1]
  if (own !== null || transcript === undefined) return own
  try {
    return jobLogIn(readFileSync(transcript, 'utf8'), stream)
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return null // cleaned up since
    throw err
  }
}

type Refusal = { readonly report: string; readonly brief: NextBrief } | { readonly why: string }

/**
 * The newest saved refusal, in a brief for the next try: a worker elsewhere cannot read the report itself. One the brief
 * quotes already was answered by this try, so this end has another cause. The tries are those of any refused merge.
 */
function refusalOf(item: BacklogItem, o: Where): Refusal {
  const dir = reviewRejectsDir(o.env)
  const saved = dir === null ? [] : savedRejects(dir, stream => stream === item.id)
  const newest = saved.at(-1)
  if (dir === null || newest === undefined) return { why: 'no saved review report' }
  const source = briefSource(briefItem(item))
  const before = source.kind === 'file' ? readFileSync(source.path, 'utf8') : source.text
  const quoted = saved.filter(note => before.includes(note.name))
  if (quoted.includes(newest)) return { why: `no review report newer than ${newest.name}` }
  if (quoted.length >= REQUEUE_POLICY.maxTransientRetries)
    return { why: `refused again after ${quoted.length} tries that knew why` }
  const report = join(dir, newest.name)
  const text = [
    before.trimEnd(),
    '',
    '## The kernel review refused the last try',
    '',
    `Report: \`${report}\`. The branch \`agents/${item.id}\` holds that try. Fix what the report names, and pin it`,
    'with a test. Kernel changes require a `Fixes:` trailer naming its ticket ID (R3-05 review).',
    '',
    neutralizeSecurityBriefText(authorRejectNote(newest.text)),
    '',
  ].join('\n')
  return { report, brief: { path: join(o.stateDir, BRIEFS_DIR, newest.name), text } }
}

function citedLanding(detail: string, repoDir: string): string | null {
  const citation = citedBeforeBase(detail)
  if (citation === null) return null
  return commitInHistory(
    citation.claim,
    [citation.base, 'refs/remotes/origin/main'],
    spawnGitRun(repoDir),
  )
}

function noResultOrRescuedCommit(jobLog: string | null): boolean {
  if (jobLog === null) return true
  const log = readJobLog(jobLog)
  if (log.kind === 'unreadable') return false
  const { resultText, rescue } = parseJobLog(log.text)
  return resultText === null && !rescue?.committed
}

/** Names the end of the job of `item`. It reads logs and reports, and writes nothing. */
export function endingOf(item: BacklogItem, end: JobEnd, o: Where): Ending {
  const { detail, exit, status } = end.row
  const jobLog = jobLogOf(item.id, end.output)
  const log = jobLog ?? end.outputPath
  const person = (reason = `${status} exit ${exit}: ${detail}`): Ending => ({
    kind: 'needs_person',
    reason,
    log,
  })
  if (detail === KERNEL_REVIEW_FAILED) {
    const refusal = refusalOf(item, o)
    if ('why' in refusal) return person(`${detail}: ${refusal.why}`)
    return { kind: 'kernel_refused', ...refusal, log }
  }
  const outcome = noCommitsKindOfDetail(detail)
  switch (outcome) {
    case 'already_on_main':
      return { kind: 'nothing_to_change', reason: ALREADY_ON_MAIN_DETAIL, log }
    case 'non_repro_or_fp_guard':
    case 'unverified':
      // Only the worker says so. That is not enough to close what holds a release back.
      return item.defect === 'wrong_confirmation'
        ? person(detail)
        : { kind: 'nothing_to_change', reason: detail, log }
    case 'blocked_lease': {
      const asked = { stream: item.id, mode: 'implement', detail, log: jobLog }
      const deps = { repo: o.repoDir, readResult: readJobResult, inLease: fileInLease }
      const wider = decideLeaseWiden(asked, item.files, deps)
      if (wider.kind === 'widen') return { kind: 'needs_files', added: wider.added, log }
      return person(`${detail} (${wider.kind}${'reason' in wider ? `: ${wider.reason}` : ''})`)
    }
    case 'empty_unexpected': {
      const sha = citedLanding(detail, o.repoDir)
      return sha === null ? person() : { kind: 'already_on_main', sha, log }
    }
    case null:
      if (
        exit === String(INFRA_FAULT_EXIT) &&
        !neverRan(end.row) &&
        noResultOrRescuedCommit(jobLog)
      )
        return { kind: 'retry', log }
      return person()
    case 'blocked_missing_prereq':
      return person()
    default:
      return assertNever(outcome)
  }
}

/** The rows after `ending` of the drainer's claim `id`; null when nothing moves. A new brief is on disk before its row. */
export function settleEnding(
  items: readonly BacklogItem[],
  id: string,
  ending: Ending,
  now: string,
): BacklogItem[] | null {
  const row = items.find(i => i.id === id)
  if (row?.status !== 'claimed' || row.claimedBy !== CLAIMED_BY) return null
  const reopen = (change: (item: BacklogItem) => Partial<BacklogItem>) =>
    releaseItems(items, [id], CLAIMED_BY, now).items.map(i =>
      i.id === id ? { ...i, ...change(i) } : i,
    )
  switch (ending.kind) {
    case 'nothing_to_change': {
      const why = `Nothing to change: ${ending.reason} (log: ${ending.log})`
      return items.map(i => (i === row ? dropItem(i, why, now) : i))
    }
    case 'already_on_main':
      return doneItems(items, [id], ending.sha, now).items
    case 'retry':
      return releaseItems(items, [id], CLAIMED_BY, now).items
    case 'needs_files':
      return reopen(i => ({ files: [...new Set([...i.files, ...ending.added])].sort() }))
    case 'kernel_refused':
      writeGeneratedBrief(ending.brief.path, ending.brief.text)
      return reopen(() => ({ briefPath: ending.brief.path }))
    case 'needs_person':
      return null
    default:
      return assertNever(ending)
  }
}
