/**
 * `merge-queue-daemon.mjs --status`: surface every silent merge-train failure class in one place.
 *
 *   dispatchRejections  — `<state>/dispatch-rejections.jsonl` records (kovo-dispatch brief-lint / heal rejections)
 *                         from the last 24h, newest first; a missing ledger is empty, unparsable lines are counted.
 *   unownedFailed       — `failed` queue entries (any status but DROPPED / HELD_DECISION) whose stream has no live
 *                         owner: no process holds `<queue-state>/repair-claims/<stream>.lock` and no live
 *                         `kovo-dispatch` names the stream via `--stream` or a `--dag` / `--batch` job list.
 *   unpushedMain        — `origin/<base>..<base>` ahead count (after a quiet fetch), flagged only when ahead > 0 and
 *                         no consumer holds the queue lock (a detached consumer merged locally and died / never pushed).
 *   postMergeReviewGaps — queue entries landed in the last 24h that no post-merge review ledger event names.
 *   postMergeReviewBlind — POST_MERGE_REVIEW_BLIND: the newest >= 3 review outcomes are all `review_error`, or an
 *                         `auth_missing` error is newer than the latest `review_done`, or an unreplayed range is
 *                         `review_orphaned` (post-merge-review-ledger reviewBlindness; orphans are ledgered first by
 *                         recordOrphanedReviews); reports the unreplayed errored ranges (`--replay-errors` work list).
 *   postMergeReplayStopped — errored ranges whose auto-replay stopped on a repeated failure signature
 *                         (post-merge-review-replay-stop.mts): blocking until an owner fixes the cause and replays.
 *   strayConsumers      — `merge-train-queue.mjs consume` processes whose parent does not hold the queue lock, or
 *                         reparented to init (ppid 1) for longer than the longest expected batch.
 *   jobDoneHookFailures — `<state>/job-done-hook-failures.jsonl` records (kovo-dispatch `JOB_DONE_HOOK_FAILED`: a
 *                         finished branch whose job-done hook left no result, so it was never merged / enqueued)
 *                         from the last 24h whose branch@sha has no merge-queue ticket yet.
 *
 * Every probe is injectable (`SilentFailureDeps`) so the guard test runs against fixtures in well under 5s.
 */
import { spawnSync } from 'node:child_process'
import { appendFileSync, existsSync, mkdirSync, readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { isEmptyImplementBranch } from './empty-implement-branch.mts'
import { hostSystem, readMacCommands } from './host-counters.mts'
import { OPERATOR_PARKED_STATUSES } from './merge-status.mts'
import { flockHeld, repairClaimPath } from './kovo-dispatch-repair-claim.mts'
import { foldInfraVerdict } from './merge-infra-verdict.mts'
import { resolveKovoStatePath } from './kovo-state-dir.mts'
import {
  liveDispatchOwners,
  liveDispatchOwns,
  readProcessTable,
  type ProcessRow,
} from './merge-train-dispatch-owners.mts'
import { type ReviewBlindness, reviewBlindness } from './post-merge-review-ledger.mts'
import { type ReplayStop, replayStopNote, replayStops } from './post-merge-review-replay-stop.mts'
import { recordOrphanedReviews } from './post-merge-review-writer.mts'

import { DISPATCH_REJECTIONS_FILE } from './dispatch-rejection-ledger.mts'
import { jsonlArchivePath } from './jsonl-rotation.mts'

export { DISPATCH_REJECTIONS_FILE }
export const JOB_DONE_HOOK_FAILURES_FILE = 'job-done-hook-failures.jsonl'
export const SILENT_FAILURE_WINDOW_MS = 24 * 60 * 60 * 1000
/** Longest a single merge-batch cycle (full worker-gate on the merged tree + landing) is expected to run. */
export const LONGEST_EXPECTED_BATCH_MS = 2 * 60 * 60 * 1000
const CONSUMER_SCRIPT = 'merge-train-queue.mjs'

export interface QueueEntryView {
  branch: string
  sha: string
  stream?: string
  state: string
  status: string | null
  reason?: string
  updatedAt: string
}
export interface ConsumerProcessRow {
  readonly pid: number
  readonly ppid: number
  readonly ageMs: number
  readonly args: string
}
export interface GitResult {
  ok: boolean
  out: string
  err: string
}
export interface SilentFailureDeps {
  readonly stateDir: string
  readonly repo: string
  readonly base: string
  readonly entries: readonly QueueEntryView[]
  /** Queue-lock probe from collectStatus: owner pid (null when the lock is free). */
  readonly queueLock: { readonly held: boolean; readonly ownerPid: number | null }
  readonly nowMs: number
  readonly git: (args: readonly string[]) => GitResult
  readonly consumerTable: () => readonly ConsumerProcessRow[]
  readonly dispatchTable: () => readonly ProcessRow[]
  readonly claimHeld: (stream: string) => boolean
}

export interface DispatchRejection {
  ts: string | null
  record: Record<string, unknown>
}
export interface UnownedFailed {
  branch: string
  stream: string
  sha: string
  status: string | null
  reason: string
  updatedAt: string
  ageMs: number
}
export interface UnpushedMain {
  base: string
  ahead: number
  consumerRunning: false
  fetchError: string | null
}
export interface ReviewGap {
  branch: string
  sha: string
  landedAt: string
  reason: string
}
export interface StrayConsumer {
  pid: number
  ppid: number
  ageMs: number
  why: 'parent_not_lock_owner' | 'orphaned_past_longest_batch'
  args: string
}
/** One `JOB_DONE_HOOK_FAILED` row: the finished branch (and its tip) that no merge / enqueue ever saw. */
export interface JobDoneHookFailure {
  ts: string
  stream: string
  branch: string
  /** Branch tip when the hook failed; null when the ref was unreadable on the dispatcher. */
  sha: string | null
  node: string | null
  /** What did not run: `merge` / `--out` / `post-job checks`. */
  skipped: string
}
export interface SilentFailures {
  dispatchRejections: DispatchRejection[]
  dispatchRejectionsMalformed: number
  unownedFailed: UnownedFailed[]
  unpushedMain: UnpushedMain[]
  postMergeReviewGaps: ReviewGap[]
  postMergeLedgerMalformed: number
  /** POST_MERGE_REVIEW_BLIND alarm; null while the post-merge review is not blind. */
  postMergeReviewBlind: PostMergeReviewBlind | null
  /** Errored ranges whose auto-replay stopped on a repeated failure signature (post-merge-review-replay-stop.mts). */
  postMergeReplayStopped: ReplayStop[]
  strayConsumers: StrayConsumer[]
  jobDoneHookFailures: JobDoneHookFailure[]
  jobDoneHookFailuresMalformed: number
  silentFailureCount: number
}

export interface PostMergeReviewBlind {
  why: ReviewBlindness['why']
  /** Ranges whose latest outcome is still `review_error`, and the oldest such error's ts. */
  unreplayedErrored: number
  /** Unreplayed ranges whose review child vanished without an outcome (`review_orphaned`). */
  orphaned: number
  firstErrorAt: string | null
}

const strOrNull = (v: unknown): string | null => (typeof v === 'string' && v ? v : null)

/** Branch-less jobs (`--out` only) are recorded under this placeholder branch. */
const NO_BRANCH = '(no-branch)'

/**
 * kovo-dispatch `JOB_DONE_HOOK_FAILED`: append one dated record (mode 600, branch + its current tip) to the
 * ledger `--status` reads, so a finished branch the hook never merged / enqueued gets an owner. A ledger write
 * failure is reported on `say` (`JOB_DONE_HOOK_FAILED_UNRECORDED`), never swallowed.
 */
export function recordJobDoneHookFailure(
  job: { stream: string; branch: string | null; node: string | null; skipped: string },
  deps: {
    repoRoot: string
    git: (cwd: string, args: string[]) => { code: number; stdout: string }
    env: NodeJS.ProcessEnv
    say: (line: string) => void
  },
): void {
  const tip = job.branch
    ? deps.git(deps.repoRoot, ['rev-parse', '--verify', '-q', `refs/heads/${job.branch}^{commit}`])
    : null
  const sha = tip?.code === 0 ? strOrNull(String(tip.stdout).trim()) : null
  const record = { ts: new Date().toISOString(), ...job, branch: job.branch ?? NO_BRANCH, sha }
  const file = join(resolveKovoStatePath('gate', deps.env), JOB_DONE_HOOK_FAILURES_FILE)
  try {
    mkdirSync(dirname(file), { recursive: true })
    appendFileSync(file, `${JSON.stringify(record)}\n`, { mode: 0o600 })
  } catch (err) {
    const why = err instanceof Error ? err.message : String(err)
    deps.say(
      `[kovo-dispatch] JOB_DONE_HOOK_FAILED_UNRECORDED job=${job.stream} file=${file} (${why})`,
    )
  }
}

type HookGit = (
  cwd: string,
  args: string[],
  timeout?: number,
) => { code: number; stdout: string; stderr?: string }

/**
 * `JOB_DONE_HOOK_FAILED` safety net (the ledger row is kept): an auto-merge implement job whose hook left no
 * result still hands its committed tip to the dispatcher's merge train, whose gate always runs. Only a branch that
 * resolves, moved past its tip when the job was planned (`startTip`; null = the job created it), is not
 * already contained in `main`, and carries own content (empty-implement-branch.mts, the check job-done runs). True = enqueue (`JOB_DONE_HOOK_RECOVERED_ENQUEUE`); false says why not.
 */
export function recoverJobDoneHookFailure(
  job: {
    stream: string
    mode: string
    branch: string | null
    baseSha: string | null
    node: string | null
    deferMerge: boolean
    startTip: string | null
    mergePriority: string | null
  },
  deps: { repoRoot: string; git: HookGit; say: (line: string) => void },
): boolean {
  const { branch } = job
  if (job.mode !== 'implement' || !branch || !job.deferMerge) return false
  const { repoRoot, git } = deps
  const tip = git(repoRoot, ['rev-parse', '--verify', '-q', `refs/heads/${job.branch}^{commit}`])
  const sha = tip.code === 0 ? String(tip.stdout).trim() : ''
  const onMain = () =>
    git(repoRoot, ['merge-base', '--is-ancestor', sha, 'refs/heads/main']).code === 0
  // The same own-content check job-done runs: a tip that only merged main in moved past `startTip` yet is empty.
  // An inconclusive content check (git named no verdict) is neither empty nor enqueued: skipped as `git-fault`.
  const content = () => isEmptyImplementBranch({ ...job, branch }, repoRoot, git).kind
  const contentSkip = (kind: ReturnType<typeof content>) =>
    kind === 'empty' ? 'no-commits' : kind === 'inconclusive' ? 'git-fault' : null
  const skip = !sha
    ? 'unresolved'
    : sha === job.startTip
      ? 'no-commits'
      : onMain()
        ? 'on-main'
        : contentSkip(content())
  const what = `job=${job.stream} branch=${job.branch} sha=${sha.slice(0, 12) || '-'} node=${job.node ?? '-'}`
  if (skip) deps.say(`[kovo-dispatch] JOB_DONE_HOOK_RECOVERY_SKIPPED ${what} reason=${skip}`)
  else
    deps.say(
      `[kovo-dispatch] JOB_DONE_HOOK_RECOVERED_ENQUEUE ${what} priority=${job.mergePriority ?? '-'}`,
    )
  return skip === null
}

/**
 * job-done git runner that never erases a failing `git worktree ...` (the pre-gate / pre-enqueue scratch
 * checkouts, whose callers only see an exit code): the subcommand, exit and stderr reach the dispatch log.
 */
export function gitReportingWorktreeFailures<G extends HookGit>(
  git: G,
  stream: string,
  say: (line: string) => void,
): G {
  const wrapped = (cwd: string, args: string[], timeout?: number) => {
    const r = git(cwd, args, timeout)
    if (r.code !== 0 && args[0] === 'worktree') {
      const stderr =
        String(r.stderr ?? '')
          .trim()
          .split('\n')
          .join(' | ') || '-'
      say(
        `[kovo-dispatch] GIT_WORKTREE_FAILED job=${stream} cmd="git ${args.join(' ')}" exit=${r.code} stderr=${stderr}`,
      )
    }
    return r
  }
  return wrapped as G
}

/**
 * Last-24h `JOB_DONE_HOOK_FAILED` records whose branch@sha has no merge-queue ticket (once a ticket exists the
 * queue owns it). A record without a string stream / branch / skipped / ts is counted malformed, never dropped silently.
 */
function readJobDoneHookFailures(
  stateDir: string,
  nowMs: number,
  entries: readonly QueueEntryView[],
) {
  const file = join(stateDir, JOB_DONE_HOOK_FAILURES_FILE)
  const { list: raw, malformed } = readJsonlWindow([file], nowMs)
  const ticketed = new Set(entries.map(e => `${e.branch}@${e.sha}`))
  const list: JobDoneHookFailure[] = []
  let torn = 0
  for (const { ts, record: r } of raw) {
    const stream = strOrNull(r.stream)
    const branch = strOrNull(r.branch)
    const skipped = strOrNull(r.skipped)
    if (!ts || !stream || !branch || !skipped) {
      torn += 1
      continue
    }
    const sha = strOrNull(r.sha)
    if (sha && ticketed.has(`${branch}@${sha}`)) continue
    list.push({ ts, stream, branch, sha, node: strOrNull(r.node), skipped })
  }
  return { list, malformed: malformed + torn }
}

function recordTs(r: Record<string, unknown>): string | null {
  for (const k of ['ts', 'at', 'timestamp']) if (typeof r[k] === 'string') return r[k] as string
  return null
}

/** The live ledger plus its newest rotated archive (kovo-housekeeping rotation), so a rotation never hides the window. */
export function readDispatchRejections(stateDir: string, nowMs: number) {
  const file = join(stateDir, DISPATCH_REJECTIONS_FILE)
  return readJsonlWindow([jsonlArchivePath(file, 1), file], nowMs)
}

/** Last-24h JSON-object lines of JSONL ledger files, newest first (missing file = empty; bad lines counted). */
function readJsonlWindow(files: readonly string[], nowMs: number) {
  const out: DispatchRejection[] = []
  let malformed = 0
  const lines = files.flatMap(f => (existsSync(f) ? readFileSync(f, 'utf8').split('\n') : []))
  for (const line of lines) {
    if (!line.trim()) continue
    let rec: unknown
    try {
      rec = JSON.parse(line)
    } catch {
      malformed += 1 // counted and printed: a torn line never vanishes silently
      continue
    }
    if (!rec || typeof rec !== 'object' || Array.isArray(rec)) {
      malformed += 1
      continue
    }
    const ts = recordTs(rec as Record<string, unknown>)
    const t = ts === null ? Number.NaN : Date.parse(ts)
    // An undated record cannot be proven stale: surface it rather than drop it.
    if (Number.isFinite(t) && nowMs - t > SILENT_FAILURE_WINDOW_MS) continue
    out.push({ ts, record: rec as Record<string, unknown> })
  }
  out.sort((a, b) => (Date.parse(b.ts ?? '') || Infinity) - (Date.parse(a.ts ?? '') || Infinity))
  return { list: out, malformed }
}

export function findUnownedFailed(deps: SilentFailureDeps): UnownedFailed[] {
  const failed = deps.entries.filter(
    e => e.state === 'failed' && !OPERATOR_PARKED_STATUSES.includes(String(e.status)), // decision-lane owned
  )
  if (!failed.length) return []
  // An unreadable DAG manifest owns only the failed tickets it still has live work for (scoped fail-closed).
  const live = liveDispatchOwners(deps.dispatchTable())
  const out: UnownedFailed[] = []
  for (const e of failed) {
    const stream = e.stream || e.branch.replace(/^agents\//, '')
    if (
      liveDispatchOwns(live, { stream, branch: e.branch, state: e.state }) ||
      deps.claimHeld(stream)
    )
      continue
    const ageMs = deps.nowMs - Date.parse(e.updatedAt)
    out.push({
      branch: e.branch,
      stream,
      sha: e.sha,
      status: e.status,
      reason: e.reason ?? '',
      updatedAt: e.updatedAt,
      ageMs,
    })
  }
  return out
}

export function findUnpushedMain(deps: SilentFailureDeps): UnpushedMain[] {
  const fetch = deps.git(['fetch', '--quiet', 'origin', deps.base])
  const ref = `refs/remotes/origin/${deps.base}`
  if (!deps.git(['rev-parse', '--verify', '--quiet', ref]).ok) return [] // no upstream: nothing to push to
  const count = deps.git(['rev-list', '--count', `${ref}..refs/heads/${deps.base}`])
  if (!count.ok) throw new Error(`unpushedMain: git rev-list failed: ${count.err}`)
  const ahead = Number(count.out)
  if (!(ahead > 0) || deps.queueLock.held) return []
  return [
    {
      base: deps.base,
      ahead,
      consumerRunning: false,
      fetchError: fetch.ok ? null : fetch.err || 'fetch failed',
    },
  ]
}

export function findReviewGaps(deps: SilentFailureDeps) {
  const { records, malformed } = recordOrphanedReviews(deps.stateDir, deps.nowMs)
  const covered = new Set<string>()
  // A landing is covered by exactly one of the ledger's review kinds (started/done/error, or an intentional
  // `review_skipped`); any other kind covers nothing. A review record without a `landed` array is malformed.
  let torn = 0
  for (const r of records) {
    if (
      r.kind !== 'review_started' &&
      r.kind !== 'review_done' &&
      r.kind !== 'review_error' &&
      r.kind !== 'review_skipped'
    )
      continue
    if (Array.isArray(r.landed)) for (const b of r.landed) covered.add(b)
    else torn += 1
  }
  const gaps = deps.entries
    .filter(
      e => e.state === 'landed' && deps.nowMs - Date.parse(e.updatedAt) <= SILENT_FAILURE_WINDOW_MS,
    )
    .filter(e => !covered.has(e.branch))
    .map(e => ({ branch: e.branch, sha: e.sha, landedAt: e.updatedAt, reason: e.reason ?? '' }))
  const b = reviewBlindness(records)
  const stops = replayStops(records)
  const replayStopped = b.errored.flatMap(r => stops.get(r.reviewId) ?? [])
  const blind: PostMergeReviewBlind | null = b.blind
    ? {
        why: b.why,
        unreplayedErrored: b.errored.length,
        orphaned: b.orphaned,
        firstErrorAt: b.errored[0]?.outcomeAt ?? null,
      }
    : null
  return { gaps, malformed: malformed + torn, blind, replayStopped }
}

export function findStrayConsumers(deps: SilentFailureDeps): StrayConsumer[] {
  const out: StrayConsumer[] = []
  for (const p of deps.consumerTable()) {
    const words = p.args.split(/\s+/)
    const at = words.findIndex(w => w.endsWith(CONSUMER_SCRIPT))
    if (at < 0 || words[at + 1] !== 'consume') continue
    if (p.ppid === 1 && p.ageMs > LONGEST_EXPECTED_BATCH_MS)
      out.push({ ...p, why: 'orphaned_past_longest_batch' })
    else if (!deps.queueLock.held || p.ppid !== deps.queueLock.ownerPid)
      out.push({ ...p, why: 'parent_not_lock_owner' })
  }
  return out
}

export function collectSilentFailures(deps: SilentFailureDeps): SilentFailures {
  const rej = readDispatchRejections(deps.stateDir, deps.nowMs)
  const unownedFailed = findUnownedFailed(deps)
  const unpushedMain = findUnpushedMain(deps)
  const review = findReviewGaps(deps)
  const strayConsumers = findStrayConsumers(deps)
  const hooks = readJobDoneHookFailures(deps.stateDir, deps.nowMs, deps.entries)
  const lists = [
    ...[rej.list, unownedFailed, unpushedMain, review.gaps, review.replayStopped],
    ...[strayConsumers, hooks.list],
  ]
  return {
    dispatchRejections: rej.list,
    dispatchRejectionsMalformed: rej.malformed,
    unownedFailed,
    unpushedMain,
    postMergeReviewGaps: review.gaps,
    postMergeLedgerMalformed: review.malformed,
    postMergeReviewBlind: review.blind,
    postMergeReplayStopped: review.replayStopped,
    strayConsumers,
    jobDoneHookFailures: hooks.list,
    jobDoneHookFailuresMalformed: hooks.malformed,
    silentFailureCount:
      lists.reduce((n, l) => n + l.length, 0) +
      rej.malformed +
      review.malformed +
      hooks.malformed +
      (review.blind ? 1 : 0),
  }
}

const age = (ms: number) =>
  ms >= 3_600_000 ? `${(ms / 3_600_000).toFixed(1)}h` : `${Math.round(ms / 60_000)}m`

/** One human line per non-empty category (plus malformed-ledger lines); empty when nothing is wrong. */
export function silentFailureLines(s: SilentFailures): string[] {
  const lines: string[] = []
  if (s.dispatchRejections.length) {
    const what = s.dispatchRejections.map(r => {
      const rec = r.record
      const tag = [rec.stream, rec.reason ?? rec.code].filter(x => typeof x === 'string').join(':')
      const n = Array.isArray(rec.findings) ? ` findings=${rec.findings.length}` : ''
      return `${tag || 'record'}@${r.ts ?? 'undated'}${n}`
    })
    lines.push(
      `  SILENT dispatch_rejections(24h): ${s.dispatchRejections.length} — ${what.join(', ')}`,
    )
  }
  if (s.dispatchRejectionsMalformed)
    lines.push(
      `  SILENT dispatch_rejections ledger: ${s.dispatchRejectionsMalformed} unparsable line(s)`,
    )
  if (s.unownedFailed.length) {
    const what = s.unownedFailed.map(e => `${e.branch} [${e.status}, ${age(e.ageMs)}]`)
    lines.push(`  SILENT unowned_failed: ${what.join(', ')}`)
  }
  for (const u of s.unpushedMain) {
    const fetch = u.fetchError ? ` (fetch failed: ${u.fetchError})` : ''
    lines.push(
      `  SILENT unpushed_main: ${u.base} is ${u.ahead} commit(s) ahead of origin and no consumer is running${fetch}`,
    )
  }
  if (s.postMergeReviewGaps.length) {
    const what = s.postMergeReviewGaps.map(g => `${g.branch}@${g.landedAt}`)
    lines.push(`  SILENT post_merge_review_gaps: ${what.join(', ')}`)
  }
  if (s.postMergeLedgerMalformed)
    lines.push(
      `  SILENT post_merge_review ledger: ${s.postMergeLedgerMalformed} unparsable line(s)`,
    )
  const blind = s.postMergeReviewBlind
  if (blind)
    lines.push(
      `  SILENT POST_MERGE_REVIEW_BLIND: ${blind.why.join('+')} unreplayed_errored=${blind.unreplayedErrored}` +
        ` orphaned=${blind.orphaned}` +
        ` first=${blind.firstErrorAt ?? '-'} (replay: node scripts/check-post-merge-review.mts --replay-errors)`,
    )
  for (const r of s.postMergeReplayStopped)
    lines.push(`  SILENT post_merge_review_replay_stopped: ${r.reviewId} ${replayStopNote(r)}`)
  if (s.strayConsumers.length) {
    const what = s.strayConsumers.map(
      c => `pid=${c.pid} ppid=${c.ppid} age=${age(c.ageMs)} ${c.why}`,
    )
    lines.push(`  SILENT stray_consumers: ${what.join(', ')}`)
  }
  if (s.jobDoneHookFailures.length) {
    const what = s.jobDoneHookFailures.map(
      h =>
        `${h.branch}@${h.sha ? h.sha.slice(0, 12) : 'unknown-sha'} [stream=${h.stream}` +
        `${h.node ? ` node=${h.node}` : ''}, ${h.skipped} did not run, ${h.ts}]`,
    )
    lines.push(`  SILENT job_done_hook_failed(24h): ${what.join(', ')}`)
  }
  if (s.jobDoneHookFailuresMalformed)
    lines.push(
      `  SILENT job_done_hook_failed ledger: ${s.jobDoneHookFailuresMalformed} unparsable line(s)`,
    )
  return lines
}

/**
 * `ps` rows (pid, ppid, elapsed seconds, full args); a missing/failed `ps` is a hard error, never an empty table. Both
 * systems print the arguments joined, so a path with a space reads the same on both: its last word still names the script.
 */
export function readConsumerTable(): ConsumerProcessRow[] {
  if (hostSystem() === 'darwin') return macConsumerTable()
  const r = spawnSync('ps', ['-eo', 'pid=,ppid=,etimes=,args='], {
    encoding: 'utf8',
    maxBuffer: 32 * 1024 * 1024,
  })
  if (r.error || r.status !== 0)
    throw new Error(`strayConsumers: ps failed: ${r.error?.message ?? r.stderr}`)
  const rows: ConsumerProcessRow[] = []
  for (const line of r.stdout.split('\n')) {
    const m = /^\s*(\d+)\s+(\d+)\s+(\d+)\s+(.*)$/.exec(line)
    if (m && m[4].includes(CONSUMER_SCRIPT))
      rows.push({ pid: Number(m[1]), ppid: Number(m[2]), ageMs: Number(m[3]) * 1000, args: m[4] })
  }
  return rows.filter(p => p.pid !== process.pid)
}

function macConsumerTable(): ConsumerProcessRow[] {
  let table: ReturnType<typeof readMacCommands>
  try {
    table = readMacCommands()
  } catch (err) {
    throw new Error(`strayConsumers: ps failed: ${(err as Error).message}`, { cause: err })
  }
  return [...table].flatMap(([pid, p]) =>
    p.own && pid !== process.pid && p.args.includes(CONSUMER_SCRIPT)
      ? [{ pid, ppid: p.ppid, ageMs: p.ageSec * 1000, args: p.args }]
      : [],
  )
}

/** Production deps (real fs/ps/git); every lock probe is read-only (`flockHeld`). */
export function defaultSilentFailureDeps(o: {
  stateDir: string
  repo: string
  base: string
  entries: readonly QueueEntryView[]
  queueLock: { held: boolean; ownerPid: number | null }
}): SilentFailureDeps {
  return {
    ...o,
    nowMs: Date.now(),
    git: args => {
      const r = spawnSync('git', ['-C', o.repo, ...args], { encoding: 'utf8', timeout: 30_000 })
      return {
        ok: r.status === 0,
        out: (r.stdout || '').trim(),
        err: (r.stderr || r.error?.message || '').trim(),
      }
    },
    consumerTable: readConsumerTable,
    dispatchTable: () => readProcessTable(),
    // Read-only /proc/locks probe: never takes the repair claim it checks (a probe-acquire rewrote the holder's
    // `.owner` and refused a concurrent wait=0 claim). An unreadable lock table reads as held (never "unowned").
    claimHeld: stream =>
      foldInfraVerdict(flockHeld(repairClaimPath(stream)), {
        conclusive: (busy: boolean) => busy,
        inconclusive: () => true,
      }),
  }
}
