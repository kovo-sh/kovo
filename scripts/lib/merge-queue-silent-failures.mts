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
 *                         `auth_missing` error is newer than the latest `review_done` (post-merge-review-ledger
 *                         reviewBlindness); reports the unreplayed errored ranges (`--replay-errors` work list).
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
import { repairClaimPath } from './kovo-dispatch-repair-claim.mts'
import { resolveKovoStatePath } from './kovo-state-dir.mts'
import {
  liveDispatchStreams,
  readProcessTable,
  type ProcessRow,
} from './merge-train-orphan-sweep.mts'
import {
  type ReviewBlindness,
  ledgerPath,
  readLedger,
  reviewBlindness,
} from './post-merge-review-ledger.mts'

export const DISPATCH_REJECTIONS_FILE = 'dispatch-rejections.jsonl'
export const JOB_DONE_HOOK_FAILURES_FILE = 'job-done-hook-failures.jsonl'
export const SILENT_FAILURE_WINDOW_MS = 24 * 60 * 60 * 1000
/** Longest a single merge-batch cycle (full worker-gate on the merged tree + landing) is expected to run. */
export const LONGEST_EXPECTED_BATCH_MS = 2 * 60 * 60 * 1000
/** Parked statuses a human/decision lane owns on purpose: never an unowned silent failure. */
const PARKED_ON_PURPOSE: readonly string[] = Object.freeze(['DROPPED', 'HELD_DECISION'])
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
  strayConsumers: StrayConsumer[]
  jobDoneHookFailures: JobDoneHookFailure[]
  jobDoneHookFailuresMalformed: number
  silentFailureCount: number
}

export interface PostMergeReviewBlind {
  why: ReviewBlindness['why']
  /** Ranges whose latest outcome is still `review_error`, and the oldest such error's ts. */
  unreplayedErrored: number
  firstErrorAt: string | null
}

/** `<gate state>/dispatch-rejections.jsonl` for `env` (kovo-state-dir `gate` location, as `--status`). */
export function dispatchRejectionsPath(env: NodeJS.ProcessEnv = process.env): string {
  return join(resolveKovoStatePath('gate', env), DISPATCH_REJECTIONS_FILE)
}

/** Append one dated rejection record (mode 600) so `merge-queue-daemon --status` surfaces it; returns the path. */
export function appendDispatchRejection(
  record: Record<string, unknown>,
  env: NodeJS.ProcessEnv = process.env,
): string {
  const file = dispatchRejectionsPath(env)
  mkdirSync(dirname(file), { recursive: true })
  const ts = typeof record.ts === 'string' ? record.ts : new Date().toISOString()
  appendFileSync(file, `${JSON.stringify({ ...record, ts })}\n`, { mode: 0o600 })
  return file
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
  const { list: raw, malformed } = readJsonlWindow(file, nowMs)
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

export function readDispatchRejections(stateDir: string, nowMs: number) {
  return readJsonlWindow(join(stateDir, DISPATCH_REJECTIONS_FILE), nowMs)
}

/** Last-24h JSON-object lines of a JSONL ledger, newest first (missing file = empty; bad lines counted). */
function readJsonlWindow(file: string, nowMs: number) {
  const out: DispatchRejection[] = []
  let malformed = 0
  if (!existsSync(file)) return { list: out, malformed }
  for (const line of readFileSync(file, 'utf8').split('\n')) {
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
    e => e.state === 'failed' && !PARKED_ON_PURPOSE.includes(String(e.status)),
  )
  if (!failed.length) return []
  const live = liveDispatchStreams(deps.dispatchTable())
  // An unreadable DAG manifest is an unknown owner: it may own any stream, so nothing is reported unowned.
  if (live.unknown.length) return []
  const out: UnownedFailed[] = []
  for (const e of failed) {
    const stream = e.stream || e.branch.replace(/^agents\//, '')
    if (live.streams.has(stream) || deps.claimHeld(stream)) continue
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
  const { records, malformed } = readLedger(ledgerPath(deps.stateDir))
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
  const blind: PostMergeReviewBlind | null = b.blind
    ? {
        why: b.why,
        unreplayedErrored: b.errored.length,
        firstErrorAt: b.errored[0]?.outcomeAt ?? null,
      }
    : null
  return { gaps, malformed: malformed + torn, blind }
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
  const lists = [rej.list, unownedFailed, unpushedMain, review.gaps, strayConsumers, hooks.list]
  return {
    dispatchRejections: rej.list,
    dispatchRejectionsMalformed: rej.malformed,
    unownedFailed,
    unpushedMain,
    postMergeReviewGaps: review.gaps,
    postMergeLedgerMalformed: review.malformed,
    postMergeReviewBlind: review.blind,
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
        ` first=${blind.firstErrorAt ?? '-'} (replay: node scripts/check-post-merge-review.mts --replay-errors)`,
    )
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

/** `ps` rows (pid, ppid, elapsed seconds, full args); a missing/failed `ps` is a hard error, never an empty table. */
export function readConsumerTable(): ConsumerProcessRow[] {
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

/** Production deps (real fs/ps/git); `acquireLock` is the queue flock probe (released immediately). */
export function defaultSilentFailureDeps(o: {
  stateDir: string
  repo: string
  base: string
  entries: readonly QueueEntryView[]
  queueLock: { held: boolean; ownerPid: number | null }
  acquireLock: (lockPath: string, waitSeconds: number) => { release(): void } | null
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
    claimHeld: stream => {
      const lock = o.acquireLock(repairClaimPath(stream), 0)
      if (!lock) return true
      lock.release()
      return false
    },
  }
}
