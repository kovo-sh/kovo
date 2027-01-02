/**
 * Enqueue refusal of an unchanged head whose last merge gate failed on a deterministic test.
 *
 * A failed ticket keeps its gate log (`failure.logPath`) in a failure record stamped with the head it failed on
 * (`failure.sha`). Only that head's OWN record is evidence: a re-enqueued repair head carries its earlier head's
 * record (merge-train-batch-size.mts `earlierGateFailure`) until its own gate verdict overwrites it, and a reclaim-
 * exhausted claim fails the ticket without one. Re-enqueueing the SAME head re-runs a gate whose verdict is
 * already known when a failing test file failed deterministically: the runner's FAIL verdict line names the file
 * (`gateFailFile`) and the shard that ran it shows no timing / CPU evidence ANYWHERE in its log section
 * (`isGateTimingLine`: a wall-cap or case timeout, a shard CPU-budget overrun, an open-handle hang, or an isolated
 * retry that passed): on a starved node every failure is a timing flake, whatever its own message says
 * (`spawnSync … ETIMEDOUT`, `test did not finish before its parent`).
 * Shards are the `==== shard <spec> @ <node> (exit …)` sections of a sharded gate log (sharded-gate-run.mts); an
 * unsharded log is one run, so one section. A failing file no shard section names is not refused (the gate decides
 * again). Timing flakes are never refused. The refusal lifts when main changed a
 * failing test since the failure (the fix may have landed there); a new head always passes through.
 */
import { existsSync, readFileSync } from 'node:fs'
import { gateTimeoutFiles, isGateTimingLine } from './kovo-dispatch-unrelated-flake.mts'
import { gitVerdict, trainGit } from './merge-infra-git.mts'
import { readGateFailures } from './gate-failure-naming.mts'
import { gateFailFile } from './merge-train-red-lock.mts'

const ANSI_RE = /\x1b\[[0-9;]*[A-Za-z]/g
/** A shard section's header line (sharded-gate-run.mts `section`, sharded-gate-cross-host-retry.mts). */
const SHARD_SPLIT_RE = /^(?===== shard \S+ @ \S+ \(exit )/m

/**
 * The runs of a gate log, each as its lines: the `==== shard` sections of a sharded gate (its pre-header preamble is
 * no shard's run, so it is dropped), or the whole log of an unsharded gate. Pure.
 */
function shardRuns(log: string): string[][] {
  const parts = log.replace(ANSI_RE, '').split(SHARD_SPLIT_RE)
  const runs = parts.length > 1 ? parts.slice(1) : parts
  return runs.map(r => r.split('\n'))
}

/** Failing test files of a gate log that failed deterministically (sorted; see module doc). Pure. */
function deterministicGateFailures(log: string): string[] {
  const runs = shardRuns(log).map(lines => ({
    failing: new Set(lines.map(gateFailFile).filter((f): f is string => f !== null)),
    starved: lines.some(isGateTimingLine),
  }))
  const failing = new Set(runs.flatMap(r => [...r.failing]))
  // A file only the preamble names is in no run's `failing`, so never refused; one that failed in any starved
  // shard (an original or its cross-host retry) is a timing flake.
  const deterministic = (file: string) => runs.every(r => !r.failing.has(file) || !r.starved)
  return [...failing].filter(deterministic).sort()
}

/**
 * A failed gate log whose failure is timing evidence only: >= 1 failing test file and none failed deterministically
 * (every failing file failed in a shard with `isGateTimingLine` evidence, and every failure names a file). Its speculative-train caller
 * (merge-train-speculative.mts `SPECULATIVE_KEEP`) keeps a candidate stacked on such a head across its re-gate. Pure.
 */
export function timingOnlyGateLog(log: string): boolean {
  const failing = shardRuns(log).some(lines => lines.some(l => gateFailFile(l) !== null))
  if (!failing || readGateFailures(log, 'log').unattributed.length > 0) return false
  return deterministicGateFailures(log).length === 0
}

/** The pre-enqueue failure fields the timing classifier reads (pre-enqueue-check.mts `PreEnqueueFailure`). */
export interface PreEnqueueFailureView {
  readonly reason: string
  readonly detail: string
  readonly failedFiles: readonly string[]
}

/**
 * The failing files of a pre-enqueue `fast-test` failure that is timing evidence only, else null. Pure.
 *
 * The same classifier the gate-log paths use (`gateTimeoutFiles`, built on the `isGateTimingLine` signals: a wall-cap
 * or case timeout, a shard CPU-budget overrun): every failing file must be a timeout file of the failure's output.
 * Any assertion / non-timing line (`gateTimeoutFiles` is empty then), a failing file it does not name, or no failing
 * file at all (a build failure) keeps the failure a verdict. Its one caller is the dispatch flake recheck
 * (kovo-dispatch-auto-merge.mts `preEnqueueFlakeRecheck`): only after the touched-test guard and an isolated retry that
 * found the pool saturated does a timing-only failure become a `load-flake` deferral; pre-enqueue itself never defers it.
 */
export function preEnqueueTimingOnly(failure: PreEnqueueFailureView): readonly string[] | null {
  if (failure.reason !== 'fast-test' || failure.failedFiles.length === 0) return null
  const timing = gateTimeoutFiles(failure.detail)
  return failure.failedFiles.every(f => timing.has(f)) ? failure.failedFiles : null
}

/** The queue-entry fields the refusal reads (merge-train-queue.mjs ticket). */
export interface FailedTicketView {
  readonly branch: string
  readonly sha: string
  readonly state: string
  readonly failure?: {
    /** The head this verdict was recorded on (merge-train-settlement.mts `failureRecord`). */
    readonly sha?: string | null
    readonly logPath?: string | null
    readonly failedMainSha?: string | null
  } | null
}

export interface HeadRefusalIo {
  /** The gate log's text, null when it cannot be read. */
  readonly readLog: (path: string) => string | null
  /** Did main change any of `files` since `fromSha`? (true when git cannot tell: a fault never refuses a head) */
  readonly mainTouched: (fromSha: string, files: readonly string[]) => boolean
}

/** The IO of a checkout at `repo`: the gate log off disk, and `git diff <from> main -- <files>`. */
export function repoRefusalIo(repo: string): HeadRefusalIo {
  return {
    // A pruned log names no test: the gate decides again.
    readLog: path => (existsSync(path) ? readFileSync(path, 'utf8') : null),
    mainTouched: (fromSha, files) => {
      const args = ['diff', '--name-only', fromSha, 'refs/heads/main', '--', ...files]
      // `git diff` (no --exit-code) documents exit 0 only; any other end is no verdict: the gate decides again.
      const r = gitVerdict(trainGit(repo, args, process.env), 'git diff', [0])
      return r.kind !== 'verdict' || r.stdout.trim() !== ''
    },
  }
}

export type HeadRefusal =
  | { readonly kind: 'admitted' }
  | { readonly kind: 'refused'; readonly tests: readonly string[]; readonly line: string }

const ADMITTED: HeadRefusal = Object.freeze({ kind: 'admitted' })
const SHA_RE = /^[0-9a-f]{40}$/

/**
 * The landing a ticket's own head had and lost, else null: red-revert re-opened (or an operator then dropped) the ticket
 * and kept its `landedSha`; a new head clears it. The commit is in main's history while its change is not, so under any
 * branch name it could only settle a NOOP "landing" of the reverted work.
 */
export function revertedLandingOf(ticket: {
  readonly state: string
  readonly landedSha?: string | null
}): string | null {
  const landed = ticket.landedSha ?? ''
  return ticket.state !== 'landed' && SHA_RE.test(landed) ? landed : null
}

/** What to do with a head whose landing was reverted (never "a new branch name"). */
export const revertedHeadAdvice = (holder: string, landedSha: string): string =>
  `this commit landed as ${landedSha.slice(0, 12)} (${holder}) and was reverted; it stays in main's history, so no branch ` +
  `name can land it again; push a new commit that re-applies the change with its fix`

/** Refusal of enqueueing `sha` over `ticket` (see module doc). */
export function sameHeadRefusal(
  ticket: FailedTicketView | null,
  sha: string,
  io: HeadRefusalIo,
): HeadRefusal {
  if (!ticket || ticket.state !== 'failed' || ticket.sha !== sha) return ADMITTED
  // Another head's (or no) verdict says nothing about `sha`: the gate decides again.
  const own = ticket.failure
  if (!own || own.sha !== sha) return ADMITTED
  const logPath = own.logPath
  const log = logPath ? io.readLog(logPath) : null
  const tests = log === null ? [] : deterministicGateFailures(log)
  if (tests.length === 0) return ADMITTED
  const failedMain = own.failedMainSha || ''
  if (SHA_RE.test(failedMain) && io.mainTouched(failedMain, tests)) return ADMITTED
  const line =
    `ENQUEUE_REFUSED_SAME_HEAD branch=${ticket.branch} sha=${sha.slice(0, 12)} tests=${tests.join(',')} ` +
    `reason="head unchanged since its merge gate failed deterministically on ${tests.join(', ')}; ` +
    `push a fix (or land the test's fix on main) before re-enqueueing" log=${logPath}`
  return { kind: 'refused', tests, line }
}

/** The queue-entry fields the re-arm refusal reads (merge-train-queue.mjs ticket). */
export interface RearmTicketView {
  readonly branch: string
  readonly sha: string
  readonly state: string
  readonly failedMainSha: string | null
  /** The head that already spent its one flake re-arm (null: none; a legacy ticket without the field: none). */
  readonly flakeRearmSha: string | null
  /** The main commit this head landed as (kept when red-revert re-opens the ticket); absent on a legacy ticket. */
  readonly landedSha?: string | null
}

/**
 * Why an unchanged head is enqueued: `main-moved` (operator / discovery / repair re-merge: re-arms only once main
 * moves) or `flake-retry` (kernel-branch-flake-retry.mts: a failed head whose only failures were non-kernel tests that
 * passed a cross-host retry re-arms ONCE despite an unmoved main; the head records it in `flakeRearmSha`).
 */
export type RearmRequest = { readonly kind: 'main-moved' } | { readonly kind: 'flake-retry' }
export const MAIN_MOVED_REARM: RearmRequest = Object.freeze({ kind: 'main-moved' })
export const FLAKE_RETRY_REARM: RearmRequest = Object.freeze({ kind: 'flake-retry' })

/** A `flake-retry` request re-arms a failed `sha` that has not spent its one flake re-arm yet. Pure. */
export function flakeRetryRearms(
  ticket: Pick<RearmTicketView, 'sha' | 'state' | 'flakeRearmSha'> | null,
  sha: string,
  request: RearmRequest,
): boolean {
  switch (request.kind) {
    case 'main-moved':
      return false
    case 'flake-retry':
      return (
        !!ticket && ticket.sha === sha && ticket.state === 'failed' && ticket.flakeRearmSha !== sha
      )
    default:
      return assertNever(request)
  }
}

function assertNever(x: never): never {
  throw new Error(`unexpected rearm request: ${JSON.stringify(x)}`)
}

/**
 * Refusal of enqueueing an unchanged head that `enqueueBranch` would leave as is (`enqueued:false`): a retired head
 * (operator drop or a newer slice: `superseded`, `dropped`) or one whose landing was reverted (`revertedLandingOf`)
 * never re-arms, and a failed head re-arms only once main
 * moves past the main it failed on (`failedMainSha`), or once per head on a `flake-retry` request (`flakeRetryRearms`).
 * Saying so before the pre-enqueue check keeps the operator from waiting minutes for a silent no-op. An unknown main or
 * failure main admits (`enqueueBranch` anchors it); a new head always passes through.
 */
export function rearmRefusal(
  ticket: RearmTicketView | null,
  sha: string,
  mainSha: string,
  request: RearmRequest,
): HeadRefusal {
  if (!ticket || ticket.sha !== sha) return ADMITTED
  const reverted = revertedLandingOf(ticket)
  const retired = ticket.state === 'superseded' || ticket.state === 'dropped'
  const failedMain = ticket.failedMainSha || ''
  const mainUnmoved =
    ticket.state === 'failed' &&
    SHA_RE.test(mainSha) &&
    failedMain === mainSha &&
    !flakeRetryRearms(ticket, sha, request)
  if (reverted === null && !retired && !mainUnmoved) return ADMITTED
  const why = retired
    ? `head is ${ticket.state} and a retired head never re-arms`
    : `main has not moved since this head failed (main ${mainSha.slice(0, 12)})`
  const reason =
    reverted === null
      ? `${why}; push a new head or enqueue the commit under a new branch name`
      : revertedHeadAdvice(ticket.branch, reverted)
  const line =
    `ENQUEUE_REFUSED_NOT_REARMED branch=${ticket.branch} sha=${sha.slice(0, 12)} state=${ticket.state} ` +
    `reason="${reason}"`
  return { kind: 'refused', tests: [], line }
}
