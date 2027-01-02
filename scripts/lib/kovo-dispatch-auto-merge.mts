/**
 * kovo-dispatch auto-merge default (AUTO-MERGE-DEFAULT -> a): `implement` jobs land through the ONE merge
 * train unless the caller opts out with `--hold` (CLI) or `"hold": true` / `"autoMerge": false` (per DAG
 * job). `--auto-merge` / `"autoMerge": true` stay accepted as no-ops. research / review / ops never merge
 * (buildJobPlan gates merge wiring on `implement`); `--dry-run` never spawns.
 *
 * Kernel lane (fail closed, never relying on merge-batch alone): a kernel-touching branch that would land
 * on main or on a `--target-branch` integration branch needs the R3-05 `--kernel-review` chain; `--allow-kernel` alone yields KERNEL_REVIEW_REQUIRED.
 *
 * Merge-train priority lane: `--merge-priority critical|high|normal|low` (DAG job field `"mergePriority"`)
 * becomes the enqueued ticket's `priority` (scripts/lib/merge-train-priority.mts). Fix-forwards that repair main
 * (post-merge P0 auto-dispatch, ci-auto-heal) pass `critical`; flagship council cutover streams pass `high`;
 * background recall / bug-hunt streams may pass `low`. Unset enqueues with no priority, so the queue's default
 * (`normal`) applies and a ticket an operator already raised keeps its lane.
 *
 * Pre-enqueue flake recheck (TURN-KILLER-WAVE2: a): a `PRE_ENQUEUE_FAIL reason=fast-test` whose failing test
 * files (<= FLAKE_RECHECK_FILE_THRESHOLD, all outside the branch's own changed files) pass when re-run once in
 * isolation ($0 `node --test <files>` on a scratch checkout of the same main+tip merge; on a pool remote when
 * `local` is disabled, job-done-offload.mts) is a transient flake:
 * log PRE_ENQUEUE_FLAKE_RECOVERED and enqueue instead of spawning AUTO_REPAIR. Every other case (tsc / conflict
 * / trailer failures, touched or unknown branch files, a repeat failure, an unrunnable retry) keeps the failure.
 * A capacity miss (`pick: pool_saturated`) is a wait, not a verdict: the retry's placement is re-picked through
 * post-job-capacity-wait.mts (budget = the retry's own FLAKE_RECHECK_TIMEOUT_MS) and runs once placed; only a retry
 * that ran and failed is `still-failing`. A spent wait is `capacity-timeout` (still no enqueue, fail closed), ledgered
 * as a `flake_recheck_capacity_timeout` row in `<state>/dispatch-rejections.jsonl`, unless every failing file was a
 * pure timing miss with zero assertion failures (merge-train-head-refusal `preEnqueueTimingOnly`, the one owner of that
 * pre-enqueue timing predicate): that spent wait under a measured saturated
 * pool is a `load-flake` (DEVEX-FRICTION-FIX b), re-gated by the merge train instead of an AUTO_REPAIR session.
 */

import { spawnSync as nodeSpawnSync, type SpawnSyncReturns } from 'node:child_process'
import { existsSync } from 'node:fs'
import { join } from 'node:path'
import { BranchChangesError, branchOwnChanges } from './dispatch-branch-changes.mts'
import { appendDispatchRejection } from './dispatch-rejection-ledger.mts'
import {
  foldUnplacedJobDoneHeavy,
  type JobDoneHeavyPlacer,
  jobDoneHeavyPlacer,
} from './job-done-offload.mts'
import { TICKET_PRIORITIES, type TicketPriority } from './merge-train-priority.mts'
import { resolveTicketDrum } from './merge-train-drum.mts'
import { resolveKovoStatePath, resolveMergeTrainQueueDir } from './kovo-state-dir.mts'
import { mergedCommit, type PreEnqueueResult } from './pre-enqueue-check.mts'
import { preEnqueueTimingOnly } from './merge-train-head-refusal.mts'
import { firstNodeTestFailure } from './node-test-first-failure.mts'
import { recordFlakeRecheckError, recordFlakeRecheckOutcome } from './pre-enqueue-deferral.mts'
import { formatWorktreeAddFailure, withScratchWorktree } from './with-scratch-worktree.mts'

export const HOLD_FLAG = '--hold'
export const KERNEL_REVIEW_REQUIRED = 'KERNEL_REVIEW_REQUIRED'

export const MERGE_PRIORITY_FLAG = '--merge-priority'

type UsageErrorCtor = new (message: string) => Error

/** Validate a `--merge-priority` / `"mergePriority"` value at parse time (unknown values are usage errors). */
export function parseMergePriority(
  raw: unknown,
  where: string,
  UsageError: UsageErrorCtor,
): TicketPriority {
  const legal: readonly unknown[] = TICKET_PRIORITIES
  if (legal.includes(raw)) return raw as TicketPriority
  throw new UsageError(
    `${where} must be one of ${TICKET_PRIORITIES.join('|')} (got ${JSON.stringify(raw)})`,
  )
}

/**
 * DAG job field `"drum": "<id>"` (TOC-SYSTEMS-V2: b): the value-stream drum the job's ticket feeds
 * (merge-train-drum.mts). Only a job whose declared merge lane (`mergePriority`, else `priority`) is `high` may
 * carry it; anything else is a usage error (the queue's enqueue rejects it too). `undefined` = no drum.
 */
export function parseDagDrum(
  raw: unknown,
  mergeLane: TicketPriority | undefined,
  where: string,
  UsageError: UsageErrorCtor,
): string | undefined {
  if (raw === undefined) return undefined
  try {
    const tag = resolveTicketDrum(raw, mergeLane ?? 'normal', null)
    if (tag.kind === 'feeds') return tag.drumId
  } catch (err) {
    throw new UsageError(`${where}: ${(err as Error).message}`)
  }
  throw new UsageError(`${where}: drum must be a drum id string (got ${JSON.stringify(raw)})`)
}

/** CLI: effective auto-merge (default on). `--hold` + `--auto-merge` is a contradiction, not a precedence rule. */
export function resolveCliAutoMerge(
  flags: { hold: boolean; autoMerge: boolean },
  UsageError: UsageErrorCtor,
): boolean {
  if (flags.hold && flags.autoMerge)
    throw new UsageError(`${HOLD_FLAG} cannot be combined with --auto-merge`)
  return !flags.hold
}

/**
 * DAG node: per-job auto-merge override. `"hold": true` -> false; `"autoMerge": <bool>` -> that value;
 * neither -> undefined (inherit the run default). Both `"hold": true` and `"autoMerge": true` is a usage error.
 */
export function resolveDagNodeAutoMerge(
  raw: { hold?: unknown; autoMerge?: unknown },
  where: string,
  UsageError: UsageErrorCtor,
): boolean | undefined {
  if (raw.hold !== undefined && typeof raw.hold !== 'boolean')
    throw new UsageError(`${where}: hold must be a boolean`)
  if (raw.autoMerge !== undefined && typeof raw.autoMerge !== 'boolean')
    throw new UsageError(`${where}: autoMerge must be a boolean`)
  if (raw.hold === true && raw.autoMerge === true)
    throw new UsageError(`${where}: "hold": true cannot be combined with "autoMerge": true`)
  return raw.hold === true ? false : raw.autoMerge
}

/** Plan-level hold: at least one implement job and none of them lands (main merge train or --target-branch). */
export function planIsHeld(
  jobs: ReadonlyArray<{ mode: string; autoMerge: unknown; targetMerge?: unknown }>,
): boolean {
  const implement = jobs.filter(j => j.mode === 'implement')
  return implement.length > 0 && implement.every(j => !j.autoMerge && !j.targetMerge)
}

/**
 * job-done kernel lane: a kernel diff on a job that would land (main merge train, or `landsOnTarget`: the
 * `--target-branch` fast-merge, B-05) without the R3-05 review chain. Returns the failure detail, or null
 * when the job may proceed (no kernel files, held, or on the R3-05 lane).
 */
export function kernelReviewRequiredDetail(
  job: { autoMerge?: boolean; landsOnTarget?: boolean; kernelLane?: boolean },
  kernelFiles: readonly string[],
): string | null {
  const lands = Boolean(job.autoMerge || job.landsOnTarget)
  if (kernelFiles.length === 0 || !lands || job.kernelLane) return null
  return `${KERNEL_REVIEW_REQUIRED} files=${kernelFiles.join(',')}`
}

export const PRE_ENQUEUE_FLAKE_RECOVERED = 'PRE_ENQUEUE_FLAKE_RECOVERED'
export const PRE_ENQUEUE_FLAKE_RECHECK = 'PRE_ENQUEUE_FLAKE_RECHECK'
const PRE_ENQUEUE_LOAD_FLAKE = 'PRE_ENQUEUE_LOAD_FLAKE'
/**
 * Operator-set eligibility threshold (stream brief TURN-KILLER-WAVE2: a), not a truncation: a fast-test failure
 * naming more files is never a flake candidate and keeps the normal AUTO_REPAIR path whole.
 */
export const FLAKE_RECHECK_FILE_THRESHOLD = 3
/** Wall-clock ceiling of the one isolated `node --test` retry (a hung retry fails closed to AUTO_REPAIR). */
export const FLAKE_RECHECK_TIMEOUT_MS = 5 * 60_000
const TEST_FILE_RE = /^tests\/[\w./-]+\.test\.[cm]?[jt]sx?$/
const MAIN_REF = 'refs/heads/main'

export type FlakeRecheckVerdict =
  | { readonly kind: 'ineligible'; readonly why: string }
  | { readonly kind: 'recovered'; readonly files: readonly string[] }
  | { readonly kind: 'still-failing'; readonly files: readonly string[]; readonly detail: string }
  /** The retry never ran: the pool stayed saturated past the capacity wait's budget (not a code verdict). */
  | {
      readonly kind: 'capacity-timeout'
      readonly files: readonly string[]
      readonly detail: string
    }
  /**
   * DEVEX-FRICTION-FIX b: every failing file was a pure wall-cap timeout (zero assertion failures, kovo-dispatch-
   * unrelated-flake `gateTimeoutFiles` via `preEnqueueTimingOnly`) and the isolated retry found the pool saturated (measured headroom / PSI):
   * an inconclusive load flake. The head's FAIL row became an inconclusive deferral (the merge gate re-gates it);
   * no AUTO_REPAIR session is spent.
   */
  | { readonly kind: 'load-flake'; readonly files: readonly string[]; readonly detail: string }

/** One isolated retry: it ran and passed, ran and failed (or could never run), or found no capacity in time. */
export type FlakeRerunResult =
  | { readonly kind: 'passed' }
  /** `firstError`: the first failing case with its values, when the retry ran and named one. */
  | { readonly kind: 'failed'; readonly detail: string; readonly firstError?: string }
  | { readonly kind: 'no_capacity'; readonly detail: string }

/** One finished isolated retry and the two heads it merged (`main` as read before it started). */
export interface FlakeRerun {
  readonly files: readonly string[]
  readonly tip: string
  readonly main: string
  readonly result: FlakeRerunResult
}
type FlakeRecheckJob = { stream: string; branch: string | null; baseSha?: string | null }
type FlakeRecheckHost = { repoRoot: string; git: Git; env: Env; say: (line: string) => void }

const FLAKE_RECHECK_CAPACITY_TIMEOUT = 'flake_recheck_capacity_timeout'

export interface FlakeRecheckDeps {
  /** The branch's own changed files, or null when git cannot answer (fail closed: no retry). */
  readonly touched: () => readonly string[] | null
  /** Re-run `files` once in isolation (a capacity miss already waited out); a throw counts as a failed retry. */
  readonly rerun: (files: readonly string[]) => FlakeRerunResult
  readonly say: (line: string) => void
}

const oneLine = (s: string) => JSON.stringify(s.split('\n').find(l => l.trim()) ?? '')

/** Pure recheck policy (see module doc). Only a `recovered` verdict may skip AUTO_REPAIR. */
export function preEnqueueFlakeRecheck(
  stream: string,
  pre: PreEnqueueResult,
  deps: FlakeRecheckDeps,
): FlakeRecheckVerdict {
  if (pre.ok || pre.reason !== 'fast-test') return { kind: 'ineligible', why: 'not-fast-test' }
  const tag = `[kovo-dispatch] ${PRE_ENQUEUE_FLAKE_RECHECK} job=${stream}`
  const skip = (why: string): FlakeRecheckVerdict => {
    deps.say(`${tag} skipped=${why}`)
    return { kind: 'ineligible', why }
  }
  const files = pre.failedFiles
  if (files.length === 0) return skip('no-failed-files')
  if (files.length > FLAKE_RECHECK_FILE_THRESHOLD)
    return skip(`failed-files>${FLAKE_RECHECK_FILE_THRESHOLD} count=${files.length}`)
  if (!files.every(f => TEST_FILE_RE.test(f))) return skip('non-test-file')
  const touched = deps.touched()
  if (!touched) return skip('branch-files-unknown')
  const own = files.filter(f => touched.includes(f))
  if (own.length) return skip(`touched-test files=${own.join(',')}`)
  let r: FlakeRerunResult
  try {
    r = deps.rerun(files)
  } catch (err) {
    r = { kind: 'failed', detail: `retry-error: ${(err as Error).message}` }
  }
  switch (r.kind) {
    case 'passed': {
      const why = '(isolated retry passed; AUTO_REPAIR skipped, enqueueing)'
      deps.say(
        `[kovo-dispatch] ${PRE_ENQUEUE_FLAKE_RECOVERED} job=${stream} files=${files.join(',')} ${why}`,
      )
      return { kind: 'recovered', files }
    }
    case 'failed':
      deps.say(`${tag} result=still-failing files=${files.join(',')} detail=${oneLine(r.detail)}`)
      return { kind: 'still-failing', files, detail: r.detail }
    case 'no_capacity': {
      const load = preEnqueueTimingOnly(pre) !== null
      const result = load ? 'load-flake' : 'capacity-timeout'
      deps.say(`${tag} result=${result} files=${files.join(',')} detail=${oneLine(r.detail)}`)
      return { kind: result, files, detail: r.detail }
    }
    default:
      return assertNever(r)
  }
}

function assertNever(x: never): never {
  throw new Error(`flake recheck: unhandled variant ${JSON.stringify(x)}`)
}

type Env = Record<string, string | undefined>
type Git = (cwd: string, args: string[], timeout?: number) => { code: number; stdout: string }
type SpawnText = (
  cmd: string,
  args: string[],
  opts: Record<string, unknown>,
) => SpawnSyncReturns<string>

/** Where the isolated retry is placed (job-done-offload.mts; its capacity wait included). */
export interface FlakeRecheckOffload {
  readonly place: JobDoneHeavyPlacer
  readonly say: (line: string) => void
}
export const defaultOffload = (say: (line: string) => void): FlakeRecheckOffload => ({
  place: jobDoneHeavyPlacer(),
  say,
})

/**
 * Re-run `files` once with `node --test` in a scratch worktree of the current main merged with the branch tip
 * (the tree shape the pre-enqueue check tested). Throws when the refs or the scratch worktree are unavailable.
 * The retry runs where job-done-offload.mts places it (a pool remote when `local` is disabled, never this host).
 * A `capacity` miss is re-picked by the placer (job-done-offload.mts) until it places; a spent wait is `no_capacity`, a
 * `routing` miss is a failed retry (the original failure stands).
 */
export function rerunIsolatedOnMergedTree(
  input: { repoRoot: string; branch: string; env: Env; git: Git },
  files: readonly string[],
  spawnSync: SpawnText = nodeSpawnSync as SpawnText,
  offload: FlakeRecheckOffload = defaultOffload(line => void process.stderr.write(`${line}\n`)),
): FlakeRerunResult {
  const { repoRoot, branch, env, git } = input
  const rev = (ref: string) =>
    git(repoRoot, ['rev-parse', '--verify', '--quiet', `${ref}^{commit}`])
  const [main, tip] = [rev(MAIN_REF), rev(`refs/heads/${branch}`)]
  if (main.code !== 0 || tip.code !== 0)
    throw new Error(`cannot resolve ${MAIN_REF} or refs/heads/${branch}`)
  const merged = mergedCommit(git, repoRoot, main.stdout, tip.stdout)
  if ('conflict' in merged)
    return { kind: 'failed', detail: `merge conflict with main: ${merged.conflict.join(',')}` }
  if ('inconclusive' in merged)
    return {
      kind: 'failed',
      detail: `merge with main named no verdict: ${merged.inconclusive.detail}`,
    }
  const prefix = 'kovo-flake-recheck-'
  const scratch = { repoRoot, sha: merged.sha, env, git, prefix }
  const run = withScratchWorktree(scratch, (wt, runEnv): FlakeRerunResult => {
    const missing = files.filter(f => !existsSync(join(wt, f)))
    if (missing.length)
      return { kind: 'failed', detail: `not in merged tree: ${missing.join(',')}` }
    // A parent `node --test` context would make the child report into it (exit 0) instead of failing.
    const { NODE_TEST_CONTEXT: _parent, ...childEnv } = runEnv
    const runLocal = (argv: readonly string[], cwd: string) => {
      const r = spawnSync(argv[0]!, argv.slice(1), {
        cwd,
        env: childEnv,
        encoding: 'utf8',
        timeout: FLAKE_RECHECK_TIMEOUT_MS,
        killSignal: 'SIGKILL',
        maxBuffer: 64 << 20,
      })
      const signal = r.signal ? `killed by ${r.signal}` : ''
      const why = [r.stderr, r.error?.message ?? signal].filter(Boolean).join('\n')
      return { status: r.status ?? null, stdout: String(r.stdout ?? ''), stderr: why }
    }
    const spec = {
      kind: 'flakeRecheck',
      cwd: wt,
      argv: [process.execPath, '--test', '--test-force-exit', ...files],
      timeoutMs: FLAKE_RECHECK_TIMEOUT_MS,
      env: childEnv,
      runLocal,
      say: offload.say,
    } as const
    const out = offload.place(spec)
    // An unplaced retry folds into status null (never a pass). A spent capacity wait never ran it, so no code
    // verdict exists (`no_capacity`); a routing miss (no later pick could place it) is a failed retry.
    const t =
      out.where === 'unplaced'
        ? foldUnplacedJobDoneHeavy('flakeRecheck', out, offload.say)
        : out.result
    if (out.where === 'unplaced' && out.cause === 'capacity')
      return { kind: 'no_capacity', detail: t.stderr }
    if (t.status === 0) return { kind: 'passed' }
    const text = [t.stdout, t.stderr].filter(Boolean).join('\n')
    const why =
      text.split('\n').find(l => /^\s*not ok\b|Error/.test(l)) ?? text.trim().split('\n').at(-1)
    const detail = `exit=${t.status ?? 'none'} ${why ?? ''}`.trim()
    const firstError = firstNodeTestFailure(t.stdout)
    return { kind: 'failed', detail, ...(firstError ? { firstError } : {}) }
  })
  if ('failed' in run)
    throw new Error(
      `cannot open a scratch worktree of ${merged.sha}: ${formatWorktreeAddFailure(run)}`,
    )
  return run
}

const sameFiles = (a: readonly string[], b: readonly string[]) =>
  a.length === b.length && a.every(f => b.includes(f))

/**
 * The recheck itself, nothing ledgered: the job's own commits since `baseSha` decide eligibility, then a merged-tree
 * isolated retry. `earlier`: a finished retry, whose answer stands for the same files while neither head moved.
 * `rerun` is null when no retry finished or the branch moved under it.
 */
export function unledgeredFlakeRecheck(
  job: FlakeRecheckJob,
  pre: PreEnqueueResult,
  deps: FlakeRecheckHost,
  offload: FlakeRecheckOffload,
  earlier: FlakeRerun | null,
): { readonly verdict: FlakeRecheckVerdict; readonly rerun: FlakeRerun | null } {
  const { branch, baseSha } = job
  const touched = () => {
    if (!branch || !baseSha) return null
    try {
      return branchOwnChanges({ repoRoot: deps.repoRoot, branch, baseSha, targetRefs: ['main'] })
    } catch (err) {
      if (err instanceof BranchChangesError) return null
      throw err
    }
  }
  const shaOf = (ref: string) =>
    deps.git(deps.repoRoot, ['rev-parse', '--verify', '--quiet', `${ref}^{commit}`]).stdout
  let ran: FlakeRerun | null = null
  const rerun = (files: readonly string[]) => {
    if (!branch) throw new Error('no branch')
    const [tip, main] = [shaOf(`refs/heads/${branch}`), shaOf(MAIN_REF)]
    if (earlier && sameFiles(earlier.files, files) && earlier.tip === tip && earlier.main === main)
      return (ran = earlier).result
    const result = rerunIsolatedOnMergedTree({ ...deps, branch }, files, undefined, offload)
    // the head the retry ran on (or waited for), unmoved
    if (shaOf(`refs/heads/${branch}`) === tip) ran = { files, tip, main, result }
    return result
  }
  const verdict = preEnqueueFlakeRecheck(job.stream, pre, { touched, rerun, say: deps.say })
  return { verdict, rerun: ran }
}

/**
 * The ONE flake retry of a failed pre-enqueue check (job-done `recheckPreEnqueueFlake` and the train's background
 * unverified re-check, merge-train-unverified-recheck.mts): `unledgeredFlakeRecheck`, whose
 * final outcome is ledgered on the head the retry ran on in `queueDir` (the train's verdict ledger): a recovered retry is a pass, a load flake an inconclusive deferral, a
 * spent capacity wait an infra fault on the `--status` ledger.
 */
export function retryPreEnqueueFlake(
  job: FlakeRecheckJob,
  pre: PreEnqueueResult,
  deps: FlakeRecheckHost & { queueDir: string },
  offload: FlakeRecheckOffload = defaultOffload(deps.say),
  earlier: FlakeRerun | null = null,
): FlakeRecheckVerdict {
  const { verdict: first, rerun } = unledgeredFlakeRecheck(job, pre, deps, offload, earlier)
  const retried = rerun && job.branch ? { branch: job.branch, sha: rerun.tip } : null
  const firstError = rerun?.result.kind === 'failed' ? rerun.result.firstError : undefined
  // The head's final pre-enqueue outcome is a pass: the train's admission must not refuse it on the first-try FAIL.
  // Only the full check's own ledgered FAIL on exactly these files turns into a pass (a crashed full check whose
  // kernel-guard failure recovered leaves the head unchecked).
  if (first.kind === 'recovered' && retried) {
    const ledger = recordFlakeRecheckOutcome(deps.queueDir, retried, first, { kind: 'passed' })
    if (ledger.kind === 'not-ledgered')
      deps.say(
        `[kovo-dispatch] PRE_ENQUEUE_FLAKE_PASS_NOT_LEDGERED job=${job.stream} why=${ledger.why} (head unchecked)`,
      )
  }
  // The FAIL stands: its row takes the retry's error, so a repair brief of this head names the assertion's values.
  if (first.kind === 'still-failing' && retried && firstError) {
    const { files } = first
    const ledger = recordFlakeRecheckError(deps.queueDir, retried, { files, firstError })
    if (ledger.kind === 'not-ledgered')
      deps.say(
        `[kovo-dispatch] ${PRE_ENQUEUE_FLAKE_RECHECK} job=${job.stream} first-error-not-ledgered why=${ledger.why}`,
      )
  }
  const verdict = first.kind === 'load-flake' ? deferLoadFlake(job, first, retried, deps) : first
  if (verdict.kind === 'capacity-timeout') ledgerCapacityTimeout(job, verdict, deps)
  return verdict
}

const queueDir = (deps: { env: Env }) => resolveMergeTrainQueueDir(deps.env)

/** job-done entry point (kovo-dispatch-flake-rechecks.mts): `retryPreEnqueueFlake` against the train's queue dir. */
export function recheckPreEnqueueFlake(
  job: FlakeRecheckJob,
  pre: PreEnqueueResult,
  deps: FlakeRecheckHost,
  earlier: FlakeRerun | null,
): FlakeRecheckVerdict {
  const at = { ...deps, queueDir: queueDir(deps) }
  return retryPreEnqueueFlake(job, pre, at, defaultOffload(deps.say), earlier)
}

/**
 * A `load-flake` re-gates in the merge train: the head's first-try FAIL row becomes an inconclusive deferral (an
 * `unverified` ticket gates solo). A head that moved or a row that cannot be replaced keeps the failure: the verdict
 * falls back to `capacity-timeout` (fail closed, AUTO_REPAIR as before).
 */
function deferLoadFlake(
  job: { stream: string },
  v: Extract<FlakeRecheckVerdict, { kind: 'load-flake' }>,
  head: { readonly branch: string; readonly sha: string } | null,
  deps: { queueDir: string; say: (line: string) => void },
): FlakeRecheckVerdict {
  const tag = `[kovo-dispatch] ${PRE_ENQUEUE_FLAKE_RECHECK} job=${job.stream}`
  const diagnostic = `timeout pre-enqueue wall-cap load flake files=${v.files.join(',')} (retry: ${oneLine(v.detail)})`
  const ledger = head
    ? recordFlakeRecheckOutcome(deps.queueDir, head, v, { kind: 'inconclusive', diagnostic })
    : ({ kind: 'not-ledgered', why: 'head-moved' } as const)
  if (ledger.kind === 'ledgered') {
    deps.say(
      `${tag} ${PRE_ENQUEUE_LOAD_FLAKE} files=${v.files.join(',')} (AUTO_REPAIR skipped; merge gate re-gates)`,
    )
    return v
  }
  deps.say(`${tag} load-flake-not-ledgered why=${ledger.why} (failure stands)`)
  return { kind: 'capacity-timeout', files: v.files, detail: v.detail }
}

/** A spent capacity wait is an infra fault on the `--status` silent-failure ledger, never a code verdict. */
function ledgerCapacityTimeout(
  job: { stream: string; branch: string | null },
  verdict: Extract<FlakeRecheckVerdict, { kind: 'capacity-timeout' }>,
  deps: { env: Env; say: (line: string) => void },
): void {
  const dir = resolveKovoStatePath('gate', deps.env as NodeJS.ProcessEnv) // the --status reader's dir
  const code = appendDispatchRejection(dir, {
    ts: new Date().toISOString(),
    stream: job.stream,
    streams: [job.stream],
    reason: FLAKE_RECHECK_CAPACITY_TIMEOUT,
    message: verdict.detail,
    branch: job.branch,
    files: verdict.files,
  })
  if (code !== null)
    deps.say(
      `[kovo-dispatch] ${PRE_ENQUEUE_FLAKE_RECHECK} job=${job.stream} ledger-write-failed dir=${dir} error=${code}`,
    )
}
