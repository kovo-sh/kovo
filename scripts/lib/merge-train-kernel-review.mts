#!/usr/bin/env node
/**
 * R3-05 kernel review for the merge-train `consume` cycle, always run in a FRESH child process so a
 * long-lived `--dag` / daemon process never evaluates an ESM-cached (stale) copy of
 * `check-kernel-review.ts` / `kernel-format-equivalence.ts` after a fix lands on main.
 *
 *   1. `node scripts/check-kernel-review.ts --root <worktree> --base <ref> --json` (read from disk).
 *   2. Kernel-lane paths in the diff that the manifest does not list (a new `src/server/kernel/` file,
 *      the manifest itself) re-run the same checker with those paths added to the manifest via --widen.
 *
 * Both children route through kernel-check-offload.mts: on a pool remote when this host's `local` node is disabled
 * (only while the candidate leaves the checker's inputs byte-identical to `--base`), else serialized under the
 * host-wide `check-kernel-review` post-job lock; an unplaced remote run is `infra_fault` (never a pass). One that spent
 * its whole capacity wait is the pool's fault (`unplaced`: the ticket re-queues uncharged). A routing miss stays
 * `no_verdict`: it answers at once and may be the candidate's own (an unresolvable base), so its retries are bounded.
 *
 * A non-zero exit always yields a diagnosable `note` (violations, else rc + stderr tail) so
 * `BLOCKED_KERNEL_REVIEW` never reaches the queue with an empty reason.
 *
 * Every wait here blocks this process (pool capacity, post-job lock, the checker's spawnSync), so the merge-train
 * consumer never calls it in-process: merge-batch `defaultKernelReview` awaits the range CLI below in a child
 * (merge-train-kernel-review-child.mts `reviewRangeInChild`).
 *
 * Range CLI (merge-stream.sh run_kernel_review + merge-batch `defaultKernelReview`):
 *   node scripts/lib/merge-train-kernel-review.mts (--root <worktree> | --repo <repo> --commit <sha>) --base <sha> [--json]
 *   `--commit` reviews `<base>..<sha>` of `<repo>` with nothing checked out, unless the checker runs on this host.
 *   Exit 0 only on an ok verdict; otherwise the reason is printed and the exit code comes from the fault-kind table
 *   (merge-infra-verdict outcomeExitCode): 1 on a violation, INFRA_FAULT_EXIT (75) when the review never ran.
 */
import { type SpawnSyncReturns, spawnSync } from 'node:child_process'
import { existsSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import type { KernelReviewEvalResult } from '../check-kernel-review.ts'
import { ensureKovoTmpEnv } from './kovo-tmpdir.mjs'
import { gitStepFault, trainGit } from './merge-infra-git.mts'
import { closeTempWorktree, openTempWorktree } from './merge-infra-temp-worktree.mts'
import {
  gateExits,
  type InfraFault,
  outcomeExitCode,
  reviewOutcome,
} from './merge-infra-verdict.mts'
import { gitPlaceOf, type ReviewedTree, runKernelCheckOf } from './kernel-check-offload.mts'
import { isTrainSpecialPath } from './kernel-lane.mts'
import { wallClock } from './post-job-placement.mts'
import { type SchedulerSpawn, spawnPoolScheduler } from './post-job-remote-offload.mts'

const SCRIPTS_DIR = dirname(dirname(fileURLToPath(import.meta.url)))
export const CHECK_KERNEL_REVIEW_SCRIPT = join(SCRIPTS_DIR, 'check-kernel-review.ts')
/** Repo-relative checker path for pool workers. */
const CHECKER_REL = 'scripts/check-kernel-review.ts'
/**
 * Wall-clock ceiling for one checker child (bls-04 C-7, operator-approved BL-R3-SCRIPTS-B). The merge train awaits it
 * under its consumer lock, so a hung checker (stuck git/oxfmt) would stall every queued ticket;
 * on expiry the child is SIGKILLed and the review fails closed as `infra_fault` (retried, never a violation).
 * A healthy check takes ~1s; 10 min leaves ample headroom. Operator override:
 * KOVO_MERGE_KERNEL_REVIEW_TIMEOUT_MS (positive integer ms; anything else fails the review closed).
 */
// kovo-cap: physical:MERGE_TRAIN_KERNEL_REVIEW_WALL_CLOCK
export const KERNEL_REVIEW_CHILD_TIMEOUT_MS = 10 * 60 * 1000
export const KERNEL_REVIEW_TIMEOUT_ENV = 'KOVO_MERGE_KERNEL_REVIEW_TIMEOUT_MS'

type ReviewJson = {
  readonly ok: boolean
  readonly kernelFilesTouched: readonly string[]
  /** Kernel paths the checker's fail-closed oxfmt-equivalence predicate adjudicated (review skipped). */
  readonly formatEquivalentFiles: readonly string[]
  /** Kernel paths the checker adjudicated emit-equivalent (type-only: emitted JS token-identical; review skipped). */
  readonly typeOnlyEquivalentFiles: readonly string[]
  /** Kernel files whose only change the checker adjudicated as dead-export deletion (review skipped). */
  readonly deadExportDeletions: NonNullable<KernelReviewEvalResult['deadExportDeletions']>
  readonly violations: readonly string[]
}
/**
 * R3-05 outcome. `infra_fault`: the checker never produced a verdict (timeout / spawn failure / no or untrusted JSON /
 * setup failure) -- fail-closed (never lands) but transient, so the train retries it instead of blaming the code.
 * Its `fault` says whether that retry is charged to the ticket (merge-infra-verdict `faultClass`).
 */
export type TrainReviewFault = Extract<InfraFault, 'no_verdict' | 'unplaced'>
export type TrainKernelReview =
  | { readonly kind: 'pass'; readonly ok: true; readonly note: '' }
  | { readonly kind: 'violation'; readonly ok: false; readonly note: string }
  | {
      readonly kind: 'infra_fault'
      readonly ok: false
      readonly fault: TrainReviewFault
      readonly note: string
    }
const violation = (note: string): TrainKernelReview => ({ kind: 'violation', ok: false, note })
const infraFault = (note: string, fault: TrainReviewFault = 'no_verdict'): TrainKernelReview => ({
  kind: 'infra_fault',
  ok: false,
  fault,
  note,
})
type ChildReview =
  | { readonly kind: 'review'; readonly review: ReviewJson; readonly rc: number | null }
  | { readonly kind: 'error'; readonly note: string }
  /** The pool had no room for the checker within its whole wait. */
  | { readonly kind: 'unplaced'; readonly note: string }

function parseReview(stdout: string): ReviewJson | null {
  try {
    const v = JSON.parse(stdout) as Partial<ReviewJson>
    if (typeof v.ok !== 'boolean') return null
    const list = (x: unknown) => (Array.isArray(x) ? x.map(String) : [])
    // The checker emits `{ file, exports }` objects; a malformed entry is dropped so its path stays uncovered
    // (fail closed) instead of collapsing to '[object Object]'.
    const deletions = (x: unknown) =>
      (Array.isArray(x) ? x : []).flatMap(d => {
        const { file, exports } = (d ?? {}) as { file?: unknown; exports?: unknown }
        if (typeof file !== 'string' || !Array.isArray(exports)) return []
        return [{ file, exports: exports.map(String) }]
      })
    return {
      ok: v.ok,
      kernelFilesTouched: list(v.kernelFilesTouched),
      formatEquivalentFiles: list(v.formatEquivalentFiles),
      typeOnlyEquivalentFiles: list(v.typeOnlyEquivalentFiles),
      deadExportDeletions: deletions(v.deadExportDeletions),
      violations: list(v.violations),
    }
  } catch {
    return null
  }
}

/** Operator override of the checker wall clock; invalid values are reported, never silently defaulted. */
function childTimeoutMs(env: NodeJS.ProcessEnv): number | string {
  const raw = env[KERNEL_REVIEW_TIMEOUT_ENV]
  if (raw === undefined || raw === '') return KERNEL_REVIEW_CHILD_TIMEOUT_MS
  const ms = Number(raw)
  if (Number.isSafeInteger(ms) && ms > 0) return ms
  return `${KERNEL_REVIEW_TIMEOUT_ENV} must be a positive integer (got '${raw}')`
}

/** One checker child: `local` args on this host, or `remote` (repo-relative) offloaded via kernel-check-offload. */
type CheckerChild = {
  readonly tree: ReviewedTree
  readonly local: readonly string[]
  readonly remote: readonly string[]
  /** The default checker beside this module (BH16-01) may run as the candidate's unchanged copy remotely. */
  readonly trusted: boolean
  readonly scheduler: SchedulerSpawn
}

function runChild(c: CheckerChild, label: string, callerEnv: NodeJS.ProcessEnv): ChildReview {
  const env = ensureKovoTmpEnv(callerEnv)
  const timeout = childTimeoutMs(env)
  if (typeof timeout === 'string') return { kind: 'error', note: `${label}: ${timeout}` }
  let raw: SpawnSyncReturns<string> | null = null
  const run = runKernelCheckOf(c.tree, {
    label: 'check-kernel-review',
    local: [process.execPath, ...c.local],
    remote: c.remote,
    checker: 'trusted-host',
    pinLocal: c.trusted ? null : 'custom_checker_script',
    stateFile: null,
    timeoutMs: timeout,
    clock: wallClock,
    env,
    runLocal: (argv, _cwd, bounds) => {
      const r = spawnSync(argv[0]!, argv.slice(1), {
        env,
        encoding: 'utf8',
        maxBuffer: 16 << 20,
        ...bounds,
      })
      raw = r
      return { status: r.status, stdout: r.stdout || '', stderr: r.stderr || '' }
    },
    scheduler: c.scheduler,
    say: line => void process.stderr.write(`${line}\n`),
  })
  if (run.where === 'unplaced')
    return {
      kind: run.cause === 'capacity' ? 'unplaced' : 'error',
      note: `${label}: not offloaded (${run.reason}); review fails closed`,
    }
  const local = raw as SpawnSyncReturns<string> | null
  if ((local?.error as NodeJS.ErrnoException | undefined)?.code === 'ETIMEDOUT')
    return {
      kind: 'error',
      note: `${label}: timed out after ${timeout}ms (killed; review fails closed)`,
    }
  if (local?.error) return { kind: 'error', note: `${label}: spawn failed: ${local.error.message}` }
  const r = run.result
  const review = r.status === 0 || r.status === 1 ? parseReview(r.stdout || '') : null
  // A JSON verdict that disagrees with the exit code is untrusted: fail closed with the raw evidence.
  if (review && review.ok === (r.status === 0)) return { kind: 'review', review, rc: r.status }
  const tail = `${r.stderr || ''}\n${r.stdout || ''}`.trim().split('\n').filter(Boolean).slice(-3)
  // No status and no signal (a pool-placed child killed or lost remotely): no verdict, an infra fault, never a pass.
  const rc = r.status ?? local?.signal ?? 'none(killed-or-lost:no-status-no-signal)'
  return { kind: 'error', note: `${label} rc=${rc}: ${tail.join(' | ')}` }
}

interface SpecialPathsReview {
  readonly baseRef: string
  readonly special: readonly string[]
  /** The caller's environment: where the checker may run (the pool registry) and its time limit. */
  readonly env: NodeJS.ProcessEnv
  readonly script?: string
  /** The pool's transport (default: the real one). */
  readonly scheduler?: SchedulerSpawn
}

/** Kernel review verdict for one merged candidate worktree (`special` = kernel-lane paths in its diff). */
export const trainKernelReview = ({
  worktree,
  ...opts
}: SpecialPathsReview & { readonly worktree: string }): TrainKernelReview =>
  reviewTree({ kind: 'worktree', worktree }, opts)

function reviewTree(tree: ReviewedTree, opts: SpecialPathsReview): TrainKernelReview {
  const script = opts.script ?? CHECK_KERNEL_REVIEW_SCRIPT
  const label = 'check-kernel-review'
  // The offload names the root of a commit's tree, on either host; its sha is no folder, so it can never be read as one.
  const root = tree.kind === 'worktree' ? tree.worktree : tree.commit
  const range = ['--root', root, '--base', opts.baseRef]
  const child = (extra: readonly string[]): CheckerChild => ({
    tree,
    local: [script, ...range, '--json', ...extra],
    remote: [CHECKER_REL, ...range, '--json', ...extra],
    trusted: script === CHECK_KERNEL_REVIEW_SCRIPT,
    scheduler: opts.scheduler ?? spawnPoolScheduler,
  })
  let res = runChild(child([]), label, opts.env)
  // Covered = reviewed by R3-05 or adjudicated by one of the checker's fail-closed equivalence predicates
  // (oxfmt format-equivalent, type-only emit-equivalent, dead-export deletion) -- exactly the files
  // check-kernel-review.ts removes from `kernelFilesTouched`. The train must agree with the checker,
  // never be stricter or more permissive than it.
  const uncovered = (r: ReviewJson) => {
    const covered = new Set([
      ...r.kernelFilesTouched,
      ...r.formatEquivalentFiles,
      ...r.typeOnlyEquivalentFiles,
      ...r.deadExportDeletions.map(d => d.file),
    ])
    return opts.special.filter(p => !covered.has(p))
  }
  if (res.kind === 'review' && res.review.ok && uncovered(res.review).length) {
    const widen = opts.special.flatMap(path => ['--widen', path])
    res = runChild(child(widen), `${label} (widened manifest)`, opts.env)
  }
  if (res.kind === 'unplaced') return infraFault(res.note, 'unplaced')
  if (res.kind === 'error') return infraFault(res.note)
  const missing = uncovered(res.review)
  if (res.review.ok && missing.length === 0) return { kind: 'pass', ok: true, note: '' }
  const note = res.review.violations.join('; ')
  if (note) return violation(note)
  if (missing.length)
    return violation(`kernel-lane paths outside the R3-05 review: ${missing.join(', ')}`)
  return violation(`${label} rc=${res.rc ?? 'unknown'} without violations`)
}

/**
 * The one candidate-range R3-05 entry, run by the range CLI: diffs `<base>..HEAD` of a worktree or `<base>..<commit>` of
 * a repo (where `base` is resolved too), keeps the kernel-lane paths (`isSpecial` = kernel-lane.mts
 * `isTrainSpecialPath`), and has them reviewed. A missing checker or unreadable diff fails closed (`infra_fault`).
 */
export function reviewCandidateRange(
  opts: ReviewedTree & {
    readonly base: string
    readonly isSpecial: (path: string) => boolean
    readonly script?: string
    readonly scheduler?: SchedulerSpawn
  },
): TrainKernelReview {
  const script = opts.script ?? CHECK_KERNEL_REVIEW_SCRIPT
  if (!existsSync(script)) return infraFault(`kernel review script missing: ${script}`)
  const { dir, head } = gitPlaceOf(opts)
  const diffArgs = ['diff', '--name-only', '--no-renames', '-z', `${opts.base}..${head}`]
  const diff = trainGit(dir, diffArgs, process.env)
  const fault = gitStepFault(diff, 'git diff')
  if (fault || diff.kind !== 'exited')
    return infraFault(
      `could not read the candidate diff for R3-05: ${fault?.detail ?? diff.kind} (${fault?.fault ?? 'no_verdict'})`,
    )
  const special = diff.stdout.split('\0').filter(Boolean).filter(opts.isSpecial)
  const { base: baseRef, scheduler } = opts
  return reviewTree(opts, { baseRef, special, env: process.env, script, scheduler })
}

const LAND_WORKTREE_PREFIX = 'kovo-merge-batch-land-'

/**
 * Land-time R3-05 binding (merge-batch `land()`): the preflight review only covered the start base, so every
 * tip about to land (a re-merge on a moved base, a bisect subset, an origin carry) is re-reviewed over
 * `<base>..<tip>` in a detached worktree AT the tip, so the checker reads the manifest from the landing tree.
 * Fails closed: an unbuildable worktree or a throwing review yields `infra_fault` (never lands; the train retries).
 * The worktree is a merge-infra temp worktree (owner-pid lock, dead-owner sweep on the next open, `-f -f` remove),
 * so a SIGKILLed / SIGTERMed merge-batch whose `finally` never ran does not leak the checkout.
 */
export async function reviewLandingTip(opts: {
  readonly repo: string
  readonly base: string
  readonly tip: string
  readonly review: (worktree: string) => TrainKernelReview | Promise<TrainKernelReview>
}): Promise<TrainKernelReview> {
  const env = ensureKovoTmpEnv()
  const opened = openTempWorktree(opts.repo, opts.tip, LAND_WORKTREE_PREFIX, env)
  if (!opened.ok) return infraFault(`landing-tip worktree failed: ${opened.err}`)
  try {
    return await opts.review(opened.wt)
  } catch (err) {
    return infraFault(`landing-tip kernel review threw: ${(err as Error)?.message ?? err}`)
  } finally {
    closeTempWorktree(opts.repo, opened.wt, env)
  }
}

function requiredArg(argv: readonly string[], flag: string): string {
  const i = argv.indexOf(flag)
  const v = i >= 0 ? argv[i + 1] : undefined
  if (!v) throw new Error(`${flag} is required`)
  return v
}

/**
 * The range CLI's exit vocabulary (merge-stream.sh run_kernel_review reads it through rc_verdict): 0 ok, 1 a review
 * violation (outcomeExitCode). 75 (INFRA_FAULT_EXIT: the review never ran) is the fixed fault table; 2 is a thrown
 * CLI (bad args, a failed import): no verdict on the range.
 */
export const TRAIN_KERNEL_REVIEW_EXITS = gateExits({
  verdicts: { 0: 'pass', 1: 'fail' },
  faults: { thrown: 2 },
})

function reviewedTree(argv: readonly string[]): ReviewedTree {
  if (argv.includes('--root') === argv.includes('--commit'))
    throw new Error('name what is reviewed: --root <worktree>, or --repo <repo> --commit <sha>')
  if (argv.includes('--root'))
    return { kind: 'worktree', worktree: resolve(requiredArg(argv, '--root')) }
  const repo = resolve(requiredArg(argv, '--repo'))
  return { kind: 'commit', repo, commit: requiredArg(argv, '--commit') }
}

/** Range CLI: always the checker beside this module (BH16-01), never the candidate worktree's copy. */
function rangeCli(argv: readonly string[]): number {
  const base = requiredArg(argv, '--base')
  const verdict = reviewCandidateRange({
    ...reviewedTree(argv),
    base,
    isSpecial: isTrainSpecialPath,
  })
  if (argv.includes('--json')) process.stdout.write(`${JSON.stringify(verdict)}\n`)
  else if (verdict.ok) process.stdout.write('kernel review: ok\n')
  else process.stderr.write(`kernel review: BLOCKED (${verdict.kind}) — ${verdict.note}\n`)
  return outcomeExitCode(reviewOutcome(verdict))
}

if (import.meta.main) {
  try {
    process.exitCode = rangeCli(process.argv.slice(2))
  } catch (err) {
    process.stderr.write(`merge-train-kernel-review: ${(err as Error)?.message ?? err}\n`)
    process.exitCode = 2
  }
}
