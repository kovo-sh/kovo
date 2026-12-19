/**
 * A red-main-deferred auto-repair never enters the merge train on a check it has not passed.
 *
 * Failure class: runAutoRepair deferred a branch whose pre-enqueue check FAILED (main was red), and the DAG's red-main
 * wait then re-merged that same branch the moment `main-red.lock` cleared (or at once on the lock-less main-alone
 * probe): the train spent a 90-150m gate cycle on a known-red branch only to GATE_FAILED on its own error.
 * `recheckDeferredBranch` re-runs the branch's pre-enqueue check on the CURRENT main (the one job-done path:
 * kovo-dispatch-kernel-overlap.mts `startPreEnqueueChild`, an async child so the DAG's event loop keeps running)
 * before any re-merge. Only `pass` may re-merge; `fail` (kovo-dispatch-dag.mjs turns it into the job-done
 * merge-failed record) and `unsettled` (no verdict: an unresolvable head, a crashed child) fail closed, unenqueued.
 *
 * QA 53303ca53: a repair deferred by the lock-less main-alone probe has no lock to wait on, so it used to be rechecked
 * at once against the still-red main and settled MERGE_FAILED. The branch check now runs only once main ALONE passes
 * the whole-tree probe (`probeMain`: main-health-verdict.mts, one probe per main sha); a red main is the
 * `main-red` verdict, on which the DAG wait keeps waiting (never a settle). The check child joins the DAG's
 * `abort.children` for its whole life, so a DAG abort kills its process group (zero orphans).
 */
import type { ChildProcess } from 'node:child_process'
import {
  type PreEnqueueRun,
  defaultGit,
  startPreEnqueueChild,
} from './kovo-dispatch-kernel-overlap.mts'
import { recordHostDepsMissing } from './kovo-dispatch-red-main.mts'
import type { MainHealth } from './main-health-verdict.mts'
import { assertNever } from './merge-infra-verdict.mts'
import type { PreEnqueueFailure, PreEnqueueJob, PreEnqueueStats } from './pre-enqueue-check.mts'

/** The post-green recheck verdict of one deferred branch. */
export type RecheckVerdict =
  | { readonly kind: 'pass' }
  | { readonly kind: 'fail'; readonly failure: PreEnqueueFailure & PreEnqueueStats }
  | { readonly kind: 'unsettled'; readonly why: string }
  | { readonly kind: 'main-red'; readonly main: string; readonly why: string }
  /** Main alone hits a host-dependency gap (a host fault, ledgered HOST_DEPS_MISSING): never a branch check. */
  | { readonly kind: 'host-deps'; readonly detail: string }

/** The main-alone probe's types and its per-sha seam live in the one main-health primitive (main-health-verdict.mts). */
export {
  type MainAloneProbe,
  type MainAloneVerdict,
  mainProbeBySha,
} from './main-health-verdict.mts'

type CheckJob = PreEnqueueJob & { branch: string }
type StartCheck = (
  job: CheckJob,
  deps: {
    repoRoot: string
    env: NodeJS.ProcessEnv
    say: (l: string) => void
    git: typeof defaultGit
    onChild: (c: ChildProcess) => void
  },
) => Promise<PreEnqueueRun>
export interface RecheckDeps {
  readonly repoRoot: string
  readonly env: NodeJS.ProcessEnv
  readonly say: (line: string) => void
  /** The plan job (its local worktree seeds the warm tsc build info); null = none. */
  readonly job: { readonly local?: { readonly worktree?: string | null } } | null
  /** The run's `--post-job-pool` (null = auto placement) and `--no-pre-enqueue-check`. */
  readonly postJobPool: string | null
  readonly noPreEnqueueCheck: boolean
  /** Main health gating the branch check (production: main-health-verdict.mts `sharedMainHealth`). */
  readonly probeMain: MainHealth
  /** The DAG's abort set: the check child is in it while it runs (a DAG abort group-kills it). */
  readonly abort: { readonly children: Set<ChildProcess> }
  /** The pre-enqueue runner (default `startPreEnqueueChild`). */
  readonly start?: StartCheck
}

export async function recheckDeferredBranch(
  row: { readonly stream: string; readonly branch: string },
  deps: RecheckDeps,
): Promise<RecheckVerdict> {
  const { repoRoot, env, say, job, abort, start = startPreEnqueueChild } = deps
  const main = await deps.probeMain()
  switch (main.kind) {
    case 'green':
      break
    case 'red':
    case 'fault': {
      if (main.kind === 'fault' && !main.transient) {
        // A host-dependency gap, not a green main: ledgered once (as the auto-repair path does), never a branch check.
        recordHostDepsMissing(row.stream, main.why, { env, say })
        return { kind: 'host-deps', detail: main.why }
      }
      const what =
        main.kind === 'red'
          ? 'main alone still fails'
          : 'main-alone probe fault (unknown = red, re-probed next poll) on'
      say(
        `[kovo-dispatch] DAG_RED_MAIN_RECHECK_WAIT job=${row.stream} main=${main.main.slice(0, 12) || '-'} ` +
          `(${what} the whole-tree pre-enqueue check: ${main.why}; no branch check on a red main)`,
      )
      return { kind: 'main-red', main: main.main, why: main.why }
    }
    default:
      return assertNever(main)
  }
  const checkJob: CheckJob = {
    stream: row.stream,
    branch: row.branch,
    localWorktree: job?.local?.worktree ?? null,
    postJobPool: deps.postJobPool ?? 'auto',
    noPreEnqueueCheck: deps.noPreEnqueueCheck,
  }
  say(
    `[kovo-dispatch] DAG_RED_MAIN_RECHECK job=${row.stream} branch=${row.branch} ` +
      '(repair deferred on a red main: pre-enqueue check on the current main before any merge-train enqueue)',
  )
  let run: PreEnqueueRun
  let child: ChildProcess | null = null
  const onChild = (c: ChildProcess) => abort.children.add((child = c))
  try {
    run = await start(checkJob, { repoRoot, env, say, git: defaultGit, onChild })
  } catch (err) {
    const why = err instanceof Error ? err.message : String(err)
    say(`[kovo-dispatch] DAG_RED_MAIN_RECHECK_UNSETTLED job=${row.stream} (${why}; not enqueued)`)
    return { kind: 'unsettled', why }
  } finally {
    if (child) abort.children.delete(child)
  }
  if (run.pre.ok) return { kind: 'pass' }
  say(
    `[kovo-dispatch] DAG_RED_MAIN_RECHECK_FAIL job=${row.stream} reason=${run.pre.reason} ` +
      '(still failing on the current main: not enqueued)',
  )
  return { kind: 'fail', failure: run.pre }
}
