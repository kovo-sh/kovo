/**
 * The end of a merge-batch run (scripts/merge-batch.mjs), after its last group settled: catch-up push and hooks, the
 * detached post-merge review of the landed range, the waived red lock's proof, the FLAKY ledger, the red-base lock and the
 * drained-host probe. Landings stand whatever fails here.
 */
import { join } from 'node:path'
import { startDetachedProbe } from './gate-worker-health.mts'
import type { createGateHealthRecorder } from './gate-worker-health-evidence.mts'
import { clearProvenRedLock } from './main-red-lock-proof.mts'
import type { createFlakyTracker } from './merge-batch-flaky.mts'
import type { RedLockSnapshot } from './merge-batch-landing.mts'
import {
  type createMainRedClassifier,
  lockRedBase,
  type RerunOnBase,
  rerunChecksOnBase,
} from './merge-batch-main-red.mts'
import type { createLandingPublisher, HookDeps } from './merge-batch-publish.mts'
import type { BatchOpts, Made, Member, RunState, RunSummary } from './merge-batch-run-state.mts'
import { recordReviewSkipped, type ReviewRange } from './post-merge-review.mts'

type PostMergeReview = (range: ReviewRange) => object | null

/**
 * Post-merge seam review of the whole landed range (pre-batch base..landed base), started fire-and-forget after
 * the landing (and push). Skipped with --no-opus-review or when every landed branch carries a bound premerge note.
 */
function startLandedReview({
  opts,
  repo,
  startBase,
  headSha,
  candidates,
  results,
  opusCleared,
  postMergeReview,
}: {
  readonly opts: BatchOpts
  readonly repo: string
  readonly startBase: string
  readonly headSha: string
  readonly candidates: readonly Member[]
  readonly results: RunState['results']
  readonly opusCleared: ReadonlyMap<string, string>
  readonly postMergeReview: PostMergeReview
}) {
  const landed = candidates.filter(b => results.get(b.name)?.status === 'MERGED')
  if (!landed.length) return null
  const range = { base: startBase, head: headSha, landed: landed.map(b => b.name) }
  // Intentional skips are ledgered so `merge-queue --status` never reports them as silent review gaps. main already
  // moved: a ledger / start failure is reported on the summary (+ stderr), never thrown out of the landed batch.
  const skip = !opts.opusReview
    ? 'opus_disabled'
    : landed.every(b => opusCleared.has(b.sha))
      ? 'premerge_notes'
      : null
  try {
    if (skip) {
      recordReviewSkipped(opts.stateDir, range, skip)
      return { started: false, ...range, skipped: skip }
    }
    return postMergeReview({
      repo,
      baseSha: startBase,
      headSha,
      branches: landed,
      stateDir: opts.stateDir,
      queueFile: opts.queueFile,
    })
  } catch (err) {
    process.stderr.write(
      `merge-batch: POST_MERGE_REVIEW_NOT_STARTED ${skip ?? 'review'}: ${(err as Error)?.message ?? err}\n`,
    )
    return {
      started: false,
      ...range,
      ...(skip ? { skipped: skip } : {}),
      error: String((err as Error)?.message ?? err),
    }
  }
}

export async function finishBatch(d: {
  readonly repo: string
  readonly opts: BatchOpts
  readonly deps: HookDeps & {
    readonly rerunChecksOnBase: typeof rerunChecksOnBase | undefined
    readonly startHealthProbe: typeof startDetachedProbe | undefined
  }
  readonly state: RunState
  readonly startBase: string
  readonly lockFile: string
  readonly waivedRedLock: RedLockSnapshot | null
  readonly publisher: Made<typeof createLandingPublisher>
  readonly rerunOnBase: RerunOnBase
  readonly flaky: Made<typeof createFlakyTracker>
  readonly mainRed: Made<typeof createMainRedClassifier>
  readonly health: Made<typeof createGateHealthRecorder>
  readonly now: () => number
  readonly say: (line: string) => void
  readonly landedBase: () => string
  readonly summary: () => RunSummary
  readonly opusCleared: ReadonlyMap<string, string>
  readonly postMergeReview: PostMergeReview
}): Promise<RunSummary> {
  const {
    repo,
    opts,
    deps,
    state,
    startBase,
    lockFile,
    waivedRedLock,
    publisher,
    rerunOnBase,
    flaky,
    mainRed,
    health,
    now,
    say,
    landedBase,
    summary,
    opusCleared,
    postMergeReview,
  } = d
  // --- Post-landing housekeeping ------------------------------------------------------------------
  if (state.landings > 0 && !opts.dryRun) {
    state.hooks = publisher.finish(landedBase(), opts, deps) // catch-up push / pool sync / warm-farm hooks
    state.postMerge = startLandedReview({
      opts,
      repo,
      startBase,
      headSha: landedBase(),
      candidates: state.candidates,
      results: state.results,
      opusCleared,
      postMergeReview,
    })
    const proof = {
      repo,
      lockFile,
      rerunOnBase,
      rerunChecksOnBase: deps.rerunChecksOnBase || rerunChecksOnBase,
      say,
      now: () => new Date(now()).toISOString(),
    }
    await clearProvenRedLock(proof, landedBase(), cur =>
      opts.clearRedLockIf // only the validated lock id, or
        ? cur.token === opts.clearRedLockIf
        : cur.ino === waivedRedLock?.ino && cur.text === waivedRedLock.content,
    ) // exact snapshot
  }
  // FLAKY ledger rows, fix-landing markers and the rule-b action per flaky test (fix worker / structural ticket line).
  const landedNames = state.order.filter(n => state.results.get(n)?.status === 'MERGED')
  try {
    await flaky.finish({ branches: landedNames, sha: landedBase() })
  } catch (err) {
    say(
      `FLAKY_LEDGER_ERROR merge-batch: flaky ledger / fix dispatch failed: ${(err as Error)?.message ?? err}`,
    ) // landings stand
  }
  // One clear signal: tests / gate checks red on the CURRENT base (no green landing since) lock main until a PASS landing
  // clears it. redOn re-checks the FLAKY ledger after flaky.finish(): a test ledgered FLAKY this run never locks main.
  const redBase = landedBase()
  lockRedBase(mainRed.redOn(redBase), {
    lockFile,
    base: opts.base,
    baseSha: redBase,
    at: new Date(now()).toISOString(),
    dryRun: opts.dryRun,
  })
  try {
    // a drained host is probed detached: its last host-specific file re-run on it at the current base
    const drained = health.flush()
    const logPath = join(opts.stateDir, 'merge-logs', 'gate-worker-health-probe.log')
    if (drained.length)
      (deps.startHealthProbe || startDetachedProbe)({ repo, sha: redBase, logPath })
  } catch (err) {
    say(`GATE_WORKER_HEALTH_ERROR merge-batch: ${(err as Error)?.message ?? err}`)
  } // landings stand
  return summary()
}
