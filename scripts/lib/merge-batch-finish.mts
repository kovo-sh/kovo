/**
 * The end of a merge-batch run (scripts/merge-batch.mjs), after its last group settled: catch-up push and hooks, the
 * detached post-merge review of the landed range and of every older landing without one, the waived red lock's proof, the
 * FLAKY ledger, the red-base lock and the drained-host probe. Landings stand whatever fails here.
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
import type { BatchOpts, Made, RunState, RunSummary } from './merge-batch-run-state.mts'
import { reviewGaps } from './post-merge-review-gaps.mts'
import { recordReviewSkipped, type ReviewRange, type StartResult } from './post-merge-review.mts'
import { ledgerPath, reviewIdFor, type ReviewSkipReason } from './post-merge-review-ledger.mts'
import { childAttempt, commitTerminalRows } from './post-merge-review-writer.mts'

/** How a landing's review ended up. Every case but `null` (nothing landed) also leaves a review ledger row. */
type LandedReview = Pick<StartResult, 'started'> & Partial<StartResult>
export type PostMergeReview = (range: ReviewRange) => LandedReview | null

/** What the environment says about a landing's review: whether it runs, and the audit queue its P1s go to. */
export const landedReviewSettings = (env: NodeJS.ProcessEnv, stateDir: string) => ({
  opusReview: env.KOVO_NO_OPUS_REVIEW !== '1',
  queueFile: env.KOVO_REVIEW_QUEUE_FILE || join(stateDir, 'review-queue.json'),
})

/**
 * The one post-landing step that starts the review of a landed range, fire-and-forget: a merge batch (pre-batch
 * base..landed base) and an operator force-land (merge-train-force-land.mts) both end here, after their push.
 * Every range leaves a ledger row, so no reader takes an unreviewed one for reviewed: an intentional `skip` its
 * `review_skipped`, a start its `review_started`, and a start that throws a `review_error` auto-replay picks up. main
 * already moved, so nothing here is thrown past the landing.
 */
export function startLandedReview(
  range: ReviewRange,
  skip: ReviewSkipReason | null,
  start: PostMergeReview,
): LandedReview | null {
  const { stateDir, baseSha: base, headSha: head } = range
  const row = { base, head, landed: range.branches.map(b => b.name) }
  try {
    if (skip === null) return start(range)
    recordReviewSkipped(stateDir, row, skip)
    return { started: false, ...row, skipped: skip }
  } catch (err) {
    const error = String((err as Error)?.message ?? err)
    process.stderr.write(
      `merge-train: POST_MERGE_REVIEW_NOT_STARTED ${skip ?? 'review'} ${base.slice(0, 10)}..${head.slice(0, 10)}: ${error}\n`,
    )
    ledgerNotStarted(stateDir, row, error)
    return { started: false, ...row, ...(skip === null ? {} : { skipped: skip }), error }
  }
}

/** The start threw: its range's `review_error`, on the attempt it already ledgered if it got that far. */
function ledgerNotStarted(
  stateDir: string,
  range: { readonly base: string; readonly head: string; readonly landed: string[] },
  error: string,
): void {
  const reviewId = reviewIdFor(range.base, range.head)
  const ledger = ledgerPath(stateDir)
  const reason = `not started: ${error}`
  try {
    commitTerminalRows(
      ledger,
      childAttempt(ledger, reviewId),
      [
        {
          ...{ kind: 'review_error', reviewId, ...range, ts: new Date().toISOString(), reason },
          ...{ errorClass: 'transport_failed', gateFailures: [] },
        },
      ],
      {
        say: l => void process.stderr.write(`${l}\n`),
        tag: 'POST_MERGE_REVIEW_NOT_STARTED',
        what: reason,
      },
    )
  } catch (err) {
    process.stderr.write(
      `merge-train: POST_MERGE_REVIEW_UNLEDGERED id=${reviewId} ledger=${ledger}: ${(err as Error)?.message ?? err}\n`,
    )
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
    const branches = state.candidates.filter(b => state.results.get(b.name)?.status === 'MERGED')
    // Not with --no-opus-review, nor when every landed branch carries a bound premerge note.
    const skip = !opts.opusReview
      ? 'opus_disabled'
      : branches.every(b => opusCleared.has(b.sha))
        ? 'premerge_notes'
        : null
    const { stateDir, queueFile } = opts
    const range = { repo, baseSha: startBase, headSha: landedBase(), branches, stateDir, queueFile }
    state.postMerge = branches.length ? startLandedReview(range, skip, postMergeReview) : null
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
  // After the own range has its row: what an earlier landing left without one (a killed batch, a path with no review).
  if (!opts.dryRun && opts.opusReview)
    reviewGaps(opts, range => startLandedReview(range, null, postMergeReview), say)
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
