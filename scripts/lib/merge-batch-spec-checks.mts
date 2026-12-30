/**
 * Post-gate landing checks of one exact merge-train tip (scripts/merge-batch.mjs): the merge-stream.sh parity lanes
 * (`runLandingChecks`, merge-batch-landing.mts) and the R3-05 landing-tip kernel review (`reviewLandingTip`), bound to
 * (base, tip, refs). `createTipChecks` is the ONE runner: the head pass starts it beside its own gate, and
 * `withSpecChecks` starts it beside a speculative / stacked candidate gate on exactly the (base, tip) that gate proves.
 *
 * A reused speculative verdict carries its started checks (`GateResult.checks`) to the landing pass, which consumes
 * them ONLY when base, tip and refs match the landing exactly (merge-batch.mjs `land()`); anything else (quarantine
 * commit, re-ordered members, a check that threw) re-runs them there as before. Which checks run and their inputs are
 * unchanged: only WHEN they run moves (beside the speculative gate instead of after the head landed).
 *
 * Checks never outlive the use of their tip (`StartedChecks.stop`). The caller stops them as soon as the tip cannot land:
 * its gate gave no verdict or threw, a red gate that merge-batch cannot land, a moved base, a discarded candidate, the end
 * of the batch run. A passing gate's checks are awaited, and so are those of a red gate whose every failing test is an
 * open-FLAKY one (`mayLandRedGate`): merge-batch may still land that tip as FLAKY_UNREACHABLE, on these very checks.
 *
 * Nor does a gate outlive its tip (`gateEnd`): once a parity lane has failed on the tip (a Docker landing suite, Layer 1),
 * no gate verdict lets it land, so the gate beside the checks is cancelled the way a dropped candidate's is. The gate
 * then ends `refused`: it names no verdict, and the landing settles the tip on the failed lane, exactly as it would have
 * after a passing gate. A lane without a verdict cancels nothing. Nor does the kernel review's verdict, which the
 * signal waits for: the landing reads it before the lanes.
 */
import { reviewLandingTip, type TrainKernelReview } from './merge-train-kernel-review.mts'
import { gateResultOutcome, type MergeOutcome } from './merge-infra-verdict.mts'
import type { LandingCheckRequest, LandingCheckResult } from './merge-batch-landing.mts'
import type { Gate } from './merge-train-speculative.mts'

/** One tip's settled checks: the exact (base, tip, refs) they ran on + both verdicts. */
export interface TipChecks {
  readonly baseSha: string
  readonly tip: string
  /** Comma-joined member refs, in landing order (the R3-05 review's `branch` and the parity lanes' refs). */
  readonly refs: string
  readonly kr: TrainKernelReview
  readonly lc: LandingCheckResult
}
type TipCheckPhase = 'landing_checks' | 'kernel_review'

/** The exact `<base>..<head>` commit ranges whose R3-05 review passed in this run. */
export interface PassedRanges {
  readonly add: (base: string, head: string) => void
  readonly has: (base: string, head: string) => boolean
}
export function passedRanges(): PassedRanges {
  const seen = new Set<string>()
  const key = (base: string, head: string) => `${base}..${head}`
  return {
    add: (base, head) => void seen.add(key(base, head)),
    has: (base, head) => seen.has(key(base, head)),
  }
}
/** LANDING_TIMING hook of one check phase (identity when the caller records no timing). */
export type TimeCheck = <T>(phase: TipCheckPhase, run: () => Promise<T>) => Promise<T>
export interface TipCheckDeps {
  readonly repo: string
  readonly integration: boolean
  readonly stateDir: string
  readonly landingChecks: (req: LandingCheckRequest) => Promise<LandingCheckResult>
  readonly kernelReview: (req: {
    readonly repo: string
    readonly worktree: string
    readonly base: string
    readonly branch: string
    readonly stop: AbortSignal | null
  }) => TrainKernelReview | Promise<TrainKernelReview>
  /** Ranges the preflight passed: a tip that is one of them has its review, any other is reviewed here. */
  readonly passed: PassedRanges
}
export type RunTipChecks = (
  baseSha: string,
  tip: string,
  refs: readonly string[],
  time: TimeCheck,
  /** Ends both checks and rejects once neither runs (null: a landing awaits them to their end). */
  stop: AbortSignal | null,
) => Promise<TipChecks>

/** One tip's checks started beside its gate. */
export interface StartedChecks {
  /** Null: no verdict (a check threw, or the checks were stopped), so a landing of the tip runs them itself. */
  readonly settled: Promise<TipChecks | null>
  /** End them; resolves once none of their processes is left. Checks that settled before keep their verdict. */
  readonly stop: () => Promise<void>
}

/** Start `run` now; a check that threw or was stopped is logged. */
export function startChecks(
  at: { readonly baseSha: string; readonly tipSha: string },
  run: (stop: AbortSignal) => Promise<TipChecks>,
  log: (line: string) => void,
): StartedChecks {
  const ctl = new AbortController()
  const settled = run(ctl.signal).catch((err: unknown) => {
    const why = err instanceof Error ? err.message : String(err)
    log(
      ctl.signal.aborted
        ? `SPEC_CHECKS_STOPPED tip=${at.tipSha} on=${at.baseSha} (no verdict)`
        : `SPEC_CHECKS_FAILED tip=${at.tipSha} on=${at.baseSha} error=${JSON.stringify(why)} (re-run at landing)`,
    )
    return null
  })
  const stop = async () => {
    ctl.abort()
    await settled
  }
  return { settled, stop }
}

/** Did a parity lane fail on the tip (never one that gave no verdict)? The tip cannot land then. */
const laneFailed = (c: TipChecks | null): boolean => c !== null && !c.lc.ok && c.lc.fault === 'lane'

/** What ends the gate of one tip: `dropped` (the train has no use for it; null: never), or its failed landing lane. */
export function gateEnd(dropped: AbortSignal | null): {
  /** The gate's `GateRequest.dropped`. */
  readonly signal: AbortSignal
  /** Watch the checks started beside the gate; returns them. */
  readonly beside: (checks: StartedChecks) => StartedChecks
  /** The gate ended without a verdict of its own because a lane had failed on its tip. */
  readonly refused: (outcome: MergeOutcome) => boolean
} {
  const lane = new AbortController()
  return {
    signal: dropped ? AbortSignal.any([dropped, lane.signal]) : lane.signal,
    beside: checks => {
      void checks.settled.then(c => laneFailed(c) && lane.abort())
      return checks
    },
    refused: ({ kind }) =>
      kind === 'infra_fault' && lane.signal.aborted && dropped?.aborted !== true,
  }
}

const untimed: TimeCheck = (_phase, run) => run()

/**
 * The tip check runner: the parity lanes start first, then the R3-05 review; each is an awaited child and both only
 * read the tip. The review reads nothing but the commits of `<base>..<tip>`, so when the preflight passed that very range
 * (a lone branch already on top of the base) its pass stands. A merged, moved or re-composed tip is another range.
 */
export function createTipChecks(d: TipCheckDeps): RunTipChecks {
  return async (baseSha, tip, refs, time, stop) => {
    const branch = refs.join(',')
    const lc = time('landing_checks', () =>
      d.landingChecks({
        repo: d.repo,
        baseSha,
        tipSha: tip,
        refs: [...refs],
        integration: d.integration,
        stateDir: d.stateDir,
        stop,
      }),
    )
    const kr = time('kernel_review', async (): Promise<TrainKernelReview> => {
      if (d.passed.has(baseSha, tip)) return { kind: 'pass', ok: true, note: '' }
      return reviewLandingTip({
        repo: d.repo,
        base: baseSha,
        tip,
        review: worktree => d.kernelReview({ repo: d.repo, worktree, base: baseSha, branch, stop }),
      })
    })
    await Promise.allSettled([kr, lc]) // never settle while one of them still runs
    stop?.throwIfAborted() // a stopped review or lane names no verdict, whatever it answered
    return { baseSha, tip, refs: branch, kr: await kr, lc: await lc }
  }
}

/**
 * A speculative / stacked candidate gate whose tip checks start beside it: once the gate child runs (`onStarted`,
 * so their blocking spawns never delay its placement), never for a gate that never started. The settled result
 * carries them (`checks`). They are stopped when the gate ends without a tip that may land, and when the train drops
 * the candidate (`dropped`), its gate still running or not. A lane that fails on the tip ends the gate (`refused`): the
 * tip gives its nodes back at once and is settled on that failure if it becomes the head.
 */
export function withSpecChecks(
  gate: Gate,
  run: RunTipChecks,
  mayLandRed: (logPath: string) => boolean,
  log: (line: string) => void,
): Gate {
  return async req => {
    const { baseSha, tipSha, branches, dropped } = req
    const started: { checks?: StartedChecks } = {}
    const end = gateEnd(dropped ?? null)
    const onStarted = () => {
      if (dropped?.aborted) return
      started.checks ??= end.beside(
        startChecks(
          { baseSha, tipSha },
          stop => run(baseSha, tipSha, branches, untimed, stop),
          log,
        ),
      )
    }
    dropped?.addEventListener('abort', () => void started.checks?.stop(), { once: true })
    try {
      const r = await gate({ ...req, onStarted, dropped: end.signal })
      const outcome = gateResultOutcome({ ...r })
      if (!mayLand(outcome, r.logPath, mayLandRed)) await started.checks?.stop() // settled ones keep their verdict
      return { ...r, ...started, refused: end.refused(outcome) }
    } catch (err) {
      await started.checks?.stop()
      throw err
    }
  }
}

/** May the tip of this settled gate still land? If not, nothing reads its checks. */
export function mayLand(
  { kind }: MergeOutcome,
  logPath: string | undefined,
  mayLandRed: (logPath: string) => boolean,
): boolean {
  return kind === 'pass' || (kind === 'violation' && mayLandRed(logPath ?? ''))
}
