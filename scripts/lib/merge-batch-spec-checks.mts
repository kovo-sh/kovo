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

const untimed: TimeCheck = (_phase, run) => run()

/**
 * The tip check runner: the parity lanes start first, then the R3-05 review; each is an awaited child and both only
 * read the tip.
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
    const kr = time('kernel_review', () =>
      reviewLandingTip({
        repo: d.repo,
        base: baseSha,
        tip,
        review: worktree => d.kernelReview({ repo: d.repo, worktree, base: baseSha, branch, stop }),
      }),
    )
    await Promise.allSettled([kr, lc]) // never settle while one of them still runs
    stop?.throwIfAborted() // a stopped review or lane names no verdict, whatever it answered
    return { baseSha, tip, refs: branch, kr: await kr, lc: await lc }
  }
}

/**
 * A speculative / stacked candidate gate whose tip checks start beside it: once the gate child runs (`onStarted`,
 * so their blocking spawns never delay its placement), never for a gate that never started. The settled result
 * carries them (`checks`). They are stopped when the gate ends without a tip that may land, and when the train drops
 * the candidate (`dropped`), its gate still running or not.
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
    const onStarted = () => {
      if (dropped?.aborted) return
      started.checks ??= startChecks(
        { baseSha, tipSha },
        stop => run(baseSha, tipSha, branches, untimed, stop),
        log,
      )
    }
    dropped?.addEventListener('abort', () => void started.checks?.stop(), { once: true })
    try {
      const r = await gate({ ...req, onStarted })
      if (!mayLand(gateResultOutcome({ ...r }), r.logPath, mayLandRed)) await started.checks?.stop()
      return { ...r, ...started }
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
