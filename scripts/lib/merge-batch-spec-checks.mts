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
 */
import { reviewLandingTip, type TrainKernelReview } from './merge-train-kernel-review.mts'
import type { LandingCheckRequest, LandingCheckResult } from './merge-batch-landing.mts'
import type { Gate, GateResult } from './merge-train-speculative.mts'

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
  }) => TrainKernelReview | Promise<TrainKernelReview>
}
export type RunTipChecks = (
  baseSha: string,
  tip: string,
  refs: readonly string[],
  time: TimeCheck,
) => Promise<TipChecks>

const untimed: TimeCheck = (_phase, run) => run()

/**
 * The tip check runner: the parity lanes start first (an async child), then the R3-05 review (its checker is a
 * blocking spawnSync); both only read the tip.
 */
export function createTipChecks(d: TipCheckDeps): RunTipChecks {
  return async (baseSha, tip, refs, time) => {
    const branch = refs.join(',')
    const lc = time('landing_checks', () =>
      d.landingChecks({
        repo: d.repo,
        baseSha,
        tipSha: tip,
        refs: [...refs],
        integration: d.integration,
        stateDir: d.stateDir,
      }),
    )
    const kr = time('kernel_review', () =>
      reviewLandingTip({
        repo: d.repo,
        base: baseSha,
        tip,
        review: worktree => d.kernelReview({ repo: d.repo, worktree, base: baseSha, branch }),
      }),
    )
    const [k, l] = await Promise.all([kr, lc])
    return { baseSha, tip, refs: branch, kr: k, lc: l }
  }
}

/**
 * A speculative / stacked candidate gate whose tip checks start beside it: once the gate child runs (`onStarted`,
 * so their blocking spawns never delay its placement), never for a gate that never started. The settled result
 * carries them (`checks`; a check that threw is logged and resolves null, so the landing re-runs it).
 */
export function withSpecChecks(gate: Gate, run: RunTipChecks, log: (line: string) => void): Gate {
  return req => {
    let checks: Promise<TipChecks | null> | null = null
    const onStarted = () => {
      checks ??= run(req.baseSha, req.tipSha, req.branches, untimed).catch((err: unknown) => {
        const why = err instanceof Error ? err.message : String(err)
        log(
          `SPEC_CHECKS_FAILED tip=${req.tipSha} on=${req.baseSha} error=${JSON.stringify(why)} (re-run at landing)`,
        )
        return null
      })
    }
    return gate({ ...req, onStarted }).then(
      (r): GateResult => (checks ? { ...r, checks } : r),
      async (err: unknown) => {
        await checks // never leave a started check running past its gate
        throw err
      },
    )
  }
}
