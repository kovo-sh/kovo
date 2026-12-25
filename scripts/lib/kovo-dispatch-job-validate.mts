/**
 * The ONE per-job dispatch validator, shared by a launch (`parseDispatchArgs` in kovo-dispatch.mjs) and an `--append`
 * (`planAppend` in kovo-dispatch-dag-inbox.mts: the appender pre-check and the runner re-check at pickup alike), so a
 * job check can never again run at launch but not on `--append`:
 *
 *   1. agent-docs leases stay Neon-only (`AGENT_DOCS_NEON_ONLY`);
 *   2. a `--sync-kernel-review` / `"syncKernelReview": true` request carries a reason
 *      (`SYNC_KERNEL_REVIEW_REQUIRES_REASON`, exit 2) and every sync-lane job prints its `SYNC_KERNEL_REVIEW_OPT_IN`
 *      audit line;
 *   3. a Design-Jam brief declares its `originRoom` + `milestoneId` (`SIGNOFF_ORIGIN_MISSING`); an appended one
 *      inherits the live run's single pair instead;
 *   4. `opus-56` (claude-opus-5-6) reviews code (`--mode review`, R3-05 review lanes included) but never authors a
 *      kernel diff (`OPUS56_LANE_REFUSED`, exit 2): a non-review job with `--allow-kernel`, `--kernel-review` or
 *      `--sync-kernel-review` (CLI-wide on a launch, per job everywhere) stays on `opus` (claude-opus-5-5). The
 *      post-run kernel manifest guard stays the backstop.
 *
 * `scripts/static-invariants/dispatch-job-checks-single-validator.mts` flags these check functions called anywhere
 * else under `scripts/`.
 */
import { assertAgentDocsDispatchLeases } from './agent-docs-dispatch.mts'
import { isGeminiAgentDocsAuthor } from './dispatch-agy.mts'
import { OPUS56_MODEL } from './kovo-dispatch-escalation.mts'
import {
  admitAppendSignoffOrigin,
  assertJamSignoffOrigin,
  type LiveSignoffOrigin,
} from './kovo-dispatch-signoff.mts'
import {
  SYNC_KERNEL_REVIEW_REQUIRES_REASON,
  syncKernelReviewOptInLines,
  syncKernelReviewReasonProblem,
} from './kovo-dispatch-sync-kernel-review.mts'

type UsageErrorCtor = new (message: string) => Error

const { leaseGlobsOverlap } = (await import(
  new URL('./kovo-dispatch-greening.mjs', import.meta.url).href
)) as { leaseGlobsOverlap(a: string, b: string): boolean }

export interface ValidatedJob {
  readonly stream: string
  readonly promptFile: string
  readonly mode: string
  readonly model: string
  readonly allowKernel?: boolean
  readonly kernelReview?: boolean
  readonly syncKernelReview?: boolean
  readonly syncKernelReviewReason?: string
  readonly originRoom?: string
  readonly milestoneId?: string
}

/** A launch's CLI-wide R3-05 lane flags (an append has none: its jobs carry their own keys). */
export interface KernelLaneFlags {
  readonly allowKernel: boolean | undefined
  readonly kernelReview: boolean | undefined
  readonly syncKernelReview: boolean | undefined
}
export const NO_CLI_KERNEL_LANE: KernelLaneFlags = Object.freeze({
  allowKernel: undefined,
  kernelReview: undefined,
  syncKernelReview: undefined,
})
/** The CLI-wide kernel lane of parsed dispatcher `opts` (every job of the launch, appended nodes included). */
export const cliKernelLaneOf = (opts: KernelLaneFlags): KernelLaneFlags => ({
  allowKernel: opts.allowKernel,
  kernelReview: opts.kernelReview,
  syncKernelReview: opts.syncKernelReview,
})

export const OPUS56_LANE_REFUSED = 'OPUS56_LANE_REFUSED'
type LaneJob = Pick<ValidatedJob, 'mode' | 'allowKernel' | 'kernelReview' | 'syncKernelReview'>
const LANE_KEYS = ['allowKernel', 'kernelReview', 'syncKernelReview'] as const

/** The R3-05 lanes (`allowKernel` / `kernelReview` / `syncKernelReview` / `mode=review`) `job` runs on. */
function kernelOrReviewLanes(job: LaneJob, cli: KernelLaneFlags): string[] {
  const lanes: string[] = LANE_KEYS.filter(k => job[k] === true || cli[k] === true)
  return job.mode === 'review' ? [...lanes, 'mode=review'] : lanes
}

/**
 * OPUS56-NONCYBER-PHASE-IN: whether a job that names no model defaults to `opus-56` (claude-opus-5-6): a non-kernel
 * implement job (no kernel / R3-05 lane, per job or CLI-wide). Every other job keeps kovo-dispatch's DEFAULT_MODEL.
 */
export function defaultsToOpus56(job: LaneJob, cli: KernelLaneFlags): boolean {
  return job.mode === 'implement' && kernelOrReviewLanes(job, cli).length === 0
}

/**
 * The OPUS56_LANE_REFUSED message for the first `opus-56` job that could author a kernel diff, else null. A
 * `mode=review` job is read-only, so it is admitted whatever kernel lane flags it carries.
 */
export function opus56LaneProblem(
  jobs: readonly (LaneJob & Pick<ValidatedJob, 'stream' | 'model'>)[],
  cli: KernelLaneFlags,
): string | null {
  for (const job of jobs) {
    const lanes =
      job.model === OPUS56_MODEL && job.mode !== 'review' ? kernelOrReviewLanes(job, cli) : []
    if (lanes.length === 0) continue
    return (
      `${OPUS56_LANE_REFUSED}: job ${job.stream} runs --model ${OPUS56_MODEL} (claude-opus-5-6) on ` +
      `${lanes.join(', ')}; kernel authoring stays on --model opus (claude-opus-5-5)`
    )
  }
  return null
}

/**
 * Where the jobs enter: a launch carries the CLI-wide kernel-lane flags + sync-review reason; an append carries the
 * live run's nodes (their sign-off origin pairs), the launch's kernel lane its nodes inherit (runner pickup; the
 * appender passes NO_CLI_KERNEL_LANE) and only its jobs' own sync-review keys.
 */
export type DispatchJobOrigin =
  | {
      readonly kind: 'launch'
      readonly allowKernel: boolean | undefined
      readonly kernelReview: boolean | undefined
      readonly syncKernelReview: boolean | undefined
      readonly syncKernelReviewReason: string | undefined
    }
  | ({ readonly kind: 'append'; readonly live: readonly LiveSignoffOrigin[] } & KernelLaneFlags)

/**
 * Run every per-job check on `nodes` (DAG nodes, or `{ job }` wrappers for a single job). Throws the first problem
 * as a `UsageError` (with its `code` where it has one); `notice` receives the audit lines. On an append a Design-Jam
 * node inherits the run's origin pair in place (`admitAppendSignoffOrigin`).
 */
export function validateDispatchJobs<J extends ValidatedJob>(
  nodes: { job?: J | null; lease?: readonly string[] }[],
  o: {
    readonly origin: DispatchJobOrigin
    readonly readFile: (path: string) => string
    readonly UsageError: UsageErrorCtor
    readonly notice: (line: string) => void
  },
): void {
  const { origin, readFile, UsageError } = o
  const lease = (n: (typeof nodes)[number]) => (n.lease ? { lease: n.lease } : {})
  const leased = nodes.flatMap(n => (n.job ? [{ job: n.job, ...lease(n) }] : []))
  assertAgentDocsDispatchLeases(leased, leaseGlobsOverlap, UsageError, isGeminiAgentDocsAuthor)
  const jobs = nodes.flatMap(n => (n.job ? [n.job] : []))
  const opus56 = opus56LaneProblem(jobs, origin) // OPUS56_LANE_REFUSED: per-job + the CLI-wide kernel lane
  if (opus56) throw Object.assign(new UsageError(opus56), { code: OPUS56_LANE_REFUSED })
  const sync =
    origin.kind === 'launch'
      ? { ...origin, jobs }
      : { syncKernelReview: undefined, syncKernelReviewReason: undefined, jobs }
  const problem = syncKernelReviewReasonProblem(sync) // ENCODE-ASYNC-R305-DEFAULT: the sync lane needs a reason
  if (problem)
    throw Object.assign(new UsageError(problem), { code: SYNC_KERNEL_REVIEW_REQUIRES_REASON })
  for (const line of syncKernelReviewOptInLines(sync)) o.notice(line)
  switch (origin.kind) {
    case 'launch':
      assertJamSignoffOrigin(jobs, { readFile, UsageError }) // SIGNOFF_ORIGIN_MISSING, pre-spawn
      return
    case 'append':
      admitAppendSignoffOrigin(nodes, origin.live, { readFile, UsageError })
      return
    default: {
      const never: never = origin
      throw new Error(`unknown dispatch job origin ${JSON.stringify(never)}`)
    }
  }
}
