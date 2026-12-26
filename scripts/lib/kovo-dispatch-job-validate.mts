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
 *      inherits the live run's single pair instead.
 *   4. an `implement` job leasing a twice-bugfixed `src/server/**` file names an exemption
 *      (`REPEAT_PATCH_TRIPWIRE_TRIGGERED`, repeat-patch-tripwire.mts).
 *
 * `scripts/static-invariants/dispatch-job-checks-single-validator.mts` flags these check functions called anywhere
 * else under `scripts/`.
 */
import { assertAgentDocsDispatchLeases } from './agent-docs-dispatch.mts'
import { isGeminiAgentDocsAuthor } from './dispatch-agy.mts'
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
import {
  assertRepeatPatchTripwire,
  type RepeatPatchExemptionFields,
} from './repeat-patch-tripwire.mts'

type UsageErrorCtor = new (message: string) => Error

const { leaseGlobsOverlap } = (await import(
  new URL('./kovo-dispatch-greening.mjs', import.meta.url).href
)) as { leaseGlobsOverlap(a: string, b: string): boolean }

export interface ValidatedJob extends RepeatPatchExemptionFields {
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

/**
 * Where the jobs enter: a launch carries the CLI-wide sync-review flag + reason; an append carries the live run's nodes
 * (their sign-off origin pairs) and only its jobs' own sync-review keys.
 */
export type DispatchJobOrigin =
  | {
      readonly kind: 'launch'
      readonly syncKernelReview: boolean | undefined
      readonly syncKernelReviewReason: string | undefined
    }
  | { readonly kind: 'append'; readonly live: readonly LiveSignoffOrigin[] }

/**
 * Run every per-job check on `nodes` (DAG nodes, or `{ job }` wrappers for a single job). Throws the first problem
 * as a `UsageError` (with its `code` where it has one); `notice` receives the audit lines. On an append a Design-Jam
 * node inherits the run's origin pair in place (`admitAppendSignoffOrigin`).
 */
export function validateDispatchJobs<J extends ValidatedJob>(
  nodes: { job?: J | null; lease?: readonly string[] }[],
  o: {
    readonly origin: DispatchJobOrigin
    /** The checkout whose HEAD history the repeat-patch tripwire reads. */
    readonly repoDir: string
    readonly env: Readonly<Record<string, string | undefined>>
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
  const sync =
    origin.kind === 'launch'
      ? { ...origin, jobs }
      : { syncKernelReview: undefined, syncKernelReviewReason: undefined, jobs }
  const problem = syncKernelReviewReasonProblem(sync) // ENCODE-ASYNC-R305-DEFAULT: the sync lane needs a reason
  if (problem)
    throw Object.assign(new UsageError(problem), { code: SYNC_KERNEL_REVIEW_REQUIRES_REASON })
  for (const line of syncKernelReviewOptInLines(sync)) o.notice(line)
  assertRepeatPatchTripwire(leased, o)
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
