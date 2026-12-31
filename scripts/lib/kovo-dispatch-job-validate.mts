/**
 * The ONE per-job dispatch validator, shared by a launch (`parseDispatchArgs` in kovo-dispatch.mjs) and an `--append`
 * (`planAppend` in kovo-dispatch-dag-inbox.mts: the appender pre-check and the runner re-check at pickup alike), so a
 * job check can never again run at launch but not on `--append`:
 *
 *   1. agent-docs leases stay Neon-only (`AGENT_DOCS_NEON_ONLY`);
 *   2. a Design-Jam brief declares its `originRoom` + `milestoneId` (`SIGNOFF_ORIGIN_MISSING`); an appended one
 *      inherits the live run's single pair instead.
 *   3. an `implement` job leasing a twice-bugfixed `src/server/**` file names an exemption
 *      (`REPEAT_PATCH_TRIPWIRE_TRIGGERED`, repeat-patch-tripwire.mts).
 *   4. an `implement` job whose lease names a kernel file literally carries a kernel flag (`KERNEL_LEASE_NEEDS_FLAG`,
 *      kovo-dispatch-kernel-launch.mts). An appended job names its own: the live run's flags are not known here.
 *
 * `scripts/static-invariants/dispatch-job-checks-single-validator.mts` flags these check functions called anywhere
 * else under `scripts/`.
 */
import { assertAgentDocsDispatchLeases } from './agent-docs-dispatch.mts'
import { isGeminiAgentDocsAuthor } from './dispatch-agy.mts'
import { assertKernelLeaseFlags } from './kovo-dispatch-kernel-launch.mts'
import {
  admitAppendSignoffOrigin,
  assertJamSignoffOrigin,
  type LiveSignoffOrigin,
} from './kovo-dispatch-signoff.mts'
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
  readonly originRoom?: string
  readonly milestoneId?: string
}

/**
 * Where the jobs enter: a launch, or an append carrying the live run's nodes (their sign-off origin pairs).
 */
export type DispatchJobOrigin =
  | {
      readonly kind: 'launch'
      /** The run-wide `--allow-kernel` / `--kernel-review`. */
      readonly allowKernel: boolean
      readonly kernelReview: boolean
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
    /** `repoDir` is another repo than this one: no kernel lane. */
    readonly externalRepo: boolean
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
  assertRepeatPatchTripwire(leased, o)
  assertKernelLeaseFlags(leased, { ...o, runFlags: origin.kind === 'launch' ? origin : {} })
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
