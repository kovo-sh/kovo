/**
 * Job-done heavy offload (Fleet Offload PR C, DECISION: DEVBOX-OVERLOAD): the heavy children `kovo-dispatch.mjs
 * job-done` spawns on the dispatcher host leave it when the compute-pool registry parks `local`, through the ONE
 * placement path (post-job-remote-offload.mts `runOffloadedPostJobCommand`; no placement logic here):
 *  - `salvageChecks`: the summary-exit-42 salvage fork-join (`tsc --noEmit` + `bash scripts/sim-gate.sh`,
 *    kovo-dispatch-velocity.mjs `runConcurrentChecks`);
 *  - `flakeRecheck`: the isolated merged-tree `node --test` retry (kovo-dispatch-auto-merge.mts
 *    `rerunIsolatedOnMergedTree`, through `jobDoneHeavyPlacer`: it tells a spent capacity wait from a routing miss);
 *  - `deliverableExitCmd`: the brief's `## Deliverable Check` with `exit_commands` (host-deliverable-gate.mts
 *    `runHostDeliverableGate`, `scripts/check-cutover-manifest.mts --manifest-b64` in a branch-tip scratch worktree).
 * `gen-kernel-manifest.ts --write` (enqueue autofix) routes through the generated-JSON registry's own `post-job`
 * host (merge-train-manifest-conflict.mts `runGeneratedJsonRegen`), and `check-layer-boundaries.ts` runs only inside
 * the placed pre-enqueue check (post-job-placement.mts), so neither is re-routed here.
 *
 * kovo-dispatch-velocity.mjs stays free of this module's top-level-await graph (it is `require`d synchronously): its
 * job-done caller (kovo-dispatch-results.mjs) injects `jobDoneHeavyRunner()` as the required `runHeavy` port.
 *
 * Every kind waits out a busy pool the same way: a `capacity` miss (e.g. `pick: pool_saturated`) is re-picked through
 * post-job-capacity-wait.mts (`POST_JOB_OFFLOAD_WAIT`), never a verdict: the deliverable check until a machine takes it,
 * the others within the child's own `timeoutMs`.
 * Fail closed: with `local` disabled and no reachable remote (a routing miss, or a spent capacity wait) the command is
 * NOT run here; it folds into a status-null RunResult (a failed check, never a pass), logged `JOB_DONE_OFFLOAD_UNPLACED`. Every local run holds the host-wide
 * post-job lock of its label (concurrency 1), and a local pre-gate oxfmt pass holds `pre-gate-oxfmt`.
 */
import { newPoolJobId } from './pool-critical-waiter.mts'
import { offloadWithCapacityWait } from './post-job-capacity-wait.mts'
import { type WaitClock, wallClock } from './post-job-placement.mts'
import {
  type LocalRunner,
  type OffloadOutcome,
  type RunResult,
  runOffloadedPostJobCommand,
  type SchedulerSpawn,
  spawnPoolScheduler,
  withLocalPostJobLock,
} from './post-job-remote-offload.mts'

type Env = Record<string, string | undefined>

/**
 * Lock name / telemetry label, the pool-profiles job kind each heavy job-done child is billed as, and whether its
 * capacity wait ends only with a machine (else with the child's own `timeoutMs`).
 */
export const JOB_DONE_HEAVY = Object.freeze({
  salvageChecks: Object.freeze({
    label: 'salvage-checks',
    jobKind: 'pre-enqueue-check',
    untilPlaced: false,
  }),
  // Two cores that decide whether a whole repair attempt runs: like the train's landing checks it takes the least loaded
  // node when only CPU is short. As a `tsc` job it waited 5 minutes on a full pool and then failed the branch unread.
  flakeRecheck: Object.freeze({
    label: 'flake-recheck',
    jobKind: 'merge-train-check',
    untilPlaced: false,
  }),
  deliverableExitCmd: Object.freeze({
    label: 'deliverable-exit-cmd',
    jobKind: 'pre-enqueue-check',
    // Without its verdict the finished job ends: a full pool is waited out, however long.
    untilPlaced: true,
  }),
})
export type JobDoneHeavyKind = keyof typeof JOB_DONE_HEAVY

export interface JobDoneHeavySpec {
  readonly kind: JobDoneHeavyKind
  /** The (scratch) worktree the command reads; a remote run ships its exact working tree. */
  readonly cwd: string
  /** `argv[0] === process.execPath` runs as `node` remotely. */
  readonly argv: readonly string[]
  readonly timeoutMs: number
  readonly env: Env
  readonly runLocal: LocalRunner
  readonly scheduler: SchedulerSpawn
  /** The capacity wait's clock (production: post-job-placement `wallClock`). */
  readonly clock: WaitClock
  readonly say: (line: string) => void
}
/** The per-call part of a spec: the transport and clock are bound once by `jobDoneHeavyRunner` / `jobDoneHeavyPlacer`. */
export type JobDoneHeavyCall = Omit<JobDoneHeavySpec, 'scheduler' | 'clock'>

/**
 * Place one heavy job-done child (the ONE placement path): a `capacity` miss is re-picked until it places or
 * its wait is spent (`untilPlaced`, post-job-capacity-wait.mts); `unplaced` never runs here.
 */
function placeJobDoneHeavy(s: JobDoneHeavySpec): OffloadOutcome {
  const { label, jobKind, untilPlaced } = JOB_DONE_HEAVY[s.kind]
  const { cwd, env, clock, say } = s
  const waitMs = untilPlaced ? Number.POSITIVE_INFINITY : s.timeoutMs
  const wait = { label, jobKind, cwd, env, timeoutMs: waitMs, clock, say }
  const jobId = newPoolJobId()
  return offloadWithCapacityWait(wait, held =>
    runOffloadedPostJobCommand({
      wait: held,
      jobId,
      label,
      jobKind,
      requiredCap: null,
      cwd: s.cwd,
      argv: s.argv,
      writes: [],
      timeoutMs: s.timeoutMs,
      env: s.env,
      runLocal: s.runLocal,
      scheduler: s.scheduler,
      say: s.say,
    }),
  )
}

/** An `unplaced` heavy child as the status-null RunResult it folds into (fail closed, never a pass). */
export function foldUnplacedJobDoneHeavy(
  kind: JobDoneHeavyKind,
  out: Extract<OffloadOutcome, { readonly where: 'unplaced' }>,
  say: (line: string) => void,
): RunResult {
  const { label } = JOB_DONE_HEAVY[kind]
  say(`JOB_DONE_OFFLOAD_UNPLACED kind=${label} reason=${JSON.stringify(out.reason)}`)
  return { status: null, stdout: '', stderr: `${label} not run (${out.reason}); failing closed` }
}

/** Run one heavy job-done child where the pool places it; `unplaced` is status null (fail closed, never local). */
function runJobDoneHeavy(s: JobDoneHeavySpec): RunResult {
  const out = placeJobDoneHeavy(s)
  return out.where === 'unplaced' ? foldUnplacedJobDoneHeavy(s.kind, out, s.say) : out.result
}

/** A job-done heavy runner bound to one pool-scheduler transport + wait clock (the velocity / deliverable port). */
export type JobDoneHeavyRunner = (s: JobDoneHeavyCall) => RunResult
export function jobDoneHeavyRunner(
  scheduler: SchedulerSpawn = spawnPoolScheduler,
  clock: WaitClock = wallClock,
): JobDoneHeavyRunner {
  return s => runJobDoneHeavy({ ...s, scheduler, clock })
}

/**
 * A job-done heavy placement bound to one pool-scheduler transport + wait clock: the raw OffloadOutcome (after the
 * same capacity wait), so a caller (the auto-merge flake recheck) can tell a spent capacity wait from `routing`.
 */
export type JobDoneHeavyPlacer = (s: JobDoneHeavyCall) => OffloadOutcome
export function jobDoneHeavyPlacer(
  scheduler: SchedulerSpawn = spawnPoolScheduler,
  clock: WaitClock = wallClock,
): JobDoneHeavyPlacer {
  return s => placeJobDoneHeavy({ ...s, scheduler, clock })
}

/** A pre-gate oxfmt pass on this host (a parked host's runs on a pool node: pool-oxfmt.mts) at host-wide concurrency 1. */
export function withPreGateOxfmtLock<T>(fn: () => T, env: Env): T {
  return withLocalPostJobLock('pre-gate-oxfmt', fn, env)
}
