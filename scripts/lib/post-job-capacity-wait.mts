/**
 * The post-job offload capacity wait shared by every caller of post-job-remote-offload.mts that cannot run local:
 * the R3-05 kernel checks (kernel-check-offload.mts), every job-done heavy child (job-done-offload.mts: salvage checks,
 * flake recheck, deliverable exit commands) and the merge train's generated-JSON row
 * tools (merge-train-manifest-conflict.mts `runOnRowHost`).
 *
 * An `unplaced` outcome with `cause: 'capacity'` (pool-headroom CAPACITY_WAIT_REASONS, e.g. `pick: pool_saturated`,
 * or `pick: priority_yield`) is a wait, not a verdict: the offload is re-run every post-job-placement
 * POST_JOB_WAIT_PROBE_MS
 * (`POST_JOB_OFFLOAD_WAIT` on `say`) until it places or the caller's own `timeoutMs` has passed since the first pick.
 * The deliverable check passes no limit (`Infinity`): it waits until a machine takes it or its process is stopped.
 * A spent wait stays `unplaced` (`cause: 'capacity'`, the reason names the budget); the caller fails closed. Only a
 * repo the pool serves (post-job-placement `poolServesRepo`) can ever be shipped to a remote, so a capacity miss on any
 * other repo (a temp fixture) is a routing miss at once: no later pick could place it.
 *
 * A `critical` pick that waits stands on the admission board (pool-critical-waiter.mts), so lower jobs yield to it. That
 * waiter stays between the picks and is gone however the wait ends: placed, spent, not served or thrown. So is the file
 * of a wait in any other lane. All picks of one wait carry its `JobWait`, which `offload` hands to its placement.
 */
import { endJobWait, type JobWait, newJobWait, openCriticalWait } from './pool-critical-waiter.mts'
import { POST_JOB_WAIT_PROBE_MS, poolServesRepo, type WaitClock } from './post-job-placement.mts'
import type { OffloadOutcome } from './post-job-remote-offload.mts'

type Env = Record<string, string | undefined>

export interface CapacityWaitSpec {
  /** Telemetry label (`[A-Za-z0-9._-]`). */
  readonly label: string
  /** The worktree the offloaded command ships (its repo decides whether the pool can serve it at all). */
  readonly cwd: string
  readonly env: Env
  /** The job kind `offload` picks for (its admission-board waiter's job). */
  readonly jobKind: string
  /** The budget of the capacity wait, from the first pick: the command's run timeout, or `Infinity` = until it places. */
  readonly timeoutMs: number
  /** The wait's clock (production: post-job-placement `wallClock`). */
  readonly clock: WaitClock
  readonly say: (line: string) => void
}

/** `offload`, re-picked after each capacity miss until it places or `s.timeoutMs` has passed (module doc). */
export function offloadWithCapacityWait(
  s: CapacityWaitSpec,
  offload: (wait: JobWait) => OffloadOutcome,
): OffloadOutcome {
  const wait = newJobWait(s.jobKind, true)
  // pickRemote leases (and so posts) as this process, on the board of the same env.
  const close = openCriticalWait(s.jobKind, process.pid, { env: s.env })
  try {
    return pickUntilPlaced(s, () => offload(wait))
  } finally {
    close()
    endJobWait(wait, { env: s.env })
  }
}

function pickUntilPlaced(s: CapacityWaitSpec, offload: () => OffloadOutcome): OffloadOutcome {
  const start = s.clock.now()
  for (let attempt = 1; ; attempt++) {
    const out = offload()
    if (out.where !== 'unplaced' || out.cause !== 'capacity') return out
    if (!poolServesRepo(s.cwd, s.env))
      return { ...out, cause: 'routing', reason: `${out.reason}; repo-not-pool-served` }
    const waited = s.clock.now() - start
    const budget = `waited_ms=${waited} budget_ms=${Number.isFinite(s.timeoutMs) ? s.timeoutMs : 'none'}`
    if (waited >= s.timeoutMs)
      return { ...out, reason: `${out.reason}; capacity wait spent (${budget})` }
    s.say(
      `POST_JOB_OFFLOAD_WAIT label=${s.label} reason=${JSON.stringify(out.reason)} attempt=${attempt} ${budget}`,
    )
    s.clock.sleep(Math.min(POST_JOB_WAIT_PROBE_MS, s.timeoutMs - waited))
  }
}
