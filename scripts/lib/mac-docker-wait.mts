/**
 * The Mac of one group of Docker suites (mac-docker-group.mts): a free one at once, else the next that is given back,
 * within MAC_GROUP_WAIT_MS of its lane.
 *
 * It waits as every other job does that wants a tests-only machine, and has no queue of its own:
 *   - tests-only-wake.mts ends a pause when the lease ledger shows a free Mac; the pool's poll interval covers what the
 *     ledger does not show (the Mac's own CI ends, its load falls);
 *   - the group stands in the shard line (pre-enqueue-shard-line.mts) in the lane of its suites. Pre-queue checks of a later
 *     lane place no test shard on the Macs a landing waits for, and a coding session gives its Mac back;
 *   - a landing's picks are `critical`. Their waiter stays on the admission board between two looks, so a pre-queue group
 *     that is woken by the same Mac leaves it to the landing.
 *
 * A waiting group holds no lease. It waits only while some Mac is busy: when all are gone (offline, draining, refused for a
 * reason that does not pass) the wait ends at once, as it does when `stop` aborts.
 */
import { setTimeout as delay } from 'node:timers/promises'
import { type DockerLane, LANE_PRIORITY } from './merge-docker-suite.mts'
import { newJobWait } from './pool-critical-waiter.mts'
import type { ShardLine } from './pre-enqueue-shard-line.mts'
import { type AlonePick, pickAlone, withCriticalWaitScope } from './pre-enqueue-shard-run.mts'
import type { MachineWake } from './tests-only-wake.mts'

/**
 * One Mac runs all the suites in about 250 s; the Linux workers took 819 s and 1,274 s in two checks (2026-12-31).
 * A landing holds the merge lock, so it waits a minute: that catches most Macs, given back after 25 s (median), 77 s (p90).
 * A pre-queue check holds nothing. Measured 2027-01-01 with both Macs busy: the third one given back, so with two groups
 * ahead, came after 146 s (p90), 233 s at most. Two checks that gave up after a minute put 40 suites each on the workers.
 */
export const MAC_GROUP_WAIT_MS: Readonly<Record<DockerLane, number>> = {
  landing: 60_000,
  'pre-queue': 300_000,
}

export interface WaitClock {
  /** Milliseconds, never set back. */
  now(): number
  /** Settles after `ms`, or as soon as `over` aborts. */
  sleep(ms: number, over: AbortSignal): Promise<void>
}
export const REAL_CLOCK: WaitClock = {
  now: () => performance.now(),
  sleep: (ms, over) =>
    delay(ms, undefined, { signal: over }).catch((err: unknown) => {
      if (!over.aborted) throw err
    }),
}

export type MacForGroup = { readonly waitedSec: number } & (
  | { readonly kind: 'mac'; readonly pick: AlonePick }
  /** `why` is for the log. */
  | { readonly kind: 'none'; readonly why: string }
  | { readonly kind: 'stopped' }
)

/** Closes `wake` and leaves `line`, however it ends. Hold the lease of a `mac` with `holdShardLease`. */
export async function macForGroup(o: {
  readonly lib: Parameters<typeof pickAlone>[0]
  readonly rows: Parameters<typeof pickAlone>[1]
  readonly lane: DockerLane
  readonly line: ShardLine
  readonly wake: MachineWake
  readonly pollMs: number
  readonly clock: WaitClock
  readonly stop: AbortSignal
}): Promise<MacForGroup> {
  const { lib, rows, line, wake, clock, stop } = o
  const ended = new AbortController()
  const over = AbortSignal.any([stop, ended.signal])
  const wait = newJobWait('pre-enqueue-check', false)
  /** When the first look found none. */
  let since: number | null = null
  const waitedMs = () => (since === null ? 0 : clock.now() - since)
  const waitedSec = () => Math.round(waitedMs() / 1000)
  const look = async (): Promise<MacForGroup> => {
    let due: Promise<void> | null = null
    wake.looks()
    while (!stop.aborted) {
      const pick = await pickAlone(lib, rows, LANE_PRIORITY[o.lane], wait, stop)
      if (typeof pick === 'object') return { kind: 'mac', pick, waitedSec: waitedSec() }
      if (stop.aborted) break
      since ??= clock.now()
      if (pick === 'none')
        return { kind: 'none', why: 'none of them can take it soon', waitedSec: waitedSec() }
      const left = MAC_GROUP_WAIT_MS[o.lane] - waitedMs()
      if (left <= 0)
        return { kind: 'none', why: 'none was given back in time', waitedSec: waitedSec() }
      line.wait(rows.map(n => n.name))
      due ??= clock.sleep(Math.min(o.pollMs, left), over)
      if ((await wake.wait(due)) === 'due') due = null
    }
    return { kind: 'stopped', waitedSec: waitedSec() }
  }
  try {
    return await withCriticalWaitScope(lib, look)
  } finally {
    ended.abort()
    line.leave()
    wake.close()
  }
}
