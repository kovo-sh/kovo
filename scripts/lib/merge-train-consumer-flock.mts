/**
 * The one consumer-flock acquire (`<gate state dir>/merge-queue.lock`). Every merge-train consumer (the rolling
 * train's cycle boundary, the direct `--once --branches` pass, the red-revert attempt) takes the flock through
 * `acquireConsumerFlock`, which yields to a live operator `--fast-lane` wait (`fast-lane-wait.json` beside the
 * consumer's `main-red.lock`, merge-train-fast-lane-wait.mts) instead of racing it at the boundary. The marker is read
 * before the acquire and re-read once the flock is held (a fast lane that published its wait between the two still
 * wins: the flock is released unused). The fast lane's own acquire is `acquireConsumerFlockAsFastLane`: it never
 * yields to its own marker. Guard: scripts/static-invariants/consumer-flock-via-helper.mts.
 */
import { join } from 'node:path'
import { fastLaneWaitBeside, type FastLaneWait } from './merge-train-fast-lane-wait.mts'
import { acquireQueueLock } from './merge-train-queue.mjs'

export type ConsumerFlock = NonNullable<ReturnType<typeof acquireQueueLock>>

/** `acquired` the caller holds the flock; `yield_fast_lane` a fast lane waits (flock untaken); `busy` held elsewhere. */
export type ConsumerFlockAcquire =
  | { readonly kind: 'acquired'; readonly lock: ConsumerFlock }
  | { readonly kind: 'yield_fast_lane'; readonly fastLane: FastLaneWait }
  | { readonly kind: 'busy' }

/** The consumer flock path in a gate state dir (the only place the lock file name is spelled). */
export function consumerFlockPath(gateStateDir: string): string {
  return join(gateStateDir, 'merge-queue.lock')
}

/** Non-blocking consumer acquire that yields to a waiting fast lane (`redLock`: the consumer's `main-red.lock`). */
export function acquireConsumerFlock(lockPath: string, redLock: string): ConsumerFlockAcquire {
  const waiting = fastLaneWaitBeside(redLock)
  if (waiting) return { kind: 'yield_fast_lane', fastLane: waiting }
  const lock = acquireQueueLock(lockPath, 0)
  if (!lock) return { kind: 'busy' }
  const late = fastLaneWaitBeside(redLock)
  if (!late) return { kind: 'acquired', lock }
  lock.release()
  return { kind: 'yield_fast_lane', fastLane: late }
}

/** The `--fast-lane` acquire (merge-train-stall.mts `waitForFlock`): never yields to its own wait marker. */
export function acquireConsumerFlockAsFastLane(lockPath: string): ConsumerFlock | null {
  return acquireQueueLock(lockPath, 0)
}

/** The log line a consumer writes when it yields the flock to a waiting fast lane. */
export function yieldFastLaneLine(w: FastLaneWait): string {
  return `YIELD_FAST_LANE pid=${w.pid} branches=${w.branches.join(',')}`
}
