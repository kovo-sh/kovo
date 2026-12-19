/**
 * Bounded wait for detached launches that each write one byte to a shared FIFO on exit (pre-enqueue static ratchets).
 *
 * The bound is never an invented wall clock: callers derive `deadline` from the per-launch ceilings they already pass
 * down (e.g. a runner lane's checks × `--check-timeout-ms`). It still has to exist: an in-process runner check cannot be
 * pre-empted (a CPU-bound synchronous hang never yields to its timer, run-static-checks.ts), the gate-daemon client's
 * cold fallback runs unbounded, and a SIGKILLed launch wrapper never runs its EXIT trap. Without a deadline any of
 * these blocks the settle forever instead of failing closed to an inconclusive verdict.
 */
import { spawnSync } from 'node:child_process'

export type LaunchSignalWait =
  | { readonly kind: 'signalled' }
  | { readonly kind: 'timeout'; readonly received: number }
  | { readonly kind: 'failed'; readonly detail: string }

/** Block until `count` bytes arrive on the open FIFO fd, or until `deadline` (epoch ms) passes. */
export function waitForLaunchSignals(
  fifo: number,
  count: number,
  deadline: number,
): LaunchSignalWait {
  const wait = spawnSync('head', ['-c', String(count)], {
    stdio: [fifo, 'pipe', 'ignore'],
    encoding: 'utf8',
    timeout: Math.max(1, deadline - Date.now()),
    killSignal: 'SIGKILL',
  })
  const received = wait.stdout?.length ?? 0
  if (received === count && wait.status === 0 && !wait.error) return { kind: 'signalled' }
  if (
    wait.signal === 'SIGKILL' ||
    (wait.error as NodeJS.ErrnoException | undefined)?.code === 'ETIMEDOUT'
  )
    return { kind: 'timeout', received }
  return {
    kind: 'failed',
    detail: wait.error?.message ?? `head exit ${wait.status}, ${received}/${count} signals`,
  }
}
