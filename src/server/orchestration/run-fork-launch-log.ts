/**
 * One durable `fork_launch.settled` run event per fork launch (`layer: orchestration`): how it ended and how long each
 * stage took, from the lab's `lab.fork.launch_settled` channel. `forkId` joins it to the `fork_checkout.settled` event of
 * the checkout it served; a standby nobody took has none.
 */
import { subscribe, unsubscribe } from 'node:diagnostics_channel'
import {
  FORK_LAUNCH_SETTLED,
  type ForkLaunchSettled,
} from '../runtime/lab/lab-fork-launch-pipeline.ts'

/** Record `runId`'s launches until the answered function is called. */
export function recordRunForkLaunches(
  runId: string,
  event: (kind: string, message: string, detail: Record<string, unknown>) => void,
): () => void {
  const onSettled = (message: unknown): void => {
    const launch = message as ForkLaunchSettled // the channel's one publisher
    if (launch.runId !== runId) return
    const { forkId, mode, backend, outcome, launchMs } = launch
    const phases = launch.phases.map(({ phase, startMs, ms }) => ({ phase, startMs, ms }))
    try {
      const detail = { forkId, mode, backend, outcome, launchMs, phases }
      event('fork_launch.settled', 'Fork launch settled.', detail)
    } catch (err) {
      // A throwing subscriber would end the process; the store may already be closed.
      const why = err instanceof Error ? err.message : String(err)
      console.warn(`[run-fork-launch-log] fork_launch.settled event dropped: ${why}`)
    }
  }
  subscribe(FORK_LAUNCH_SETTLED, onSettled)
  return () => void unsubscribe(FORK_LAUNCH_SETTLED, onSettled)
}
