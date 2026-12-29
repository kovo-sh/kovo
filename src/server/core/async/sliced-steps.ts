/**
 * Long host work written as a generator that yields between steps, for work the event loop has to keep running beside:
 *   - `drained`   runs whatever steps are left at once;
 *   - `inSlices`  lets the event loop turn whenever the steps held it for one slice.
 */
import { liveHostRuntime } from '../fx/host-runtime.ts'

/** How long steps run before the event loop gets a turn. Work is never cut by it, only spread out. */
const TURN_SLICE_MS = 100

export function drained<T>(steps: Generator<void, T>): T {
  let step = steps.next()
  while (step.done !== true) step = steps.next()
  return step.value
}

function nextSlice<T>(steps: Generator<void, T>): IteratorResult<void, T> {
  const from = liveHostRuntime.monotonicNow()
  let step = steps.next()
  while (step.done !== true && liveHostRuntime.monotonicNow() - from < TURN_SLICE_MS)
    step = steps.next()
  return step
}

async function remainingSlices<T>(steps: Generator<void, T>): Promise<T> {
  for (;;) {
    await new Promise<void>(resolve => setImmediate(resolve))
    const step = nextSlice(steps)
    if (step.done === true) return step.value
  }
}

/** The result of `steps`: at once when they fit in one slice, else a promise of it. */
export function inSlices<T>(steps: Generator<void, T>): T | Promise<T> {
  const step = nextSlice(steps)
  return step.done === true ? step.value : remainingSlices(steps)
}
