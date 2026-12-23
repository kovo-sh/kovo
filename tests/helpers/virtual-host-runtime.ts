/** Test `HostRuntime`s: a manually advanced virtual one, and the live one under an injected wall clock. */
import {
  type HostRuntime,
  hostRuntimeOver,
  liveHostRuntime,
} from '../../src/server/core/fx/host-runtime.ts'

export interface VirtualHostRuntime extends HostRuntime {
  /** Move both clocks forward, firing every timer due on the way in due order (continuations run between fires). */
  advance(ms: number): Promise<void>
  /** Step only the wall clock (an NTP / suspend jump): no timer moves. */
  jumpWall(ms: number): void
  /** Timers armed and not yet fired or disposed. */
  pendingTimers(): number
}

/** One event-loop turn: every host continuation already runnable (promise chains, zero-I/O fakes) settles first. */
const settleHostWork = (): Promise<void> => new Promise(resolve => setImmediate(resolve))

export function virtualHostRuntime(wallStartMs = Date.now()): VirtualHostRuntime {
  let monotonic = 0
  let wall = wallStartMs
  const timers = new Set<{ readonly at: number; readonly fire: () => void }>()
  const runtime = hostRuntimeOver({
    monotonicNow: () => monotonic,
    wallNow: () => wall,
    schedule: (ms, fire) => {
      const timer = { at: monotonic + Math.max(0, ms), fire }
      timers.add(timer)
      return { dispose: () => void timers.delete(timer) }
    },
  })
  const stepTo = (at: number): void => {
    wall += at - monotonic
    monotonic = at
  }
  return {
    ...runtime,
    advance: async ms => {
      const end = monotonic + ms
      for (;;) {
        await settleHostWork()
        const due = [...timers].filter(t => t.at <= end).toSorted((a, b) => a.at - b.at)[0]
        if (due === undefined) break
        timers.delete(due)
        stepTo(Math.max(monotonic, due.at))
        due.fire()
      }
      stepTo(end)
      await settleHostWork()
    },
    jumpWall: ms => void (wall += ms),
    pendingTimers: () => timers.size,
  }
}

/** The live runtime with an injected wall clock: timers and the monotonic clock stay real. */
export const liveRuntimeAtWall = (wallNow: () => number): HostRuntime => ({
  ...liveHostRuntime,
  wallNow,
})
