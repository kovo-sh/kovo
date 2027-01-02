/**
 * Lets a loopback OOB case reach the end of the host's full callback grace without real time passing.
 *
 * The host computes its own deadline and runs its own poll loop unchanged; only the wall clock it reads (`Date.now`) is
 * virtual. While a drain is still waiting, the clock steps one poll interval per event-loop turn up to the deadline
 * the host asked for, never past it. The host, broker, target and recorded exchanges all read this one clock, so
 * causal order and receipt times stay in one domain.
 *
 * Use it only for a target that finishes its callback before it answers (nothing can still be on its way).
 */
import assert from 'node:assert/strict'
import type { TestContext } from 'node:test'
import { setImmediate as eventLoopTurn } from 'node:timers/promises'
import { PROVE_OOB_DRAIN_MS } from '../../src/server/verify/coding-prove/oob/custody-session.ts'
import type { ProveOobCustodyPort } from '../../src/server/verify/coding-prove/prove-host-ports.ts'

const STEP_MS = 25

export interface VirtualOobGrace {
  /** `port` with every callback await run on the virtual clock. */
  readonly over: (port: ProveOobCustodyPort) => ProveOobCustodyPort
  /** Every await asked for the full registered window, and the last one ran to its end. */
  readonly assertWaitedOut: () => void
}

/** Install the virtual clock for the rest of test `t`. */
export function virtualOobGrace(t: TestContext): VirtualOobGrace {
  const realNow = Date.now.bind(Date)
  let offsetMs = 0
  t.mock.method(Date, 'now', () => realNow() + offsetMs)
  const installedAtMs = Date.now()
  const awaits: { readonly calledAtMs: number; readonly deadlineMs: number }[] = []
  return {
    over: port => {
      if (port.kind !== 'bound') return port
      return {
        ...port,
        drainOobEvents: async (tokens, bound) => {
          awaits.push({ calledAtMs: Date.now(), deadlineMs: bound.deadlineMs })
          let waiting = true
          const drained = port.drainOobEvents(tokens, bound).finally(() => {
            waiting = false
          })
          await eventLoopTurn()
          while (waiting && Date.now() < bound.deadlineMs) {
            offsetMs += Math.min(STEP_MS, bound.deadlineMs - Date.now())
            await eventLoopTurn()
          }
          return drained
        },
      }
    },
    assertWaitedOut: () => {
      const last = awaits.at(-1)
      assert.ok(last, 'the host awaited a callback')
      for (const { calledAtMs, deadlineMs } of awaits) {
        // The window opens at round close: after this clock was installed, before the await that uses it.
        const openedAtMs = deadlineMs - PROVE_OOB_DRAIN_MS
        assert.ok(
          openedAtMs >= installedAtMs && openedAtMs <= calledAtMs,
          `the host asked for the full ${PROVE_OOB_DRAIN_MS} ms window`,
        )
      }
      assert.ok(Date.now() >= last.deadlineMs, 'the host waited to the end of its window')
    },
  }
}
