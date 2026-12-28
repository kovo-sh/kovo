/**
 * P77-1c (< 1s, $0): an upstream abort racing the run deadline. The abort always cancels at once; what is recorded
 * depends on the clock alone: `deadline` at or after the deadline (even when its timer callback has not run yet),
 * `upstream_aborted` strictly before it.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type {
  KovoEngineConfig,
  KovoScanRuntime,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  RunStopGate,
  runStopReason,
  terminalDisposition,
} from '../src/server/engine/coding-swarm/run-stop-gate.ts'
import { virtualHostRuntime } from './helpers/virtual-host-runtime.ts'

const T0 = 1_000_000
const RUN_MS = 81_000

function harness(deadline: { atMs: number | undefined } = { atMs: T0 + RUN_MS }) {
  const clock = virtualHostRuntime(T0)
  const counters = new Map<string, number>()
  const rt = {
    hostRuntime: clock,
    telemetry: {
      recordCounter: (n: string, d = 1) => void counters.set(n, (counters.get(n) ?? 0) + d),
      spendUsd: () => 0,
      elapsedSec: () => 0,
    },
    kernel: {
      observedForkBootMs: () => null,
      runExploreScript: () => new Promise<never>(() => {}),
    },
  } as unknown as KovoScanRuntime
  const cfg: KovoEngineConfig = {
    target: 'http://127.0.0.1:9',
    budgetUsd: 1,
    get deadlineMs() {
      return deadline.atMs // live, as on the stall-credited production seam
    },
    signal: undefined,
  }
  const gate = new RunStopGate(rt, cfg)
  return { clock, counters, gate, kernel: gate.observe(rt).kernel }
}

function assertStopped(
  { gate, clock, counters }: ReturnType<typeof harness>,
  trip: 'deadline' | 'upstream_aborted',
): void {
  assert.equal(gate.signal.aborted, true, 'the abort cancels at once')
  assert.equal(gate.first, trip)
  assert.equal(
    terminalDisposition(null, gate.first),
    trip === 'deadline' ? 'deadline' : 'inconclusive',
  )
  assert.equal(runStopReason(gate.first, false, null), trip)
  assert.deepEqual(
    [...counters].filter(([name]) => name.startsWith('coding_swarm.stop_gate.')),
    [[`coding_swarm.stop_gate.${trip}`, 1]],
  )
  assert.equal(gate.open(), false)
  assert.equal(clock.pendingTimers(), 0)
}

describe('P77-1c: upstream abort vs the run deadline', () => {
  it('(a) inside the settle grace it aborts at once and the deadline stays the stop reason', async () => {
    const h = harness()
    void h.kernel.runExploreScript({ script: 's' })
    await h.clock.advance(RUN_MS)
    assert.equal(h.gate.first, 'deadline')
    assert.equal(h.gate.signal.aborted, false, 'the round in flight holds the grace')
    h.gate.stop('upstream_aborted')
    assertStopped(h, 'deadline')
  })

  for (const lateMs of [0, 1, 5_000])
    it(`(b) ${lateMs}ms past the deadline, before its timer ran, it records the deadline`, async () => {
      const h = harness()
      void h.kernel.runExploreScript({ script: 's' })
      h.clock.jumpWall(RUN_MS + lateMs)
      assert.equal(h.gate.first, null, 'the timer callback has not run')
      h.gate.stop('upstream_aborted')
      assertStopped(h, 'deadline')
      await assert.rejects(h.kernel.runExploreScript({ script: 's' }), /no new round may start/)
    })

  it('(c) strictly before the deadline it records the upstream abort', () => {
    const h = harness()
    void h.kernel.runExploreScript({ script: 's' })
    h.clock.jumpWall(RUN_MS - 1)
    h.gate.stop('upstream_aborted')
    assertStopped(h, 'upstream_aborted')
  })

  it('reads the live deadline: a credited stall keeps an abort past the original one upstream', () => {
    const deadline = { atMs: T0 + RUN_MS }
    const h = harness(deadline)
    deadline.atMs += 10_000
    h.clock.jumpWall(RUN_MS + 1)
    h.gate.stop('upstream_aborted')
    assertStopped(h, 'upstream_aborted')
  })

  it('without a deadline, or for a failure trip past it, the reason is recorded as given', () => {
    const unbounded = harness({ atMs: undefined })
    unbounded.clock.jumpWall(RUN_MS)
    unbounded.gate.stop('upstream_aborted')
    assertStopped(unbounded, 'upstream_aborted')
    const failed = harness()
    failed.clock.jumpWall(RUN_MS)
    failed.gate.stop('worker_failed')
    assert.equal(failed.gate.first, 'worker_failed')
  })
})
