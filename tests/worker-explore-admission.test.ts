/**
 * P0 pmr-a436405267f2 (< 1s, $0): a session's explore auto-matrix admission is the run stop gate's ONE admission
 * predicate (`RunStopGate.admits()`), never a hand-rebuilt copy of `open()`.
 *   - a `turn_budget` (drain) trip leaves every signal un-aborted, USD unspent and the deadline ahead, yet refuses
 *     every later auto-matrix row exactly as the floor's `gate.open()` does.
 *   - `admits()` is a pure read: a spent budget / passed deadline refuses without tripping (no counter, no abort).
 *   - the session's own abort (the Root's `stop_worker`) still refuses while the run gate admits.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { liveRuntimeAtWall } from './helpers/virtual-host-runtime.ts'
import type {
  KovoEngineConfig,
  KovoScanRuntime,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { RunStopGate } from '../src/server/engine/coding-swarm/run-stop-gate.ts'
import { workerExploreAdmission } from '../src/server/engine/coding-swarm/worker-explore-admission.ts'

function gateOf(over: Partial<KovoEngineConfig>, wall: { now: number }, spend: { usd: number }) {
  const counters = new Map<string, number>()
  const rt = {
    hostRuntime: liveRuntimeAtWall(() => wall.now),
    telemetry: {
      recordCounter: (n: string, d = 1) => void counters.set(n, (counters.get(n) ?? 0) + d),
      spendUsd: () => spend.usd,
      elapsedSec: () => 0,
    },
  } as unknown as KovoScanRuntime
  const gate = new RunStopGate(rt, { target: 'http://127.0.0.1:9', budgetUsd: 1, ...over })
  return { gate, counters }
}

describe('workerExploreAdmission reads the run stop gate', () => {
  it('refuses auto-matrix rows after a turn_budget drain trip, like the floor gate.open()', () => {
    const { gate } = gateOf({ deadlineMs: 60_000 }, { now: 0 }, { usd: 0 })
    const session = new AbortController()
    const admission = workerExploreAdmission({
      signal: AbortSignal.any([gate.signal, session.signal]),
      admitsWork: () => gate.admits(),
    })
    assert.equal(admission.admit(), true)
    gate.stop('turn_budget') // createTurnGate's onTurnBudget: a drain, never an abort
    assert.equal(gate.signal.aborted, false)
    assert.equal(gate.open(), false)
    assert.equal(admission.admit(), false)
    gate.dispose()
  })

  it('admits() refuses a spent budget or passed deadline without tripping the gate', () => {
    const wall = { now: 0 }
    const spend = { usd: 0 }
    const { gate, counters } = gateOf({ deadlineMs: 1_000 }, wall, spend)
    assert.equal(gate.admits(), true)
    spend.usd = 1
    assert.equal(gate.admits(), false)
    spend.usd = 0
    wall.now = 1_000
    assert.equal(gate.admits(), false)
    assert.equal(gate.first, null)
    assert.equal(counters.size, 0)
    assert.equal(gate.open(), false) // open() trips on the same refusal
    assert.equal(gate.first, 'deadline')
    gate.dispose()
  })

  it("refuses once the session's own signal aborts while the run gate still admits", () => {
    const { gate } = gateOf({}, { now: 0 }, { usd: 0 })
    const session = new AbortController()
    const admission = workerExploreAdmission({
      signal: session.signal,
      admitsWork: () => gate.admits(),
    })
    assert.equal(admission.admit(), true)
    session.abort()
    assert.equal(admission.admit(), false)
    assert.equal(gate.admits(), true)
    gate.dispose()
  })
})
