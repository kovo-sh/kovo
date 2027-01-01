/**
 * The saved report says how the scan really ended. Whole scans in virtual time (`sim/sim-scan.ts`: the real store, broker,
 * run session, engine and close), read back from the stored report: one that stopped early is partial and names the reason.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { FaultPlan } from '../scripts/lib/synth-llm/types.ts'
import { runEndOf } from '../src/server/engine/coding-swarm/run-end.ts'
import { swarmStopReasonOf, type SwarmStopReason } from '../src/server/engine/coding-swarm/types.ts'
import {
  COLLECTIONS,
  proveTenancy,
  REPORT,
  type SimScan,
  type SimScanOptions,
  simulateScan,
} from './sim/sim-scan.ts'
import { forkedProofOf } from './sim/dst-chaos-shared.ts'

const SLOW_REPLY: FaultPlan = { http: { kind: 'ttfb_stall', ms: 10_000 } }
/** The calls that start the agents and the proof. */
const OPENING_CALLS = 7

const SCAN: SimScanOptions = {
  seed: 3,
  twin: 'vulnerable',
  profiles: [{ id: 'p1', fault: () => undefined }],
  budgetUsd: 5,
  maxDurationMs: 300_000,
}

/** The one report a finished scan saved. */
function reportOf({ persisted }: SimScan) {
  assert.equal(persisted.runStatus, 'complete')
  assert.equal(persisted.reports.length, 1)
  return persisted.reports[0]!
}

test('a scan whose agent finished is complete and names no reason', async () => {
  const s = await simulateScan(SCAN)
  assert.equal(s.stopReason, 'finished')
  assert.deepEqual(reportOf(s), { partial: false, gaps: [], stopReason: 'completed' })
})

test('a scan that ended because the model answered nothing nine times is partial and says so', async () => {
  const s = await simulateScan({ ...SCAN, root: 'silent' })
  assert.equal(s.modelRequests.length, 9)
  assert.equal(s.stopReason, 'root_empty_response')
  const report = reportOf(s)
  assert.equal(report.partial, true, 'the saved report says that the scan did not finish')
  assert.equal(report.stopReason, 'root_empty_response')
  assert.match(report.gaps.join('\n'), /model kept answering with nothing/)
})

/** A 300 s scan on a lab whose copies take `bootMs` to start: one proof on a copy, then a slow model that never finishes. */
const cutScan = (bootMs: number): Promise<SimScan> =>
  simulateScan({
    ...SCAN,
    profiles: [{ id: 'p1', fault: n => (n > OPENING_CALLS ? SLOW_REPLY : undefined) }],
    fork: { kind: 'slow_boot', bootMs },
    worker: (turn, path) => {
      if (path !== COLLECTIONS[0]) return REPORT
      return turn === 0
        ? proveTenancy(forkedProofOf(path))
        : { kind: 'text', label: 'think', text: 'still reading' }
    },
  })

/** The scan keeps 15 s for its end, and more once it had to wait for a lab copy. */
for (const [what, bootMs, hasWaited] of [
  ['quick lab copies', 100, false],
  ['a lab copy that took 38.7 s', 38_700, true],
] as const)
  test(`a scan whose time ran out is partial and says so: ${what}`, async () => {
    const s = await cutScan(bootMs)
    assert.equal(s.stopReason, 'deadline')
    const trip = s.events.find(e => e.detail['trigger'] === 'stop_gate')
    assert.ok(trip !== undefined)
    assert.equal(trip.atMs < 280_000, hasWaited, `ended at ${trip.atMs}`)
    const report = reportOf(s)
    assert.equal(report.partial, true, 'the saved report says that the scan was cut')
    assert.equal(report.stopReason, 'timed_out')
    assert.match(report.gaps.join('\n'), /time ran out/)
  })

test('a scan that reached its budget is partial and keeps its message', async () => {
  const s = await simulateScan({ ...SCAN, seed: 17, budgetUsd: 0.27 })
  assert.equal(s.stopReason, 'usd_budget')
  const report = reportOf(s)
  assert.equal(report.partial, true)
  assert.equal(report.stopReason, 'budget_exhausted')
  assert.deepEqual(report.gaps, [
    'The main part of the scan stopped at the budget ($0.26 of $0.27 spent). The rest is kept to judge what it found.',
  ])
})

test('a scan whose engine failed is partial and keeps its own reason', async () => {
  const quota: FaultPlan = { http: { kind: 'http_429_quota' } }
  const s = await simulateScan({ ...SCAN, profiles: [{ id: 'p1', fault: () => quota }] })
  assert.equal(s.stopReason, 'root_failed')
  assert.equal(s.persisted.runStatus, 'failed')
  const [report] = s.persisted.reports
  assert.deepEqual([report?.partial, report?.stopReason], [true, 'failed'])
  assert.doesNotMatch(report!.gaps.join('\n'), /ended early/, 'the failure itself is the reason')
})

test('every stop reason but a normal end makes the report partial', () => {
  const ends = {
    finished: 'completed',
    usd_budget: 'budget_exhausted',
    turn_budget: 'turn_budget',
    deadline: 'timed_out',
    upstream_aborted: 'aborted',
    origin_liveness_lost: 'origin_liveness_lost',
    root_empty_response: 'root_empty_response',
    worker_failed: 'worker_failed',
    root_failed: 'root_failed',
    engine_error: 'engine_error',
  } as const satisfies Record<SwarmStopReason, string>
  for (const [stop, reason] of Object.entries(ends)) {
    const counted = swarmStopReasonOf({ [`coding_swarm.stop.${stop}`]: 1 })
    assert.equal(counted, stop)
    assert.equal(runEndOf(counted).reason, reason)
  }
  assert.equal(swarmStopReasonOf({ 'coding_swarm.stop.unheard_of': 1 }), null)
  assert.equal(runEndOf(null).reason, 'not_reported')
})
