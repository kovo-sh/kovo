/**
 * The run's sensor health: a sensor the run had but that gave no reading is named in the one saved coverage summary, on the
 * run's events and in the log; a healthy run stays quiet. The store, the run session and its close are the product's own.
 */
import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import { closeRunSession } from '../src/server/orchestration/run-session-close.ts'
import {
  buildRunSensorHealth,
  collectRunSensorHealth,
  formatSensorHealth,
} from '../src/server/orchestration/run-sensor-health-summary.ts'
import { latestRunCoverageSummary } from '../src/server/storage/repos/run-coverage-reads.ts'
import type { HostSensorPlane, RunSensorHealth } from '../src/shared/coverage-summary.ts'
import { holdEnv } from './helpers/env-hold.ts'
import { realScanRuntime } from './helpers/real-scan-seam.ts'

const S = 'coding_prove.sensors'
const UNPROVISIONED = { provisioned: false, hits: 0, unavailable: 0, degraded: false }

function planeOf(health: RunSensorHealth, plane: HostSensorPlane) {
  assert.ok(health.kind === 'recorded')
  return health.planes[plane]
}
function degradedOf(health: RunSensorHealth): readonly HostSensorPlane[] {
  assert.ok(health.kind === 'recorded')
  return health.degradedPlanes
}

test('a provisioned sensor that gave no reading is degraded, with its exact counts', () => {
  const health = buildRunSensorHealth({
    'kernel.db_snapshot_bound': 1,
    'coding_prove.db_row_bracket.opened': 5,
    [`${S}.db_diff.mutated`]: 2,
    'coding_prove.db_row_snapshot.s0PreControl.refused': 2,
    'coding_prove.db_row_snapshot.s2PostProbe.truncated': 1,
    // Why it was truncated: the same read, never counted twice.
    'coding_prove.db_row_snapshot.truncated.read_aborted': 1,
    'kernel.statement_journal_bound': 1,
    'coding_prove.query_diff.statement_probe_unjournaled': 4,
  })
  const db = { provisioned: true, hits: 2, unavailable: 3, degraded: true }
  const journal = { provisioned: true, hits: 0, unavailable: 4, degraded: true }
  assert.deepEqual(planeOf(health, 'db_diff'), db)
  assert.deepEqual(planeOf(health, 'statement_journal'), journal)
  assert.deepEqual(degradedOf(health), ['db_diff', 'statement_journal'])
  assert.equal(
    formatSensorHealth(health),
    'SENSORS DEGRADED: db_diff (hits=2, unavailable=3), statement_journal (hits=0, unavailable=4)',
  )
})

test('a sensor that was exercised and never hit is degraded', () => {
  const health = buildRunSensorHealth({
    [`${S}.oob.minted_silent`]: 3,
    [`${S}.browser_exec.minted_silent`]: 1,
    [`${S}.fs_sentinel.planted`]: 2,
    'coding_prove.db_row_bracket.opened': 1,
  })
  const silent = { provisioned: true, hits: 0, unavailable: 0, degraded: true }
  assert.deepEqual(planeOf(health, 'oob'), silent)
  assert.deepEqual(degradedOf(health), ['oob', 'browser_exec', 'fs_sentinel', 'db_diff'])
})

test('working sensors and sensors the run never had stay quiet', () => {
  const health = buildRunSensorHealth({
    [`${S}.oob.landed`]: 1,
    [`${S}.oob.minted_silent`]: 6,
    [`${S}.browser_exec.fired`]: 2,
    // Bound, never needed by a proof.
    'kernel.fs_sentinel_mounted_lab': 1,
    'kernel.statement_journal_bound': 1,
    'kernel.db_snapshot_bound': 1,
    'coding_prove.db_row_bracket.opened': 1,
    [`${S}.db_diff.no_mutation`]: 1,
    // Rounds that opened no bracket.
    [`${S}.db_diff.unavailable`]: 40,
  })
  assert.deepEqual(degradedOf(health), [])
  assert.equal(formatSensorHealth(health), null)
  const remote = buildRunSensorHealth({
    [`${S}.oob.none`]: 9,
    [`${S}.db_diff.unavailable`]: 9,
    'kernel.db_snapshot_unavailable': 1,
    'kernel.fs_sentinel_unavailable': 1,
    'kernel.statement_journal_unavailable': 1,
  })
  for (const plane of [
    'oob',
    'browser_exec',
    'fs_sentinel',
    'db_diff',
    'statement_journal',
  ] as const)
    assert.deepEqual(planeOf(remote, plane), UNPROVISIONED)
  assert.deepEqual(degradedOf(remote), [])
})

function realRun(t: TestContext) {
  const env = holdEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const { session, run, stored } = realScanRuntime(t, {
    origins: ['http://127.0.0.1:9'],
    personas: [{ handle: 'alice', authKind: 'bearer', secret: 'token-of-alice-0123456789' }],
  })
  const { store } = stored
  const warn = t.mock.method(console, 'warn', () => undefined)
  return {
    store,
    runId: run.id,
    save: (kind: string, engineCounters: unknown, seq?: number) =>
      store.event(run.id, `v9.option7.${kind}`, 'counters', { seq, engineCounters }),
    said: () =>
      warn.mock.calls.map(c => String(c.arguments[0])).filter(l => l.includes('SENSORS DEGRADED')),
    close: async () => {
      await closeRunSession(
        session,
        {
          ...{ workerStatus: 'complete', workerOutcome: 'done', turnsUsed: 1 },
          ...{ partialReport: false, runStatus: 'complete', threatModel: null, sweep: null },
        },
        () => undefined,
        null,
        () => null,
      )
      const read = latestRunCoverageSummary(store.db, run.id)
      assert.ok(read.kind === 'valid')
      return read.summary.sensorHealth
    },
    degradedEvents: () =>
      store.eventsAfter(run.id, 0).filter(e => e.kind === 'run.sensor_health.degraded'),
  }
}

test('the close saves the sensor health of every session and names the degraded sensor once', async t => {
  const { save, close, degradedEvents, said } = realRun(t)
  const oob = (landed: number) => ({ [`${S}.oob.landed`]: landed })
  // Totals so far: only a session's last event counts, and the killed session before it counts too.
  save('counters_checkpoint', oob(1), 1)
  save('counters_checkpoint', oob(2), 2)
  save('counters_checkpoint', oob(1), 1)
  save('completed', { ...oob(3), 'coding_prove.rejected.fact_log_unbound': 2 })
  const health = await close()
  const expected = { provisioned: true, hits: 5, unavailable: 2, degraded: true }
  assert.deepEqual(planeOf(health, 'oob'), expected)
  assert.deepEqual(degradedOf(health), ['oob'])
  const line = 'SENSORS DEGRADED: oob (hits=5, unavailable=2)'
  assert.deepEqual(
    degradedEvents().map(e => e.message),
    [line],
  )
  assert.deepEqual(said(), [`[run-session] ${line}`])
})

test('a healthy run closes quietly, and one without counters reads as not recorded', async t => {
  const { store, runId, save, close, degradedEvents, said } = realRun(t)
  assert.deepEqual(collectRunSensorHealth(store.db, runId), { kind: 'not_recorded' })
  // An engine that failed before it had counters leaves those of its last checkpoint standing.
  save('counters_checkpoint', { [`${S}.browser_exec.fired`]: 1 }, 1)
  save('failed', {})
  const health = await close()
  assert.deepEqual(degradedOf(health), [])
  assert.equal(planeOf(health, 'browser_exec').hits, 1)
  assert.deepEqual([...degradedEvents(), ...said()], [])
})
