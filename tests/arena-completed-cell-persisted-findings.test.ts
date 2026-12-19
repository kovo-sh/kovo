/**
 * A completed arena cell scores the run's distinct persisted confirmed findings (the host's terminal
 * `confirmedPersisted`), the same basis as a stopped cell — never the engine's self-reported count, which board dedup
 * keyed on an agent-chosen operation key can inflate (one finding confirmed twice, merged once by the FindingSink).
 */
import { unwiredPremiseQuery } from './helpers/kernel-port-test-factory.ts'
import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import { test } from 'node:test'
import type { LiveCellCounters } from '../src/server/app/run-cell.ts'
import type { KovoEngineResult } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { createArenaRaceStop, type ArenaStopRuntime } from '../scripts/lib/arena-graceful-stop.ts'
import { scoredCellResult } from '../scripts/lib/arena-race-cell.ts'
import { buildScoreRows, type ArenaCellOutcome } from '../scripts/lib/arena-scoring.ts'

const target = 'http://127.0.0.1:1'
const step = { engineId: 'minimal', target }
const offline = async (): Promise<never> => {
  throw new Error('Unexpected network request')
}

const measured = (confirmedPersisted: number): LiveCellCounters['metrics'] => ({
  kind: 'measured',
  probesSent: 4,
  confirmedPersisted,
  costUsd: 0,
  tokens: 0,
  elapsedMs: 1000,
  terminationReason: 'completed',
})

const engineResult = (confirmedCount: number): KovoEngineResult => ({
  ...step,
  confirmedCount,
  nonAuthzConfirmedCount: confirmedCount,
  confirmedByOracle: { injection_sqli: confirmedCount },
  distinct2xxOps: 3,
  twoXxRate: 0.5,
  turnsUsed: 2,
  spendUsd: 0,
  elapsedSec: 1,
})

function stopRuntime(metrics: LiveCellCounters['metrics']): ArenaStopRuntime {
  return {
    allowedOrigins: [target],
    broker: { send: offline, factLogCount: () => 0 },
    kernel: {
      queryRbacPremise: unwiredPremiseQuery,
      postSourceLead: () => {}, // no durable run board in this harness
      prove: offline,
      listOracles: () => [],
      runProofScript: offline,
      runExploreScript: offline,
    },
    counters: () => ({ 'kernel.prove_calls': 2, 'kernel.confirmed': 2 }),
    runMetrics: () => metrics,
    telemetry: { spendUsd: () => 0, elapsedSec: () => 1 },
  }
}

/** Stop a cell with SIGTERM (its engine unwinds on the stop) and return its stop-path result. */
async function stopCell(t: test.TestContext, rt: ArenaStopRuntime): Promise<KovoEngineResult> {
  const proc = new EventEmitter()
  const race = createArenaRaceStop(proc)
  t.after(() => race.dispose())
  const cell = race.cell(rt, step)
  t.after(() => cell.dispose())
  const engine = Promise.withResolvers<KovoEngineResult>()
  // The engine unwinds on the cell stop (inside the registered flush grace), like the production engine.
  cell.engineStop.signal.addEventListener('abort', () => engine.reject(new Error('aborted')))
  const stopped = cell.run(engine.promise)
  proc.emit('SIGTERM')
  return stopped
}

const scored = (r: KovoEngineResult) => ({
  confirmedCount: r.confirmedCount,
  nonAuthzConfirmedCount: r.nonAuthzConfirmedCount,
  confirmedByOracle: r.confirmedByOracle,
  confirmationBasis: (r as Partial<ArenaCellOutcome>).confirmationBasis,
})

test('engine reporting two confirmations for one persisted finding scores one', () => {
  const cell = scoredCellResult(engineResult(2), measured(1), step)
  assert.equal(cell.confirmedCount, 1)
  assert.equal(cell.engineReportedConfirmed, 2, 'the self-report survives only as a diagnostic')
  assert.equal(
    cell.nonAuthzConfirmedCount,
    0,
    'no persisted per-oracle basis: never the engine split',
  )
  assert.deepEqual(cell.confirmedByOracle, {})
  assert.equal(cell.confirmationBasis, 'persisted_findings')
})

test('clean twin: two distinct persisted findings score two', () => {
  assert.equal(scoredCellResult(engineResult(2), measured(2), step).confirmedCount, 2)
})

test('unavailable host terminal metrics fail the completed cell closed instead of crediting the engine', () => {
  const unavailable = { kind: 'unavailable', reason: 'seam exposes no getMetrics port' } as const
  assert.throws(
    () => scoredCellResult(engineResult(2), unavailable, step),
    /minimal@http:\/\/127\.0\.0\.1:1: completed cell confirmed findings unknown \(seam exposes no getMetrics port\)/,
  )
})

test('stopped and completed cells score the same counters from the same persisted findings', async t => {
  const stopped = await stopCell(t, stopRuntime(measured(1)))
  const completed = scoredCellResult(engineResult(2), measured(1), step)
  assert.deepEqual(scored(stopped), scored(completed))
  // A stopped result already carries its stop-time basis: the completed-path scoring leaves it untouched.
  assert.equal(scoredCellResult(stopped, measured(5), step), stopped)
})

test('score rows credit persisted findings and leave NON_AUTHZ unscored for persisted-basis cells', () => {
  const cell: ArenaCellOutcome = {
    ...scoredCellResult(engineResult(2), measured(1), step),
    role: 'app',
    stopReason: 'completed',
    budgetUsd: 1,
  }
  const [row] = buildScoreRows([cell])
  assert.equal(row?.confirmed, 1)
  assert.equal(row?.nonAuthz, null)
})
