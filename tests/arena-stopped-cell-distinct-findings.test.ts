/**
 * A stopped arena cell scores the run's distinct persisted confirmed findings (the seam's FindingSink-backed
 * `confirmedPersisted` metric), the same basis as a completed cell — never the `kernel.confirmed` prove-event counter,
 * which a repeat proof of one finding bumps again. Unreadable metrics fail the cell closed instead of crediting it.
 */
import { unwiredPremiseQuery } from './helpers/kernel-port-test-factory.ts'
import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import { test } from 'node:test'
import type { LiveCellCounters } from '../src/server/app/run-cell.ts'
import type { KovoEngineResult } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { createArenaRaceStop, type ArenaStopRuntime } from '../scripts/lib/arena-graceful-stop.ts'

const target = 'http://127.0.0.1:1'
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

function stopRuntime(
  counters: Readonly<Record<string, number>>,
  metrics: LiveCellCounters['metrics'],
): ArenaStopRuntime {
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
    counters: () => counters,
    runMetrics: () => metrics,
    telemetry: { spendUsd: () => 0, elapsedSec: () => 1 },
  }
}

/** Stop a cell with SIGTERM (its engine unwinds on the stop) and return its stop-path result. */
async function stopCell(t: test.TestContext, rt: ArenaStopRuntime) {
  const proc = new EventEmitter()
  const race = createArenaRaceStop(proc)
  t.after(() => race.dispose())
  const cell = race.cell(rt, { target, engineId: 'minimal' })
  t.after(() => cell.dispose())
  const engine = Promise.withResolvers<KovoEngineResult>()
  // The engine unwinds on the cell stop (inside the registered flush grace), like the production engine.
  cell.engineStop.signal.addEventListener('abort', () => engine.reject(new Error('aborted')))
  const stopped = cell.run(engine.promise)
  proc.emit('SIGTERM')
  return stopped
}

test('three confirm events for one persisted finding score one confirmed finding', async t => {
  const counters = { 'kernel.prove_calls': 3, 'kernel.confirmed': 3 }
  const result = await stopCell(t, stopRuntime(counters, measured(1)))
  assert.equal(result.confirmedCount, 1)
  assert.equal((result as { partialResult?: true }).partialResult, true)
})

test('clean twin: two distinct persisted findings score two', async t => {
  const counters = { 'kernel.prove_calls': 2, 'kernel.confirmed': 2 }
  const result = await stopCell(t, stopRuntime(counters, measured(2)))
  assert.equal(result.confirmedCount, 2)
})

test('unreadable run metrics fail the stopped cell closed instead of crediting prove events', async t => {
  const counters = { 'kernel.prove_calls': 3, 'kernel.confirmed': 3 }
  const unavailable = { kind: 'unavailable', reason: 'seam exposes no getMetrics port' } as const
  await assert.rejects(
    stopCell(t, stopRuntime(counters, unavailable)),
    /minimal@http:\/\/127\.0\.0\.1:1: stopped cell confirmed findings unknown \(seam exposes no getMetrics port\)/,
  )
})
