/**
 * Live KIS wiring (strictly outside the confirmation kernel): `liveKisSink` yields a `kisSink { store, runId, opId }`
 * only for a run store that can insert `kernel_input_snapshots` (the store allocates per-run attempt indices in SQL),
 * and persist failures surface as a structured event.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { liveKisSink } from '../src/server/verify/replay/live-kis-sink.ts'
import type { KisSnapshotId } from '../src/server/verify/adjudicator/v11-claim-adjudicator.ts'

test('KIS: liveKisSink needs a store with insertKernelInputSnapshot; persist failures emit a structured event', () => {
  assert.equal(liveKisSink(undefined, 'run_x'), undefined)
  assert.equal(liveKisSink({ event: () => undefined }, 'run_x'), undefined, 'no KIS table insert => no sink')
  const events: { kind: string; detail?: Record<string, unknown> }[] = []
  assert.equal(liveKisSink({ insertKernelInputSnapshot: () => ({}) }, 'run_x'), undefined, 'no read-back => no sink')
  const store = {
    readKisExchange: () => null,
    insertKernelInputSnapshot: () => { throw new Error('closed') },
    event: (_r: string, kind: string, _m: string, detail?: Record<string, unknown>) => { 
      events.push({ kind, ...(detail ? { detail } : {}) })
    },
  }
  const a = liveKisSink(store, 'run_kis_unit', 'GET /api/x/{id}')!, b = liveKisSink(store, 'run_kis_unit')!
  assert.equal(a.opId, 'GET /api/x/{id}')
  assert.equal(b.opId, undefined)
  assert.ok(!('attemptIndex' in a), 'attempt indices are allocated by the store insert, never a process-memory counter')
  a.onResult({ saved: false, oracle: 'flow_canary', probe: null, reason: 'persist_failed', errorName: 'Error' })
  const readBack = { probe: null, parity: { kind: 'match' } } as const
  a.onResult({ saved: true, oracle: 'flow_canary', snapshotId: 's1' as KisSnapshotId, readBack })
  assert.deepEqual(events, [
    { kind: 'v11.kis.persist_failed', detail: { oracle: 'flow_canary', reason: 'persist_failed', errorName: 'Error' } },
    { kind: 'v11.kis.telemetry_counter', detail: { counter: 'kis.generic_record.written' } },
  ])
})
