/**
 * DA2-L08 P0-2: a drain that stops with subscriptions still pending returns a discriminated `timed_out` result that the
 * final report records as an explicit coverage gap.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import {
  commitFinalReport,
  drainPendingOob,
  type FinalizeHost,
  type OobDrainResult,
} from '../src/server/orchestration/assignments/oob-drain.ts'
import type { Run } from '../src/server/store.ts'

describe('DA2-L08 P0-2 discriminated OobDrainResult', () => {
  const relay = (pending: () => number) => ({
    promoteLate: () => [],
    pending: () => Array.from({ length: pending() }, (_, i) => ({ id: `s${i}` })),
  })

  test('grace window closing with pending subscriptions returns timed_out with the residue', async () => {
    let clock = 0
    const result = await drainPendingOob(
      relay(() => 2),
      'run-da2-timeout',
      {
        graceMs: 30,
        pollMs: 10,
        now: () => clock,
        sleep: async ms => {
          clock += ms
        },
      },
    )
    assert.equal(result.kind, 'timed_out')
    assert.ok(result.kind === 'timed_out' && result.remainingSubscriptions === 2)
    assert.equal(result.remaining, 2)
  })

  test('nothing left pending returns drained', async () => {
    let pending = 1
    const result = await drainPendingOob(
      relay(() => pending),
      'run-da2-drained',
      {
        graceMs: 30,
        pollMs: 10,
        now: () => 0,
        sleep: async () => {
          pending = 0
        },
      },
    )
    assert.deepEqual(result, { kind: 'drained', oobDrainMs: 0, promotedLate: 0, remaining: 0 })
  })

  function finalizeHarness(drain: OobDrainResult) {
    const run = {
      id: 'run-da2-final',
      status: 'running',
      phase: 'verification',
      goalRevision: 1,
      coordinatorId: 'coord-1',
    } as unknown as Run
    const written: { partial: boolean; gaps: string[]; message: string } = {
      partial: false,
      gaps: [],
      message: '',
    }
    const host: FinalizeHost = {
      storage: {
        run: () => run,
        transaction: fn => fn(),
        updateRun: () => ({ ...run, status: 'complete', phase: 'complete' }) as Run,
        writeReport: (_run, partial) => {
          written.partial = partial
          return 'report-1'
        },
        message: (_runId, _author, _role, body) => {
          written.message = body
        },
        workerList: () => [],
        db: {
          select: () => ({
            from: () => ({ where: () => ({ get: () => ({ body: { gaps: [] } }) }) }),
          }),
          update: () => ({
            set: (patch: { body: { gaps: string[] } }) => {
              written.gaps = patch.body.gaps
              return { where: () => ({ run: () => undefined }) }
            },
          }),
        } as unknown as FinalizeHost['storage']['db'],
      },
      relay: { promoteLate: () => [], pending: () => [] },
      draining: new Set(),
      lastDrain: new Map([[run.id, drain]]),
    }
    commitFinalReport(host, run)
    return written
  }

  test('a timed_out drain records an explicit coverage gap instead of a complete report', () => {
    const written = finalizeHarness({
      kind: 'timed_out',
      remainingSubscriptions: 3,
      oobDrainMs: 45_000,
      promotedLate: 0,
      remaining: 3,
    })
    assert.equal(written.partial, true)
    assert.equal(written.gaps.length, 1)
    assert.match(written.gaps[0] ?? '', /3 subscriptions still pending/)
    assert.match(written.message, /coverage gap/)
  })

  test('a drained result finalizes complete (clean twin)', () => {
    const written = finalizeHarness({
      kind: 'drained',
      oobDrainMs: 5,
      promotedLate: 1,
      remaining: 0,
    })
    assert.equal(written.partial, false)
    assert.deepEqual(written.gaps, [])
    assert.match(written.message, /complete report is ready/)
  })
})
