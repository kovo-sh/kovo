/**
 * DA2-L08 P0-2: a drain that stops with subscriptions still pending returns a discriminated `timed_out` result that the
 * final report records as an explicit coverage gap.
 */
import assert from 'node:assert/strict'
import { after, describe, test } from 'node:test'

import {
  commitFinalReport,
  drainPendingOob,
  type FinalizeHost,
  type OobDrainResult,
  scheduleFinalReport,
} from '../src/server/orchestration/assignments/report-finalizer.ts'
import { OobDrainCoordinator } from '../src/server/core/ports/oob-drain.ts'
import { messages, reports } from '../src/server/storage/schema.ts'
import { realRunStore } from './helpers/real-run-store.ts'

/** The gap every report of a run without an approved host names. */
const NO_HOSTS = 'No approved hosts in this report.'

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
      new AbortController().signal,
      {
        graceMs: 30,
        pollMs: 10,
        clock: {
          now: () => clock,
          sleep: async ms => {
            clock += ms
          },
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
      new AbortController().signal,
      {
        graceMs: 30,
        pollMs: 10,
        clock: {
          now: () => 0,
          sleep: async () => {
            pending = 0
          },
        },
      },
    )
    assert.deepEqual(result, { kind: 'drained', oobDrainMs: 0, promotedLate: 0, remaining: 0 })
  })

  function finalizeHost(drain?: OobDrainResult) {
    const runId = 'run-da2-final'
    const { store } = realRunStore(after, {
      runs: [{ id: runId, phase: 'verification', goalRevision: 1, coordinatorId: 'coord-1' }],
    })
    const run = store.run(runId)
    /** The stored reports, and the thread and text of the stored messages. */
    const written = () => ({
      reports: store.db.select().from(reports).all(),
      messages: store.db.select().from(messages).all(),
      run: store.run(runId),
    })
    const host: FinalizeHost = {
      storage: store,
      relay: { promoteLate: () => [], pending: () => [] },
      coordinator: new OobDrainCoordinator(),
      drain: () => assert.fail('commitFinalReport never drains'),
      spawn: () => assert.fail('commitFinalReport never spawns'),
      onFinalized: () => undefined,
      lastDrain: new Map(drain ? [[run.id, drain]] : []),
    }
    return { run, host, written }
  }
  function finalizeHarness(drain: OobDrainResult) {
    const { run, host, written } = finalizeHost(drain)
    commitFinalReport(host, run)
    const { reports: stored, messages: said, run: closed } = written()
    assert.deepEqual([closed.status, closed.phase], ['complete', 'complete'])
    const [report, ...moreReports] = stored
    const [message, ...moreMessages] = said
    assert.ok(report && message && moreReports.length + moreMessages.length === 0)
    assert.equal(message.threadId, 'coord-1')
    return { partial: report.partial, gaps: report.body.gaps, message: message.content }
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
    const [own, drained, ...more] = written.gaps
    assert.deepEqual([own, more], [NO_HOSTS, []])
    assert.match(drained ?? '', /3 subscriptions still pending/)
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
    assert.deepEqual(written.gaps, [NO_HOSTS])
    assert.match(written.message, /complete report is ready/)
  })

  /** A finalize whose drain ends only when its signal aborts, as a real wait on a silent subscription does. */
  function waitingFinalize() {
    const { run, host, written } = finalizeHost()
    const tasks: Promise<void>[] = []
    let finalized = 0
    const waiting: FinalizeHost = {
      ...host,
      relay: { promoteLate: () => [], pending: () => [{ id: 's0' }] },
      drain: (runId, signal) =>
        drainPendingOob(waiting.relay, runId, signal, { graceMs: 60_000, pollMs: 60_000 }),
      spawn: (_label, fn) => {
        tasks.push(fn(new AbortController().signal))
        return { started: true }
      },
      onFinalized: () => finalized++,
    }
    return { run, host: waiting, written, tasks, finalized: () => finalized }
  }

  test('a waiting finalize is single-flight, and cancel ends it without writing a report', async () => {
    const f = waitingFinalize()
    const { coordinator } = f.host
    scheduleFinalReport(f.host, f.run)
    scheduleFinalReport(f.host, f.run)
    assert.equal(f.tasks.length, 1, 'the second schedule joins the one in flight')
    assert.equal(coordinator.isFinalizing(f.run.id), true)
    coordinator.cancel('another-run')
    assert.equal(coordinator.isFinalizing(f.run.id), true, 'a cancel is scoped to its own run')
    coordinator.cancel(f.run.id)
    await Promise.all(f.tasks)
    assert.equal(coordinator.isFinalizing(f.run.id), false)
    assert.equal(f.finalized(), 0)
    const { reports: stored, messages: said, run } = f.written()
    assert.deepEqual([stored, said, run.status], [[], [], 'running'])
  })

  test('a refused spawn releases the run, so the next wake can finalize it', () => {
    const f = waitingFinalize()
    scheduleFinalReport({ ...f.host, spawn: () => ({ started: false }) }, f.run)
    assert.equal(f.host.coordinator.isFinalizing(f.run.id), false)
  })
})
