/**
 * SEAM-ADT orchestration seams (hermetic, <5s): required `FinalizeStore.workerList`/`db`, and required
 * `EmitRunLivenessStore` approval/board listers.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  commitFinalReport,
  type FinalizeHost,
  type FinalizeStore,
} from '../src/server/orchestration/assignments/oob-drain.ts'
import {
  emitRunLivenessViolations,
  type EmitRunLivenessStore,
} from '../src/server/orchestration/execution-liveness.ts'
import type { Assignment, Run } from '../src/server/store.ts'

describe('FinalizeStore: failed verification workers always finalize partial', () => {
  test('a failed verification worker yields partial: true and merges its gap into the report body', () => {
    const run = {
      id: 'run-partial',
      status: 'running',
      phase: 'verification',
      goalRevision: 0,
      coordinatorId: 'coord',
    } as Run
    const failedWorker = {
      id: 'w1',
      phase: 'verification',
      goalRevision: 0,
      status: 'failed',
      attempt: 2,
      title: 'replay check',
      outcome: 'replay timed out',
    } as Assignment
    const partials: boolean[] = []
    const mergedBodies: Array<{ gaps: string[] }> = []
    const messages: string[] = []
    const db = {
      select: () => ({
        from: () => ({ where: () => ({ get: () => ({ body: { gaps: ['pre-existing gap'] } }) }) }),
      }),
      update: () => ({
        set: (v: { body: { gaps: string[] } }) => ({
          where: () => ({
            run: () => {
              mergedBodies.push(v.body)
            },
          }),
        }),
      }),
    } as unknown as FinalizeStore['db']
    const storage: FinalizeStore = {
      run: () => run,
      transaction: fn => fn(),
      updateRun: () => ({ ...run, phase: 'complete', status: 'complete' }),
      writeReport: (_r, partial) => {
        partials.push(partial)
        return 'report-1'
      },
      message: (_runId, _author, _role, body) => {
        messages.push(body)
      },
      workerList: () => [failedWorker],
      db,
    }
    const host: FinalizeHost = {
      storage,
      relay: { pending: () => [], promoteLate: () => [] },
      draining: new Set(),
      lastDrain: new Map(),
    }
    commitFinalReport(host, run)
    assert.deepEqual(partials, [true])
    assert.equal(mergedBodies.length, 1)
    assert.equal(mergedBodies[0]!.gaps[0], 'pre-existing gap')
    assert.ok(
      mergedBodies[0]!.gaps.some(g =>
        /failed after 2 attempts \(replay check\): replay timed out/.test(g),
      ),
    )
    assert.match(messages[0] ?? '', /1 failed verification worker\. A partial report is ready/)
  })
})

describe('EmitRunLivenessStore: approval leases are always inspected', () => {
  test('a terminal run with an active approval lease emits terminal_run_active_lease', () => {
    const store: EmitRunLivenessStore = {
      workerList: () => [],
      listChainSteps: () => [],
      listBoardMembers: () => [],
      listApprovalRequests: () => [],
      listApprovalLeases: () => [
        { id: 'lease-1', status: 'active' },
        { id: 'lease-2', status: 'revoked' },
      ],
    }
    const emitted: Array<{ kind: string; detail?: Record<string, unknown> }> = []
    const violations = emitRunLivenessViolations(
      store,
      { id: 'run-terminal', status: 'complete', phase: 'complete', goalRevision: 0 },
      new Set(),
      new Map(),
      (_runId, kind, _message, detail) => {
        emitted.push({ kind, ...(detail ? { detail } : {}) })
      },
    )
    const leaseViolations = violations.filter(v => v.code === 'terminal_run_active_lease')
    assert.deepEqual(
      leaseViolations.map(v => v.entityId),
      ['lease-1'],
    )
    assert.ok(emitted.some(e => e.kind === 'run.invariant_violation'))
  })
})
