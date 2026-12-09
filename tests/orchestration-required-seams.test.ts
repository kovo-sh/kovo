/**
 * SEAM-ADT orchestration seams (hermetic, <5s): required `FinalizeStore.workerList`/`db`, required
 * `EmitRunLivenessStore` approval/board listers, and the exhaustive `AssignmentOutcome` reducer union.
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
import {
  createInitialRunState,
  type AssignmentOutcome,
  type Effect,
  type RunState,
} from '../src/server/orchestration/state/types.ts'
import { planAssignments, reduceRunState } from '../src/server/orchestration/state/reduce.ts'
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

describe('AssignmentOutcome: reducer handles every status exhaustively', () => {
  const seeded = (): RunState =>
    planAssignments(createInitialRunState('run-adt', { status: 'running' }), [
      { id: 'a1', runId: 'run-adt', kind: 'investigation' },
    ]).state
  const settle = (outcome: AssignmentOutcome) =>
    reduceRunState(seeded(), { type: 'assignment_settled', assignmentId: 'a1', outcome })
  const settledEmit = (effects: readonly Effect[]) =>
    effects.find(e => e.type === 'emit' && e.kind === 'assignment.settled')

  test('completed emits verify effects for its candidates', () => {
    const candidate = { id: 'c1', vulnClass: 'idor', target: '/api/a' }
    const t = settle({
      assignmentId: 'a1',
      kind: 'investigation',
      status: 'completed',
      summary: 'done',
      verifyCandidates: [candidate],
    })
    assert.equal(t.state.assignments.a1?.status, 'completed')
    assert.deepEqual(
      t.effects.filter(e => e.type === 'verify'),
      [{ type: 'verify', candidate }],
    )
    const emit = settledEmit(t.effects)
    assert.ok(emit?.type === 'emit')
    assert.deepEqual(emit.detail, { assignmentId: 'a1', status: 'completed', summary: 'done' })
  })

  test('failed carries its error and cancelled carries its reason, with no verify effects', () => {
    const failed = settle({
      assignmentId: 'a1',
      kind: 'investigation',
      status: 'failed',
      error: 'worker crashed',
    })
    const cancelled = settle({
      assignmentId: 'a1',
      kind: 'investigation',
      status: 'cancelled',
      reason: 'scope_disposed',
    })
    for (const [t, status, detail] of [
      [failed, 'failed', { error: 'worker crashed' }],
      [cancelled, 'cancelled', { reason: 'scope_disposed' }],
    ] as const) {
      assert.equal(t.state.assignments.a1?.status, status)
      assert.equal(
        t.effects.some(e => e.type === 'verify'),
        false,
      )
      const emit = settledEmit(t.effects)
      assert.ok(emit?.type === 'emit')
      assert.deepEqual(emit.detail, { assignmentId: 'a1', status, ...detail })
      const persist = t.effects.find(e => e.type === 'persist')
      assert.ok(persist?.type === 'persist')
      const expected = {
        runId: 'run-adt',
        assignmentId: 'a1',
        kind: 'investigation',
        staleRevision: false,
        status,
        ...detail,
      }
      assert.deepEqual(persist.payload, expected)
    }
  })

  test('an out-of-union status fails closed via assertNever', () => {
    const bogus = {
      assignmentId: 'a1',
      kind: 'investigation',
      status: 'skipped',
    } as unknown as AssignmentOutcome
    assert.throws(() => settle(bogus), /Unhandled AssignmentOutcome status/)
  })
})
