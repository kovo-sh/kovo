/**
 * Typed-code contracts for run-actor step reconciliation and settlement race classification:
 *  - a canceled worker that still owns a `running` investigation step is requeued from the step row's
 *    typed status, never from its free-form `outcome` prose;
 *  - `classifyKnownSettlementRace` maps deleted-run races from structured SQLite result codes
 *    (`errcode` 787) and `RunNotFoundError`, never from English constraint text.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { RunNotFoundError } from '../src/server/core/ports/oob-drain.ts'
import { classifyKnownSettlementRace } from '../src/server/run-disposers.ts'
import * as facade from '../src/server/run-actor.ts'
import type { Tier3ApprovalCoordinatorHost } from '../src/server/run-actor.ts'

function reconcileCanceledOwner(
  outcome: string,
): Array<{ id: string; patch: Record<string, unknown> }> {
  const stepUpdates: Array<{ id: string; patch: Record<string, unknown> }> = []
  const worker = { id: 'w-1', status: 'canceled', outcome }
  const storage = {
    workerList: () => [worker],
    listChainSteps: () => [{ id: 's-1', status: 'running', assignedWorkerId: 'w-1' }],
    updateChainStep: (id: string, patch: Record<string, unknown>) => {
      stepUpdates.push({ id, patch })
    },
    refreshReadyChainSteps: () => {},
  }
  const host = {
    storage,
    active: new Map(),
    scheduleWake: () => {},
  } as unknown as Tier3ApprovalCoordinatorHost
  const coordinator = new facade.RunTier3ApprovalCoordinator(host)
  const run = { id: 'run-1', phase: 'investigation', goalRevision: 0 } as unknown as Parameters<
    typeof coordinator.reconcileSettledApprovalWorkers
  >[0]
  coordinator.reconcileSettledApprovalWorkers(run)
  return stepUpdates
}

test('canceled worker owning a running step requeues regardless of outcome prose', () => {
  for (const outcome of [
    'Canceled by operator.',
    'Tier 3 approval denied.',
    'Scope revoked.',
    '',
  ]) {
    assert.deepEqual(reconcileCanceledOwner(outcome), [
      { id: 's-1', patch: { status: 'ready', assignedWorkerId: null } },
    ])
  }
})

test('settlement race classifier keys deleted-run races on typed codes, not constraint text', () => {
  const fk = Object.assign(new Error('constraint failed'), {
    code: 'ERR_SQLITE_ERROR',
    errcode: 787,
  })
  assert.equal(classifyKnownSettlementRace(fk), 'run_not_found')
  assert.equal(classifyKnownSettlementRace(new RunNotFoundError()), 'run_not_found')
  assert.equal(
    classifyKnownSettlementRace(new Error('wrapped', { cause: new RunNotFoundError() })),
    'run_not_found',
  )
  // English constraint prose without the structured result code is no longer a classified race.
  assert.equal(classifyKnownSettlementRace(new Error('FOREIGN KEY constraint failed')), null)
  assert.equal(classifyKnownSettlementRace(new Error('no such run')), null)
  const otherConstraint = Object.assign(new Error('FOREIGN KEY constraint failed'), {
    errcode: 2067,
  })
  assert.equal(classifyKnownSettlementRace(otherConstraint), null)
})
