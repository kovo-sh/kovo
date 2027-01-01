/**
 * Typed-code contracts for run-actor step reconciliation and settlement race classification:
 *  - a canceled worker that still owns a `running` investigation step is requeued from the step row's
 *    typed status, never from its free-form `outcome` prose;
 *  - `classifyKnownSettlementRace` maps deleted-run races from structured SQLite result codes
 *    (`errcode` 787) and `RunNotFoundError`, never from English constraint text.
 */
import assert from 'node:assert/strict'
import { after, test } from 'node:test'
import { RunNotFoundError } from '../src/server/core/ports/oob-drain.ts'
import { classifyKnownSettlementRace } from '../src/server/run-disposers.ts'
import * as facade from '../src/server/run-actor.ts'
import type { Tier3ApprovalCoordinatorHost } from '../src/server/run-actor.ts'
import { chainSteps } from '../src/server/storage/schema.ts'
import { ActiveJobs } from '../src/server/orchestration/active-jobs.ts'
import { realRunStore } from './helpers/real-run-store.ts'
import { insertWorker } from './helpers/place-worker.ts'

/** A run whose one running step a canceled worker still owns, beside a worker that waits on no request: both reconciled. */
function reconcileCanceledOwner(outcome: string) {
  const { store } = realRunStore(after, { runs: ['run-1'] })
  const row = { runId: 'run-1', goalRevision: 0, scopeRevision: 0, createdAt: 1 }
  const worker = {
    ...{ ...row, title: 't', objective: 'o' },
    phase: 'investigation',
    ...{ parentFactIds: [], sourceOrigins: [] },
  } as const
  insertWorker(store, { ...worker, id: 'w-1', sessionId: 's-w-1', status: 'canceled', outcome })
  insertWorker(store, { ...worker, id: 'w-2', sessionId: 's-w-2', status: 'waiting_approval' })
  store.db
    .insert(chainSteps)
    .values({
      ...{ ...row, id: 's-1', status: 'running', assignedWorkerId: 'w-1', seq: 1, updatedAt: 1 },
      ...{ title: 't', hypothesis: 'h', targetAssetIds: [], skills: [], sourceOrigins: [] },
      ...{ dependsOnFactIds: [], dependsOnStepIds: [] },
    })
    .run()
  const host = {
    storage: store,
    active: new ActiveJobs(),
    scheduleWake: () => {},
  } as unknown as Tier3ApprovalCoordinatorHost
  const coordinator = new facade.RunTier3ApprovalCoordinator(host)
  coordinator.reconcileSettledApprovalWorkers(store.run('run-1'))
  const steps = store
    .listChainSteps('run-1', 0)
    .map(({ id, status, assignedWorkerId }) => ({ id, status, assignedWorkerId }))
  return { steps, waiter: store.worker('w-2').status }
}

test('canceled worker owning a running step requeues regardless of outcome prose', () => {
  for (const outcome of [
    'Canceled by operator.',
    'Tier 3 approval denied.',
    'Scope revoked.',
    '',
  ]) {
    assert.deepEqual(reconcileCanceledOwner(outcome), {
      steps: [{ id: 's-1', status: 'ready', assignedWorkerId: null }],
      waiter: 'canceled',
    })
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
