/**
 * Typed-code contracts for run-actor worker reconciliation and settlement race classification:
 *  - workers are reconciled from their typed status, never from their free-form `outcome` prose;
 *  - `classifyKnownSettlementRace` maps deleted-run races from structured SQLite result codes
 *    (`errcode` 787) and `RunNotFoundError`, never from English constraint text.
 */
import assert from 'node:assert/strict'
import { after, test } from 'node:test'
import { RunNotFoundError } from '../src/server/core/ports/oob-drain.ts'
import { classifyKnownSettlementRace } from '../src/server/run-disposers.ts'
import * as facade from '../src/server/run-actor.ts'
import type { Tier3ApprovalCoordinatorHost } from '../src/server/run-actor.ts'
import { ActiveJobs } from '../src/server/orchestration/active-jobs.ts'
import { realRunStore } from './helpers/real-run-store.ts'
import { insertWorker } from './helpers/place-worker.ts'

/** A run with a canceled worker beside one that waits on no request. */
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
  const host = {
    storage: store,
    active: new ActiveJobs(),
    scheduleWake: () => {},
  } as unknown as Tier3ApprovalCoordinatorHost
  const coordinator = new facade.RunTier3ApprovalCoordinator(host)
  coordinator.reconcileSettledApprovalWorkers(store.run('run-1'))
  return { owner: store.worker('w-1').status, waiter: store.worker('w-2').status }
}

test('a canceled worker stays canceled and a stranded waiter is canceled, regardless of outcome prose', () => {
  for (const outcome of [
    'Canceled by operator.',
    'Tier 3 approval denied.',
    'Scope revoked.',
    '',
  ]) {
    assert.deepEqual(reconcileCanceledOwner(outcome), {
      owner: 'canceled',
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
