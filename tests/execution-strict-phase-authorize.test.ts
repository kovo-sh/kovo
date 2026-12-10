/**
 * BL-R2 W1: the agentic-lane threat-model overlap was dead plumbing (no producer ever populated the
 * lane map), so `authorize` keeps exactly one rule: an assignment is authorized only while its run
 * sits in the assignment's own phase. Pins that rule and the deleted lane-abort members.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { Execution } from '../src/server/execution.ts'
import type { Assignment } from '../src/server/store.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'https://strict-phase.bl-r2-w1.example.invalid'

type AuthorizeInternals = {
  authorize: (job: { assignment: Assignment; origins: Set<string> }) => boolean
}

test('authorize requires run.phase === assignment.phase (no threat_model overlap lane)', async t => {
  const { storage } = makeStore(t, 'kovo-strict-phase-')
  const { run } = await setupApprovedRun(storage, {
    environment: 'public',
    seeds: [ORIGIN],
    tier: 2,
  })
  const worker = storage.makeWorker(
    run,
    'investigation',
    run.candidates[0],
    'Step worker',
    'Objective',
    {
      sourceOrigins: [ORIGIN],
    },
  )
  storage.updateWorker(worker.id, { status: 'running', lease: 'lease-1' })
  const execution = new Execution(storage)
  t.after(() => execution.stop())
  const internals = execution as unknown as AuthorizeInternals
  const job = () => ({ assignment: storage.worker(worker.id), origins: new Set([ORIGIN]) })

  storage.updateRun(run.id, { status: 'running', phase: 'investigation' })
  assert.equal(internals.authorize(job()), true, 'same-phase assignment stays authorized')

  storage.updateRun(run.id, { status: 'running', phase: 'threat_model' })
  assert.equal(
    internals.authorize(job()),
    false,
    'investigation assignment is not authorized during threat_model',
  )

  for (const removed of [
    'abortAgenticLane',
    'isOverlappedFloorAssignment',
    'beginFloorRequestPhase',
  ]) {
    assert.equal(removed in execution, false, `${removed} must stay deleted`)
  }
})
