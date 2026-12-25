/**
 * Worker-backend split (Council 15 Phase 2B Final), runtime half: `worker-backend.ts` re-exports the owner-PID
 * liveness helpers from their split module. The runtime -> verify import-edge half is
 * `scripts/static-invariants/dag-zero-nonkernel-runtime.mts` (`check-repo-invariants`).
 */
import assert from 'node:assert/strict'
import test, { describe } from 'node:test'
import * as workerBackend from '../src/server/runtime/sandbox/worker-backend.ts'
import * as workerOwner from '../src/server/runtime/sandbox/worker-backend-owner.ts'

describe('worker-backend split', () => {
  test('the facade re-exports the split helpers as the same binding', () => {
    assert.equal(workerBackend.currentPidNamespace, workerOwner.currentPidNamespace)
    assert.equal(workerBackend.readProcStartTicks, workerOwner.readProcStartTicks)
    assert.equal(workerBackend.isOwnerPidAlive, workerOwner.isOwnerPidAlive)
    assert.equal(workerBackend.classifyOwnerLiveness, workerOwner.classifyOwnerLiveness)
  })
})
