/**
 * Worker-backend split (Council 15 Phase 2B Final), runtime half: `worker-backend.ts` re-exports the owner-PID
 * liveness and RPC-mount helpers from their split modules. The runtime -> verify import-edge half is
 * `scripts/static-invariants/dag-zero-nonkernel-runtime.mts` (`check-repo-invariants`).
 */
import assert from 'node:assert/strict'
import test, { describe } from 'node:test'
import * as workerBackend from '../src/server/runtime/sandbox/worker-backend.ts'
import * as workerMounts from '../src/server/runtime/sandbox/worker-backend-mounts.ts'
import * as workerOwner from '../src/server/runtime/sandbox/worker-backend-owner.ts'

describe('worker-backend split', () => {
  test('the facade re-exports the split helpers as the same binding', () => {
    // `ensureRpcMountReadable` (UID 10001 mode hardening) stays defined in the facade; the mounts module only builds args.
    assert.equal(typeof workerBackend.ensureRpcMountReadable, 'function')
    assert.equal('ensureRpcMountReadable' in workerMounts, false)
    assert.equal(workerBackend.currentPidNamespace, workerOwner.currentPidNamespace)
    assert.equal(workerBackend.readProcStartTicks, workerOwner.readProcStartTicks)
    assert.equal(workerBackend.isOwnerPidAlive, workerOwner.isOwnerPidAlive)
    assert.equal(workerBackend.classifyOwnerLiveness, workerOwner.classifyOwnerLiveness)
  })
})
