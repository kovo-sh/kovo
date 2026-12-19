/**
 * Storage/core layer DAG (Council 15 Phase 1), runtime half: the lifecycle transition contract, OOB drain registry
 * and store primitives live in `src/server/core/ports/` (SQL co-transitions + crash recovery in
 * `storage/repos/lifecycle-persistence.ts`), and their upper-layer modules re-export the SAME bindings (one
 * authoritative path, no forked registries). The import-edge half is
 * `scripts/static-invariants/storage-core-layer-dag.mts` and `dag-storage-zero-upward.mts` (`check-repo-invariants`).
 */
import assert from 'node:assert/strict'
import test, { describe } from 'node:test'
import * as lifecyclePort from '../src/server/core/ports/lifecycle.ts'
import * as oobPort from '../src/server/core/ports/oob-drain.ts'
import * as primitives from '../src/server/core/ports/store-primitives.ts'
import * as lifecycle from '../src/server/lifecycle.ts'
import * as oobDrain from '../src/server/orchestration/assignments/oob-drain.ts'
import * as lifecyclePersistence from '../src/server/storage/repos/lifecycle-persistence.ts'
import * as storeSession from '../src/server/storage/store-session.ts'
import * as sharedCurl from '../src/shared/curl-parser.ts'
import * as uiCurl from '../src/components/curl-parser.ts'

describe('inverted modules re-export one authoritative binding', () => {
  test('lifecycle facade re-exports the core contract and the storage persistence half', () => {
    assert.equal(lifecycle.validateLifecycleTransition, lifecyclePort.validateLifecycleTransition)
    assert.equal(lifecycle.applyRunStatusCoTransitions, lifecyclePersistence.applyRunStatusCoTransitions)
    assert.equal(lifecycle.reconcilePersistedCrashRecovery, lifecyclePersistence.reconcilePersistedCrashRecovery)
    assert.equal(lifecycle.LIFECYCLE_TRANSITION_TABLES, lifecyclePort.LIFECYCLE_TRANSITION_TABLES)
    const key = {}
    lifecyclePort.recordStoreStartupReclaimedContainers(key, [{ runId: 'run-a', containerName: 'c-1' }])
    assert.equal(lifecycle.isStoreStartupRecovered(key), true)
    assert.deepEqual(lifecycle.consumeStoreStartupReclaimedContainers(key), [{ runId: 'run-a', containerName: 'c-1' }])
  })

  test('storage-facing OOB drain port sees and cancels drains owned by orchestration', async () => {
    assert.equal(oobDrain.isDeletedRunRaceError, oobPort.isDeletedRunRaceError)
    const runId = 'run-oob-registry'
    let polls = 0
    const relay: oobDrain.OobDrainRelay = {
      promoteLate: () => [],
      pending: () => { polls += 1; return [{}] },
    }
    const drained = oobDrain.drainPendingOob(relay, runId, { graceMs: 60_000, pollMs: 5 })
    assert.equal(oobPort.isOobDrainActive(runId), true)
    oobPort.cancelOobDrainForRun(runId)
    const result = await drained
    assert.ok(polls >= 1)
    assert.equal(result.remaining, 1)
    assert.equal(oobPort.isOobDrainActive(runId), false)
  })

  test('store-session and the curl-parser shim re-export the lower-layer primitives', () => {
    assert.equal(storeSession.verificationClassForFinding, primitives.verificationClassForFinding)
    assert.equal(storeSession.safeJsonParse, primitives.safeJsonParse)
    assert.equal(uiCurl.normalizeCurlHttpMethod, sharedCurl.normalizeCurlHttpMethod)
    // `pending_oob` comes only from a structured OOB-subscription binding, never from prose fields.
    const prose = { status: 'open', reason: 'awaiting callback', runtimeProofGap: 'pending_oob' } as never
    assert.equal(primitives.verificationClassForFinding(prose, undefined, []), 'open_proof_gap')
    assert.equal(primitives.verificationClassForFinding(prose, 'pending_oob', []), 'pending_oob')
    assert.equal(primitives.verificationClassForFinding(prose, undefined, ['sub-1']), 'pending_oob')
    assert.equal(primitives.verificationClassForFinding(prose, 'open_proof_gap', ['sub-1']), 'open_proof_gap')
    assert.throws(() => primitives.assertConfirmedVerificationClass('confirmed', 'static_advisory'), /runtime_confirmed/)
  })
})
