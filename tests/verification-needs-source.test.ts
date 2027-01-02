/**
 * The verification phase of a run: each approved app gets one baseline check, which never starts its comparison without the
 * project's source, and no stored replay spec is run any more. Real store, scheduler and verifier; only the program that
 * compares the evidence is a stand-in.
 */
import assert from 'node:assert/strict'
import { rmSync } from 'node:fs'
import { test, type TestContext } from 'node:test'
import { Execution } from '../src/server/execution.ts'
import { projectReposDir } from '../src/server/remediation/github-repo-sync-api.ts'
import type { Assignment } from '../src/server/store.ts'
import { LocalJqBackend } from './helpers/local-jq-backend.ts'
import { placeRun } from './helpers/place-run.ts'
import { insertOldWorker } from './helpers/place-worker.ts'
import { storeScratchDir } from './helpers/store-scratch-root.ts'
import { openPrimedStore } from './helpers/store-template.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { approvedOriginsSet } from '../src/server/orchestration/execution-grants.ts'

/** A run in its verification phase, and the execution that drives it. */
async function verifying(t: TestContext) {
  const dir = storeScratchDir('kovo-verification-source-')
  const store = openPrimedStore(dir)
  const execution = new Execution(store, { backend: new LocalJqBackend() })
  t.after(async () => {
    await execution.stop()
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { runId } = await setupApprovedRun(store)
  placeRun(store, runId, { phase: 'verification', status: 'running' })
  const verifications = (): Assignment[] =>
    store.workerList(runId).filter(w => w.phase === 'verification')
  const settled = async () => {
    for (let turn = 0; execution.active.size > 0; turn++) {
      assert.ok(turn < 400, 'the verification never ended')
      await new Promise(resolve => setTimeout(resolve, 5))
    }
  }
  return { dir, store, execution, runId, verifications, settled }
}

test('a baseline check with source completes; without it the check fails and says why', async t => {
  for (const hasSource of [true, false]) {
    const { dir, store, execution, runId, verifications, settled } = await verifying(t)
    const run = store.run(runId)
    if (!hasSource) rmSync(projectReposDir(dir, run.projectId), { recursive: true })
    execution.driveVerification(run, approvedOriginsSet(run))
    await settled()
    const [check, ...others] = verifications()
    assert.ok(check)
    assert.deepEqual(others, [])
    assert.equal(check.status, hasSource ? 'complete' : 'failed', check.outcome ?? '')
    if (!hasSource) assert.match(check.outcome ?? '', /no source code/)
  }
})

test('a stored replay that an older Kovo queued ends unrun, and the baseline check goes on', async t => {
  const { store, execution, runId, verifications, settled } = await verifying(t)
  const run = store.run(runId)
  const asset = run.candidates[0]!
  const replay = insertOldWorker(store, run, {
    phase: 'verification',
    assetId: asset.id,
    stepId: 'spec-1',
    title: 'Replay verify',
    objective: 'Replay',
    sourceOrigins: [asset.origin],
  })
  execution.driveVerification(run, approvedOriginsSet(run))
  await settled()
  assert.equal(store.worker(replay.id).status, 'canceled')
  assert.match(store.worker(replay.id).outcome ?? '', /no longer replays stored specs/)
  const baseline = verifications().filter(w => w.id !== replay.id)
  assert.deepEqual(
    baseline.map(w => [w.stepId, w.status]),
    [[null, 'complete']],
  )
})
