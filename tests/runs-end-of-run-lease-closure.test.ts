/**
 * End-of-run closure + workspace-scoped container reclaim pins for the runs storage repos:
 *  1. Crash recovery reclaims only the active workspace's `running` / `orphaned` `lab_containers` rows.
 *  2. `updateRun` to a terminal status revokes active approval leases and cancels pending approvals.
 *  3. `leaseAuthorizes` fails closed on an ended run even if a lease row is still `active`.
 *  4. Goal revision never re-cancels an already-`failed` assignment (its outcome is preserved).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { newRun, runCommand } from '../src/domain.ts'
import { Store } from '../src/server/store.ts'

const ORIGIN = 'https://app.end-of-run.example.test'

function makeStore(t: test.TestContext): Store {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-end-of-run-closure-'))
  const store = new Store(dir)
  t.after(() => {
    try {
      store.close()
    } catch {
      /* already closed */
    }
    rmSync(dir, { recursive: true, force: true })
  })
  return store
}

function setupRunningRun(store: Store) {
  const project = store.createProject({
    requestId: randomUUID(),
    name: `End of run ${randomUUID().slice(0, 6)}`,
    seeds: [ORIGIN],
    environment: 'public',
  })
  const { id: runId } = store.createRun(
    newRun.parse({
      requestId: randomUUID(),
      projectId: project.id,
      goal: 'Verify end-of-run lease closure',
      sourceMode: 'public',
      capabilityTier: 3,
    }),
  )
  store.command(
    runCommand.parse({ requestId: randomUUID(), runId, action: 'discover', consent: true }),
  )
  const discovered = store.run(runId)
  store.command(
    runCommand.parse({
      requestId: randomUUID(),
      runId,
      action: 'scope',
      assetIds: discovered.candidates.slice(0, 1).map(c => c.id),
      expectedScopeRevision: discovered.scopeRevision,
      consent: true,
      capabilityTier: 3,
    }),
  )
  store.updateRun(runId, { phase: 'investigation', status: 'running' })
  return runId
}

function grantLease(store: Store, runId: string) {
  return store.grantApprovalLease(store.run(runId), {
    origin: ORIGIN,
    method: 'PATCH',
    pathAndQuery: '/api/profile',
    expiresInMs: 60_000,
  })
}

test('crash recovery reclaims only the active workspace lab containers', t => {
  const store = makeStore(t)
  const ownRunId = setupRunningRun(store)
  const foreignRunId = setupRunningRun(store)
  store.recordLabContainer({ runId: ownRunId, containerName: 'own-running' })
  store.recordLabContainer({ runId: ownRunId, containerName: 'own-orphaned', status: 'orphaned' })
  store.recordLabContainer({
    runId: foreignRunId,
    containerName: 'foreign-orphaned',
    status: 'orphaned',
  })
  store.recordLabContainer({ runId: foreignRunId, containerName: 'foreign-running' })
  store.client
    .prepare('INSERT INTO workspaces (id, name, actor_id, created_at) VALUES (?, ?, ?, ?)')
    .run('ws-foreign', 'Foreign', 'actor-foreign', Date.now())
  store.client.prepare("UPDATE runs SET workspace_id = 'ws-foreign' WHERE id = ?").run(foreignRunId)

  const report = store.recover()
  assert.deepEqual(report.reclaimedContainers.map(row => row.containerName).sort(), [
    'own-orphaned',
    'own-running',
  ])
  const survivors = store.client
    .prepare('SELECT container_name AS name FROM lab_containers ORDER BY container_name')
    .all() as Array<{ name: string }>
  assert.deepEqual(
    survivors.map(row => row.name),
    ['foreign-orphaned', 'foreign-running'],
  )
})

test('updateRun terminal status revokes active leases and cancels pending approvals', t => {
  const store = makeStore(t)
  const runId = setupRunningRun(store)
  const run = store.run(runId)
  const worker = store.makeWorker(
    run,
    'investigation',
    run.candidates[0]!,
    'Probe',
    'Check profile',
  )
  const lease = grantLease(store, runId)
  const approval = store.createApprovalRequest(run, worker, {
    origin: ORIGIN,
    method: 'PATCH',
    pathAndQuery: '/api/profile',
    rationale: 'benign canary verification',
    requestPreview: 'PATCH /api/profile',
  })

  store.updateRun(runId, { status: 'stopped' })

  assert.equal(store.listApprovalLeases(runId).find(row => row.id === lease.id)?.status, 'revoked')
  assert.equal(store.getApprovalRequest(runId, approval.id).status, 'canceled')
  assert.equal(store.worker(worker.id).status, 'canceled')
  assert.equal(store.worker(worker.id).outcome, 'Stopped when run ended.')
})

test('leaseAuthorizes fails closed once the run has ended', t => {
  const store = makeStore(t)
  const runId = setupRunningRun(store)
  grantLease(store, runId)
  assert.equal(store.leaseAuthorizes(runId, ORIGIN, 'PATCH', '/api/profile'), true)

  // Raw status flip leaves the lease row `active`: the ended-run guard alone must refuse it.
  store.client.prepare("UPDATE runs SET status = 'complete' WHERE id = ?").run(runId)
  assert.equal(store.leaseAuthorizes(runId, ORIGIN, 'PATCH', '/api/profile'), false)
})

test('goal revision never re-cancels an already-failed assignment', t => {
  const store = makeStore(t)
  const runId = setupRunningRun(store)
  const run = store.run(runId)
  const failed = store.makeWorker(
    run,
    'investigation',
    run.candidates[0]!,
    'Failed',
    'Check profile',
  )
  store.updateWorker(failed.id, { status: 'failed', outcome: 'Denied by policy' })
  const live = store.makeWorker(run, 'investigation', run.candidates[0]!, 'Live', 'Check profile')

  store.command(
    runCommand.parse({ requestId: randomUUID(), runId, action: 'revise', goal: 'Narrow the goal' }),
  )

  assert.equal(store.worker(failed.id).status, 'failed')
  assert.equal(store.worker(failed.id).outcome, 'Denied by policy')
  assert.equal(store.worker(live.id).status, 'canceled')
})
