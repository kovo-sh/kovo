/**
 * Queue ↔ server approval-sibling contract: the blast-radius preview carries the exact pending sibling ids
 * each scope would also resolve (`pendingApprovalIds`), and the queue consumes them instead of a client-side
 * re-implementation of route / prefix / host matching.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { newRun, runCommand } from '../src/domain.ts'
import { Store } from '../src/server/store.ts'

const ORIGIN = 'https://app.pending-siblings.example'

function setupTier3Run(t: test.TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-pending-siblings-'))
  const store = new Store(join(dir, 'kovo.db'))
  t.after(() => {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const project = store.createProject({
    requestId: randomUUID(),
    name: `Pending siblings ${randomUUID().slice(0, 6)}`,
    environment: 'public',
    seeds: [ORIGIN],
  })
  const created = store.createRun(
    newRun.parse({
      requestId: randomUUID(),
      projectId: project.id,
      goal: 'Verify server-computed pending sibling ids',
      sourceMode: 'public',
      capabilityTier: 3,
      approvalPolicy: 'auto_review',
    }),
  )
  store.command(
    runCommand.parse({
      requestId: randomUUID(),
      runId: created.id,
      action: 'discover',
      consent: true,
    }),
  )
  const discovered = store.run(created.id)
  store.command(
    runCommand.parse({
      requestId: randomUUID(),
      runId: discovered.id,
      action: 'scope',
      assetIds: discovered.candidates.map(c => c.id),
      expectedScopeRevision: discovered.scopeRevision,
      consent: true,
      capabilityTier: 3,
      approvalPolicy: 'auto_review',
    }),
  )
  store.updateRun(discovered.id, { phase: 'investigation', status: 'running' })
  const run = store.run(discovered.id)
  const worker = store.makeWorker(
    run,
    'investigation',
    run.candidates[0],
    'Sibling worker',
    'Verify siblings',
    {
      sourceOrigins: [ORIGIN],
    },
  )
  const card = (method: string, pathAndQuery: string, personaHandle: string) =>
    store.createApprovalRequest(store.run(run.id), worker, {
      origin: ORIGIN,
      method,
      pathAndQuery,
      personaHandle,
      rationale: `${personaHandle} ${method} ${pathAndQuery}`,
      requestPreview: '{}',
      riskLevel: 'low',
    })
  return { store, runId: run.id, card }
}

test('blast-radius preview returns the exact pending sibling ids per scope, persona-bound unless crossPersona', t => {
  const { store, runId, card } = setupTier3Run(t)
  const primary = card('POST', '/api/v1/users/42', 'alice')
  const routeTwin = card('POST', '/api/v1/users/43', 'alice')
  const prefixSibling = card('POST', '/api/v1/orders/9', 'alice')
  const hostSibling = card('PATCH', '/api/v1/profile', 'alice')
  const bobRouteTwin = card('POST', '/api/v1/users/44', 'bob')

  const bound = store.runsRepo.previewApprovalBlastRadius(runId, primary.id)
  assert.deepEqual(bound.once.pendingApprovalIds, [])
  assert.deepEqual(bound.route.pendingApprovalIds, [routeTwin.id])
  assert.deepEqual(
    new Set(bound.prefix.pendingApprovalIds),
    new Set([routeTwin.id, prefixSibling.id]),
  )
  assert.deepEqual(
    new Set(bound.host_nondestructive.pendingApprovalIds),
    new Set([routeTwin.id, prefixSibling.id, hostSibling.id]),
  )
  for (const scope of ['route', 'prefix', 'host_nondestructive'] as const) {
    assert.equal(
      bound[scope].pendingApprovalCount,
      bound[scope].pendingApprovalIds.length + 1,
      `${scope} count = ids + self`,
    )
    assert.equal(
      bound[scope].pendingApprovalIds.includes(primary.id),
      false,
      `${scope} ids exclude the card itself`,
    )
  }

  const cross = store.runsRepo.previewApprovalBlastRadius(runId, primary.id, { crossPersona: true })
  assert.deepEqual(
    new Set(cross.route.pendingApprovalIds),
    new Set([routeTwin.id, bobRouteTwin.id]),
  )
})
