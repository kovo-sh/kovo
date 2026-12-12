/**
 * Unscoped approval lease gate (fail closed):
 *
 *  1. Unscoped `decide_approval` and `approveAllPending` approve the card but NEVER mint a reusable
 *     route lease for DELETE, high-risk, or `prod_readonly` cards (clean twin: eligible POST does).
 *  2. `approveSimilarEndpoint` on a stale-scope card throws the typed `StaleApprovalScopeError` and
 *     the card's `canceled` status survives the rollback.
 *  3. Automatic approval audit rows commit atomically with their event (no half-written row).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { StaleApprovalScopeError } from '../src/server/storage/repos/runs-approval-decisions.ts'
import type { Store } from '../src/server/store.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
process.env.KOVO_ALLOW_LOCAL_MODEL = '1'

const ORIGIN = 'https://lease-gate.example.invalid'

async function harness(t: Parameters<typeof makeStore>[0]) {
  const { storage } = makeStore(t, 'kovo-unscoped-lease-')
  const { run } = await setupApprovedRun(storage, {
    environment: 'public',
    seeds: [ORIGIN],
    tier: 3,
  })
  const worker = storage.makeWorker(run, 'investigation', run.candidates[0], 'W', 'Obj', {
    sourceOrigins: [ORIGIN],
  })
  const card = (method: string, path: string, riskLevel: 'low' | 'medium' | 'high' | null = null) =>
    storage.createApprovalRequest(storage.run(run.id), worker, {
      origin: ORIGIN,
      method,
      pathAndQuery: path,
      rationale: 'Differential probe',
      requestPreview: '{}',
      riskLevel,
    })
  return { storage, runId: run.id, worker, card }
}

function lastEventDetail(storage: Store, runId: string, kind: string): Record<string, unknown> {
  const row = storage.client
    .prepare('SELECT detail FROM events WHERE run_id = ? AND kind = ? ORDER BY rowid DESC LIMIT 1')
    .get(runId, kind) as { detail: string }
  return JSON.parse(row.detail) as Record<string, unknown>
}

describe('unscoped approval lease gate', () => {
  test('unscoped decide_approval withholds the route lease for DELETE and high-risk cards', async t => {
    const { storage, runId, card } = await harness(t)
    const del = card('DELETE', '/api/items/1')
    assert.equal(storage.decideApproval(storage.run(runId), del.id, 'approved').status, 'approved')
    assert.equal(storage.listApprovalLeases(runId, 'active').length, 0)
    assert.match(
      String(lastEventDetail(storage, runId, 'approval.decided').leaseWithheldReason),
      /DELETE/,
    )

    const high = card('POST', '/api/admin/roles/2', 'high')
    storage.decideApproval(storage.run(runId), high.id, 'approved')
    assert.equal(storage.listApprovalLeases(runId, 'active').length, 0)
    assert.match(storage.getApprovalRequest(runId, high.id).policyNote ?? '', /no route lease/)

    // Clean twin: an eligible medium-risk POST still gets its legacy route lease.
    const post = card('POST', '/api/items/7', 'medium')
    storage.decideApproval(storage.run(runId), post.id, 'approved')
    assert.equal(storage.listApprovalLeases(runId, 'active').length, 1)
    assert.equal(storage.leaseAuthorizes(runId, ORIGIN, 'POST', '/api/items/8'), true)
  })

  test('unscoped decide_approval never mints a lease under prod_readonly', async t => {
    const { storage, runId, card } = await harness(t)
    const post = card('POST', '/api/items/7', 'low')
    storage.setEnvironmentMode(storage.run(runId), 'prod_readonly')
    storage.decideApproval(storage.run(runId), post.id, 'approved')
    assert.equal(storage.getApprovalRequest(runId, post.id).status, 'approved')
    assert.equal(storage.listApprovalLeases(runId, 'active').length, 0)
  })

  test('approveAllPending approves every card but leases only eligible ones', async t => {
    const { storage, runId, card } = await harness(t)
    const cards = [
      card('DELETE', '/api/items/1'),
      card('PUT', '/api/admin/roles/2', 'high'),
      card('POST', '/api/items/7', 'medium'),
    ]
    assert.equal(
      storage.approveAllPending(
        storage.run(runId),
        cards.map(c => c.id),
      ),
      3,
    )
    for (const c of cards) assert.equal(storage.getApprovalRequest(runId, c.id).status, 'approved')
    const leases = storage.listApprovalLeases(runId, 'active')
    assert.deepEqual(
      leases.map(l => `${l.method} ${l.routePattern}`),
      ['POST /api/items/*'],
    )
    assert.equal(lastEventDetail(storage, runId, 'approval.batch_approved').leaseWithheldCount, 2)
  })

  test('approveSimilarEndpoint on a stale card throws typed error and commits the cancel', async t => {
    const { storage, runId, card } = await harness(t)
    const stale = card('POST', '/api/items/7')
    storage.updateRun(runId, { scopeRevision: storage.run(runId).scopeRevision + 1 })
    assert.throws(
      () => storage.approveSimilarEndpoint(storage.run(runId), stale.id),
      StaleApprovalScopeError,
    )
    assert.equal(storage.getApprovalRequest(runId, stale.id).status, 'canceled')
    assert.equal(storage.listApprovalLeases(runId, 'active').length, 0)
  })

  test('automatic approval audit row rolls back when its event write fails', async t => {
    const { storage, runId, worker } = await harness(t)
    const session = storage.session as { event: Store['session']['event'] }
    const original = session.event.bind(storage.session)
    session.event = () => {
      throw new Error('event sink unavailable')
    }
    const input = {
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/items/7',
      rationale: 'Benign canary verification',
      requestPreview: '{}',
      decision: 'approved' as const,
      decidedBy: 'auto-review:rule' as const,
      riskLevel: 'low' as const,
      policyNote: 'rule',
      failSafeReason: null,
    }
    assert.throws(
      () => storage.recordAutoApprovalDecision(storage.run(runId), worker, input),
      /event sink unavailable/,
    )
    assert.equal(storage.listApprovalRequests(runId).length, 0)
    session.event = original
    const row = storage.recordAutoApprovalDecision(storage.run(runId), worker, input)
    assert.equal(storage.listApprovalRequests(runId).length, 1)
    assert.equal(row.decidedBy, 'auto-review:rule')
  })
})
