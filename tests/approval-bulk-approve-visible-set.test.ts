/**
 * Bulk "Approve all pending" must act only on the Tier 3 cards the operator actually saw.
 *
 * The UI button (`src/components/run/decisions.tsx` `approveAllPending`) counts and highlights only
 * its client-visible `activePendingApprovals`, but the `approve_all_pending` command carries no
 * approval ids, so the server approves every row `listApprovalRequests(run, 'pending')` returns at
 * commit time — including a card created after the client's last refresh, and a card whose
 * `expiresAt` already passed but the run actor has not yet settled to `expired`.
 *
 * Clean twin: the two cards the operator saw are still approved.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { describe, test } from 'node:test'
import { runCommand } from '../src/domain/run.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
process.env.KOVO_ALLOW_LOCAL_MODEL = '1'

const ORIGIN = 'https://bulk-visible.example.invalid'

async function harness(t: Parameters<typeof makeStore>[0]) {
  const { storage } = makeStore(t, 'kovo-bulk-visible-')
  const { run } = await setupApprovedRun(storage, {
    environment: 'public',
    seeds: [ORIGIN],
    tier: 3,
  })
  const worker = storage.makeWorker(run, 'investigation', run.candidates[0], 'W', 'Obj', {
    sourceOrigins: [ORIGIN],
  })
  const card = (method: string, path: string, expiresInMs?: number) =>
    storage.createApprovalRequest(storage.run(run.id), worker, {
      origin: ORIGIN,
      method,
      pathAndQuery: path,
      rationale: 'Differential probe',
      requestPreview: '{}',
      ...(expiresInMs !== undefined ? { expiresInMs } : {}),
    })
  // Exactly what the UI sends: the visible ids are what the client rendered, but the
  // command schema has no field to carry them (any extra field is stripped by the parse).
  const approveAllVisible = (visibleIds: string[]) =>
    storage.command(
      runCommand.parse({
        requestId: randomUUID(),
        runId: run.id,
        action: 'approve_all_pending',
        approvalIds: visibleIds,
      }),
    )
  return { storage, runId: run.id, card, approveAllVisible }
}

describe('bulk approve acts only on operator-visible approvals', () => {
  test('a card created after the client snapshot is not approved by Approve all pending (2)', async t => {
    const { storage, runId, card, approveAllVisible } = await harness(t)
    const seenA = card('POST', '/api/items/1')
    const seenB = card('POST', '/api/items/2')
    const visible = storage.listApprovalRequests(runId, 'pending').map(r => r.id)
    assert.deepEqual(visible.sort(), [seenA.id, seenB.id].sort())

    // Created after the operator's last debounced refresh: never rendered, never counted.
    const unseen = card('DELETE', '/api/items/3')
    approveAllVisible(visible)

    // Clean twin: the operator-visible cards are approved.
    assert.equal(storage.getApprovalRequest(runId, seenA.id).status, 'approved')
    assert.equal(storage.getApprovalRequest(runId, seenB.id).status, 'approved')
    // The unseen destructive card must still be waiting for an operator decision.
    assert.equal(
      storage.getApprovalRequest(runId, unseen.id).status,
      'pending',
      'approve_all_pending approved a Tier 3 card the operator never saw',
    )
  })

  test('a pending card past its expiresAt is not approved by the bulk action', async t => {
    const { storage, runId, card, approveAllVisible } = await harness(t)
    const live = card('POST', '/api/items/1')
    // Already past expiresAt; the run actor has not yet settled it to `expired`.
    const lapsed = card('POST', '/api/items/9', -1_000)
    assert.ok(storage.getApprovalRequest(runId, lapsed.id).expiresAt <= Date.now())
    assert.equal(storage.getApprovalRequest(runId, lapsed.id).status, 'pending')

    // The client already renders `lapsed` as expired, so only `live` is in the visible set.
    approveAllVisible([live.id])

    assert.equal(storage.getApprovalRequest(runId, live.id).status, 'approved')
    assert.notEqual(
      storage.getApprovalRequest(runId, lapsed.id).status,
      'approved',
      'approve_all_pending approved a card whose expiresAt had already passed',
    )
  })
})
