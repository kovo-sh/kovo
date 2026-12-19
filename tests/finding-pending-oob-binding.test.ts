import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { describe, test } from 'node:test'
import type { Finding } from '../src/domain.ts'
import type { DeclarativeReplaySpec } from '../src/replay-spec.ts'
import { replaySpecOobSubscriptionIds } from '../src/server/core/ports/store-primitives.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

/**
 * `pending_oob` is produced from the durable OOB-subscription binding on a finding's persisted replay spec (the same
 * structured fields late-callback promotion matches on), never from prose. Without a producer the
 * `oob_unreachable` coverage gap and the `oob` backing kind could never fire for new findings.
 */
function oobSpec(origin: string, binding: Record<string, unknown>): DeclarativeReplaySpec {
  return {
    version: 1,
    kind: 'http_chain',
    origin,
    title: 'Async callback probe',
    category: 'ssrf',
    cwe: 'CWE-918',
    severity: 'high',
    steps: [],
    ...binding,
  } as unknown as DeclarativeReplaySpec
}

function openFinding(origin: string, overrides: Partial<Finding> = {}): Finding {
  return {
    id: randomUUID(),
    origin,
    title: 'Async callback probe',
    status: 'pending',
    severity: 'high',
    cwe: 'CWE-918',
    category: 'ssrf',
    reason: 'Probe injected; no prose OOB markers here.',
    remediation: 'Validate outbound destinations.',
    confidence: 'medium',
    evidenceIds: [],
    ...overrides,
  } as Finding
}

describe('pending_oob verification class from the durable replay-spec OOB binding', () => {
  test('extractor reads only structured subscription fields', () => {
    assert.deepEqual(replaySpecOobSubscriptionIds({ oobSubscriptionId: 'a' }), ['a'])
    assert.deepEqual(
      replaySpecOobSubscriptionIds({
        recipe: { args: { oobSubscriptionId: 'b', subscriptionId: 'c' } },
      }),
      ['b', 'c'],
    )
    assert.deepEqual(replaySpecOobSubscriptionIds({ title: 'awaiting pending_oob callback' }), [])
    assert.deepEqual(replaySpecOobSubscriptionIds(null), [])
  })

  test('store persists bound unresolved findings as pending_oob; unbound stay open_proof_gap', async t => {
    const { storage } = makeStore(t, 'kovo-pending-oob-binding-')
    const { runId } = await setupApprovedRun(storage, { budgetRequests: 50 })
    const run = storage.run(runId)
    const asset = run.candidates[0]!
    const origin = asset.origin
    const worker = storage.makeWorker(run, 'verification', asset, 'OOB fixture', 'fixture')
    const classOf = (id: string) =>
      (
        storage.client
          .prepare('SELECT verification_class AS c FROM findings WHERE id = ?')
          .get(id) as { c: string }
      ).c

    // Chain upsert path: spec bound via recipe args.
    const bound = openFinding(origin)
    const boundSpec = storage.createReplaySpec(
      run,
      worker,
      bound.id,
      oobSpec(origin, {
        recipe: { name: 'oob', args: { subscriptionId: 'sub-durable-1' } },
      }),
      [origin],
    )
    storage.upsertChainFinding(storage.run(runId), asset.id, bound, boundSpec.id, [origin])
    assert.equal(classOf(bound.id), 'pending_oob')

    // Update path: demotion to inconclusive keeps the durable binding.
    storage.updateProposedFinding(storage.run(runId), bound.id, {
      finding: { status: 'inconclusive', confidence: 'low' },
    })
    assert.equal(classOf(bound.id), 'pending_oob')

    // Prose mentioning OOB never flips the class without a structured binding.
    const unbound = openFinding(origin, {
      cwe: 'CWE-611',
      title: 'Unbound probe',
      reason: 'awaiting pending_oob callback',
      runtimeProofGap: 'pending_oob',
    })
    const unboundSpec = storage.createReplaySpec(run, worker, unbound.id, oobSpec(origin, {}), [
      origin,
    ])
    storage.upsertChainFinding(storage.run(runId), asset.id, unbound, unboundSpec.id, [origin])
    assert.equal(classOf(unbound.id), 'open_proof_gap')

    const pending = storage.queryFindings(runId, { verificationClass: 'pending_oob' })
    assert.deepEqual(
      pending.map(f => f.id),
      [bound.id],
    )
  })
})
