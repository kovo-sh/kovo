/**
 * `RunBoardPoster` over a real `Store`: broker blockers, replay verdicts (deduped per run) and Tier-3 approval cards land
 * on the durable board with their host-owned author, mentions and origin provenance.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { newRun, runCommand } from '../src/domain.ts'
import { RunBoardPoster } from '../src/server/orchestration/run-board-posts.ts'
import { Store } from '../src/server/store.ts'

const ORIGIN = 'https://app.example.test'

function fixture(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-run-board-posts-'))
  const store = new Store(dir)
  t.after(() => {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const project = store.createProject({
    requestId: randomUUID(),
    name: 'Run board posts',
    seeds: [ORIGIN],
    environment: 'public',
  })
  const { id } = store.createRun(
    newRun.parse({
      requestId: randomUUID(),
      projectId: project.id,
      goal: 'Post host facts to the run board',
      sourceMode: 'public',
      capabilityTier: 2,
      budgetUsd: 5,
      budgetRequests: 100,
      maxRpsPerOrigin: 5,
    }),
  )
  store.command(
    runCommand.parse({ requestId: randomUUID(), runId: id, action: 'discover', consent: true }),
  )
  const discovered = store.run(id)
  store.command(
    runCommand.parse({
      requestId: randomUUID(),
      runId: id,
      action: 'scope',
      assetIds: discovered.candidates.map(c => c.id),
      expectedScopeRevision: discovered.scopeRevision,
      consent: true,
      capabilityTier: 2,
    }),
  )
  return { store, run: store.run(id), poster: new RunBoardPoster(store) }
}

test('a circuit-open blocker names the paused host and its trigger, and mentions everyone', t => {
  const { store, run, poster } = fixture(t)
  assert.ok(poster.postBrokerBlocker(run, ORIGIN, 429))
  const [post] = store.listBoardMessages(run.id)
  assert.equal(post?.authorHandle, 'broker')
  assert.equal(post?.kind, 'blocker')
  assert.deepEqual(post?.mentions, ['all'])
  assert.deepEqual(post?.sourceOrigins, [ORIGIN])
  assert.match(post?.body ?? '', /app\.example\.test after HTTP 429 rate limiting/)
})

test('a verdict posts once per attempt and status until the run is cleaned up', t => {
  const { store, run, poster } = fixture(t)
  const refuted = {
    replaySpecId: 'spec-1',
    title: 'Order read',
    status: 'needs_review' as const,
    attempt: 1,
  }
  assert.deepEqual(poster.postVerificationVerdict(run, refuted)?.mentions, ['coordinator'])
  assert.equal(
    poster.postVerificationVerdict(run, refuted),
    null,
    'same attempt and status is a duplicate',
  )
  assert.ok(poster.postVerificationVerdict(run, { ...refuted, attempt: 2 }))
  assert.deepEqual(
    poster.postVerificationVerdict(run, { ...refuted, status: 'confirmed', attempt: 3 })?.mentions,
    [],
    'a confirmed verdict wakes nobody',
  )
  assert.equal(store.listBoardMessages(run.id).length, 3)
  poster.cleanupRun(run.id)
  assert.ok(poster.postVerificationVerdict(run, refuted))
})

test('an approval card redacts named secrets and its resolution reports the decision', t => {
  const { store, run, poster } = fixture(t)
  const secret = 'caller-named-secret-value-51be02'
  const target = {
    approvalId: randomUUID(),
    origin: ORIGIN,
    method: 'post',
    pathAndQuery: '/api/orders',
  }
  poster.postApprovalCard(run, { ...target, rationale: `creates one order with ${secret}` }, [
    { value: secret, placeholder: '[caller:secret]' },
  ])
  poster.postApprovalResolution(run, { ...target, decision: 'denied' })
  const [card, resolution] = store.listBoardMessages(run.id)
  assert.equal(card?.kind, 'approval')
  assert.equal(card?.refApprovalId, target.approvalId)
  assert.match(card?.body ?? '', /POST app\.example\.test\/api\/orders/)
  assert.equal(card?.body.includes(secret), false)
  assert.equal(resolution?.kind, 'status')
  assert.match(resolution?.body ?? '', /^Tier-3 denied · POST/)
})

test('a board post keeps every cited fact, exchange and finding id', t => {
  const { store, run } = fixture(t)
  const ids = (kind: string) => Array.from({ length: 51 }, (_, i) => `${kind}-${i}`)
  store.postBoardMessage(run, {
    authorHandle: 'system',
    authorRole: 'system',
    kind: 'status',
    body: 'Cites 51 of each reference',
    refFactIds: ids('fact'),
    refExchangeIds: ids('exchange'),
    refFindingIds: ids('finding'),
  })
  const [post] = store.listBoardMessages(run.id)
  assert.deepEqual(post?.refFactIds, ids('fact'))
  assert.deepEqual(post?.refExchangeIds, ids('exchange'))
  assert.deepEqual(post?.refFindingIds, ids('finding'))
})
