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
import { readBoardPost } from '../src/components/run/board-post.ts'
import { newRun, runCommand } from '../src/domain.ts'
import { StateChangeApprovalLedger } from '../src/server/boundary/transport/approval-judge.ts'
import { ActiveJobs } from '../src/server/orchestration/active-jobs.ts'
import { RunBoardPoster } from '../src/server/orchestration/run-board-posts.ts'
import {
  RunTier3ApprovalCoordinator,
  type Tier3ApprovalCoordinatorHost,
} from '../src/server/run-actor.ts'
import { Store } from '../src/server/store.ts'
import { placeRun } from './helpers/place-run.ts'

const ORIGIN = 'https://app.example.test'

function fixture(t: TestContext, capabilityTier: 2 | 3 = 2, seeds: string[] = [ORIGIN]) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-run-board-posts-'))
  const store = new Store(dir)
  t.after(() => {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const project = store.createProject({
    requestId: randomUUID(),
    name: 'Run board posts',
    seeds,
    environment: 'public',
  })
  const { id } = store.createRun(
    newRun.parse({
      requestId: randomUUID(),
      projectId: project.id,
      goal: 'Post host facts to the run board',
      sourceMode: 'public',
      capabilityTier,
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
      capabilityTier,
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

test('a verdict whose worker row cannot be read is refused and logged, never stored under other origins', t => {
  const other = 'https://other.example.test'
  const { store, run, poster } = fixture(t, 2, [ORIGIN, other])
  const asset = run.candidates.find(c => c.origin === ORIGIN)
  const worker = store.makeWorker(run, 'investigation', asset, 'Order worker', 'Read one order')
  const verdict = (replaySpecId: string, assignmentId = worker.id) =>
    poster.postVerificationVerdict(run, {
      ...{ replaySpecId, title: 'Order read', status: 'confirmed', attempt: 1 },
      assignmentId,
    })
  const setOrigins = (text: string) =>
    store.client
      .prepare('UPDATE assignments SET source_origins = ? WHERE id = ?')
      .run(text, worker.id)
  const warn = t.mock.method(console, 'warn', () => {})

  // Normal cases: a readable worker gives its own origins; a worker that is gone leaves every approved origin.
  assert.deepEqual(verdict('spec-healthy')?.sourceOrigins, [ORIGIN])
  assert.deepEqual(verdict('spec-gone', randomUUID())?.sourceOrigins.toSorted(), [ORIGIN, other])
  assert.equal(warn.mock.callCount(), 0)

  setOrigins('{not json')
  assert.equal(verdict('spec-unread'), null)
  assert.equal(store.listBoardMessages(run.id).length, 2)
  assert.deepEqual(
    warn.mock.calls.map(call => call.arguments),
    [['[run-board] verdict post refused: SyntaxError']],
  )

  // The refused verdict was never posted, so it is not a duplicate once the row reads again.
  setOrigins(JSON.stringify([ORIGIN]))
  assert.deepEqual(verdict('spec-unread')?.sourceOrigins, [ORIGIN])
})

test('a confirmed verdict whose title names a tag is posted as inert text and reads back verbatim', t => {
  const { store, run, poster } = fixture(t)
  const title = 'Reflected script injection via <script> in q'
  const row = poster.postVerificationVerdict(run, {
    replaySpecId: 'spec-markup-title',
    findingId: 'finding-1',
    title,
    status: 'confirmed',
    attempt: 1,
  })
  assert.ok(row, 'verdict with a tag-shaped title must be posted (inert), not dropped')
  const [post] = store.listBoardMessages(run.id)
  assert.ok(post)
  assert.doesNotMatch(post.body, /[<>]/)
  assert.ok(readBoardPost(post).text.startsWith(`Verdict · ${title} — confirmed`))
})

test('a non-confirmed verdict with HTML observed text still wakes the coordinator', t => {
  const { store, run, poster } = fixture(t)
  const row = poster.postVerificationVerdict(run, {
    replaySpecId: 'spec-markup-observed',
    title: 'Order read',
    status: 'needs_review',
    attempt: 1,
    feedback: {
      verdict: 'needs_review',
      controlPassed: true,
      stepStatuses: [],
      retriesRemaining: 0,
      assertionSummary: {
        observed: '<html><body>Login required</body></html>',
        expected: '200 JSON',
      },
    },
  })
  assert.ok(row, 'non-confirmed verdict with HTML observed text must be posted, not dropped')
  assert.deepEqual(store.listBoardMessages(run.id)[0]?.mentions, ['coordinator'])
})

test('clean twin: a plain-text verdict reads the same on the page as before', t => {
  const { store, run, poster } = fixture(t)
  const plain = { replaySpecId: 'spec-plain', status: 'confirmed' as const, attempt: 1 }
  assert.ok(poster.postVerificationVerdict(run, { ...plain, title: "Bob's order where a < b" }))
  const [post] = store.listBoardMessages(run.id)
  assert.ok(post)
  assert.equal(
    readBoardPost(post).text,
    "Verdict · Bob's order where a < b — confirmed [spec: spec-plain]",
  )
})

test('a verdict still redacts a quoted credential in its title', t => {
  const { store, run, poster } = fixture(t)
  const value = ['hunter', 'two', 'orchard', '93'].join('-')
  const title = `Response leaks {"password":"${value}"}`
  assert.ok(
    poster.postVerificationVerdict(run, { replaySpecId: 'spec-cred', title, status: 'confirmed' }),
  )
  assert.equal(store.listBoardMessages(run.id)[0]?.body.includes(value), false)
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
  poster.postApprovalResolution(run, { ...target, decision: 'denied' }, [])
  const [card, resolution] = store.listBoardMessages(run.id)
  assert.equal(card?.kind, 'approval')
  assert.equal(card?.refApprovalId, target.approvalId)
  assert.match(card?.body ?? '', /POST app\.example\.test\/api\/orders/)
  assert.equal(card?.body.includes(secret), false)
  assert.equal(resolution?.kind, 'status')
  assert.match(resolution?.body ?? '', /^Tier-3 denied · POST/)
})

/** Drives one operator-settled Tier-3 approval through the real coordinator, store and poster; returns the board. */
async function settleApproval(
  t: TestContext,
  settle: 'approved' | 'denied' | 'canceled',
  pathAndQuery: string,
  secrets: Parameters<RunBoardPoster['postApprovalResolution']>[2],
) {
  const { store, run: scoped, poster } = fixture(t, 3)
  store.command(
    runCommand.parse({
      requestId: randomUUID(),
      runId: scoped.id,
      action: 'set_approval_policy',
      approvalPolicy: 'strict',
    }),
  )
  placeRun(store, scoped.id, { phase: 'investigation', status: 'running' })
  const run = store.run(scoped.id)
  const assignment = store.makeWorker(
    run,
    'investigation',
    run.candidates[0],
    'Approval worker',
    'Request one approval',
    { sourceOrigins: [ORIGIN] },
  )
  const controller = new AbortController()
  using scope = new DisposableStack()
  const active = new ActiveJobs()
  const job = active.admit(scope, { assignment }, [ORIGIN], { controller, holdsWorkerSlot: true })
  const host = {
    storage: store,
    active,
    pendingTier3ApprovalKeys: new Set<string>(),
    stateChangeApprovals: new StateChangeApprovalLedger(),
    burstApprovalInstances: new Map(),
    authorize: () => true,
    check: () => store.run(run.id),
    postApprovalCard: poster.postApprovalCard.bind(poster),
    postApprovalResolution: poster.postApprovalResolution.bind(poster),
    registerTimer: () => () => {},
    scheduleWake: () => {},
  } as unknown as Tier3ApprovalCoordinatorHost
  const waiting = new RunTier3ApprovalCoordinator(host).waitForTier3Approval(
    job,
    {
      origin: ORIGIN,
      method: 'DELETE',
      pathAndQuery,
      rationale: 'Deletes one QA record',
      requestPreview: 'DELETE one QA record',
      secrets,
    },
    controller.signal,
  )
  const settled = Promise.allSettled([waiting])
  let card = store.listBoardMessages(run.id).find(m => m.kind === 'approval')
  for (let i = 0; i < 100 && !card; i += 1) {
    await new Promise(resolve => setImmediate(resolve))
    card = store.listBoardMessages(run.id).find(m => m.kind === 'approval')
  }
  assert.ok(card?.refApprovalId, 'the approval card is posted before the operator settles it')
  if (settle === 'canceled') controller.abort(new Error('session stopped'))
  else {
    store.command(
      runCommand.parse({
        requestId: randomUUID(),
        runId: run.id,
        action: 'decide_approval',
        approvalId: card.refApprovalId,
        decision: settle,
        scope: 'once',
      }),
    )
  }
  const [outcome] = await settled
  assert.equal(outcome.status, settle === 'canceled' ? 'rejected' : 'fulfilled')
  return store.listBoardMessages(run.id, { includeTainted: true })
}

for (const settle of ['approved', 'denied', 'canceled'] as const) {
  test(`a Tier-3 approval settled as ${settle} never stores a named secret on the board`, async t => {
    // Low-entropy and under a bare `key` parameter: only the named-secret list can recognise it.
    const secret = ['plain', 'persona', 'word'].join('-')
    const placeholder = '[persona:owner:secret]'
    const board = await settleApproval(t, settle, `/api/x?key=${secret}`, [
      { value: secret, placeholder },
    ])
    assert.deepEqual(
      board.filter(m => m.body.includes(secret)).map(m => m.kind),
      [],
    )
    const resolution = board.find(m => m.kind === 'status')
    assert.ok(resolution)
    assert.ok(resolution.body.startsWith(`Tier-3 ${settle} · DELETE app.example.test/api/x?key=`))
    assert.ok(resolution.body.includes(placeholder))
  })
}

test('a Tier-3 resolution keeps a query string that holds no named secret verbatim', async t => {
  const board = await settleApproval(t, 'approved', '/api/x?key=order-17', [
    { value: ['plain', 'persona', 'word'].join('-'), placeholder: '[persona:owner:secret]' },
  ])
  assert.equal(
    board.find(m => m.kind === 'status')?.body,
    'Tier-3 approved · DELETE app.example.test/api/x?key=order-17',
  )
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
