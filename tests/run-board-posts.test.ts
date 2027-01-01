/**
 * `RunBoardPoster` over a real `Store`: broker blockers, replay verdicts (deduped per run) land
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
import { RunBoardPoster } from '../src/server/orchestration/run-board-posts.ts'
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
