/**
 * `RunBoardPoster` over a real `Store`: broker blockers land on the durable board with their
 * host-owned author, mentions and origin provenance.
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
import { placeRun } from './helpers/place-run.ts'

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
  })
  const { id } = store.createRun(
    newRun.parse({
      requestId: randomUUID(),
      projectId: project.id,
      goal: 'Post host facts to the run board',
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
