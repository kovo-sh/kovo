// Regression pin: the bounded run projection windows ascending feeds (board, chat) to their NEWEST rows, so a
// post past the inline cap (#cap+1 onward) stays visible on SSE refresh instead of being hidden behind the oldest N.
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { and, desc, eq, inArray, lt, sql } from 'drizzle-orm'
import { buildBoundedRunProjection } from '../src/server/app/rpc/run-projection.ts'
import {
  autoAdmitAnchorForOrigin,
  matchesAutoAdmitAnchor,
  rankScopeAssets,
} from '../src/server/discovery/surface/subdomain-discovery.ts'
import * as tables from '../src/server/storage/schema.ts'
import { Store } from '../src/server/store.ts'

const DEPS = {
  rankScopeAssets,
  autoAdmitAnchorForOrigin,
  matchesAutoAdmitAnchor,
  tables,
  and,
  desc,
  eq,
  inArray,
  lt,
  sql,
}

test(
  'bounded run projection keeps the newest board posts and chat messages past the cap',
  { timeout: 5_000 },
  t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-proj-newest-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const db = new Store(dir, { ftsMode: 'preview' })
    t.after(() => db.close())
    const project = db.createProject({
      requestId: randomUUID(),
      name: 'Newest window',
      seeds: ['https://app.example.test'],
      environment: 'public',
    })
    const run = db.createRun({
      requestId: randomUUID(),
      projectId: project.id,
      goal: 'Pin newest-N projection windows',
      sourceMode: 'public',
      capabilityTier: 1,
      budgetUsd: 5,
      budgetRequests: 100,
      maxRpsPerOrigin: 10,
      workerConcurrency: 1,
      workerMaxTurns: 5,
    })
    const runRow = db.run(run.id)
    for (let i = 1; i <= 7; i += 1) {
      db.postBoardMessage(run.id, {
        authorHandle: 'operator',
        authorRole: 'operator',
        kind: 'note',
        body: `post ${i}`,
      })
      db.message(run.id, runRow.coordinatorId, 'coordinator', `chat ${i}`)
    }

    const projected = buildBoundedRunProjection(db, run.id, DEPS, {
      limits: { boardMessages: 3, messages: 3 },
    })

    assert.deepEqual(
      projected.boardMessages.map(m => m.body),
      ['post 5', 'post 6', 'post 7'],
    )
    assert.deepEqual(
      projected.boardMessages.map(m => m.seq),
      [5, 6, 7],
      'window stays ascending by seq',
    )
    const chat = projected.messages.map(m => m.content).filter(c => c.startsWith('chat '))
    assert.deepEqual(chat.slice(-3), ['chat 5', 'chat 6', 'chat 7'])
    assert.equal(projected.messages.length, 3)
    assert.equal(projected.projection.truncated.boardMessages, true)
    assert.equal(
      projected.projection.cursors.boardMessagesOffset,
      4,
      'older board pages continue below the window',
    )
    assert.equal(
      projected.projection.cursors.messagesOffset,
      projected.projection.totals.messages - 3,
    )

    const untruncated = buildBoundedRunProjection(db, run.id, DEPS, {
      limits: { boardMessages: 50 },
    })
    assert.equal(untruncated.boardMessages.length, 7)
    assert.equal(untruncated.projection.cursors.boardMessagesOffset, 0)
    assert.equal(untruncated.projection.truncated.boardMessages, false)
  },
)
