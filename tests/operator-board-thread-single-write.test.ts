/**
 * Regression pins for the operator board/thread single write path, redact-before-truncate on chain
 * steps, and the newest-window board read.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import {
  ExecBoardManager,
  type ExecBoardHost,
} from '../src/server/orchestration/frontier/exec-board.ts'
import { Store } from '../src/server/store.ts'

const origin = 'https://board-single-write.example'

function makeStore(t: { after: (fn: () => void) => void }) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-board-single-write-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const store = new Store(dir)
  t.after(() => store.close())
  const { id: projectId } = store.createProject({
    requestId: randomUUID(),
    name: 'Board single write',
    seeds: [origin],
    environment: 'public',
  })
  const { id: runId } = store.createRun({
    requestId: randomUUID(),
    projectId,
    goal: 'Exercise the operator board path.',
    sourceMode: 'public',
    capabilityTier: 2,
    budgetUsd: 5,
    budgetRequests: 200,
    maxRpsPerOrigin: 30,
    workerConcurrency: 2,
    workerMaxTurns: 20,
  })
  return { store, runId }
}

/** Operator coordinator-thread messages, excluding the run-goal seed written by `createRun`. */
function operatorThread(store: Store, runId: string) {
  const run = store.run(runId)
  return store
    .runDetail(runId)
    .messages.filter(
      m => m.threadId === run.coordinatorId && m.role === 'operator' && m.content !== run.goal,
    )
}

function boardManager(store: Store) {
  let wakes = 0
  const host = {
    storage: store,
    warm: { noteEvidence() {}, register() {}, retire() {} },
    boardHandleByAssignment: new Map<string, string>(),
    approvedOriginsSet: () => new Set<string>(),
    scheduleWake: () => {
      wakes += 1
    },
  } as unknown as ExecBoardHost
  return { manager: new ExecBoardManager(host), wakes: () => wakes }
}

test('operator message whose board body differs after cleaning is written to the coordinator thread once', t => {
  const { store, runId } = makeStore(t)
  // A control char is stripped from the board body only; the old content-equality re-mirror then
  // wrote a second thread copy and scheduled a duplicate coordinator wake.
  store.command({
    requestId: randomUUID(),
    runId,
    action: 'message',
    message: '@coordinator ping\u0007 now',
  })
  assert.equal(operatorThread(store, runId).length, 1)
  const { manager, wakes } = boardManager(store)
  manager.routeOperatorBoardMessages(store.run(runId))
  assert.equal(operatorThread(store, runId).length, 1)
  assert.equal(wakes(), 0)
})

test('operator board_post to @coordinator writes the thread at command time and routing never re-wakes', t => {
  const { store, runId } = makeStore(t)
  store.command({
    requestId: randomUUID(),
    runId,
    action: 'board_post',
    body: '@coordinator status',
    mentions: ['coordinator'],
  })
  store.command({
    requestId: randomUUID(),
    runId,
    action: 'board_post',
    body: 'no coordinator here',
    mentions: [],
  })
  assert.deepEqual(
    operatorThread(store, runId).map(m => m.content),
    ['@coordinator status'],
  )
  const { manager, wakes } = boardManager(store)
  manager.routeOperatorBoardMessages(store.run(runId))
  assert.equal(operatorThread(store, runId).length, 1)
  assert.equal(wakes(), 0)
})

test('operator message rejected by board admission fails closed without a divergent thread copy', t => {
  const { store, runId } = makeStore(t)
  assert.throws(
    () =>
      store.command({
        requestId: randomUUID(),
        runId,
        action: 'message',
        message: '<script>x</script>',
      }),
    /raw HTML/,
  )
  assert.equal(operatorThread(store, runId).length, 0)
})

test('chain step hypothesis is redacted before truncation so a boundary-split token never persists', t => {
  const { store, runId } = makeStore(t)
  const hypothesis = `${'x'.repeat(1185)} Bearer abcdefghijklmnop`
  const step = store.addChainStep(store.run(runId), {
    title: `${'t'.repeat(185)} Bearer qrstuvwxyz0123`,
    hypothesis,
    targetAssetIds: [],
  })
  assert.equal(step.hypothesis.includes('abcdefg'), false)
  assert.equal(step.title.includes('qrstuvw'), false)
  assert.ok(step.hypothesis.length <= 1200)
})

test('cursorless board reads return the newest window instead of the oldest rows', t => {
  const { store, runId } = makeStore(t)
  for (let i = 1; i <= 5; i += 1) {
    store.postBoardMessage(runId, {
      authorHandle: 'operator',
      authorRole: 'operator',
      kind: 'note',
      body: `post ${i}`,
    })
  }
  assert.deepEqual(
    store.listBoardMessages(runId, { limit: 3 }).map(m => m.body),
    ['post 3', 'post 4', 'post 5'],
  )
  assert.deepEqual(
    store.listBoardMessages(runId, { sinceSeq: 1, limit: 2 }).map(m => m.seq),
    [2, 3],
  )
})
