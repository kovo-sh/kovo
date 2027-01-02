/**
 * A saved transcript in a folder that may not be opened is still there. Each reader that treats a missing transcript as an
 * empty one is asked while the folder is shut (a real refusal of the file system) and once it is open again.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { chmodSync, mkdirSync, rmSync } from 'node:fs'
import { dirname } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test, type TestContext } from 'node:test'
import type { AgentChat, RunTimeline } from '../src/actions/run-timeline.ts'
import {
  runTimelineResponse,
  type RunTimelineQuery,
} from '../src/server/api/routes/run-timeline.ts'
import { withSavedTurns } from '../src/server/api/routes/run-timeline-saved.ts'
import { parseSessionId } from '../src/server/core/ids/custody-ids.ts'
import { reviewTranscriptDir } from '../src/server/orchestration/reviewer-conversation.ts'
import {
  readSessionDb,
  readSessionTurns,
  sessionDbPath,
} from '../src/server/session-query/session-db.ts'
import { readWorkerSession } from '../src/server/worker-session-reader.ts'
import { openReviewRun, reviewed, saveTurns } from './helpers/review-steps-run.ts'
import { storeScratchDir } from './helpers/store-scratch-root.ts'
import { openPrimedStore } from './helpers/store-template.ts'

const AS_ROOT = process.getuid?.() === 0 && 'root may open every folder'
const COULD_NOT_BE_READ = { kind: 'unavailable', reason: 'The saved transcript could not be read.' }

/** Until it is disposed, nobody but root may open `folder`. */
function shut(folder: string): Disposable {
  chmodSync(folder, 0o000)
  return { [Symbol.dispose]: () => chmodSync(folder, 0o700) }
}

const sessionIdOf = (name: string) => {
  const id = parseSessionId(name)
  assert.ok(id)
  return id
}

/** A run whose only agent saved one turn. */
function savedRun(t: TestContext) {
  const store = openPrimedStore(storeScratchDir('kovo-unreadable-transcript-'))
  t.after(() => {
    store.close()
    rmSync(store.directory, { recursive: true, force: true })
  })
  const { id: projectId } = store.createProject({
    ...{ requestId: randomUUID(), name: 'app-a', seeds: ['https://app-a.example.test'] },
  })
  const { id: runId } = store.createRun({
    ...{ requestId: randomUUID(), projectId, goal: 'Check app-a' },
    ...{ capabilityTier: 2, approvedPersonaIds: [], budgetUsd: 1, budgetRequests: 0 },
    ...{ maxRpsPerOrigin: 5, workerConcurrency: 1, workerMaxTurns: 5 },
  })
  const worker = store.makeWorker(store.run(runId), 'investigation', undefined, 'scan', 'x')
  const sessionId = sessionIdOf(String(worker.sessionId))
  const path = sessionDbPath(store.directory, sessionId)
  const branch = `${runId}:coordinator`
  mkdirSync(dirname(path), { recursive: true })
  using db = new DatabaseSync(path)
  db.exec('CREATE TABLE entries (id TEXT PRIMARY KEY, commit_seq INTEGER, record TEXT)')
  const model = [{ role: 'assistant', content: [{ type: 'text', text: 'I looked.' }] }]
  db.prepare('INSERT INTO entries VALUES (?, ?, ?)').run(
    ...['e1', 1, JSON.stringify({ model, data: { branchId: branch, turn: 1 } })],
  )
  const get = async <T>(query: RunTimelineQuery): Promise<T> => {
    const response = runTimelineResponse(() => store, query)
    assert.equal(response.status, 200)
    return (await response.json()) as T
  }
  return { store, runId, worker, sessionId, branch, folder: dirname(path), get }
}

test('only a transcript that is not there is absent', { skip: AS_ROOT }, t => {
  const { store, sessionId, branch, folder } = savedRun(t)
  const refs = [1, 2].map(branchTurn => ({ branchId: branch, branchTurn }))
  const whole = () => readSessionDb(store.directory, sessionId)
  const turns = () => readSessionTurns(store.directory, sessionId, refs)
  const kinds = () => {
    const [one, some] = [whole(), turns()]
    assert.ok(one.ok && some.ok)
    return [one.value.kind, ...some.value.map(({ kind }) => kind)]
  }
  {
    using _ = shut(folder)
    for (const read of [whole(), turns()]) {
      assert.ok(!read.ok)
      const { kind, turnsRead, cause } = read.error
      assert.deepEqual([kind, turnsRead], ['session_db_unreadable', 0])
      assert.match(cause.message, /^EACCES/)
    }
  }
  assert.deepEqual(kinds(), ['read', 'read', 'read'])
  rmSync(folder, { recursive: true })
  assert.deepEqual(kinds(), ['absent', 'absent', 'absent'])
})

test('the timeline counts a transcript it may not open', { skip: AS_ROOT }, async t => {
  const { store, runId, folder, get } = savedRun(t)
  const { sessionIds } = store.session.collectRunCleanupFiles(runId)
  const unread = async () => (await get<RunTimeline>({ kind: 'timeline', runId })).unreadableRecords
  {
    using _ = shut(folder)
    assert.equal(await unread(), sessionIds.length, 'nobody can say which of them was never saved')
  }
  assert.equal(await unread(), 0)
  rmSync(folder, { recursive: true })
  assert.equal(await unread(), 0, 'a transcript that was never saved is not a damaged one')
})

test(
  'a turn in a transcript that may not be opened is not "still running"',
  { skip: AS_ROOT },
  t => {
    const { store, sessionId, branch, folder } = savedRun(t)
    const read = (index: number) =>
      withSavedTurns(
        store.directory,
        () => [],
        readTurn => readTurn({ file: sessionId, branch, index }),
      )
    {
      using _ = shut(folder)
      assert.deepEqual(read(1), COULD_NOT_BE_READ)
    }
    const saved = read(1)
    assert.equal(saved.kind === 'saved' && saved.value.reply, 'I looked.')
    const later = read(2)
    assert.match(later.kind === 'unavailable' ? later.reason : '', /^This turn is not in the saved/)
  },
)

test('a reviewer chat says that its transcript could not be read', { skip: AS_ROOT }, async t => {
  const { store, runId, get } = savedRun(t)
  const { review, packet, plan, turn, verdict } = openReviewRun(store, runId, 1e12).openClose()
  const lead = packet('a')
  plan(reviewed('a'))
  review.opened(lead)
  const at = turn(lead, 0, 200_000)
  verdict(lead)
  review.settled(lead, { kind: 'settled', result: { kind: 'flaw_seen_live' } })
  await saveTurns(store.directory, runId, [{ at, calls: [] }])
  const timeline = await get<RunTimeline>({ kind: 'timeline', runId })
  const reviewId = /"reviewId":"([^"]+)"/.exec(JSON.stringify(timeline))?.[1]
  assert.ok(reviewId)
  const reply = async () => {
    const query = { kind: 'agent', runId, agentId: reviewId, start: null, end: null } as const
    const { turns } = await get<AgentChat>(query)
    const step = turns[0]!.steps.find(({ detail }) => detail.kind === 'model_asked')
    return step?.detail.kind === 'model_asked' ? step.detail.saved : null
  }
  const transcript = sessionDbPath(
    reviewTranscriptDir(store.directory, runId),
    sessionIdOf(at.file),
  )
  {
    using _ = shut(dirname(transcript))
    assert.deepEqual(await reply(), COULD_NOT_BE_READ)
  }
  assert.equal((await reply())?.kind, 'saved')
})

test('a worker page refuses a transcript it may not open', { skip: AS_ROOT }, t => {
  const { store, runId, worker, folder } = savedRun(t)
  const turns = () => readWorkerSession(store, runId, worker.id).turns.length
  {
    using _ = shut(folder)
    assert.throws(turns, {
      name: 'WorkerSessionUnreadableError',
      message: /unreadable after 0 turn\(s\)/,
    })
  }
  assert.equal(turns(), 1)
  rmSync(folder, { recursive: true })
  assert.equal(turns(), 0)
})
