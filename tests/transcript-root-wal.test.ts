/**
 * The run viewer finds the reviewers' transcripts (`agent-sessions/<runId>/`) of a run that it reads through a private
 * folder because some file has SQLite side files. Hermetic: the real recorders, transcript writer and timeline API.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import {
  copyFileSync,
  cpSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test, type TestContext } from 'node:test'
import type { RunTimeline } from '../src/actions/run-timeline.ts'
import { runTimelineResponse } from '../src/server/api/routes/run-timeline.ts'
import { parseSessionId } from '../src/server/core/ids/custody-ids.ts'
import { reviewTranscriptDir } from '../src/server/orchestration/reviewer-conversation.ts'
import { readSessionDb, sessionDbPath } from '../src/server/session-query/session-db.ts'
import { Store } from '../src/server/store.ts'
import { RunRecords } from '../tools/run-viewer/server/run-records.ts'
import { openReviewRun, reviewed, saveTurns } from './helpers/review-steps-run.ts'

const T0 = 1_800_000_000_000
const BOTH = ['-wal', '-shm']

function tempDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-transcript-root-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

const sessionId = (name: string) => {
  const id = parseSessionId(name)
  assert.ok(id)
  return id
}

/** A run with one agent transcript and one reviewer transcript, no side files. */
async function makeRun(dataDir: string) {
  const store = new Store(dataDir)
  const { id: projectId } = store.createProject({
    ...{ requestId: randomUUID(), name: 'app-a', seeds: ['https://app-a.example.test'] },
  })
  const { id: runId } = store.createRun({
    ...{ requestId: randomUUID(), projectId, goal: 'Check app-a' },
    ...{ capabilityTier: 2, approvedPersonaIds: [], budgetUsd: 1, budgetRequests: 0 },
    ...{ maxRpsPerOrigin: 5, workerConcurrency: 1, workerMaxTurns: 5 },
  })
  const worker = store.makeWorker(store.run(runId), 'investigation', undefined, 'scan', 'x')
  const agent = sessionDbPath('', sessionId(String(worker.sessionId)))
  mkdirSync(dirname(join(dataDir, agent)), { recursive: true })
  {
    using db = new DatabaseSync(join(dataDir, agent))
    db.exec('CREATE TABLE entries (id TEXT PRIMARY KEY, commit_seq INTEGER, record TEXT)')
  }
  const { review, packet, plan, turn, verdict } = openReviewRun(store, runId, T0).openClose()
  const lead = packet('a')
  plan(reviewed('a'))
  review.opened(lead)
  const at = turn(lead, 0, 200_000)
  verdict(lead)
  review.settled(lead, { kind: 'settled', result: { kind: 'flaw_seen_live' } })
  await saveTurns(dataDir, runId, [{ at, calls: ['cat src/keys.ts'] }])
  store.close()
  const file = sessionId(at.file)
  return { runId, agent, file, reviewer: sessionDbPath(reviewTranscriptDir('', runId), file) }
}

/** Leaves these side files beside `path`, with a change that only the `-wal` file holds. */
function leaveSideFiles(t: TestContext, path: string, parts: readonly string[]): void {
  const live = join(tempDir(t), 'live.sqlite')
  copyFileSync(path, live)
  using writer = new DatabaseSync(live)
  writer.exec('PRAGMA journal_mode = WAL; CREATE TABLE unmerged (id TEXT)')
  for (const part of ['', ...parts]) copyFileSync(live + part, path + part)
}

const bytesIn = (dir: string) =>
  readdirSync(dir, { recursive: true, encoding: 'utf8' })
    .sort()
    .filter(name => statSync(join(dir, name)).isFile())
    .map(name => [name, readFileSync(join(dir, name)).toString('base64')])

test('a reviewer transcript is read the same with and without side files', async t => {
  const plain = tempDir(t)
  const { runId, agent, file, reviewer } = await makeRun(plain)

  const read = async (dataDir: string) => {
    const workRoot = tempDir(t)
    const before = bytesIn(dataDir)
    let seen
    {
      using run = new RunRecords(dataDir, runId, workRoot)
      const store = run.asStore()
      const session = readSessionDb(reviewTranscriptDir(store.directory, runId), file)
      assert.ok(session.ok)
      const transcript = session.value
      assert.equal(transcript.kind, 'read')
      const response = runTimelineResponse(() => store, { kind: 'timeline', runId })
      assert.equal(response.status, 200)
      const { phases } = (await response.json()) as RunTimeline
      seen = {
        inPlace: store.directory === dataDir,
        turns: transcript.kind === 'read' ? transcript.turns : [],
        phases,
      }
    }
    assert.deepEqual(bytesIn(dataDir), before, 'reading changes nothing in the run')
    assert.deepEqual(readdirSync(workRoot), [], 'the private folder is gone again')
    return seen
  }

  const twin = await read(plain)
  assert.equal(twin.inPlace, true)
  assert.equal(twin.turns.length, 1)
  assert.match(JSON.stringify(twin.phases), /"reading_code"/)

  const cases: readonly (readonly [string, readonly string[], readonly string[], boolean])[] = [
    ['database', ['kovo.sqlite'], BOTH, true],
    ['agent transcript', [agent], BOTH, false],
    ['reviewer transcript', [reviewer], BOTH, false],
    ['reviewer transcript, -wal only', [reviewer], ['-wal'], false],
    ['every file', ['kovo.sqlite', agent, reviewer], BOTH, false],
  ]
  for (const [name, files, parts, inPlace] of cases) {
    const dataDir = join(tempDir(t), 'run')
    cpSync(plain, dataDir, { recursive: true })
    for (const path of files) leaveSideFiles(t, join(dataDir, path), parts)
    assert.deepEqual(await read(dataDir), { ...twin, inPlace }, name)
  }
})

test('a damaged reviewer transcript is still reported as damaged, not as missing', async t => {
  const dataDir = tempDir(t)
  const { runId, file, reviewer } = await makeRun(dataDir)
  writeFileSync(join(dataDir, reviewer), 'not a database')
  writeFileSync(join(dataDir, `${reviewer}-wal`), '')
  using run = new RunRecords(dataDir, runId, tempDir(t))
  const { directory } = run.asStore()
  assert.notEqual(directory, dataDir)
  const damaged = readSessionDb(reviewTranscriptDir(directory, runId), file)
  assert.ok(!damaged.ok)
  assert.equal(damaged.error.kind, 'session_db_unreadable')
  assert.equal(damaged.error.turnsRead, 0)
  assert.match(damaged.error.cause.message, /not a database/)
})
