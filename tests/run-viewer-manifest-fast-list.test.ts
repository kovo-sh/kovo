/** The runs list comes from `manifest.json` alone for every run it names: no copy is opened, or even looked at, until its page is. */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import fs, { mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { syncBuiltinESMExports } from 'node:module'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test, type TestContext } from 'node:test'
import { Store } from '../src/server/store.ts'
import { type ManifestEntry, recordRun } from '../tools/run-viewer/collect/manifest.ts'
import { RunViewer } from '../tools/run-viewer/server/app.ts'
import type { RunPage, RunsList } from '../tools/run-viewer/shared.ts'

const TOKEN = 'test-token-0123456789-0123456789-abcdef'

function tempDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-run-viewer-fast-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

type Copied = Extract<ManifestEntry, { status: 'collected' }>

const copied = (runId: string, change: Partial<Copied> = {}): Copied => ({
  ...{ status: 'collected', runId, from: 'worker-1', benchmark: 'nightly', app: 'app-a' },
  ...{ kovoVersion: null, result: 'complete', costUsd: 0.5, startedAt: 1 },
  ...{ collectedAt: '2026-01-01T00:00:00.000Z', omittedFiles: [], ...change },
})

function writeList(dest: string, entries: readonly Copied[]): void {
  const runs = Object.fromEntries(entries.map(entry => [entry.runId, entry]))
  writeFileSync(join(dest, 'manifest.json'), JSON.stringify({ version: 1, runs, machines: {} }))
}

/** A real run in `dataDir`; returns its ID. */
function makeRun(dataDir: string): string {
  const store = new Store(dataDir)
  const { id: projectId } = store.createProject({
    ...{ requestId: randomUUID(), name: 'app-a', seeds: ['https://app-a.example.test'] },
    environment: 'public',
  })
  const { id } = store.createRun({
    ...{ requestId: randomUUID(), projectId, goal: 'Check app-a', sourceMode: 'public' },
    ...{ capabilityTier: 2, approvedPersonaIds: [], budgetUsd: 1, budgetRequests: 0 },
    ...{ maxRpsPerOrigin: 5, workerConcurrency: 1, workerMaxTurns: 5 },
  })
  store.close()
  using db = new DatabaseSync(join(dataDir, 'kovo.sqlite'))
  db.exec("UPDATE runs SET status = 'complete'; PRAGMA journal_mode = DELETE")
  return id
}

async function openViewer(t: TestContext, root: string) {
  const [pagesDir, workRoot] = [tempDir(t), tempDir(t)]
  writeFileSync(join(pagesDir, 'index.html'), '<!doctype html>')
  const auth = { kind: 'token', token: TOKEN } as const
  const server = await new RunViewer({ roots: [root], auth, pagesDir, workRoot }).listen(
    0,
    '127.0.0.1',
  )
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  const { port } = server.address() as AddressInfo
  const get = async <T>(path: string): Promise<T> => {
    const headers = { authorization: `Bearer ${TOKEN}` }
    const response = await fetch(`http://127.0.0.1:${port}${path}`, { headers })
    assert.equal(response.status, 200)
    return (await response.json()) as T
  }
  return { list: () => get<RunsList>('/api/runs'), get, workRoot }
}

/** Counts database reads, and the file checks on paths naming one of `names`: opening a run's database starts with some. */
function watchReads(t: TestContext, names: readonly string[]) {
  const prepare = t.mock.method(DatabaseSync.prototype, 'prepare')
  const exists = t.mock.method(fs, 'existsSync')
  const stat = t.mock.method(fs, 'statSync')
  syncBuiltinESMExports()
  t.after(() => {
    exists.mock.restore()
    stat.mock.restore()
    syncBuiltinESMExports()
  })
  return {
    databaseReads: () => prepare.mock.callCount(),
    fileChecks: () =>
      [...exists.mock.calls, ...stat.mock.calls]
        .map(call => String(call.arguments[0]))
        .filter(path => names.some(name => path.includes(name))).length,
  }
}

test('runs in manifest.json are listed without opening or looking at any copy', async t => {
  const dest = tempDir(t)
  const entries = Array.from({ length: 40 }, (_, i) =>
    copied(randomUUID(), { startedAt: i, result: i % 2 === 0 ? 'complete' : null }),
  )
  for (const { runId } of entries) {
    const dir = join(dest, 'runs', runId)
    mkdirSync(dir, { recursive: true })
    // Unreadable, and with changes to merge: opening it would fail after a private copy was made.
    for (const name of ['kovo.sqlite', 'kovo.sqlite-wal'])
      writeFileSync(join(dir, name), 'not a database')
  }
  const missing = copied(randomUUID(), { startedAt: -1 })
  writeList(dest, [...entries, missing])

  const { list, workRoot } = await openViewer(t, dest)
  const reads = watchReads(
    t,
    entries.map(entry => entry.runId),
  )
  const { runs, problems } = await list()
  assert.deepEqual([reads.databaseReads(), reads.fileChecks()], [0, 0])
  assert.deepEqual(readdirSync(workRoot), [])
  assert.deepEqual(problems, [])
  assert.deepEqual(
    runs.map(({ runId, result, kovoVersion, state }) => [runId, result, kovoVersion, state.kind]),
    [
      ...entries.toReversed().map(({ runId, result }) => [runId, result, null, 'open']),
      [missing.runId, 'complete', null, 'damaged'],
    ],
  )
})

test('run folders no manifest names are still listed from their databases', async t => {
  const root = tempDir(t)
  const loose = makeRun(join(root, 'cell-1', 'data'))
  const unlisted = makeRun(join(root, 'runs', 'unlisted'))
  const { list } = await openViewer(t, root)
  const reads = watchReads(t, ['cell-1', 'unlisted'])
  const { runs } = await list()
  assert.deepEqual(new Set(runs.map(run => run.runId)), new Set([loose, unlisted]))
  for (const { app, result, state } of runs)
    assert.deepEqual([app, result, state], ['app-a', 'complete', { kind: 'open', running: false }])
  // The counters of the test above do see a database being opened.
  assert.ok(reads.databaseReads() > 0 && reads.fileChecks() > 0)
})

test("a run's own page reads the version its copy recorded", async t => {
  const dest = tempDir(t)
  const staged = join(dest, 'runs', 'staged')
  const runId = makeRun(staged)
  const dir = join(dest, 'runs', runId)
  fs.renameSync(staged, dir)
  writeFileSync(join(dir, 'summary.json'), JSON.stringify({ runId, kovoVersion: '0123abc' }))
  writeList(dest, [copied(runId)])
  const { list, get } = await openViewer(t, dest)
  assert.equal((await list()).runs[0]?.kovoVersion, null)
  const page = await get<RunPage>(`/api/runs/${runId}`)
  assert.ok(page.kind === 'open')
  assert.deepEqual([page.runId, page.status, page.kovoVersion], [runId, 'complete', '0123abc'])
  await get(`/api/runs/${runId}/timeline`)
})

test('a changed manifest.json shows at the next request', async t => {
  const dest = tempDir(t)
  const [first, second] = [copied(randomUUID()), copied(randomUUID(), { startedAt: 2 })]
  for (const { runId } of [first, second]) mkdirSync(join(dest, 'runs', runId), { recursive: true })
  writeList(dest, [first])
  const { list } = await openViewer(t, dest)
  const labels = async () =>
    (await list()).runs
      .filter(run => run.from !== null)
      .map(run => [run.runId, run.result, run.kovoVersion])
  assert.deepEqual(await labels(), [[first.runId, 'complete', null]])
  recordRun(dest, second)
  recordRun(dest, { ...first, result: 'stopped', kovoVersion: 'f226b2e' })
  assert.deepEqual(await labels(), [
    [second.runId, 'complete', null],
    [first.runId, 'stopped', 'f226b2e'],
  ])
})
