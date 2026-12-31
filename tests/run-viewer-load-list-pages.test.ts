/** The runs list in pages: what the server filters, counts and leaves unsent, what it looks at again, and which rows stay. */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import fs, { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { syncBuiltinESMExports } from 'node:module'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test, type TestContext } from 'node:test'
import { brotliCompressSync } from 'node:zlib'
import { type ManifestEntry, recordRun } from '../tools/run-viewer/collect/manifest.ts'
import { RunViewer } from '../tools/run-viewer/server/app.ts'
import { RunIndex } from '../tools/run-viewer/server/run-index.ts'
import {
  pageNumbers,
  rangeText,
  type RunsList,
  runsQuery,
  type RunsSearch,
  withFilters,
} from '../tools/run-viewer/shared.ts'
import {
  fits,
  heldAsOf,
  runsPath,
  scrollTopFor,
  seenOnceAsked,
  type SeenList,
} from '../tools/run-viewer/ui/use-runs-list.ts'

const TOKEN = 'test-token-0123456789-0123456789-abcdef'
const DAY = 86_400_000

function tempDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-run-viewer-pages-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

type CopiedEntry = Extract<ManifestEntry, { status: 'collected' }>

const entryOf = (i: number, change: Partial<CopiedEntry> = {}): ManifestEntry => ({
  ...{ status: 'collected', runId: randomUUID(), from: 'worker-1', kovoVersion: 'f226b2e' },
  // Only the oldest run is of app-old, in bench-old, and failed.
  ...{ app: i === 0 ? 'app-old' : `app-${i % 2}`, benchmark: i === 0 ? 'bench-old' : 'nightly' },
  ...{ result: i === 0 ? 'failed' : 'complete', costUsd: 0.5, startedAt: i * DAY },
  ...{ collectedAt: '2026-01-01T00:00:00.000Z', omittedFiles: [], ...change },
})

function addCopy(dest: string, entry: ManifestEntry): string {
  mkdirSync(join(dest, 'runs', entry.runId), { recursive: true })
  writeFileSync(join(dest, 'runs', entry.runId, 'kovo.sqlite'), 'opened only when the run is')
  return entry.runId
}

/** `count` copied runs, a day apart; returns their IDs, newest first. */
function makeCopies(dest: string, count: number): string[] {
  const entries = Array.from({ length: count }, (_, i) => entryOf(i))
  const ids = entries.map(entry => addCopy(dest, entry))
  const runs = Object.fromEntries(entries.map(entry => [entry.runId, entry]))
  writeFileSync(join(dest, 'manifest.json'), JSON.stringify({ version: 1, runs, machines: {} }))
  return ids.toReversed()
}

/** A run folder of its own, as a benchmark makes it; returns the run's ID. */
function makeCell(dir: string, status = 'complete'): string {
  mkdirSync(dir, { recursive: true })
  using db = new DatabaseSync(join(dir, 'kovo.sqlite'))
  const id = randomUUID()
  db.exec(`CREATE TABLE runs (id TEXT, project_id TEXT, status TEXT, created_at INTEGER);
    CREATE TABLE events (id INTEGER, run_id TEXT, kind TEXT, detail TEXT);
    CREATE TABLE assignments (run_id TEXT, session_id TEXT);
    INSERT INTO runs VALUES ('${id}', 'p', '${status}', 1)`)
  return id
}

function setStatus(dir: string, status: string): void {
  using db = new DatabaseSync(join(dir, 'kovo.sqlite'))
  db.prepare('UPDATE runs SET status = ?').run(status)
}

async function openViewer(t: TestContext, roots: readonly string[]) {
  const pagesDir = tempDir(t)
  writeFileSync(join(pagesDir, 'index.html'), '<!doctype html>')
  const viewer = new RunViewer({
    ...{ roots, auth: { kind: 'token', token: TOKEN }, pagesDir, workRoot: tempDir(t) },
  })
  const server = await viewer.listen(0, '127.0.0.1')
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  const ask = (path: string, headers: Record<string, string> = {}) =>
    fetch(base + path, { headers: { authorization: `Bearer ${TOKEN}`, ...headers } })
  const list = async (query = ''): Promise<RunsList> => {
    const response = await ask(`/api/runs${query}`)
    assert.equal(response.status, 200)
    return (await response.json()) as RunsList
  }
  return { ask, list }
}

const idsOf = (list: RunsList) => list.runs.map(run => run.runId)

test('a page holds 50 runs, the counts cover all, and a page past the end is the last', async t => {
  const dest = tempDir(t)
  const ids = makeCopies(dest, 120)
  const { ask, list } = await openViewer(t, [dest])
  const first = await list()
  assert.deepEqual(idsOf(first), ids.slice(0, 50))
  assert.deepEqual([first.page, first.pageCount, first.pageSize], [1, 3, 50])
  assert.deepEqual([first.total, first.allRuns, first.newRuns], [120, 120, 0])
  assert.equal(rangeText(first), 'Runs 1–50 of 120')
  const third = await list('?page=3')
  assert.deepEqual(idsOf(third), ids.slice(100))
  assert.equal(rangeText(third), 'Runs 101–120 of 120')
  assert.deepEqual(await list('?page=999'), third)
  for (const page of ['0', '-4', 'x', '', '1.5'])
    assert.deepEqual(await list(`?page=${page}`), first, page)
  assert.deepEqual(idsOf(await list('?pageSize=7&page=2')), ids.slice(7, 14))
  assert.equal((await list('?pageSize=0')).runs.length, 1)

  const body = Buffer.from(await (await ask('/api/runs')).arrayBuffer())
  assert.ok(brotliCompressSync(body).length < 60 * 1024)
})

test('filters apply to every run, and the menus offer the values of every run', async t => {
  const dest = tempDir(t)
  const ids = makeCopies(dest, 120)
  const { list } = await openViewer(t, [dest])
  const facets = {
    ...{ app: ['app-0', 'app-1', 'app-old'], benchmark: ['bench-old', 'nightly'] },
    result: ['complete', 'failed'],
  }
  const odd = ids.filter((_, i) => i % 2 === 0) // the newest is number 119
  const second = await list('?app=app-1&page=2')
  assert.deepEqual(idsOf(second), odd.slice(50))
  assert.equal(rangeText(second), 'Runs 51–60 of 60')
  assert.equal(second.allRuns, 120)
  for (const query of ['', '?page=2', '?app=app-1', '?app=none'])
    assert.deepEqual((await list(query)).facets, facets, query)
  for (const query of ['app=app-old', 'benchmark=bench-old', 'result=failed'])
    assert.deepEqual(idsOf(await list(`?${query}`)), ids.slice(-1), query)
  const none = await list('?app=none&page=3')
  assert.deepEqual([none.page, none.pageCount, rangeText(none)], [1, 1, 'Runs 0 of 0'])

  // The page asks for the reader's own days, as exact times.
  const day = (n: number) => {
    const date = new Date(n * DAY)
    const parts = [date.getFullYear(), date.getMonth() + 1, date.getDate()]
    return parts.map(part => String(part).padStart(2, '0')).join('-')
  }
  const days = runsQuery({ since: day(10), until: day(12) })
  assert.match(days.get('since')!, /T.*Z$/)
  assert.deepEqual(idsOf(await list(`?${days}`)), ids.toReversed().slice(10, 13).toReversed())
})

test('an unchanged list is answered without a body, and never stored by the browser', async t => {
  const dest = tempDir(t)
  makeCopies(dest, 60)
  const { ask, list } = await openViewer(t, [dest])
  const first = await ask('/api/runs?page=2')
  const etag = first.headers.get('etag')!
  assert.equal(first.headers.get('cache-control'), 'no-store')
  const known = { 'if-none-match': etag }
  const same = await ask('/api/runs?page=2', known)
  assert.equal(same.status, 304)
  assert.equal(await same.text(), '')
  assert.equal(same.headers.get('cache-control'), 'no-store')
  assert.equal(same.headers.get('x-frame-options'), 'DENY')
  assert.equal((await ask('/api/runs', known)).status, 200)
  const { asOf } = await list('?page=2')
  recordRun(dest, entryOf(61, { runId: addCopy(dest, entryOf(61)) }))
  // Held at that moment, only the number of new runs differs.
  const held = await ask(`/api/runs?page=2&asOf=${asOf}`, known)
  assert.equal(held.status, 200)
  assert.equal(((await held.json()) as RunsList).newRuns, 1)
  // Signed out, the token of an answer opens nothing.
  assert.equal((await ask('/api/runs?page=2', { ...known, authorization: 'x' })).status, 401)
})

test('a list held at a moment keeps its rows when runs come in, old ones included', async t => {
  const dest = tempDir(t)
  makeCopies(dest, 120)
  const { list } = await openViewer(t, [dest])
  const before = await list('?page=2')
  const add = (i: number) => {
    const entry = entryOf(i)
    addCopy(dest, entry)
    recordRun(dest, entry)
    return entry.runId
  }
  const newest = add(500)
  add(30.5) // copied late: it belongs among the older rows
  const held = await list(`?page=2&asOf=${before.asOf}`)
  assert.deepEqual(held.runs, before.runs)
  assert.deepEqual([held.total, held.allRuns, held.newRuns], [120, 120, 2])
  assert.equal(held.asOf, before.asOf)
  assert.equal((await list(`?app=app-old&asOf=${before.asOf}`)).newRuns, 0)
  const now = await list()
  assert.equal(idsOf(now)[0], newest)
  assert.deepEqual([now.total, now.newRuns], [122, 0])
  assert.ok(now.asOf > before.asOf)
})

/** Every path given to these while `act` runs. */
function pathsRead(act: () => void): string[] {
  const names = ['statSync', 'existsSync', 'readdirSync', 'readFileSync'] as const
  const originals = names.map(name => [name, fs[name]] as const)
  const paths: string[] = []
  try {
    for (const [name, original] of originals)
      Object.assign(fs, {
        [name]: (...args: unknown[]) => {
          paths.push(String(args[0]))
          return (original as (...args: unknown[]) => unknown)(...args)
        },
      })
    syncBuiltinESMExports()
    act()
  } finally {
    Object.assign(fs, Object.fromEntries(originals))
    syncBuiltinESMExports()
  }
  return paths
}

test('a refresh looks at no finished run again, and still finds new and changed ones', t => {
  const dest = tempDir(t)
  const cells = tempDir(t)
  const ids = makeCopies(dest, 40)
  for (let i = 0; i < 5; i += 1) makeCell(join(cells, `done-${i}`))
  const live = makeCell(join(cells, 'live'), 'running')
  const index = new RunIndex([dest, cells], tempDir(t))
  const first = index.refresh()
  assert.equal(first.runs.length, 46)
  const finished = (paths: string[]) =>
    paths.filter(path => path.includes('done-') || ids.some(id => path.includes(id)))
  let paths = pathsRead(() => assert.equal(index.refresh(), first))
  assert.deepEqual(finished(paths), [])
  assert.ok(paths.some(path => path.includes('live')))
  paths = finished(pathsRead(() => index.list()))
  for (let i = 0; i < 5; i += 1)
    assert.ok(
      paths.some(path => path.includes(`done-${i}`)),
      'a full look is seen here',
    )
  assert.ok(!paths.some(path => ids.some(id => path.includes(id))), 'listed copies are not')

  const resultOf = (id: string) => index.refresh().runs.find(run => run.runId === id)?.result
  setStatus(join(cells, 'live'), 'stopped')
  paths = pathsRead(() => assert.equal(resultOf(live), 'stopped'))
  assert.deepEqual(finished(paths), [])

  // A folder is often there before its database is.
  mkdirSync(join(cells, 'late', 'data'), { recursive: true })
  assert.equal(index.refresh().runs.length, 46)
  const late = makeCell(join(cells, 'late', 'data'))
  assert.equal(resultOf(late), 'complete')

  const copied = entryOf(99)
  addCopy(dest, copied)
  recordRun(dest, copied)
  paths = pathsRead(() => assert.equal(resultOf(copied.runId), 'complete'))
  assert.deepEqual(finished(paths), [])
  recordRun(dest, { ...copied, result: 'relabelled' })
  assert.equal(resultOf(copied.runId), 'relabelled')

  rmSync(join(cells, 'done-0'), { recursive: true })
  assert.equal(index.refresh().runs.length, 47)
  // What a refresh does not look at, the next full look finds.
  setStatus(join(cells, 'done-1'), 'reviewed')
  assert.ok(index.list().runs.some(run => run.result === 'reviewed'))
})

test('the address holds page and filters, and another filter starts at page 1', () => {
  const shared: RunsSearch = { app: 'app-a', page: 3 }
  assert.equal(runsPath(shared, null), '/api/runs?app=app-a&page=3')
  const failed = withFilters(shared, { result: 'failed' })
  assert.equal(runsPath(failed, null), '/api/runs?app=app-a&result=failed')
  assert.equal(runsPath(withFilters(shared, { app: undefined }), null), '/api/runs')
})

test('only the top of page 1 takes in new runs; coming back finds page, filters and place', () => {
  const seen = (search: RunsSearch, scrollTop: number): SeenList => ({ search, scrollTop, asOf: 7 })
  assert.equal(heldAsOf({}, seen({}, 0)), null)
  assert.equal(heldAsOf({}, seen({}, 8)), null)
  assert.equal(heldAsOf({}, seen({}, 9)), 7)
  assert.equal(heldAsOf({ page: 3 }, seen({ page: 3 }, 0)), 7)
  assert.equal(heldAsOf({ page: 2 }, seen({}, 0)), 7, 'the next page follows on the one shown')
  assert.equal(heldAsOf({}, seen({ page: 2 }, 400)), null, 'page 1 opens at its top')
  assert.equal(heldAsOf({ app: 'app-a' }, seen({}, 400)), null, 'another list')
  assert.equal(heldAsOf({ page: 3 }, { search: {}, scrollTop: 0, asOf: null }), null, 'a link')

  const left = seen({ app: 'app-a', page: 3 }, 420)
  assert.equal(scrollTopFor({ app: 'app-a', page: 3 }, left), 420)
  assert.equal(scrollTopFor({ app: 'app-a', page: 2 }, left), 0)
  assert.equal(scrollTopFor({ page: 3 }, left), 0)

  // The address moved on, and the reader came back before the other list was here.
  assert.equal(seenOnceAsked({ app: 'app-a', page: 3 }, left), left)
  assert.deepEqual(seenOnceAsked({}, left), { search: {}, scrollTop: 0, asOf: null })
  assert.equal(scrollTopFor(left.search, seenOnceAsked({}, left)), 0)
  const nextPage: RunsSearch = { app: 'app-a', page: 4 }
  assert.deepEqual(seenOnceAsked(nextPage, left), seen(nextPage, 0), 'pages stay as of one moment')

  // Asked for at the top, answered after the reader scrolled down: new rows must not come in.
  const answer = (asOf: number) => ({ asOf }) as RunsList
  assert.equal(fits(answer(9), {}, '/api/runs', seen({}, 0)), true)
  assert.equal(fits(answer(9), {}, '/api/runs', seen({}, 300)), false)
  assert.equal(fits(answer(7), {}, '/api/runs', seen({}, 300)), true)
  assert.equal(fits(answer(9), {}, '/api/runs?asOf=7', seen({}, 300)), true)
})

test('the page bar stays short', () => {
  assert.deepEqual(pageNumbers(1, 1), [1])
  assert.deepEqual(pageNumbers(1, 3), [1, 2, 3])
  assert.deepEqual(pageNumbers(4, 37), [1, 2, 3, 4, 5, null, 37])
  assert.deepEqual(pageNumbers(20, 37), [1, null, 19, 20, 21, null, 37])
  assert.deepEqual(pageNumbers(37, 37), [1, null, 36, 37])
  assert.equal(rangeText({ page: 2, pageSize: 50, total: 1816 }), 'Runs 51–100 of 1,816')
})
