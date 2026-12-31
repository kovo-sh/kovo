/** The run viewer (`tools/run-viewer/`): its runs list, one run's pages, and that reading a run changes nothing. */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { once } from 'node:events'
import {
  copyFileSync,
  cpSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test, type TestContext } from 'node:test'
import { createProjectPersona } from '../src/server/boundary/custody/vault.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { openLoopTimeline } from '../src/server/observability/loop-timeline.ts'
import { Store } from '../src/server/store.ts'
import { collectRun } from '../tools/run-viewer/collect/collect-run.ts'
import { recordRun } from '../tools/run-viewer/collect/manifest.ts'
import { RunViewer } from '../tools/run-viewer/server/app.ts'
import {
  filterRuns,
  type FileContent,
  resultText,
  type RunFiles,
  type RunPage,
  type RunRow,
  type RunsList,
} from '../tools/run-viewer/shared.ts'
import type { AgentChat, LoopStepPage, RunTimeline } from '../src/actions/run-timeline.ts'
import {
  checkLayerBoundaries,
  collectSourceFiles,
  createLayerResolver,
} from '../scripts/check-layer-boundaries.ts'
import { DEFAULT_LAYER_MAP, loadLayerMap } from '../scripts/lib/layer-map.ts'
import { extractResolvedImports, loadResolverConfig } from '../scripts/lib/ts-imports.ts'
import { spawnDisposable } from './helpers/disposable.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

const REPO = join(import.meta.dirname, '..')
const VIEWER = join(REPO, 'tools/run-viewer')
const LOGIN = 'planted-login-7f3a9c21e4b8d605'
const ORIGIN = 'https://app-a.example.test'
const TOKEN = 'test-token-0123456789-0123456789-abcdef'

function tempDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-run-viewer-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function write(path: string, content: string | Uint8Array): void {
  mkdirSync(dirname(path), { recursive: true })
  writeFileSync(path, content)
}

function edit(dataDir: string, sql: string, ...values: (string | number)[]): void {
  using db = new DatabaseSync(join(dataDir, 'kovo.sqlite'))
  db.prepare(sql).run(...values)
}

const reply = (text: string) => ({
  role: 'assistant',
  content: [
    { type: 'text', text },
    { type: 'toolCall', id: 'call-1', name: 'bash', arguments: { command: `curl -b ${LOGIN}` } },
  ],
})

interface Made {
  readonly dataDir: string
  readonly runIds: readonly string[]
  readonly sessionIds: readonly string[]
}

/** Kovo's data folder with these runs, each with a login, a transcript and working files that all repeat the login. */
function makeRuns(dataDir: string, app: string, count = 1): Made {
  const store = new Store(dataDir)
  const { id: projectId } = store.createProject({
    ...{ requestId: randomUUID(), name: app, seeds: [ORIGIN], environment: 'public' },
  })
  const persona = createProjectPersona(store, {
    ...{ requestId: randomUUID(), projectId, handle: 'owner_a', roleLabel: 'Owner' },
    ...{ originAllowlist: [ORIGIN], authKind: 'bearer', secret: LOGIN, canaryMarkers: [] },
  })
  const made = Array.from({ length: count }, () => {
    const { id } = store.createRun({
      ...{ requestId: randomUUID(), projectId, goal: `Check ${app}`, sourceMode: 'public' },
      ...{ capabilityTier: 2, approvedPersonaIds: [persona.id], budgetUsd: 1, budgetRequests: 0 },
      ...{ maxRpsPerOrigin: 5, workerConcurrency: 1, workerMaxTurns: 5 },
    })
    const { sessionId } = store.makeWorker(store.run(id), 'investigation', undefined, 'scan', 'x')
    store.event(id, 'note', 'started')
    const transcript = join(dataDir, 'agent-sessions', `${sessionId}.sqlite`)
    mkdirSync(dirname(transcript), { recursive: true })
    using db = new DatabaseSync(transcript)
    db.exec('CREATE TABLE entries (id TEXT PRIMARY KEY, commit_seq INTEGER, record TEXT)')
    const record = {
      model: [reply(`first reply ${LOGIN}`)],
      data: { branchId: `${id}:coordinator`, turn: 1 },
    }
    db.prepare('INSERT INTO entries VALUES (?, ?, ?)').run('e1', 1, JSON.stringify(record))
    write(join(dataDir, 'scratch', id, 'shared/notes.txt'), `note ${LOGIN}`)
    return { id, sessionId: String(sessionId) }
  })
  store.close()
  edit(dataDir, "UPDATE runs SET status = 'complete', spent_usd = 0.25")
  return { dataDir, runIds: made.map(r => r.id), sessionIds: made.map(r => r.sessionId) }
}

async function openViewer(t: TestContext, roots: readonly string[]) {
  const workRoot = tempDir(t)
  const pagesDir = tempDir(t)
  write(join(pagesDir, 'index.html'), '<!doctype html><title>pages</title>')
  const viewer = new RunViewer({ roots, auth: { kind: 'token', token: TOKEN }, pagesDir, workRoot })
  const server = await viewer.listen(0, '127.0.0.1')
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  const headers = { authorization: `Bearer ${TOKEN}` }
  const served: string[] = []
  const ask = async (path: string) => {
    const response = await fetch(base + path, { headers })
    const text = await response.text()
    served.push(text)
    return { status: response.status, text }
  }
  const get = async <T>(path: string): Promise<T> => {
    const { status, text } = await ask(path)
    assert.equal(status, 200, `${path}: ${text}`)
    return JSON.parse(text) as T
  }
  return { base, headers, served, workRoot, ask, get, list: () => get<RunsList>('/api/runs') }
}

const rowOf = (list: RunsList, runId: string): RunRow => {
  const row = list.runs.find(run => run.runId === runId)
  assert.ok(row, `${runId} is listed`)
  return row
}

/** Every path under `dir` with its kind, mode, time and bytes. */
const snapshot = (dir: string): string[] =>
  readdirSync(dir, { recursive: true, encoding: 'utf8' })
    .sort()
    .map(name => {
      const stat = lstatSync(join(dir, name))
      const bytes = stat.isFile() ? readFileSync(join(dir, name)).toString('base64') : ''
      return `${name} ${stat.mode} ${stat.mtimeMs} ${bytes}`
    })

/** Opens everything the pages can show of a run, and returns its chat. */
async function viewAll({ get }: Awaited<ReturnType<typeof openViewer>>, runId: string) {
  const base = `/api/runs/${runId}`
  const page = await get<RunPage>(base)
  const timeline = await get<RunTimeline>(`${base}/timeline`)
  const chat = await get<AgentChat>(`${base}/timeline/agents/root`)
  for (const { row } of chat.turns.flatMap(turn => turn.steps))
    await get(`${base}/timeline/${row.stepId}`)
  const files = await get<RunFiles>(`${base}/files`)
  const contents: FileContent[] = []
  for (const { path } of files.files)
    contents.push(await get<FileContent>(`${base}/files?${new URLSearchParams({ path })}`))
  return { page, timeline, chat, files, contents }
}

function collect(t: TestContext, source: string, dest: string, runId: string, app = 'app-a') {
  const labels = {
    ...{ benchmark: 'nightly', app, kovoVersion: 'f226b2e', result: '2 of 3', costUsd: null },
  }
  const result = collectRun({ source, dest, from: 'worker-1', runId, labels, workRoot: tempDir(t) })
  assert.equal(result.status, 'collected')
  return join(dest, 'runs', runId)
}

test('runs in one folder each and in one shared database are listed together, newest first', async t => {
  const root = tempDir(t)
  const cells = join(root, 'cells')
  const single = makeRuns(join(cells, 'cell-1', 'data'), 'app-a')
  const plain = makeRuns(join(cells, 'cell-2'), 'app-a')
  const shared = makeRuns(join(root, 'web'), 'app-b', 2)
  const ids = [...single.runIds, ...plain.runIds, ...shared.runIds]
  ids.forEach((id, i) => {
    const { dataDir } = [single, plain, shared, shared][i]!
    edit(dataDir, 'UPDATE runs SET created_at = ? WHERE id = ?', 1_000 + i, id)
  })
  const list = await (await openViewer(t, [cells, shared.dataDir])).list()
  assert.deepEqual(
    list.runs.map(run => run.runId),
    ids.toReversed(),
  )
  assert.deepEqual(list.problems, [])
  const { app, result, costUsd, benchmark, from, state } = rowOf(list, single.runIds[0]!)
  assert.deepEqual(
    { app, result, costUsd, benchmark, from, state },
    {
      ...{ app: 'app-a', result: 'complete', costUsd: 0.25, benchmark: null, from: null },
      state: { kind: 'open', running: false },
    },
  )
})

test('a live run shows new records as they are written, and its stream ends with it', async t => {
  const { dataDir, runIds } = makeRuns(tempDir(t), 'app-a')
  const runId = runIds[0]!
  edit(dataDir, "UPDATE runs SET status = 'running'")
  // Another connection keeps the unmerged changes open, as a running Kovo does.
  using writer = new DatabaseSync(join(dataDir, 'kovo.sqlite'))
  writer.exec('PRAGMA journal_mode = WAL')
  const viewer = await openViewer(t, [dataDir])
  assert.deepEqual(rowOf(await viewer.list(), runId).state, { kind: 'open', running: true })
  const before = await viewer.get<RunPage>(`/api/runs/${runId}`)
  assert.ok(before.kind === 'open' && before.running)
  const events = await fetch(`${viewer.base}/api/runs/${runId}/events?since=${before.cursor}`, {
    headers: viewer.headers,
  })
  assert.equal(events.headers.get('content-type'), 'text/event-stream')

  const insert = writer.prepare(
    `INSERT INTO events (workspace_id, run_id, kind, message, detail, created_at)
     SELECT workspace_id, run_id, kind, message, ?, 0 FROM events WHERE run_id = ? LIMIT 1`,
  )
  insert.run('{}', runId)
  const after = await viewer.get<RunPage>(`/api/runs/${runId}`)
  assert.ok(after.kind === 'open' && after.cursor > before.cursor)
  writer.exec("UPDATE runs SET status = 'complete'")
  assert.match(await events.text(), new RegExp(`^id: ${after.cursor}$`, 'm'))
  assert.equal(rowOf(await viewer.list(), runId).result, 'complete')
  // A finished run holds no connection open.
  const done = await viewer.ask(`/api/runs/${runId}/events?since=${after.cursor}`)
  assert.equal(done.status, 204)
})

test('a run missing a column a newer Kovo added reads "not recorded", and still opens', async t => {
  const { dataDir, runIds } = makeRuns(tempDir(t), 'app-a')
  edit(dataDir, 'ALTER TABLE runs DROP COLUMN spent_usd')
  edit(dataDir, 'ALTER TABLE personas DROP COLUMN sign_in_check')
  const viewer = await openViewer(t, [dataDir])
  const row = rowOf(await viewer.list(), runIds[0]!)
  assert.equal(row.costUsd, null)
  assert.equal(row.state.kind, 'open')
  const { chat } = await viewAll(viewer, runIds[0]!)
  assert.equal(chat.turnCount, 1)
})

test('an older-format run and damaged runs are listed as such beside a good one', async t => {
  const root = tempDir(t)
  const good = makeRuns(join(root, 'good'), 'app-a')
  const old = makeRuns(join(root, 'old'), 'app-a')
  edit(old.dataDir, 'ALTER TABLE events RENAME COLUMN detail TO body')
  mkdirSync(join(root, 'ancient'))
  using ancient = new DatabaseSync(join(root, 'ancient/kovo.sqlite'))
  ancient.exec('CREATE TABLE scans (id TEXT)')
  const whole = readFileSync(join(good.dataDir, 'kovo.sqlite'))
  write(join(root, 'cut/kovo.sqlite'), whole.subarray(0, 6_000))
  write(join(root, 'garbage/kovo.sqlite'), 'half-written')
  write(join(root, 'empty/kovo.sqlite'), '')

  const viewer = await openViewer(t, [root, join(root, 'gone')])
  const list = await viewer.list()
  const byFolder = Object.fromEntries(list.runs.map(run => [run.folder, resultText(run)]))
  assert.deepEqual(byFolder, {
    ...{ good: 'complete', old: 'older format', ancient: 'older format' },
    ...{ cut: 'damaged', garbage: 'damaged', empty: 'older format' },
  })
  assert.equal(list.problems.length, 1)
  assert.deepEqual(await viewer.get(`/api/runs/${old.runIds[0]}`), {
    ...{ kind: 'unavailable', reason: 'This run is in an older format.' },
  })
  assert.equal((await viewer.ask(`/api/runs/${old.runIds[0]}/timeline`)).status, 404)
  await viewAll(viewer, good.runIds[0]!)
})

test('a planted login is in nothing served, from a cleaned copy or a run in place', async t => {
  const root = tempDir(t)
  const { dataDir, runIds } = makeRuns(join(root, 'web'), 'app-a', 2)
  const [copied, inPlace] = runIds as [string, string]
  edit(dataDir, 'UPDATE runs SET goal = ?', `Check with ${LOGIN}`)
  collect(t, dataDir, join(root, 'dest'), copied)
  for (const [runId, folder] of [
    [copied, join(root, 'dest')],
    [inPlace, dataDir],
  ] as const) {
    const viewer = await openViewer(t, [folder])
    await viewer.list()
    const { page, chat, contents } = await viewAll(viewer, runId)
    assert.ok(page.kind === 'open' && page.text.kind === 'shown')
    const said = JSON.stringify(chat)
    assert.match(said, /first reply/)
    assert.match(said, /curl -b/)
    assert.ok(contents.some(file => file.kind === 'text' && file.text.startsWith('note ')))
    for (const text of viewer.served) assert.ok(!text.includes(LOGIN), text)
  }
})

test('text is hidden when nothing vouches for it: an unmarked copy, or logins that are gone', async t => {
  const root = tempDir(t)
  const original = makeRuns(join(root, 'original'), 'app-a')
  const runId = original.runIds[0]!
  // Recorded loop text is hidden as well: it is chat, although it is not in the transcript.
  const store = new Store(original.dataDir)
  const recorder = openLoopTimeline(store, runId, original.sessionIds[0]!, liveHostRuntime)
  const agent = recorder.openAgent({
    ...{ kind: 'root', sessionId: `${runId}:coordinator`, signal: new AbortController().signal },
    scrub: text => text,
  })
  recorder.hostMessage({
    ...{ sessionId: `${runId}:coordinator`, role: 'user', text: () => 'host said this' },
  })
  await assert.rejects(agent.ask(1, () => Promise.reject(new Error('provider said this'))))
  store.close()

  const unmarked = join(root, 'unmarked')
  cpSync(original.dataDir, unmarked, { recursive: true })
  rmSync(join(unmarked, 'credentials'), { recursive: true })
  const noLogins = join(root, 'no-logins')
  cpSync(original.dataDir, noLogins, { recursive: true })
  for (const name of readdirSync(join(noLogins, 'credentials')))
    rmSync(join(noLogins, 'credentials', name), { recursive: true })
  const otherMarker = join(root, 'other-marker')
  cpSync(unmarked, otherMarker, { recursive: true })
  const marker = {
    ...{
      version: 1,
      runId: randomUUID(),
      cleanedAt: 'now',
      fromHost: 'a',
      cleaner: 'vis2-collect',
    },
  }
  write(join(otherMarker, '.viewer-cleaned.json'), JSON.stringify(marker))

  for (const folder of [unmarked, noLogins, otherMarker]) {
    const viewer = await openViewer(t, [folder])
    const page = await viewer.get<RunPage>(`/api/runs/${runId}`)
    assert.ok(page.kind === 'open' && page.text.kind === 'withheld')
    const timeline = await viewer.get<RunTimeline>(`/api/runs/${runId}/timeline`)
    assert.ok(timeline.phases.some(phase => phase.kind === 'loop' && phase.agents.length === 1))
    assert.equal((await viewer.ask(`/api/runs/${runId}/timeline/agents/root`)).status, 403)
    assert.equal((await viewer.ask(`/api/runs/${runId}/timeline/any-step`)).status, 403)
    const files = await viewer.get<RunFiles>(`/api/runs/${runId}/files`)
    assert.equal(files.text.kind, 'withheld')
    const path = `scratch/${runId}/shared/notes.txt`
    const file = await viewer.get<FileContent>(
      `/api/runs/${runId}/files?${new URLSearchParams({ path })}`,
    )
    assert.equal(file.kind, 'withheld')
    for (const text of viewer.served) assert.doesNotMatch(text, /first reply|said this|planted/)
  }
  const shown = await openViewer(t, [original.dataDir])
  const chat = await shown.get(`/api/runs/${runId}/timeline/agents/root`)
  assert.match(JSON.stringify(chat), /host said this.*provider said this/)
})

test('the page of a call that sent requests opens, with how long each took', async t => {
  const { dataDir, runIds, sessionIds } = makeRuns(tempDir(t), 'app-a')
  const runId = runIds[0]!
  const store = new Store(dataDir)
  const root = openLoopTimeline(store, runId, sessionIds[0]!, liveHostRuntime).openAgent({
    ...{ kind: 'root', sessionId: 'root', signal: new AbortController().signal, scrub: String },
  })
  const call = { id: 'call-1', function: { name: 'bash' } }
  root.beginTurn(1)
  await root.ask(1, async () => ({
    ...{ model: 'mock-model', finishReason: 'tool_calls', toolCalls: [call] },
    usage: { inputTokens: 1, cachedInputTokens: 0, outputTokens: 1, costUsd: 0 },
  }))
  const exchangeId = randomUUID()
  await root.tool(call, async facts => {
    const request = { exchangeId, persona: 'user_a', method: 'GET', path: '/api/items' }
    facts.describe(() => ({
      ...{ kind: 'probe', roundId: 'r1', script: null, consoleLines: 0 },
      requests: [{ ...request, status: 200 }],
    }))
    return { exitCode: 0, text: '' }
  })
  store.close()
  {
    using db = new DatabaseSync(join(dataDir, 'kovo.sqlite'))
    db.exec('PRAGMA foreign_keys = OFF')
    const columns = db.prepare('SELECT * FROM pragma_table_info(?)').all('broker_exchanges')
    const known: Record<string, string | number> = {
      id: exchangeId,
      run_id: runId,
      duration_ms: 42,
      extent: 'whole',
    }
    const needed = columns.filter(
      c => String(c.name) in known || (c.notnull && c.dflt_value === null),
    )
    const values = needed.map(c => known[String(c.name)] ?? (c.type === 'INTEGER' ? 0 : ''))
    const names = needed.map(c => c.name).join(', ')
    const slots = needed.map(() => '?').join(', ')
    db.prepare(`INSERT INTO broker_exchanges (${names}) VALUES (${slots})`).run(...values)
  }
  const { get } = await openViewer(t, [dataDir])
  const chat = await get<AgentChat>(`/api/runs/${runId}/timeline/agents/root`)
  const steps = chat.turns.flatMap(turn => turn.steps).map(({ row }) => row.stepId)
  const pages: LoopStepPage[] = []
  for (const stepId of steps) pages.push(await get(`/api/runs/${runId}/timeline/${stepId}`))
  const probe = pages.find(({ detail }) => detail.kind === 'tool_called')
  assert.deepEqual(probe?.requestMs, { [exchangeId]: 42 })
})

test('copied runs carry their labels, with runs not copied, last deliveries and files left behind', async t => {
  const root = tempDir(t)
  const { dataDir, runIds } = makeRuns(join(root, 'web'), 'app-a')
  const runId = runIds[0]!
  const left = `scratch/${runId}/image.png`
  write(join(dataDir, left), Uint8Array.of(0x89, 0x50, 0, 0xff))
  const dest = join(root, 'dest')
  const copy = collect(t, dataDir, dest, runId)
  const [missing, notCopied] = [randomUUID(), randomUUID()]
  const labels = {
    ...{ benchmark: 'nightly', app: 'app-b', kovoVersion: null, result: null, costUsd: null },
    startedAt: 5,
  }
  recordRun(dest, {
    ...{ status: 'not_copied', runId: notCopied, from: 'worker-2', ...labels },
    ...{ reason: 'logins could not be loaded', recordedAt: '2026-01-02T00:00:00.000Z' },
  })
  const collectedAt = '2026-01-01T00:00:00.000Z'
  recordRun(dest, {
    ...{ status: 'collected', runId: missing, from: 'worker-3', ...labels },
    ...{ collectedAt, omittedFiles: [] },
  })

  const viewer = await openViewer(t, [dest, dataDir])
  const list = await viewer.list()
  assert.equal(list.runs.length, 3) // the run in place and its copy are one line
  const { benchmark, kovoVersion, result, from } = rowOf(list, runId)
  assert.deepEqual(
    [benchmark, kovoVersion, result, from],
    ['nightly', 'f226b2e', '2 of 3', 'worker-1'],
  )
  assert.deepEqual(rowOf(list, notCopied).state, {
    ...{ kind: 'not_copied', reason: 'logins could not be loaded' },
  })
  assert.equal(rowOf(list, missing).state.kind, 'damaged')
  assert.deepEqual(
    list.machines.map(({ name }) => name),
    ['worker-1', 'worker-3'],
  )
  assert.equal(list.machines[1]!.lastDeliveryAt, collectedAt)

  const { files } = await viewer.get<RunFiles>(`/api/runs/${runId}/files`)
  const omitted = files.find(({ path }) => path === left)
  assert.ok(omitted?.state.kind === 'not_copied')
  assert.match(omitted.state.reason, /^not copied: could not be cleaned/)
  // A step that names the file asks for its content.
  const query = new URLSearchParams({ path: left })
  const content = await viewer.get<FileContent>(`/api/runs/${runId}/files?${query}`)
  assert.deepEqual(content, omitted.state)

  write(join(dest, 'manifest.json'), '{"version": 1, "ru')
  const damaged = await viewer.list()
  assert.equal(damaged.problems.length, 1)
  assert.equal(rowOf(damaged, runId).state.kind, 'open')
  assert.ok(lstatSync(copy).isDirectory())
})

test('only the working files of the run itself can be asked for', async t => {
  const { dataDir, runIds } = makeRuns(tempDir(t), 'app-a')
  const base = `/api/runs/${runIds[0]}/files?`
  const { ask } = await openViewer(t, [dataDir])
  for (const path of ['kovo.sqlite', '../kovo.sqlite', `scratch/${runIds[0]}/../../kovo.sqlite`])
    assert.equal((await ask(base + new URLSearchParams({ path }))).status, 404, path)
  for (const path of ['/..%2f..%2fpackage.json', '/package.json', '/api/runs/..%2f..', '/api/x'])
    assert.equal((await ask(path)).status, 404, path)
})

test('nothing is served without signing in', async t => {
  const { dataDir, runIds } = makeRuns(tempDir(t), 'app-a')
  const { base } = await openViewer(t, [dataDir])
  const run = `/runs/${runIds[0]}?agent=root&turn=1`
  for (const headers of [
    {},
    { authorization: 'Bearer wrong' },
    { authorization: `Basic ${TOKEN}` },
    { cookie: 'kovo_run_viewer=wrong' },
  ] as Record<string, string>[]) {
    for (const path of ['/api/runs', `/api/runs/${runIds[0]}/timeline`]) {
      const response = await fetch(base + path, { headers })
      assert.equal(response.status, 401)
      assert.deepEqual(await response.json(), { error: 'Sign in first.' })
    }
    const page = await fetch(base + run, { headers })
    assert.equal(page.status, 401)
    assert.match(await page.text(), /<form method="post"/)
  }
  const signIn = (token: string, next: string) =>
    fetch(`${base}/sign-in?${new URLSearchParams({ next })}`, {
      ...{ method: 'POST', redirect: 'manual', body: new URLSearchParams({ token }) },
    })
  assert.equal((await signIn('wrong', run)).status, 401)
  assert.equal((await signIn('x'.repeat(100_000), run)).status, 401)
  const done = await signIn(TOKEN, run)
  assert.equal(done.status, 303)
  assert.equal(done.headers.get('location'), run)
  for (const next of [
    'https://other.example.test/',
    '//other.example.test/',
    '/\\other.example.test',
  ])
    assert.equal((await signIn(TOKEN, next)).headers.get('location'), '/')
  const setCookie = done.headers.get('set-cookie')!
  assert.match(setCookie, /HttpOnly; SameSite=Lax/)
  assert.ok(!setCookie.includes(TOKEN))
  const cookie = setCookie.split(';')[0]!
  assert.equal((await fetch(base + run, { headers: { cookie } })).status, 200)
  const post = await fetch(`${base}/api/runs`, { method: 'POST', headers: { cookie } })
  assert.equal(post.status, 405)
})

test('listing and viewing leave every file of a run as it was, side files included', async t => {
  const root = tempDir(t)
  const { runIds, sessionIds } = makeRuns(join(root, 'made'), 'app-a')
  const runId = runIds[0]!
  /** A copy of the run whose databases have these side files, as a Kovo that died leaves them. */
  const leftover = (name: string, parts: readonly string[]) => {
    const dir = join(root, 'cells', name)
    cpSync(join(root, 'made'), dir, { recursive: true })
    for (const file of ['kovo.sqlite', `agent-sessions/${sessionIds[0]}.sqlite`]) {
      const live = join(tempDir(t), 'live.sqlite')
      copyFileSync(join(dir, file), live)
      using writer = new DatabaseSync(live)
      writer.exec('PRAGMA journal_mode = WAL; CREATE TABLE unmerged (id TEXT)')
      for (const part of ['', ...parts]) copyFileSync(live + part, join(dir, file + part))
    }
    return dir
  }
  const folders = [
    join(root, 'made'),
    leftover('both', ['-wal', '-shm']),
    leftover('wal', ['-wal']),
    leftover('shm', ['-shm']),
  ]
  for (const folder of folders) {
    for (const name of readdirSync(folder, { recursive: true, encoding: 'utf8' }))
      utimesSync(join(folder, name), 1_000, 1_000)
    const before = snapshot(folder)
    const viewer = await openViewer(t, [folder])
    await viewer.list()
    const { chat, timeline } = await viewAll(viewer, runId)
    await viewer.ask(`/api/runs/${runId}/events`)
    await viewer.list()
    assert.equal(chat.turnCount, 1, folder)
    assert.equal(timeline.unreadableRecords, 0)
    assert.deepEqual(snapshot(folder), before)
    assert.deepEqual(readdirSync(viewer.workRoot), []) // private copies are gone again
  }
})

test('filters pick runs by app, benchmark, result and day', () => {
  const run = (key: string, change: Partial<RunRow>): RunRow => ({
    ...{ key, runId: null, folder: key, startedAt: null, benchmark: null, app: null },
    ...{ kovoVersion: null, result: null, costUsd: null, from: null },
    ...{ state: { kind: 'open', running: false }, ...change },
  })
  const runs = [
    run('a', { app: 'app-a', startedAt: new Date(2026, 0, 2, 23, 59).getTime(), result: '2 of 3' }),
    run('b', { app: 'app-b', startedAt: new Date(2026, 0, 3).getTime(), benchmark: 'nightly' }),
    run('c', { app: 'app-a', state: { kind: 'not_copied', reason: 'x' } }),
  ]
  const keys = (filters: Parameters<typeof filterRuns>[1]) =>
    filterRuns(runs, filters).map(({ key }) => key)
  assert.deepEqual(keys({}), ['a', 'b', 'c'])
  assert.deepEqual(keys({ app: 'app-a' }), ['a', 'c'])
  assert.deepEqual(keys({ benchmark: 'not recorded' }), ['a', 'c'])
  assert.deepEqual(keys({ result: 'not copied' }), ['c'])
  assert.deepEqual(keys({ until: '2026-01-02' }), ['a'])
  assert.deepEqual(keys({ since: '2026-01-03', until: '2026-01-03' }), ['b'])
})

test('3,000 runs list quickly: half copied, half read from their own folders', async t => {
  const root = tempDir(t)
  const cells = join(root, 'cells')
  const dest = join(root, 'dest')
  const template = makeRuns(join(root, 'template'), 'app-a')
  const small = join(root, 'small.sqlite')
  {
    using db = new DatabaseSync(join(template.dataDir, 'kovo.sqlite'))
    db.prepare('VACUUM INTO ?').run(small)
  }
  const half = 1_500
  const runs = Object.fromEntries(
    Array.from({ length: half }, (_, i) => {
      const runId = randomUUID()
      const entry = {
        ...{ status: 'collected', runId, from: 'worker-1', benchmark: 'nightly', app: 'app-a' },
        ...{ kovoVersion: 'f226b2e', result: '2 of 3', costUsd: 0.4, startedAt: i },
        ...{ collectedAt: '2026-01-01T00:00:00.000Z', omittedFiles: [] },
      }
      write(join(dest, 'runs', runId, 'kovo.sqlite'), 'opened only when the run is')
      return [runId, entry]
    }),
  )
  const machines = { 'worker-1': { lastDeliveryAt: '2026-01-01T00:00:00.000Z' } }
  write(join(dest, 'manifest.json'), JSON.stringify({ version: 1, runs, machines }))
  {
    // Rename the run in one file before each copy, so no cell's own file is ever opened to make it.
    using db = new DatabaseSync(small)
    db.exec('PRAGMA synchronous = OFF; PRAGMA foreign_keys = OFF')
    const rename = db.prepare('UPDATE runs SET id = ?')
    for (let i = 0; i < half; i += 1) {
      rename.run(randomUUID())
      const dir = join(cells, `cell-${i}`)
      mkdirSync(dir, { recursive: true })
      copyFileSync(small, join(dir, 'kovo.sqlite'))
    }
  }
  const viewer = await openViewer(t, [cells, dest])
  for (const name of ['first list of 3000 runs', 'next list of 3000 runs']) {
    const from = performance.now()
    const list = await viewer.get<RunsList>('/api/runs?pageSize=3000')
    const ms = performance.now() - from
    assert.equal(list.runs.length, 2 * half)
    assert.ok(list.runs.every(run => run.state.kind === 'open'))
    t.diagnostic(`${name}: ${Math.round(ms)} ms`)
    checkPerfBudget({ file: import.meta.filename, name, ms, budgetMs: 5_000 })
  }
})

test('the built pages hold no server code, and the command serves them until it is stopped', async t => {
  const pages = tempDir(t)
  const vite = join(REPO, 'node_modules/vite/bin/vite.js')
  const built = spawnSync(
    process.execPath,
    [vite, 'build', VIEWER, '--outDir', pages, '--emptyOutDir', '--logLevel', 'error'],
    { encoding: 'utf8', cwd: REPO },
  )
  assert.equal(built.status, 0, built.stderr)
  const scripts = readdirSync(join(pages, 'assets')).filter(name => name.endsWith('.js'))
  const code = scripts.map(name => readFileSync(join(pages, 'assets', name), 'utf8')).join('\n')
  assert.match(code, /Last run copied from/)
  assert.doesNotMatch(code, /node:sqlite|node:fs|createServerFn/)

  const { dataDir, runIds } = makeRuns(tempDir(t), 'app-a')
  const work = tempDir(t)
  const cli = join(VIEWER, 'server.mts')
  const env = { ...process.env, KOVO_TMPDIR: work, KOVO_RUN_VIEWER_TOKEN: undefined }
  const args = [cli, '--roots', dataDir, '--port', '0', '--pages', pages]
  assert.equal(spawnSync(process.execPath, [cli], { env }).status, 2)
  const { child } = spawnDisposable(t, process.execPath, args, {
    ...{ env, stdio: ['ignore', 'pipe', 'inherit'] },
  })
  assert.ok(child.stdout)
  let out = ''
  for await (const chunk of child.stdout) {
    out += String(chunk)
    if (/Access token: .+\n/.test(out)) break
  }
  const url = /Run viewer: (http:\/\/127\.0\.0\.1:\d+\/)/.exec(out)?.[1]
  const token = /Access token: (.+)/.exec(out)?.[1]
  assert.ok(url && token, out)
  assert.equal((await fetch(`${url}api/runs`)).status, 401)
  const headers = { authorization: `Bearer ${token}` }
  const page = await fetch(`${url}runs/${runIds[0]}?agent=root`, { headers })
  assert.match(await page.text(), /<div id="root">/)
  assert.equal((await fetch(`${url}assets/${scripts[0]}`, { headers })).status, 200)
  const list = (await (await fetch(`${url}api/runs`, { headers })).json()) as RunsList
  assert.equal(list.runs[0]?.runId, runIds[0])
  assert.match(list.viewerCommit ?? '', /^[0-9a-f]{10,}(-dirty)?$/, 'the build stamped its commit')
  child.kill('SIGTERM')
  const [exitCode] = (await once(child, 'exit')) as [number | null]
  assert.equal(exitCode, 0)
  assert.deepEqual(readdirSync(work), [])
})

test('the timeline pages have one home, which only the viewer imports', () => {
  const home = 'tools/run-viewer/ui/run-timeline/'
  const page = 'tools/run-viewer/ui/run-page.tsx'
  const files = collectSourceFiles(REPO)
  const moved = files.filter(file => file.startsWith(home))
  assert.ok(moved.includes(`${home}timeline-table.tsx`))
  assert.deepEqual(
    files.filter(file =>
      /^src\/(components\/run-timeline|routes\/runs\/\$runId\/timeline)/.test(file),
    ),
    [],
  )
  const config = loadResolverConfig(REPO)
  const importsOf = (file: string) =>
    extractResolvedImports(file, config, readFileSync(join(REPO, file), 'utf8'))
  assert.deepEqual(
    importsOf(page).filter(({ isLocal, resolved }) => isLocal && resolved === null),
    [],
  )
  const usesHome = (file: string) =>
    importsOf(file).some(({ resolved }) => resolved !== null && moved.includes(resolved))
  assert.ok(usesHome(page))
  assert.deepEqual(files.filter(file => file.startsWith('src/')).filter(usesHome), [])
  const { layerOf } = createLayerResolver(loadLayerMap(join(REPO, DEFAULT_LAYER_MAP)))
  for (const file of moved) assert.equal(layerOf(file), 'ui', file)
  assert.deepEqual(checkLayerBoundaries({ rootDir: REPO }).violations, [])
})

test('the product image, the CLI package and the web app ship nothing from tools/', () => {
  const text = (file: string) => readFileSync(join(REPO, file), 'utf8')
  const image =
    text('Dockerfile')
      .split(/^FROM .*$/m)
      .at(-1) ?? ''
  const copied = image
    .replaceAll('\\\n', ' ')
    .split('\n')
    .filter(line => /^\s*(COPY|ADD)\s/i.test(line))
    .flatMap(line => line.trim().split(/\s+/).slice(1))
    .filter(word => !word.startsWith('--'))
  assert.ok(copied.includes('/app/build') && copied.includes('/app/src'))
  // `/app` or `.` whole would bring tools/ along.
  const whole = /^(\/app\/?|\.\/?|\*)$/
  const sources = copied.filter(word => word !== './')
  assert.deepEqual(
    sources.filter(word => whole.test(word) || /(^|\/)tools(\/|$)/.test(word)),
    [],
  )
  assert.doesNotMatch(text('worker/Dockerfile'), /tools\/run-viewer/)
  const cli = JSON.parse(text('packages/cli/package.json')) as { files: string[] }
  assert.deepEqual(
    cli.files.filter(entry => /\.\.|tools/.test(entry)),
    [],
  )

  // What does ship never imports it, so no bundler can pull it in.
  const config = loadResolverConfig(REPO)
  const shipped = ['src', 'worker', 'scripts', 'packages/cli'].flatMap(dir =>
    readdirSync(join(REPO, dir), { recursive: true, encoding: 'utf8' })
      .filter(file => /\.[cm]?[jt]sx?$/.test(file) && !/(^|\/)node_modules\//.test(file))
      .map(file => `${dir}/${file}`),
  )
  assert.ok(shipped.includes('src/server.ts') && shipped.includes('packages/cli/bin/kovo.mjs'))
  const importers = shipped.filter(file => {
    const source = text(file)
    return (
      source.includes('tools/') &&
      extractResolvedImports(file, config, source).some(({ resolved }) =>
        resolved?.startsWith('tools/'),
      )
    )
  })
  assert.deepEqual(importers, [])
})
