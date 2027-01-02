/** Collecting finished runs for the run viewer (`tools/run-viewer/collect/`), between two folders on one machine. */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import fs, {
  chmodSync,
  copyFileSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { syncBuiltinESMExports } from 'node:module'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test, type TestContext } from 'node:test'
import { createProjectPersona } from '../src/server/boundary/custody/vault.ts'
import { openReadOnlySqlite } from '../src/server/storage/sqlite-read-only.ts'
import { Store } from '../src/server/store.ts'
import { collectRun, type CollectRequest } from '../tools/run-viewer/collect/collect-run.ts'
import {
  type ManifestEntry,
  manifestPath,
  readManifest,
} from '../tools/run-viewer/collect/manifest.ts'
import { cleanFileText, cleanText } from '../tools/run-viewer/collect/redact-copy.ts'
import { sweepRoots } from '../tools/run-viewer/collect/sweep-runs.ts'

const LOGIN = 'planted-login-7f3a9c21e4b8d605'
const ORIGIN = 'https://app-a.example.test'
const CLI = join(import.meta.dirname, '../tools/run-viewer/collect/cli.mts')

function write(path: string, content: string | Uint8Array): void {
  mkdirSync(dirname(path), { recursive: true })
  writeFileSync(path, content, { mode: 0o600 })
}

function writeTranscript(path: string, text: string): void {
  mkdirSync(dirname(path), { recursive: true })
  const db = new DatabaseSync(path)
  db.exec('CREATE TABLE entries (id INTEGER PRIMARY KEY, record TEXT CHECK (json_valid(record)))')
  db.prepare('INSERT INTO entries (record) VALUES (?)').run(JSON.stringify({ model: [text] }))
  db.close()
}

interface Fixture {
  readonly source: string
  readonly data: string
  readonly dest: string
  readonly runId: string
  readonly otherRunId: string | null
  readonly sessionId: string
  readonly request: CollectRequest
}

/** A benchmark folder: Kovo's data folder with one run (or two), and result files beside it. */
function fixture(t: TestContext, options: { status?: string; secondRun?: boolean } = {}): Fixture {
  const root = mkdtempSync(join(tmpdir(), 'kovo-run-collect-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const source = join(root, 'cell')
  const data = join(source, 'data')
  const store = new Store(data)
  const { id: projectId } = store.createProject({
    ...{ requestId: randomUUID(), name: 'app-a', seeds: [ORIGIN] },
  })
  const persona = createProjectPersona(store, {
    ...{ requestId: randomUUID(), projectId, handle: 'owner_a', roleLabel: 'Owner' },
    ...{ originAllowlist: [ORIGIN], authKind: 'bearer', secret: LOGIN, canaryMarkers: [] },
  })
  const createRun = () =>
    store.createRun({
      ...{ requestId: randomUUID(), projectId, goal: 'Check app-a' },
      ...{ capabilityTier: 2, approvedPersonaIds: [persona.id], budgetUsd: 1, budgetRequests: 0 },
      ...{ maxRpsPerOrigin: 5, workerConcurrency: 1, workerMaxTurns: 5 },
    }).id
  const runId = createRun()
  const otherRunId = options.secondRun ? createRun() : null
  const sessionId = randomUUID()
  store.event(runId, 'note', 'signed in')
  if (otherRunId) store.event(otherRunId, 'note', 'other run text')
  store.close()

  const db = new DatabaseSync(join(data, 'kovo.sqlite'))
  db.prepare('UPDATE runs SET status = ?, spent_usd = 0.25').run(options.status ?? 'complete')
  db.prepare(
    `INSERT INTO assignments (id, run_id, phase, status, scope_revision, goal_revision, session_id,
       parent_fact_ids, source_origins, title, objective, created_at)
     VALUES (?, ?, 'investigation', 'complete', 1, 1, ?, '[]', '[]', 'Root', 'Check', 0)`,
  ).run(randomUUID(), runId, sessionId)
  // Written past Kovo's own cleaning, as a login it did not know yet would be.
  db.prepare("UPDATE events SET detail = ? WHERE kind = 'note' AND run_id = ?").run(
    JSON.stringify({ transcript: sessionId, said: `sent ${LOGIN}` }),
    runId,
  )
  db.exec('PRAGMA journal_mode = DELETE')
  db.close()

  writeTranscript(join(data, 'agent-sessions', `${sessionId}.sqlite`), `sent ${LOGIN}`)
  const scratch = join(data, 'scratch', runId)
  write(join(scratch, 'ws-1/scratch/r1.js'), `fetch('/', '${LOGIN}')\n`)
  // An agent's own name, under a key that looks like a login session.
  write(join(scratch, 'ws-1/scratch/r1.call.json'), JSON.stringify({ sessionId: `${runId}:w1` }))
  write(join(scratch, 'shared/facts.jsonl'), `{"a":"${LOGIN}"}\n{"b":1}\n`)
  write(join(data, 'artifacts', runId, 'blobs/ab/blob-1.txt'), `body ${LOGIN}`)
  write(join(source, 'summary.json'), JSON.stringify({ findings: 2, note: LOGIN }))
  write(join(source, `kovo-report-${runId.split('-')[0]}-v1.md`), `# Report\n${LOGIN}\n`)
  const dest = join(root, 'dest')
  const labels = {
    ...{ benchmark: 'nightly', app: 'app-a', kovoVersion: 'f226b2e', result: '0 of 3' },
    costUsd: null,
  }
  const request = {
    ...{ source, dest, from: 'worker-1', runId: otherRunId ? runId : null, labels },
    workRoot: join(root, 'work'),
  }
  return { source, data, dest, runId, otherRunId, sessionId, request }
}

function filesUnder(dir: string): string[] {
  return readdirSync(dir, { recursive: true, encoding: 'utf8' }).sort()
}

/** Every path under `dir` with its kind, mode, time and bytes. */
function snapshot(dir: string): string[] {
  return filesUnder(dir).map(name => {
    const stat = lstatSync(join(dir, name))
    const bytes = stat.isFile() ? readFileSync(join(dir, name)).toString('base64') : ''
    return `${name} ${stat.mode} ${stat.mtimeMs} ${bytes}`
  })
}

function assertNoneCopied({ dest, runId, request }: Fixture): void {
  assert.equal(existsSync(join(dest, 'runs', runId)), false)
  assert.equal(existsSync(join(dest, '.staging')), false)
  assert.deepEqual(readdirSync(request.workRoot), [])
}

function notCopiedReason(dest: string, runId: string): string {
  const entry: ManifestEntry | undefined = readManifest(dest).runs[runId]
  assert.equal(entry?.status, 'not_copied')
  return entry.reason
}

test('a finished run is copied clean, listed, and its folder is left exactly as it was', t => {
  const f = fixture(t)
  // Unmerged changes: the source keeps `-wal` / `-shm` files, which a SQLite open would touch.
  const live = join(f.source, '../live.sqlite')
  copyFileSync(join(f.data, 'kovo.sqlite'), live)
  const writer = new DatabaseSync(live)
  writer.exec('PRAGMA journal_mode = WAL')
  writer.prepare("UPDATE runs SET goal = 'from the wal'").run()
  for (const part of ['', '-wal', '-shm'])
    copyFileSync(live + part, join(f.data, `kovo.sqlite${part}`))
  writer.close()
  for (const name of filesUnder(f.source)) utimesSync(join(f.source, name), 1_000, 1_000)
  const before = snapshot(f.source)

  const result = collectRun(f.request)
  assert.equal(result.status, 'collected')
  assert.deepEqual(snapshot(f.source), before)
  assert.deepEqual(readdirSync(f.request.workRoot), [])

  const copy = join(f.dest, 'runs', f.runId)
  const files = filesUnder(copy).filter(name => lstatSync(join(copy, name)).isFile())
  assert.deepEqual(
    files,
    [
      '.viewer-cleaned.json',
      `agent-sessions/${f.sessionId}.sqlite`,
      `artifacts/${f.runId}/blobs/ab/blob-1.txt`,
      `kovo-report-${f.runId.split('-')[0]}-v1.md`,
      'kovo.sqlite',
      `scratch/${f.runId}/shared/facts.jsonl`,
      `scratch/${f.runId}/ws-1/scratch/r1.call.json`,
      `scratch/${f.runId}/ws-1/scratch/r1.js`,
      'summary.json',
    ].sort(),
  )
  for (const name of files) assert.ok(!readFileSync(join(copy, name)).includes(LOGIN), name)
  assert.equal(JSON.parse(readFileSync(join(copy, 'summary.json'), 'utf8')).findings, 2)

  const marker = JSON.parse(readFileSync(join(copy, '.viewer-cleaned.json'), 'utf8'))
  const { cleanedAt, ...rest } = marker
  assert.deepEqual(rest, {
    ...{ version: 1, runId: f.runId, fromHost: 'worker-1', cleaner: 'vis2-collect' },
  })
  const db = openReadOnlySqlite(join(copy, 'kovo.sqlite'))
  assert.equal(db.prepare('SELECT goal FROM runs').get()?.goal, 'from the wal')
  const { detail } = db.prepare("SELECT detail FROM events WHERE kind = 'note'").get()!
  db.close()
  assert.equal(JSON.parse(String(detail)).transcript, f.sessionId)
  const call = join(copy, 'scratch', f.runId, 'ws-1/scratch/r1.call.json')
  assert.deepEqual(JSON.parse(readFileSync(call, 'utf8')), { sessionId: `${f.runId}:w1` })
  // The copy still opens as a Kovo data folder.
  new Store(copy, { readOnly: true }).close()

  const manifest = readManifest(f.dest)
  assert.deepEqual(manifest.machines, { 'worker-1': { lastDeliveryAt: cleanedAt } })
  const entry = manifest.runs[f.runId]!
  assert.equal(entry.status, 'collected')
  assert.equal(entry.costUsd, 0.25)
  assert.equal(entry.app, 'app-a')
})

test('collecting the same run again changes nothing', t => {
  const f = fixture(t)
  assert.equal(collectRun(f.request).status, 'collected')
  const before = snapshot(f.dest)
  assert.equal(collectRun({ ...f.request, from: 'worker-2' }).status, 'already_collected')
  assert.deepEqual(snapshot(f.dest), before)
})

test('a copy whose collection died before listing it is listed by the next one', t => {
  const f = fixture(t)
  collectRun(f.request)
  rmSync(join(f.dest, 'manifest.json'))
  assert.equal(collectRun(f.request).status, 'already_collected')
  assert.equal(readManifest(f.dest).runs[f.runId]?.status, 'collected')
})

/** The run's folder as a large app's benchmark has it, `<app>/white_box/agentic/data`; the result files stay behind. */
function deepRun(t: TestContext) {
  const f = fixture(t)
  const app = join(dirname(f.source), 'nightly/app-a')
  const source = join(app, 'white_box/agentic')
  mkdirSync(source, { recursive: true })
  renameSync(f.data, join(source, 'data'))
  const report = (runId: string, at = app) =>
    write(join(at, 'report.json'), JSON.stringify({ orgBench: { apps: [{ runId, note: LOGIN }] } }))
  const copied = join(f.dest, 'runs', f.runId, 'report.json')
  return { ...f, app, report, copied, request: { ...f.request, source } }
}

test('a report above the run is copied clean when it names the run, from the run folder or from its data folder', t => {
  for (const below of ['', 'data']) {
    const f = deepRun(t)
    f.report(f.runId)
    const source = join(f.request.source, below)
    assert.equal(collectRun({ ...f.request, source }).status, 'collected')
    const text = readFileSync(f.copied, 'utf8')
    assert.equal(JSON.parse(text).orgBench.apps[0].runId, f.runId)
    assert.ok(!text.includes(LOGIN))
    assert.equal(lstatSync(f.copied).mode & 0o777, 0o600)
  }
})

test('a report above the run that is about another run, cut short or a link is left alone', t => {
  const f = deepRun(t)
  f.report(randomUUID())
  // The ID in some other field says nothing about whose report it is.
  write(join(f.app, 'white_box/report.json'), JSON.stringify({ comparedWith: f.runId }))
  assert.equal(collectRun(f.request).status, 'collected')
  assert.equal(existsSync(f.copied), false)

  const cut = deepRun(t)
  write(join(cut.app, 'report.json'), `{"runId":"${cut.runId}"`)
  const elsewhere = join(dirname(cut.source), 'elsewhere')
  cut.report(cut.runId, elsewhere)
  symlinkSync(join(elsewhere, 'report.json'), join(cut.app, 'white_box/report.json'))
  assert.equal(collectRun(cut.request).status, 'collected')
  assert.equal(existsSync(cut.copied), false)

  // The nearest one that names the run counts, past one that does not.
  const both = deepRun(t)
  both.report(randomUUID(), join(both.app, 'white_box'))
  both.report(both.runId)
  assert.equal(collectRun(both.request).status, 'collected')
  assert.equal(existsSync(both.copied), true)
})

test('a sweep adds the report a collected run lacks, and copies nothing else again', t => {
  const f = deepRun(t)
  const root = join(f.app, '..')
  const { dest, workRoot } = f.request
  const checkReserve = () => ({
    ...{ diskReserveReached: false, freeBytes: 1, minFreeBytes: 0, checkedAt: '' },
  })
  const sweep = () =>
    [...sweepRoots({ roots: [root], dest, from: 'worker-1', workRoot, checkReserve })].map(
      ({ status }) => status,
    )
  f.report(randomUUID())
  assert.deepEqual(sweep(), ['collected'])
  const before = snapshot(join(dest, 'runs', f.runId))
  assert.deepEqual(sweep(), ['already_collected'])
  assert.deepEqual(snapshot(join(dest, 'runs', f.runId)), before)

  f.report(f.runId)
  assert.deepEqual(sweep(), ['already_collected'])
  const after = snapshot(join(dest, 'runs', f.runId))
  assert.deepEqual(
    after.filter(line => !line.startsWith('report.json ')),
    before,
  )
  assert.equal(after.length, before.length + 1)
  assert.ok(!readFileSync(f.copied, 'utf8').includes(LOGIN))
  assert.deepEqual(readdirSync(workRoot), [])
  assert.deepEqual(sweep(), ['already_collected'])
  assert.deepEqual(snapshot(join(dest, 'runs', f.runId)), after)
})

test('a run whose logins cannot be loaded is listed as not copied, then copied once they can be', t => {
  const f = fixture(t)
  const logins = join(f.data, 'credentials')
  const [name] = readdirSync(logins).filter(
    file => readFileSync(join(logins, file), 'utf8') === LOGIN,
  )
  rmSync(join(logins, name!))
  assert.equal(collectRun(f.request).status, 'not_copied')
  assertNoneCopied(f)
  assert.equal(notCopiedReason(f.dest, f.runId), 'logins could not be loaded')
  assert.deepEqual(readManifest(f.dest).machines, {})

  write(join(logins, name!), LOGIN)
  assert.equal(collectRun(f.request).status, 'collected')
  assert.equal(readManifest(f.dest).runs[f.runId]?.status, 'collected')
})

/** Every file copied from now on, by its source; `snapshotSqlite` copies a database before it does anything else. */
function watchCopies(t: TestContext, before: (from: string) => void = () => {}): string[] {
  const copied: string[] = []
  const real = fs.copyFileSync
  const mock = t.mock.method(fs, 'copyFileSync', (...args: Parameters<typeof real>) => {
    before(String(args[0]))
    copied.push(String(args[0]))
    real(...args)
  })
  syncBuiltinESMExports()
  t.after(() => {
    mock.mock.restore()
    syncBuiltinESMExports()
  })
  return copied
}

/** Take the run's login away; returns what puts it back. */
function hideLogin(data: string): () => void {
  const logins = join(data, 'credentials')
  const name = readdirSync(logins).find(file => readFileSync(join(logins, file), 'utf8') === LOGIN)!
  rmSync(join(logins, name))
  return () => write(join(logins, name), LOGIN)
}

/** Sweeps the folder holding the fixture's runs; returns each outcome with its detail. */
function sweeper({ dest, workRoot }: CollectRequest, root: string) {
  const checkReserve = () => ({
    ...{ diskReserveReached: false, freeBytes: 1, minFreeBytes: 0, checkedAt: '' },
  })
  return () =>
    [...sweepRoots({ roots: [root], dest, from: 'worker-1', workRoot, checkReserve })].map(
      outcome => ({ status: outcome.status, detail: 'detail' in outcome ? outcome.detail : '' }),
    )
}
const PASSED_OVER = /nothing it failed on has changed since$/

/** Age every stamp in the list, as if an earlier collector had written it. */
function asEarlierCollector(dest: string): void {
  const list = readFileSync(manifestPath(dest), 'utf8')
  assert.match(list, /"collectorVersion": \d+/)
  writeFileSync(
    manifestPath(dest),
    list.replace(/"collectorVersion": \d+/g, '"collectorVersion": 0'),
  )
}

test('missing logins or a file that may not be read stop a run before its database is copied', t => {
  if (process.getuid?.() === 0) return t.skip('root reads every file')
  const copied = watchCopies(t)
  const breaks: ((f: Fixture) => void)[] = [
    f => hideLogin(f.data),
    f => chmodSync(join(f.data, 'scratch', f.runId, 'shared/facts.jsonl'), 0),
    f => chmodSync(join(f.data, 'agent-sessions', `${f.sessionId}.sqlite`), 0),
    f => chmodSync(join(f.source, 'summary.json'), 0),
  ]
  for (const damage of breaks) {
    const f = fixture(t)
    damage(f)
    assert.equal(collectRun(f.request).status, 'not_copied')
    assert.deepEqual(copied, [])
    assertNoneCopied(f)
    const entry = readManifest(f.dest).runs[f.runId]
    // Known all the same, as the run itself could be read.
    assert.equal(entry?.costUsd, 0.25)
  }
  const fine = fixture(t)
  assert.equal(collectRun(fine.request).status, 'collected')
  assert.ok(copied.includes(join(fine.data, 'kovo.sqlite')))
})

test('logins that go missing while the database is being copied still stop the run', t => {
  const f = fixture(t)
  watchCopies(t, from => {
    if (from === join(f.data, 'kovo.sqlite'))
      rmSync(join(f.data, 'credentials'), { recursive: true })
  })
  assert.equal(collectRun(f.request).status, 'not_copied')
  assertNoneCopied(f)
  assert.equal(notCopiedReason(f.dest, f.runId), 'logins could not be loaded')
})

test('a failed run is tried again only once its logins, its database, the closed file or the collector changed', t => {
  if (process.getuid?.() === 0) return t.skip('root reads every file')
  const f = fixture(t)
  const sweep = sweeper(f.request, f.source)
  const passedOver = () => {
    const list = readFileSync(manifestPath(f.dest), 'utf8')
    const [outcome] = sweep()
    assert.equal(outcome?.status, 'not_copied')
    assert.equal(readFileSync(manifestPath(f.dest), 'utf8'), list)
    return PASSED_OVER.test(outcome.detail)
  }
  const restore = hideLogin(f.data)
  const closed = join(f.data, 'scratch', f.runId, 'shared/facts.jsonl')
  chmodSync(closed, 0)
  assert.match(sweep()[0]!.detail, /keyring unavailable/)
  assert.equal(passedOver(), true)

  asEarlierCollector(f.dest)
  assert.match(sweep()[0]!.detail, /keyring unavailable/)
  assert.equal(passedOver(), true)

  utimesSync(join(f.data, 'kovo.sqlite'), 1_000, 1_000)
  assert.match(sweep()[0]!.detail, /keyring unavailable/)
  assert.equal(passedOver(), true)

  restore()
  assert.match(sweep()[0]!.detail, /EACCES/)
  assert.equal(passedOver(), true)

  // Only its permissions change: neither its size nor its time of writing.
  chmodSync(closed, 0o600)
  assert.equal(sweep()[0]!.status, 'collected')
  assert.ok(!readFileSync(manifestPath(f.dest), 'utf8').includes('collectorVersion'))
})

test('a run that failed because the disk was full is tried again though nothing about it changed', t => {
  const f = fixture(t)
  let isFull = true
  watchCopies(t, () => {
    if (isFull) throw Object.assign(new Error('no space left'), { code: 'ENOSPC', path: f.data })
  })
  const sweep = sweeper(f.request, f.source)
  assert.deepEqual(sweep()[0], { status: 'not_copied', detail: 'no space left' })
  isFull = false
  assert.equal(sweep()[0]!.status, 'collected')
})

test('a late report that cannot be cleaned is not added, nor tried again until something changed', t => {
  const f = deepRun(t)
  const sweep = sweeper(f.request, join(f.app, '..'))
  assert.equal(sweep()[0]!.status, 'collected')
  const before = snapshot(join(f.dest, 'runs', f.runId))
  const copied = watchCopies(t)
  const restore = hideLogin(join(f.request.source, 'data'))
  f.report(f.runId)
  const failsAnew = (why: RegExp) => {
    const [outcome] = sweep()
    assert.equal(outcome?.status, 'not_copied')
    assert.match(outcome.detail, why)
    assert.match(sweep()[0]!.detail, PASSED_OVER)
    assert.deepEqual(copied, [])
    assert.deepEqual(snapshot(join(f.dest, 'runs', f.runId)), before)
    assert.deepEqual(readdirSync(f.request.workRoot), [])
  }
  failsAnew(/keyring unavailable/)
  asEarlierCollector(f.dest)
  failsAnew(/keyring unavailable/)
  // Another report, nearer to the run.
  f.report(f.runId, join(f.app, 'white_box'))
  failsAnew(/keyring unavailable/)

  restore()
  assert.equal(sweep()[0]!.status, 'already_collected')
  assert.ok(!readFileSync(f.copied, 'utf8').includes(LOGIN))
  const entry = readManifest(f.dest).runs[f.runId]
  assert.ok(entry?.status === 'collected' && entry.hasReport && !entry.reportFailure)
})

test('a list written before failures were remembered is read as it is, and its failed runs are tried', t => {
  const f = fixture(t)
  const restore = hideLogin(f.data)
  collectRun(f.request)
  const list = JSON.parse(readFileSync(manifestPath(f.dest), 'utf8'))
  delete list.runs[f.runId].failure
  writeFileSync(manifestPath(f.dest), JSON.stringify(list))
  assert.deepEqual(readManifest(f.dest), list)
  const sweep = sweeper(f.request, f.source)
  assert.match(sweep()[0]!.detail, /keyring unavailable/)
  // The first failure keeps its date.
  const entry = readManifest(f.dest).runs[f.runId]
  assert.ok(entry?.status === 'not_copied' && entry.failure)
  assert.equal(entry.recordedAt, list.runs[f.runId].recordedAt)
  restore()
  assert.equal(sweep()[0]!.status, 'collected')
})

test('a copy that fails midway leaves nothing behind but the reason', t => {
  const f = fixture(t)
  const damaged = Buffer.concat([Buffer.from('SQLite format 3\0'), Buffer.alloc(4096, 7)])
  write(join(f.data, 'scratch', f.runId, 'shared/graph.sqlite'), damaged)
  assert.equal(collectRun(f.request).status, 'not_copied')
  assertNoneCopied(f)
  assert.equal(notCopiedReason(f.dest, f.runId), 'the copy failed')
})

test('a damaged run database is listed when the run is named', t => {
  const f = fixture(t)
  write(join(f.data, 'kovo.sqlite'), 'half-written')
  assert.equal(collectRun(f.request).status, 'refused')
  assert.equal(existsSync(f.dest), false)
  assert.equal(collectRun({ ...f.request, runId: f.runId }).status, 'not_copied')
  assert.equal(notCopiedReason(f.dest, f.runId), 'run database could not be read')
})

test('a run in an older format is refused as such and never listed', t => {
  for (const sql of [
    'ALTER TABLE assignments DROP COLUMN session_id',
    'DROP TABLE personas',
    // Without either, the run's logins are not all known, so its text could not be cleaned of them.
    'DROP TABLE run_persona_keyring',
    'ALTER TABLE personas DROP COLUMN login_config',
  ]) {
    const f = fixture(t)
    const db = new DatabaseSync(join(f.data, 'kovo.sqlite'))
    db.exec('PRAGMA foreign_keys = OFF')
    db.exec(sql)
    db.close()
    const result = collectRun({ ...f.request, runId: f.runId })
    assert.equal(result.status, 'not_copied', sql)
    assert.equal(result.reason, 'older format')
    assertNoneCopied(f)
    assert.deepEqual(readManifest(f.dest).runs, {})
  }
})

/** Runs `sql` on the run's database, as if a Kovo from before (or after) some change had made it. */
function editRun(dataDir: string, sql: string): void {
  const db = new DatabaseSync(join(dataDir, 'kovo.sqlite'))
  db.exec('PRAGMA foreign_keys = OFF')
  db.exec(sql)
  db.close()
}

/** What an older Kovo did not have yet and neither the collector nor the viewer needs. */
const UNRELATED = [
  'ALTER TABLE model_profiles DROP COLUMN provider_routing',
  'ALTER TABLE personas DROP COLUMN sign_in_check',
  'ALTER TABLE runs DROP COLUMN allow_web_search',
  'DROP TABLE kis_exchanges',
]

test('a run without a table or column nothing here reads is no older format: it is copied clean', t => {
  for (const sql of [...UNRELATED, UNRELATED.join(';')]) {
    const f = fixture(t)
    editRun(f.data, sql)
    assert.equal(collectRun(f.request).status, 'collected', sql)
    const copy = join(f.dest, 'runs', f.runId)
    for (const name of filesUnder(copy))
      if (lstatSync(join(copy, name)).isFile())
        assert.ok(!readFileSync(join(copy, name)).includes(LOGIN), `${sql}: ${name}`)
    assert.equal(readManifest(f.dest).runs[f.runId]?.status, 'collected')
  }
})

test('a sweep collects a run without such a column, and later adds the report above it', t => {
  for (const sql of UNRELATED) {
    const f = deepRun(t)
    editRun(join(f.request.source, 'data'), sql)
    const { dest, workRoot } = f.request
    const checkReserve = () => ({
      ...{ diskReserveReached: false, freeBytes: 1, minFreeBytes: 0, checkedAt: '' },
    })
    const roots = [join(f.app, '..')]
    const sweep = () =>
      [...sweepRoots({ roots, dest, from: 'worker-1', workRoot, checkReserve })].map(
        ({ status }) => status,
      )
    assert.deepEqual(sweep(), ['collected'], sql)
    assert.equal(existsSync(f.copied), false)
    f.report(f.runId)
    assert.deepEqual(sweep(), ['already_collected'], sql)
    const text = readFileSync(f.copied, 'utf8')
    assert.equal(JSON.parse(text).orgBench.apps[0].runId, f.runId)
    assert.ok(!text.includes(LOGIN))
    const entry = readManifest(dest).runs[f.runId]
    assert.ok(entry?.status === 'collected' && entry.hasReport)
  }
})

test('logins, checkouts, lab data, lock files, links and non-text files stay behind', t => {
  const f = fixture(t)
  const scratch = join(f.data, 'scratch', f.runId)
  write(join(f.source, '../outside.txt'), 'outside')
  symlinkSync(join(f.source, '../outside.txt'), join(scratch, 'link.txt'))
  symlinkSync(join(f.source, '..'), join(scratch, 'linked-dir'))
  for (const name of ['credentials/a', 'repos/a', 'lab/a', 'checkout/.git/HEAD', 'checkout/src.ts'])
    write(join(scratch, name), 'stay')
  for (const name of ['a.lock', 'a.pid']) write(join(scratch, name), '1')
  write(join(scratch, 'image.png'), Uint8Array.of(0x89, 0x50, 0, 0xff))
  for (const name of ['repos/app/a.ts', 'lab/dump.sql', 'local-session', 'tmp/a.txt'])
    write(join(f.data, name), 'stay')
  write(join(f.source, 'personas.json'), 'stay')

  const result = collectRun(f.request)
  assert.equal(result.status, 'collected')
  assert.deepEqual(result.omittedFiles, [`scratch/${f.runId}/image.png`])
  const copied = filesUnder(join(f.dest, 'runs', f.runId))
  assert.deepEqual(
    copied.filter(
      name => name.startsWith('scratch') && lstatSync(join(f.dest, 'runs', f.runId, name)).isFile(),
    ),
    ['shared/facts.jsonl', 'ws-1/scratch/r1.call.json', 'ws-1/scratch/r1.js'].map(
      name => `scratch/${f.runId}/${name}`,
    ),
  )
  assert.deepEqual(
    readdirSync(join(f.dest, 'runs', f.runId))
      .filter(name => !name.startsWith('kovo-report-'))
      .sort(),
    [
      '.viewer-cleaned.json',
      'agent-sessions',
      'artifacts',
      'kovo.sqlite',
      'scratch',
      'summary.json',
    ],
  )
})

test('everything in the destination is owner-only, whatever the umask', t => {
  const f = fixture(t)
  mkdirSync(f.dest)
  chmodSync(f.dest, 0o755)
  const umask = process.umask(0)
  try {
    assert.equal(collectRun(f.request).status, 'collected')
  } finally {
    process.umask(umask)
  }
  for (const name of ['.', ...filesUnder(f.dest)]) {
    const stat = lstatSync(join(f.dest, name))
    assert.equal(stat.mode & 0o777, stat.isDirectory() ? 0o700 : 0o600, name)
  }
})

test('a run that is not finished is refused without a trace', t => {
  const running = fixture(t, { status: 'running' })
  assert.equal(collectRun(running.request).status, 'refused')
  assert.equal(existsSync(running.dest), false)

  // A paused run is finished only once its benchmark has written the summary.
  const paused = fixture(t, { status: 'budget_paused' })
  const summary = readFileSync(join(paused.source, 'summary.json'))
  rmSync(join(paused.source, 'summary.json'))
  assert.equal(collectRun(paused.request).status, 'refused')
  write(join(paused.source, 'summary.json'), summary)
  assert.equal(collectRun(paused.request).status, 'collected')
})

test('from a folder with two runs, only the named one is copied', t => {
  const f = fixture(t, { secondRun: true })
  const other = f.otherRunId!
  write(join(f.data, 'scratch', other, 'a.txt'), 'other run text')
  write(join(f.source, `kovo-report-${other.split('-')[0]}-v0.md`), 'other run text')
  assert.equal(collectRun({ ...f.request, runId: null }).status, 'refused')
  assert.equal(collectRun(f.request).status, 'collected')
  const copy = join(f.dest, 'runs', f.runId)
  for (const name of filesUnder(copy)) {
    assert.ok(!name.includes(other.split('-')[0]!), name)
    if (!lstatSync(join(copy, name)).isFile()) continue
    assert.ok(!readFileSync(join(copy, name)).includes('other run text'), name)
  }
})

test('overlapping source and destination folders are refused', t => {
  const f = fixture(t)
  const before = snapshot(f.source)
  assert.equal(collectRun({ ...f.request, dest: join(f.source, 'copies') }).status, 'refused')
  assert.equal(collectRun({ ...f.request, dest: dirname(f.source) }).status, 'refused')
  assert.deepEqual(snapshot(f.source), before)
})

test('cleaning keeps JSON valid, transcript names readable, and untouched text byte for byte', () => {
  const sessionId = randomUUID()
  const cleaner = {
    secrets: [{ value: LOGIN, placeholder: '[login]' }],
    isOwnId: (value: string) => value === sessionId,
  }
  const untouched = '{ "a": 1,\n  "b": [true] }'
  assert.equal(cleanText(untouched, cleaner), untouched)
  const cleaned = JSON.parse(
    cleanText(JSON.stringify({ sessionId, session_id: 'not-ours-123', [LOGIN]: [LOGIN] }), cleaner),
  )
  assert.equal(cleaned.sessionId, sessionId)
  assert.notEqual(cleaned.session_id, 'not-ours-123')
  assert.deepEqual(cleaned['[login]'], ['[login]'])
  // The parser keeps only the last of two equal keys.
  assert.ok(!cleanText(`{"a":"${LOGIN}","a":"x"}`, cleaner).includes(LOGIN))
  assert.equal(cleanFileText(`{"a":"${LOGIN}"}\n{"b":1}\n`, cleaner), '{"a":"[login]"}\n{"b":1}\n')
})

const PASSWORD = 'Pw0-planted-url'
const PROVIDER_KEY = 'sk-svcacct-pLanted_0a1b-2c3d-4e5f6g7h'
const KEY_BODY = 'MIIEplantedKeyBody0a1b2c3d'
const HEADER_VALUE = 'planted.header.value'
const CUT_KEY = `-----BEGIN RSA PRIVATE KEY-----\n${KEY_BODY}\n${KEY_BODY}`
const HEADER_PAIRS = [
  'Cookie',
  'set-cookie',
  'Authorization',
  'Proxy-Authorization',
  'X-Api-Key',
].map(name => ({ name, value: HEADER_VALUE }))
const PLANTED = [PASSWORD, PROVIDER_KEY, 'pLanted_0a1b', KEY_BODY, HEADER_VALUE]
const NO_LOGINS = { secrets: [], isOwnId: () => false }

/** Every shape in one text; the cut key is last, as nothing after it stays. */
const plantedText = (): string =>
  [
    `db postgres://svc:${PASSWORD}@db.example.test:5432/app`,
    `key ${PROVIDER_KEY} used`,
    `headers ${JSON.stringify(HEADER_PAIRS)}`,
    CUT_KEY,
  ].join('\n')

function assertClean(text: string): void {
  for (const secret of PLANTED) assert.ok(!text.includes(secret), `${secret} in ${text}`)
}

test('known credential shapes are cleaned from chat, tool output, exchanges and working files', t => {
  const f = fixture(t)
  const text = plantedText()
  const db = new DatabaseSync(join(f.data, 'kovo.sqlite'))
  const assignment = db.prepare('SELECT id FROM assignments').get()!.id!
  db.prepare(
    `INSERT INTO broker_exchanges (id, run_id, assignment_id, scope_revision, origin, final_origin,
       redirect_origins, method, path_and_query, status, media_type, req_headers, resp_headers,
       body_preview, body_sha256, duration_ms, created_at, extent)
     VALUES (?, ?, ?, 1, ?, ?, '[]', 'GET', '/', 200, 'text/plain', ?, ?, ?, '', 1, 0, 'whole')`,
  ).run(
    ...[randomUUID(), f.runId, assignment, ORIGIN, ORIGIN],
    ...[JSON.stringify(HEADER_PAIRS), JSON.stringify({ location: text }), text],
  )
  db.close()
  const transcript = join(f.data, 'agent-sessions', `${f.sessionId}.sqlite`)
  const chat = new DatabaseSync(transcript)
  const insert = chat.prepare('INSERT INTO entries (record) VALUES (?)')
  insert.run(JSON.stringify({ role: 'assistant', content: text }))
  insert.run(JSON.stringify({ role: 'tool', output: JSON.stringify({ stdout: text }) }))
  chat.close()
  const scratch = join(f.data, 'scratch', f.runId)
  write(join(scratch, 'notes.txt'), text)
  write(join(scratch, 'trace.json'), JSON.stringify({ headers: HEADER_PAIRS, text }))
  write(
    join(scratch, 'trace.jsonl'),
    `${JSON.stringify({ text })}\n${JSON.stringify(HEADER_PAIRS)}\n`,
  )
  const before = snapshot(f.source)

  assert.equal(collectRun(f.request).status, 'collected')
  assert.deepEqual(snapshot(f.source), before)
  const copy = join(f.dest, 'runs', f.runId)
  for (const name of filesUnder(copy))
    if (lstatSync(join(copy, name)).isFile()) assertClean(readFileSync(join(copy, name), 'latin1'))

  const kept = 'postgres://svc:[redacted]@db.example.test:5432/app'
  const copied = openReadOnlySqlite(join(copy, 'kovo.sqlite'))
  const row = copied.prepare('SELECT * FROM broker_exchanges').get()!
  copied.close()
  assert.ok(String(row.body_preview).includes(kept))
  assert.deepEqual(
    JSON.parse(String(row.req_headers)),
    HEADER_PAIRS.map(({ name }) => ({ name, value: '[redacted]' })),
  )
  const entries = openReadOnlySqlite(join(copy, 'agent-sessions', `${f.sessionId}.sqlite`))
  const records = entries.prepare('SELECT record FROM entries ORDER BY id').all()
  entries.close()
  assert.ok(JSON.parse(String(records[1]!.record)).content.includes(kept))
  assert.ok(JSON.parse(JSON.parse(String(records[2]!.record)).output).stdout.includes(kept))
  assert.ok(readFileSync(join(copy, 'scratch', f.runId, 'notes.txt'), 'utf8').includes(kept))
})

test('known credential shapes are cleaned in every written form', () => {
  const clean = (text: string) => cleanFileText(text, NO_LOGINS)
  for (const [scheme, user] of [
    ['mysql', 'svc'],
    ['redis', ''],
    ['mongodb+srv', 'svc'],
    ['https', 'svc'],
  ])
    assert.equal(
      clean(`at ${scheme}://${user}:${PASSWORD}@host.example.test/x`),
      `at ${scheme}://${user}:[redacted]@host.example.test/x`,
    )
  // An unescaped `@` in the password, and slashes escaped by a JSON writer.
  assert.equal(clean(`amqp://svc:a@${PASSWORD}@host/x`), 'amqp://svc:[redacted]@host/x')
  assert.equal(clean(`amqp:\\/\\/svc:${PASSWORD}@host`), 'amqp:\\/\\/svc:[redacted]@host')
  assert.equal(clean(`out\\n${PROVIDER_KEY}`), 'out\\n[redacted]')

  assert.equal(clean(`a\n${CUT_KEY}`), 'a\n[redacted]')
  assert.equal(clean(`a ${JSON.stringify(CUT_KEY)}`), 'a "[redacted]"')
  assert.deepEqual(JSON.parse(clean(JSON.stringify({ a: CUT_KEY, b: 'stays' }))), {
    a: '[redacted]',
    b: 'stays',
  })
  const whole = `${CUT_KEY}\n-----END RSA PRIVATE KEY-----`
  assert.equal(clean(`${whole}\nstays`), '[redacted]\nstays')
  assert.equal(clean(`${whole}\nstays\n${CUT_KEY}`), '[redacted]\nstays\n[redacted]')

  // Inside text, escaped, spread over lines, cut short, or with the value first.
  const [pair] = HEADER_PAIRS
  const json = JSON.stringify(pair)
  assert.equal(clean(`got ${json} ok`), 'got {"name":"Cookie","value":"[redacted]"} ok')
  for (const text of [
    `got ${JSON.stringify(json)} ok`,
    `got ${JSON.stringify(JSON.stringify(pair, null, 2))} ok`,
    `got ${JSON.stringify({ name: 'Cookie', value: `"a" ${HEADER_VALUE}` })} ok`,
  ]) {
    assertClean(clean(text))
    assert.match(clean(text), /\}"? ok$/)
  }
  assertClean(clean(`got ${json.slice(0, -2)}`))
  assertClean(clean(JSON.stringify({ out: `[{"value":"${HEADER_VALUE}","name":"COOKIE"}]` })))
  assertClean(clean(`{"a":"${PROVIDER_KEY}","a":"x"}`))

  const once = clean(plantedText())
  assertClean(once)
  assert.equal(clean(once), once)
})

const EDGE = 'pLantedEdge0a1b2c3d'
const ACCESS_KEY_ID = 'AKIA' + 'PLANTED012345678' // split: a whole AWS key shape trips push protection
const COOKIE_LIST = JSON.stringify({ cookies: [{ name: 'theme', value: EDGE, path: '/' }] })
const CUT_JSON = JSON.stringify({
  stdout: `ok\nCookie: a=${EDGE}\n${ACCESS_KEY_ID}\n${JSON.stringify({ SecretAccessKey: EDGE })}`,
}).slice(0, -4)
const ENCODED_PATH = `/p?token%3D${EDGE}&next=postgres%3A%2F%2Fu%3A${EDGE}%40h&k=%3D${ACCESS_KEY_ID}&q=a%20b`

function assertEdgeClean(text: string): void {
  for (const secret of [EDGE, ACCESS_KEY_ID])
    assert.ok(!text.includes(secret), `${secret} in ${text}`)
}

test('cookie lists, cut JSON and percent-encoded queries are cleaned on every surface', t => {
  const f = fixture(t)
  const texts = [
    ...[COOKIE_LIST, `got ${COOKIE_LIST} ok`, CUT_JSON, `GET ${ENCODED_PATH} 200`],
    `exit=0\n{"set-cookie":["b=${EDGE}; Path=/"]}`,
    `exit=0\n{"authorization":["${EDGE}"],"cookie":["a=1","b=${EDGE}`,
    `exit=0\n[{"value":"b=${EDGE}","name":"Cookie"}]`,
    `exit=0\n[{"value":"${EDGE}","extra":1,"name":"X-Api-Key"}`,
  ]
  const db = new DatabaseSync(join(f.data, 'kovo.sqlite'))
  const assignment = db.prepare('SELECT id FROM assignments').get()!.id!
  const exchange = db.prepare(
    `INSERT INTO broker_exchanges (id, run_id, assignment_id, scope_revision, origin, final_origin,
       redirect_origins, method, path_and_query, status, media_type, req_headers, resp_headers,
       body_preview, body_sha256, duration_ms, created_at, extent)
     VALUES (?, ?, ?, 1, ?, ?, '[]', 'GET', ?, 200, 'text/plain', ?, ?, ?, '', 1, 0, 'whole')`,
  )
  for (const text of texts)
    exchange.run(
      ...[randomUUID(), f.runId, assignment, ORIGIN, ORIGIN, ENCODED_PATH],
      ...[JSON.stringify({ referer: ORIGIN + ENCODED_PATH }), JSON.stringify({ note: text }), text],
    )
  db.close()
  const chat = new DatabaseSync(join(f.data, 'agent-sessions', `${f.sessionId}.sqlite`))
  const insert = chat.prepare('INSERT INTO entries (record) VALUES (?)')
  const scratch = join(f.data, 'scratch', f.runId)
  for (const [i, text] of texts.entries()) {
    insert.run(JSON.stringify({ role: 'assistant', content: text }))
    insert.run(JSON.stringify({ role: 'tool', output: JSON.stringify({ stdout: text }) }))
    write(join(scratch, `edge-${i}.txt`), text)
    write(join(scratch, `edge-${i}.jsonl`), `${JSON.stringify({ text })}\n{"b":1}\n`)
  }
  chat.close()

  assert.equal(collectRun(f.request).status, 'collected')
  const copy = join(f.dest, 'runs', f.runId)
  for (const name of filesUnder(copy))
    if (lstatSync(join(copy, name)).isFile())
      assertEdgeClean(readFileSync(join(copy, name), 'latin1'))
  const copied = openReadOnlySqlite(join(copy, 'kovo.sqlite'))
  const rows = copied.prepare('SELECT * FROM broker_exchanges').all()
  copied.close()
  assert.equal(rows.length, texts.length)
  for (const row of rows)
    assert.equal(
      row.path_and_query,
      '/p?[redacted]&next=postgres%3A%2F%2Fu%3A[redacted]%40h&k=%3D[redacted]&q=a%20b',
    )
})

test('every value of a cookie list is cleaned, whatever the cookie is called', () => {
  const clean = (text: string) => cleanFileText(text, NO_LOGINS)
  const kept = COOKIE_LIST.replace(EDGE, '[redacted]')
  assert.equal(clean(COOKIE_LIST), kept)
  assert.equal(clean(`got ${COOKIE_LIST} ok`), `got ${kept} ok`)
  assert.equal(clean(`got ${JSON.stringify(COOKIE_LIST)} ok`), `got ${JSON.stringify(kept)} ok`)
  assert.equal(
    clean(`{"Cookies": [{"name":"a]\\"b","value":"${EDGE}`),
    '{"Cookies": [{"name":"a]\\"b","value":"[redacted]',
  )
  // The list ends where its bracket closes.
  const after = '{"name":"theme","value":"dark"}'
  assert.equal(clean(`got ${COOKIE_LIST} ${after}`), `got ${kept} ${after}`)
})

const SENSITIVE_HEADERS = HEADER_PAIRS.map(({ name }) => name)
/** Each written form with a prefix, inside a JSON string that is itself cut, and percent-encoded. */
const writtenForms = (json: string): string[] => [
  `exit=0\n${json}`,
  `5" wide \u001b[2m ${json}`,
  `{"cut":"line\n${json}`,
  `{"out":${JSON.stringify(`exit=0\n${json}`)},"cut":"a`,
  `/p?h=${encodeURIComponent(json)}&z=1`,
]

test('every string in a sensitive header list is cleaned in text that is not JSON as a whole', () => {
  for (const name of SENSITIVE_HEADERS)
    for (const json of [
      `{"a":1,"${name}":["b=${EDGE}; Path=/", "${EDGE}"],"b":["kept"]}`,
      `{"${name}" : [\n  "${EDGE}"\n], "b": {"c": ["kept"]}}`,
      `{"h":{"${name}":["a]\\"b","${EDGE}`,
      `{"${name}":["x","b=${EDGE}"`,
    ])
      for (const text of writtenForms(json)) {
        const cleaned = cleanFileText(text, NO_LOGINS)
        assertEdgeClean(cleaned)
        assert.equal(cleaned.includes('kept'), text.includes('kept'), cleaned)
        assert.equal(cleanFileText(cleaned, NO_LOGINS), cleaned)
      }
  assert.equal(
    cleanFileText(`exit=0\n{"set-cookie":["b=${EDGE}; Path=/"],"n":["kept"]}\ndone`, NO_LOGINS),
    'exit=0\n{"set-cookie":["[redacted]"],"n":["kept"]}\ndone',
  )
})

test('a header pair is cleaned in any key order in text that is not JSON as a whole', () => {
  for (const name of SENSITIVE_HEADERS)
    for (const json of [
      `[{"value":"b=${EDGE}","name":"${name}"},{"value":"kept","name":"Accept"}]`,
      `[{"value":"${EDGE}","extra":1,"o":{"name":"x","l":[null]},"name":"${name}"}, "kept"]`,
      `[{"name":"${name}","extra":"}","n":-1.5,"value":"${EDGE}"},{"value":"kept"}]`,
      `[{"value":["${EDGE}",{"value":"${EDGE}"}],"name":"${name}"}]`,
      `[{"value":"a\\"${EDGE}","name":"${name}"`,
      `[{"name":"${name}","comment":"","value":"${EDGE}`,
      // Cut at the start: the object's own bracket is gone.
      `t":"x","value":"${EDGE}","name":"${name}"},{"name":"a","value":"kept"}]`,
    ])
      for (const text of writtenForms(json)) {
        const cleaned = cleanFileText(text, NO_LOGINS)
        assertEdgeClean(cleaned)
        assert.equal(cleaned.includes('kept'), text.includes('kept'), cleaned)
        assert.equal(cleanFileText(cleaned, NO_LOGINS), cleaned)
      }
  assert.equal(
    cleanFileText(`exit=0\n[{"value":"${EDGE}","extra":1,"name":"Cookie"}]`, NO_LOGINS),
    'exit=0\n[{"value":"[redacted]","extra":1,"name":"Cookie"}]',
  )
})

test('lists and pairs under other names are kept byte for byte in text that is not JSON as a whole', () => {
  const opaque = 'q7Zk2mX9vB4nR8tL1wY6cD3fG5hJ0pSa'
  for (const json of [
    `{"accept":["${opaque}"],"vary":["Cookie","Authorization"],"cookie":[]}`,
    `[{"value":"${opaque}","name":"X-Request-Id"},{"value":"b","extra":1,"name":"Cookie policy"}]`,
    `[{"value":"${opaque}"},{"name":"Cookie"}]`,
    `{"value":"${opaque}","o":{"name":"Cookie"},"l":[{"name":"Cookie"}]}`,
    `{"value":"${opaque}","label":"Cookie","name":"th`,
    `{"set-cookie":[],"next":["${opaque}"]}`,
  ])
    for (const text of writtenForms(json)) assert.equal(cleanFileText(text, NO_LOGINS), text)
  // Words between two fields: they are not one object's.
  const prose = `the "value":"${opaque}" of the header with "name":"Cookie"`
  assert.equal(cleanFileText(prose, NO_LOGINS), prose)
})

test('credentials in cut JSON are cleaned through its escapes', () => {
  const clean = (text: string) => cleanFileText(text, NO_LOGINS)
  for (const key of ['SecretAccessKey', 'cookie', 'Authorization']) {
    const inner = JSON.stringify({ [key]: EDGE, n: 1 })
    const twice = JSON.stringify({ b: inner })
    for (const [text, by] of [
      [JSON.stringify({ a: inner }).slice(0, -1), 1],
      [JSON.stringify({ a: twice }).slice(0, -1), 2],
      [JSON.stringify({ a: inner.slice(0, inner.indexOf(EDGE) + EDGE.length) }).slice(0, -2), 1],
    ] as const)
      assert.equal(clean(text), text.replace(EDGE, '[redacted]'), `${key}, escaped ${by} times`)
  }
  for (const secret of [`Cookie: a=${EDGE}`, ACCESS_KEY_ID, PROVIDER_KEY]) {
    assert.equal(clean(`{"o":"a\\n${secret}\\nb \\/ c`), '{"o":"a\\n[redacted]\\nb \\/ c')
    // Cut at the start instead: the quotes no longer pair up.
    assert.equal(clean(`a\\n${secret}","b":"c\\td"}`), 'a\\n[redacted]","b":"c\\td"}')
  }
})

test('credentials in percent-encoded text are cleaned, and the parameters around them kept', () => {
  const clean = (text: string) => cleanFileText(text, NO_LOGINS)
  const key = `-----BEGIN PRIVATE KEY-----\n${EDGE}\n-----END PRIVATE KEY-----`
  for (const [secret, kept] of [
    [`api_token%3D${EDGE}`, '[redacted]'],
    [`api%5Ftoken=${EDGE}`, '[redacted]'],
    [`h=Cookie%3A%20a%3D${EDGE}%3B%20b%3D1`, 'h=[redacted]'],
    [`h=%3D${PROVIDER_KEY}`, 'h=%3D[redacted]'],
    [`h=${encodeURIComponent(key)}`, 'h=[redacted]'],
    [new URLSearchParams({ h: key }).toString(), 'h=[redacted]'],
    [`h=${encodeURIComponent(COOKIE_LIST)}`, null],
    [`h=%252Fq%253Ftoken%253D${EDGE}%2526c%253D1`, 'h=%252Fq%253F[redacted]%2526c%253D1'],
  ] as const) {
    const expected = kept ?? secret.replace(EDGE, '[redacted]')
    assert.equal(clean(`/p?a=%C3%A9+x&${secret}&z=%2f`), `/p?a=%C3%A9+x&${expected}&z=%2f`)
  }
})

test('benign escaped and percent-encoded text is kept byte for byte', () => {
  const opaque = 'q7Zk2mX9vB4nR8tL1wY6cD3fG5hJ0pSa'
  for (const text of [
    `{"out":"line\\nnext \\"id\\":\\"${opaque}\\" \\/ \\u00e9","cut":"a\\tb`,
    `C:\\new\\temp\\Users and \\d+\\s \\u005cn ${opaque}`,
    `/p?q=a%20b+c&state%3D${opaque}&next=%2Fhome%3Ftab%3D1&e=%C3%A9%ff&p=100%&d=%252F`,
    'https://app-a.example.test/a%2Fb?u=https%3A%2F%2Freader%40host.example.test%3A8443%2Fx',
    '{"cookies":[],"n":{"cookies":[{"name":"a","value":""}, "text"]},  "value":"kept"}',
    'the "cookies": 3 and "cookie list": [{"value":"kept"}]',
    '{"SecretAccessKey":"',
  ])
    assert.equal(cleanFileText(text, NO_LOGINS), text)
})

test('text that only resembles a credential shape is kept byte for byte', () => {
  for (const text of [
    'see https://app-a.example.test:8443/@scope/pkg?to=a@b.test and http://localhost:3000/a',
    'http://localhost:3000\\nmail bob@example.test, git@host.example.test:team/app.git',
    'https://reader@host.example.test/x and postgres://svc:[login]@db/app',
    'the risk-assessment-for-every-tenant and task-list-of-the-whole-team, sk-short',
    '-----BEGIN CERTIFICATE-----\nMIIC\n',
    'opaque q7Zk2mX9vB4nR8tL1wY6cD3fG5hJ0pSa',
    'got {"name":"Content-Type","value":"text/html"} ok',
    '[{"name": "Accept", "value": "*/*"}, {"name": "Cookie policy", "value": "strict"}]',
    '{"out": "{ \\"name\\": \\"plan\\", \\"value\\": 1.0 }"}',
  ])
    assert.equal(cleanFileText(text, NO_LOGINS), text)
})

test('every header the shared redactor calls sensitive is cleaned in pairs and lists', () => {
  const clean = (text: string) => cleanFileText(text, NO_LOGINS)
  for (const name of ['X-Auth-Token', 'X-CSRF-Token', 'x-session-id', 'X-Webhook-Secret']) {
    const pair = { name, value: EDGE }
    const flipped = { value: EDGE, name }
    const list = { [name]: [EDGE], n: ['kept'] }
    for (const json of [pair, flipped, list].map(value => JSON.stringify(value))) {
      const kept = json.replace(EDGE, '[redacted]')
      assert.equal(clean(json), kept)
      assert.equal(clean(`got ${json} ok`), `got ${kept} ok`)
      for (const text of writtenForms(json)) assertEdgeClean(clean(text))
    }
    // Escaped as in a shell script, over several lines, and cut before the value ends.
    const escaped = JSON.stringify(JSON.stringify(pair, null, 2))
    assert.equal(clean(`got ${escaped} ok`), `got ${escaped.replace(EDGE, '[redacted]')} ok`)
    assertEdgeClean(clean(`got ${escaped.slice(0, escaped.indexOf(EDGE) + EDGE.length)}`))
    // Inside the value of a harmless pair.
    const outer = JSON.stringify({ name: 'body', value: JSON.stringify(pair) })
    assert.equal(clean(`got ${outer} ok`), `got ${outer.replace(EDGE, '[redacted]')} ok`)
  }
})

test('shapes the shared redactor owns are cleaned under a repeated key too', () => {
  const clean = (text: string) => cleanFileText(text, NO_LOGINS)
  // The parser keeps only the last of two equal keys, so the first shows in the original text alone.
  for (const text of [`postgres://svc:${PASSWORD}@h/a`, `x\\n${PROVIDER_KEY}`, 'k ' + CUT_KEY])
    assertClean(clean(`{"a":${JSON.stringify(text)},"a":"x"}`))
  assert.equal(clean(`curl -H "Cookie: a=${EDGE}" /x`), 'curl -H "[redacted]" /x')
  assert.equal(clean('key sk-team-a1b2c3d4-e5f6g7h8i9 used'), 'key [redacted] used')
})

test('a login that is JSON itself is replaced inside a saved text', () => {
  const login = '{"id":"planted-json","pin":"73915"}'
  const cleaner = { ...NO_LOGINS, secrets: [{ value: login, placeholder: '[login]' }] }
  assert.equal(cleanText(JSON.stringify({ said: login }), cleaner), '{"said":"[login]"}')
  // The names inside a header pair's value are cleaned too, though everything they name is hidden.
  assert.equal(
    cleanText(JSON.stringify({ name: 'Cookie', value: { [login]: { a: 1 } } }), cleaner),
    '{"name":"Cookie","value":{"[login]":{"a":"[redacted]"}}}',
  )
})

const DEPTH = 50_000
const DEEP_CLEANER = {
  secrets: [{ value: LOGIN, placeholder: '[login]' }],
  isOwnId: (value: string) => value === 'own-session',
}
const deepList = (leaf: string): string =>
  `{"amountCents":1,"x":${'['.repeat(DEPTH)}${leaf}${']'.repeat(DEPTH)}}`
const deepObject = (leaf: string): string => '{"k":'.repeat(DEPTH) + leaf + '}'.repeat(DEPTH)

/** Compared without `assert.equal`, whose diff of two texts this long takes minutes. */
function assertSameText(actual: string, expected: string, label: string): void {
  assert.ok(actual === expected, `${label}: got ${actual.length} chars …${actual.slice(-40)}`)
}

test('JSON nested 50,000 levels deep is cleaned to its last level, and kept byte for byte when clean', () => {
  const secretLeaf = `{"said":"${LOGIN}","password":"${EDGE}","token":[["${EDGE}",7]],"n":1}`
  const cleanLeaf =
    '{"said":"[login]","password":"[redacted]","token":[["[redacted]","[redacted]"]],"n":1}'
  for (const nest of [deepList, deepObject]) {
    for (const [leaf, kept] of [
      [`"${LOGIN}"`, '"[login]"'],
      [secretLeaf, cleanLeaf],
    ] as const) {
      assertSameText(cleanText(nest(leaf), DEEP_CLEANER), nest(kept), nest.name)
      assertSameText(cleanFileText(nest(leaf), DEEP_CLEANER), nest(kept), nest.name)
      // A line end after it, and one inside: indented, this would be longer than any string can be.
      for (const text of [`${nest(leaf)}\n`, nest(leaf).replace('{', '{\n')])
        assertSameText(cleanFileText(text, DEEP_CLEANER), nest(kept), nest.name)
    }
    for (const text of [nest(''), nest('"kept"'), `${nest('"kept"')}\n`])
      assertSameText(cleanFileText(text, DEEP_CLEANER), text, nest.name)
  }
})

test('a credential key, header pair or cookie list holding 50,000 levels is cleaned to its last level', () => {
  const held = (leaf: string): string => '['.repeat(DEPTH) + leaf + ']'.repeat(DEPTH)
  for (const wrap of [
    (item: string) => `{"password":${item},"n":1}`,
    (item: string) => `{"name":"Authorization","value":${item}}`,
    (item: string) => `{"value":${item},"name":"Cookie"}`,
  ])
    assertSameText(
      cleanText(wrap(held(`"${EDGE}",5`)), DEEP_CLEANER),
      wrap(held('"[redacted]","[redacted]"')),
      wrap('…'),
    )
})

test('every rule cleans a value nested 50,000 levels deep exactly as it does a shallow one', () => {
  for (const value of [
    ...HEADER_PAIRS,
    { value: EDGE, name: 'X-Api-Key' },
    { name: 'Accept', value: 'kept' },
    { cookies: [{ name: 'theme', value: EDGE, path: '/' }, 'text', { name: 'a', value: '' }] },
    { password: EDGE, api_key: 12345, token: { a: [EDGE, null, true] }, credentials: [] },
    { sessionId: 'own-session', session_id: 'not-ours-123' },
    { [LOGIN]: LOGIN, said: JSON.stringify({ stdout: `sent ${LOGIN}`, password: EDGE }) },
    { url: `postgres://svc:${PASSWORD}@h/a`, key: PROVIDER_KEY, n: -1.5e-7, t: true, z: null },
    { o: {}, l: [], '': 'é\u2028"\\', 7: 'number-like key' },
  ]) {
    const json = JSON.stringify(value)
    const shallow = cleanText(json, DEEP_CLEANER)
    for (const secret of [LOGIN, EDGE, ...PLANTED]) assert.ok(!shallow.includes(secret), shallow)
    for (const nest of [deepList, deepObject])
      assertSameText(cleanText(nest(json), DEEP_CLEANER), nest(shallow), json)
  }
})

test('cleaned JSON is written as the built-in writer does, indented when the text had lines', () => {
  const value = {
    said: LOGIN,
    o: {},
    l: [],
    n: [1, [null, { 'é"': -0.5 }]],
    ['__proto__']: { a: 'x' },
  }
  const expected = { ...value, said: '[login]' }
  assert.equal(cleanText(JSON.stringify(value), DEEP_CLEANER), JSON.stringify(expected))
  assert.equal(
    cleanText(JSON.stringify(value, null, 4), DEEP_CLEANER),
    JSON.stringify(expected, null, 2),
  )
})

test('a database cell of JSON nested 50,000 levels deep does not stop a run from being collected', t => {
  const f = fixture(t)
  const db = new DatabaseSync(join(f.data, 'agent-sessions', `${f.sessionId}.sqlite`))
  db.exec('CREATE TABLE bodies (body TEXT)')
  db.prepare('INSERT INTO bodies VALUES (?), (?)').run(deepList(''), deepList(`"${LOGIN}"`))
  db.close()
  assert.equal(collectRun(f.request).status, 'collected')
  const copy = join(f.dest, 'runs', f.runId, 'agent-sessions', `${f.sessionId}.sqlite`)
  const copied = openReadOnlySqlite(copy)
  const [kept, cleaned] = copied.prepare('SELECT body FROM bodies ORDER BY rowid').all()
  copied.close()
  assertSameText(String(kept!.body), deepList(''), 'kept')
  assert.ok(!String(cleaned!.body).includes(LOGIN))
  assert.ok(String(cleaned!.body).startsWith('{"amountCents":1,"x":[[['))
})

test('the command reports each outcome and its exit code', t => {
  const f = fixture(t)
  const run = (...args: string[]) =>
    spawnSync(process.execPath, [CLI, ...args], {
      encoding: 'utf8',
      env: { ...process.env, KOVO_TMPDIR: f.request.workRoot },
    })
  const args = ['--source', f.source, '--dest', f.dest, '--from', 'worker-1', '--cost-usd', '0.41']
  const first = run(...args, '--json')
  assert.equal(first.status, 0, first.stderr)
  assert.equal(JSON.parse(first.stdout).status, 'collected')
  assert.equal(readManifest(f.dest).runs[f.runId]?.costUsd, 0.41)
  const second = run(...args)
  assert.equal(second.status, 0)
  assert.match(second.stdout, /^already collected /)
  assert.equal(run('--source', f.source).status, 2)

  const running = fixture(t, { status: 'running' })
  const refused = run('--source', running.source, '--dest', running.dest, '--from', 'worker-1')
  assert.equal(refused.status, 1)
  assert.match(refused.stderr, /^refused: the run is not finished/)
})
