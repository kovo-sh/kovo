/** Collecting finished runs for the run viewer (`tools/run-viewer/collect/`), between two folders on one machine. */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import {
  chmodSync,
  copyFileSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test, type TestContext } from 'node:test'
import { createProjectPersona } from '../src/server/boundary/custody/vault.ts'
import { openReadOnlySqlite } from '../src/server/storage/sqlite-read-only.ts'
import { Store } from '../src/server/store.ts'
import { collectRun, type CollectRequest } from '../tools/run-viewer/collect/collect-run.ts'
import { type ManifestEntry, readManifest } from '../tools/run-viewer/collect/manifest.ts'
import { cleanFileText, cleanText } from '../tools/run-viewer/collect/redact-copy.ts'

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
    ...{ requestId: randomUUID(), name: 'app-a', seeds: [ORIGIN], environment: 'public' },
  })
  const persona = createProjectPersona(store, {
    ...{ requestId: randomUUID(), projectId, handle: 'owner_a', roleLabel: 'Owner' },
    ...{ originAllowlist: [ORIGIN], authKind: 'bearer', secret: LOGIN, canaryMarkers: [] },
  })
  const createRun = () =>
    store.createRun({
      ...{ requestId: randomUUID(), projectId, goal: 'Check app-a', sourceMode: 'public' },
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
