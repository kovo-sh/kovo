/**
 * INSPECT-W12 S4: read-only `kovo inspect` CLI + `kovo inspect serve`.
 *
 *   1. `new Store(dir, { readOnly: true })` writes nothing: no mtime change, no `-wal` / `-shm`, no process lock, and
 *      every write attempt fails with SQLITE_READONLY.
 *   2. Real process `scripts/cli.ts inspect <summary|timeline|turn|tool-call|why|exchange|diff> --json` prints the
 *      `{ result, overlay }` JSON contract; `inspect export` is not registered (usage exit 8).
 *   3. `--overlay <path>` is a Zod-validated `AnnotationOverlayV1` returned under `overlay` only: `result` is never
 *      patched, malformed overlays fail closed (usage exit 8), and no file is touched.
 *   4. `inspect serve` binds `127.0.0.1` only (refuses `0.0.0.0` / `localhost`), serves the read-only React UI at `/` and
 *      `/api/inspect/*` (scratch sidecars auto-discovered at `<data-dir>/scratch`), refuses writes and foreign `Host`
 *      headers, and leaves every file untouched.
 *   5. Every CLI / serve run leaves each SQLite file SHA-256-identical and creates no `-wal` / `-shm` file.
 */
import assert from 'node:assert/strict'
import type { ChildProcess } from 'node:child_process'
import { createHash, randomUUID } from 'node:crypto'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { request } from 'node:http'
import { tmpdir } from 'node:os'
import type { Readable } from 'node:stream'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { newRun } from '../src/domain.ts'
import { spawnDisposable } from './helpers/disposable.ts'
import { Store } from '../src/server/store.ts'

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url))
/** `scripts/cli.ts`'s shebang flags (`hardenCliProcess` refuses to start without them). */
const CLI_NODE_FLAGS = [
  '--disable-proto=delete',
  '--enable-experimental-regexp-engine-on-excessive-backtracks',
  '--regexp-backtracks-before-fallback=10000',
]
const ORIGIN = 'https://app.inspect-s4.example'
/**
 * The parallel spawns below opt out of failing on the wall-clock 50 ms linear-regexp startup probe
 * (`cli-process-hardening.ts`), which flakes under a loaded runner; every spawn still carries `CLI_NODE_FLAGS`.
 */
const PROBE_OPT_OUT = { KOVO_ALLOW_UNHARDENED_NODE_FOR_TEST: '1' } as const

interface Fixture {
  readonly dir: string
  readonly dataDir: string
  readonly scratchDir: string
  readonly runId: string
  readonly sessionId: string
}

function insertExchange(
  db: DatabaseSync,
  f: { runId: string; workerId: string },
  id: string,
  status: number,
  persona: string,
): void {
  db.prepare(`INSERT INTO broker_exchanges (id, run_id, assignment_id, scope_revision, origin, final_origin, redirect_origins, method,
    path_and_query, persona_handle, status, media_type, req_headers, resp_headers, body_preview, body_artifact_id, body_sha256,
    duration_ms, created_at) VALUES (?, ?, ?, 0, ?, ?, '[]', 'GET', '/api/notes/n1', ?, ?, 'application/json', '{}', ?, ?, NULL, ?, 7, ?)`).run(
    id,
    f.runId,
    f.workerId,
    ORIGIN,
    ORIGIN,
    persona,
    status,
    JSON.stringify({ 'x-id': id }),
    `{"id":"${id}"}`,
    id,
    Date.now(),
  )
}

function fixture(t: { after(fn: () => void): void }): Fixture {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-inspect-s4-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const dataDir = join(dir, 'data')
  const store = new Store(dataDir)
  let runId: string, workerId: string, sessionId: string
  try {
    const project = store.createProject({
      requestId: randomUUID(),
      name: 'inspect',
      seeds: [ORIGIN],
      environment: 'public',
    })
    const run = store.run(
      store.createRun(
        newRun.parse({
          requestId: randomUUID(),
          projectId: project.id,
          goal: 'inspect',
          capabilityTier: 2,
        }),
      ).id,
    )
    const worker = store.makeWorker(run, 'investigation', run.candidates[0], 'inspect', 'test')
    store.event(run.id, 'inspect.fixture', 'fixture event', { n: 1 })
    runId = run.id
    workerId = worker.id
    sessionId = worker.sessionId
  } finally {
    store.close()
  }
  const db = new DatabaseSync(join(dataDir, 'kovo.sqlite'))
  insertExchange(db, { runId, workerId }, 'ex-a', 200, 'alice')
  insertExchange(db, { runId, workerId }, 'ex-b', 403, 'mallory')
  db.close()
  const sessionPath = join(dataDir, 'agent-sessions', `${sessionId}.sqlite`)
  mkdirSync(join(dataDir, 'agent-sessions'), { recursive: true })
  const sdb = new DatabaseSync(sessionPath)
  sdb.exec(
    'PRAGMA journal_mode = WAL; CREATE TABLE entries (id TEXT PRIMARY KEY, commit_seq INTEGER NOT NULL, record TEXT NOT NULL)',
  )
  const assistant = {
    role: 'assistant',
    timestamp: 1000,
    model: 'm',
    content: [
      { type: 'text', text: 'hello' },
      { type: 'toolCall', id: 'call-1', name: 'bash', arguments: { command: 'ls' } },
    ],
  }
  sdb
    .prepare('INSERT INTO entries (id, commit_seq, record) VALUES (?, ?, ?)')
    .run('e1', 1, JSON.stringify({ model: [assistant] }))
  sdb.close()
  // `<data-dir>/scratch`: auto-discovered by every inspect query (and passed explicitly via `--scratch` below).
  const scratchDir = join(dataDir, 'scratch')
  mkdirSync(join(scratchDir, 'exchanges'), { recursive: true })
  mkdirSync(join(scratchDir, 'browser'), { recursive: true })
  writeFileSync(join(scratchDir, 'browser', 'v1.jsonl'), '{"url":"/api/notes/n1"}\n')
  writeFileSync(
    join(scratchDir, 'browser', 'v1.meta.json'),
    JSON.stringify({
      visitId: 'v1',
      har: '/kovo-scratch/browser/v1.jsonl',
      frames: 1,
      exchangeIds: ['ex-a'],
    }),
  )
  writeFileSync(
    join(scratchDir, 'exchanges', 'r1-e1.meta.json'),
    JSON.stringify({ exchangeId: 'ex-a' }),
  )
  writeFileSync(
    join(scratchDir, 'exchanges', 'r1.call.json'),
    JSON.stringify({ toolCallId: 'call-1', sessionId }),
  )
  return { dir, dataDir, scratchDir, runId, sessionId }
}

/** Every file under `dir` with its mtime + size (sidecar creation or any write shows up as a diff). */
function fileStates(dir: string): Record<string, string> {
  const out: Record<string, string> = {}
  for (const entry of readdirSync(dir, { recursive: true, withFileTypes: true })) {
    if (!entry.isFile()) continue
    const path = join(entry.parentPath, entry.name)
    const st = statSync(path)
    out[path] = `${st.mtimeMs}:${st.size}`
  }
  return out
}

/** SHA-256 of every SQLite file under `dir` plus every `-wal` / `-shm` / `-journal` sidecar present. */
function sqliteState(dir: string): { digests: Record<string, string>; sidecars: string[] } {
  const digests: Record<string, string> = {}
  const sidecars: string[] = []
  for (const entry of readdirSync(dir, { recursive: true, withFileTypes: true })) {
    if (!entry.isFile()) continue
    const path = join(entry.parentPath, entry.name)
    if (/-(wal|shm|journal)$/.test(entry.name)) sidecars.push(path)
    else if (entry.name.endsWith('.sqlite'))
      digests[path] = createHash('sha256').update(readFileSync(path)).digest('hex')
  }
  return { digests, sidecars }
}

/** Assert every SQLite file kept its SHA-256 and no `-wal` / `-shm` sidecar appeared. */
function assertSqliteUntouched(before: ReturnType<typeof sqliteState>, dir: string): void {
  assert.ok(Object.keys(before.digests).length >= 2, 'run DB + session DB are hashed')
  assert.deepEqual(before.sidecars, [], 'fixture closes cleanly (no sidecars before)')
  const after = sqliteState(dir)
  assert.deepEqual(after.digests, before.digests, 'SQLite files are SHA-256-identical')
  assert.deepEqual(after.sidecars, [], 'no -wal / -shm / -journal file was created')
}

interface CliResult {
  readonly code: number | null
  readonly stdout: string
  readonly stderr: string
}

type TestHost = { after(fn: () => void | Promise<void>): void }

/** The child's piped stdout / stderr (`stdio: ['ignore', 'pipe', 'pipe']`). */
function pipes(child: ChildProcess): { readonly out: Readable; readonly err: Readable } {
  assert.ok(child.stdout && child.stderr, 'stdout and stderr are piped')
  return { out: child.stdout, err: child.stderr }
}

function cli(t: TestHost, f: Fixture, args: readonly string[]): Promise<CliResult> {
  return new Promise((resolveRun, rejectRun) => {
    const { child } = spawnDisposable(
      t,
      process.execPath,
      [...CLI_NODE_FLAGS, 'scripts/cli.ts', 'inspect', ...args, '--data-dir', f.dataDir],
      {
        cwd: REPO_ROOT,
        env: { ...process.env, KOVO_DATA_DIR: f.dataDir, NODE_ENV: 'test', ...PROBE_OPT_OUT },
        stdio: ['ignore', 'pipe', 'pipe'],
      },
    )
    let stdout = ''
    let stderr = ''
    const { out, err } = pipes(child)
    out.on('data', chunk => (stdout += chunk))
    err.on('data', chunk => (stderr += chunk))
    child.once('error', rejectRun)
    child.once('close', code => resolveRun({ code, stdout, stderr }))
  })
}

test('Store({ readOnly: true }) reads without touching any file, takes no lock, and refuses writes', t => {
  const f = fixture(t)
  assert.equal(existsSync(join(f.dataDir, 'kovo.sqlite-wal')), false)
  const store = new Store(f.dataDir, { readOnly: true })
  try {
    assert.equal(store.readOnly, true)
    assert.equal(store.run(f.runId).id, f.runId)
    assert.ok(store.workspaceSummary().projects.length >= 1)
    assert.deepEqual(store.migrationReport.applied, [])
    assert.throws(() => store.client.exec('CREATE TABLE inspect_probe (a)'), /readonly|read-only/i)
    // No process lock: a writable owner can still open the data dir while inspect reads it.
    const writer = new Store(f.dataDir, { autoRecover: false })
    writer.close()
  } finally {
    store.close()
  }
  const reread = new Store(f.dataDir, { readOnly: true })
  reread.close()
  assert.ok(
    !existsSync(join(f.dataDir, 'kovo.sqlite-wal')) &&
      !existsSync(join(f.dataDir, 'kovo.sqlite-shm')),
  )
})

test('read-only Store leaves kovo.sqlite, process lock, and sidecars byte-for-byte untouched', t => {
  const f = fixture(t)
  const before = fileStates(f.dataDir)
  const store = new Store(f.dataDir, { readOnly: true })
  store.run(f.runId)
  store.close()
  assert.deepEqual(fileStates(f.dataDir), before)
})

test('kovo inspect <query> --json: real-process JSON contract, zero file mutation, no export subcommand', async t => {
  const f = fixture(t)
  const before = fileStates(f.dataDir)
  const sqlite = sqliteState(f.dataDir)
  const [summary, timeline, turn, why, exchange, diff, missing, exported, toolCall, badScratch] =
    await Promise.all([
      cli(t, f, ['summary', f.runId, '--json']),
      cli(t, f, ['timeline', f.runId, '--json']),
      cli(t, f, ['turn', f.sessionId, '1', '--json']),
      cli(t, f, ['why', f.runId, '--json']),
      cli(t, f, ['exchange', f.runId, 'ex-a', '--scratch', f.scratchDir, '--json']),
      cli(t, f, ['diff', f.runId, 'ex-a', 'ex-b', '--json']),
      cli(t, f, ['summary', 'run-does-not-exist', '--json']),
      cli(t, f, ['export', f.runId]),
      cli(t, f, ['tool-call', f.sessionId, 'call-1', '--json']),
      cli(t, f, ['summary', f.runId, '--scratch', join(f.dir, 'no-such-scratch')]),
    ])
  for (const r of [summary, timeline, turn, why, exchange, diff, toolCall])
    assert.equal(r.code, 0, r.stderr)
  const result = (r: CliResult) => {
    const body = JSON.parse(r.stdout)
    assert.deepEqual(body.overlay, { kind: 'none' })
    return body.result
  }

  const s = result(summary)
  assert.equal(s.kind, 'found')
  assert.equal(s.value.runId, f.runId)
  assert.equal(s.value.counts.exchanges, 2)
  const tl = result(timeline)
  assert.ok(Array.isArray(tl) && tl.some((e: { kind: string }) => e.kind === 'inspect.fixture'))
  const tn = result(turn)
  assert.equal(tn.kind, 'found')
  assert.deepEqual(tn.value.text, ['hello'])
  assert.equal(tn.value.toolCalls[0].id, 'call-1')
  const w = result(why)
  assert.equal(w.runId, f.runId)
  assert.equal(w.snapshots, 0)
  const ex = result(exchange)
  assert.equal(ex.record.kind, 'found')
  assert.equal(ex.record.value.status, 200)
  assert.equal(ex.rounds[0].kind, 'linked')
  assert.equal(ex.rounds[0].toolCallId, 'call-1')
  const tc = result(toolCall)
  assert.equal(tc.turn.kind, 'found', 'tool call joins its turn')
  assert.deepEqual(
    tc.rounds.map((r: { round: number }) => r.round),
    [1],
    'auto-discovered <data-dir>/scratch',
  )
  assert.deepEqual(
    tc.visits.map((v: { visitId: string }) => v.visitId),
    ['v1'],
  )
  const d = result(diff)
  assert.equal(d.kind, 'found')
  assert.deepEqual(d.value.status, { a: 200, b: 403, same: false })

  assert.equal(missing.code, 1)
  assert.deepEqual(JSON.parse(missing.stdout), {
    result: { kind: 'not_found', id: 'run-does-not-exist' },
    overlay: { kind: 'none' },
  })
  assert.equal(badScratch.code, 8)
  assert.match(badScratch.stderr, /--scratch .*no-such-scratch: not a directory/)
  assert.equal(exported.code, 8, 'export is not a registered subcommand (usage exit)')
  assert.equal(exported.stdout, '')
  assert.match(
    exported.stderr,
    /unknown subcommand "export" \(expected runs\|summary\|timeline\|turn\|tool-call\|why\|exchange\|diff\|serve\)/,
  )

  assert.deepEqual(fileStates(f.dataDir), before, 'inspect queries never write the data dir')
  assertSqliteUntouched(sqlite, f.dataDir)
})

/** A valid `AnnotationOverlayV1` whose fields would collide with scan facts if it were ever merged in. */
const ANNOTATION = {
  schemaVersion: 1,
  label: 'nightly triage',
  expectedTargets: [{ method: 'GET', pathAndQuery: '/api/notes/n1', origin: ORIGIN }],
  findingLabels: { 'finding-1': { verdict: 'false_positive', note: 'status: overlay-status' } },
  compareBundlePath: 'bundles/prior.json',
} as const

test('kovo inspect --overlay: validated AnnotationOverlayV1 rides under `overlay`, never patches the result', async t => {
  const f = fixture(t)
  const overlayPath = join(f.dir, 'overlay.json')
  writeFileSync(overlayPath, JSON.stringify(ANNOTATION))
  const before = { ...fileStates(f.dataDir), ...fileStates(f.dir) }
  const sqlite = sqliteState(f.dataDir)
  const [annotated, plain, human] = await Promise.all([
    cli(t, f, ['summary', f.runId, '--json', '--overlay', overlayPath]),
    cli(t, f, ['summary', f.runId, '--json']),
    cli(t, f, ['summary', f.runId, '--overlay', overlayPath]),
  ])
  assert.equal(annotated.code, 0, annotated.stderr)
  const a = JSON.parse(annotated.stdout)
  const p = JSON.parse(plain.stdout)
  assert.deepEqual(Object.keys(a).sort(), ['overlay', 'result'])
  assert.deepEqual(a.overlay, { kind: 'annotation', path: overlayPath, annotation: ANNOTATION })
  assert.deepEqual(p.overlay, { kind: 'none' })
  assert.deepEqual(a.result, p.result, 'scan facts are byte-identical with and without the overlay')
  assert.equal(a.result.value.goal, 'inspect')
  assert.notEqual(a.result.value.status, 'overlay-status')
  assert.equal(human.code, 0, human.stderr)
  assert.match(human.stdout, /label: nightly triage/)
  assert.deepEqual(
    { ...fileStates(f.dataDir), ...fileStates(f.dir) },
    before,
    'overlay never touches DB, sidecars, or itself',
  )
  assertSqliteUntouched(sqlite, f.dataDir)

  const malformed: Record<string, unknown> = {
    'legacy-merge-patch': { [`/api/inspect/runs/${f.runId}/summary`]: { value: { status: 'x' } } },
    'wrong-version': { ...ANNOTATION, schemaVersion: 2 },
    'unknown-key': { ...ANNOTATION, status: 'overlay-status' },
    'missing-targets': { schemaVersion: 1 },
    'bad-method': { ...ANNOTATION, expectedTargets: [{ method: 'get', pathAndQuery: '/x' }] },
    'bad-verdict': { ...ANNOTATION, findingLabels: { f: { verdict: 'maybe' } } },
  }
  const refused = await Promise.all(
    Object.entries(malformed).map(([name, body]) => {
      const path = join(f.dir, `${name}.json`)
      writeFileSync(path, JSON.stringify(body))
      return cli(t, f, ['summary', f.runId, '--overlay', path])
    }),
  )
  for (const [i, r] of refused.entries()) {
    assert.equal(r.code, 8, Object.keys(malformed)[i])
    assert.equal(r.stdout, '')
    assert.match(r.stderr, /not an AnnotationOverlayV1/)
  }
})

test('kovo inspect serve refuses every non-127.0.0.1 bind host', async t => {
  const f = fixture(t)
  const before = fileStates(f.dataDir)
  const results = await Promise.all(
    ['0.0.0.0', 'localhost', '::', '192.168.1.10'].map(host =>
      cli(t, f, ['serve', '--host', host, '--port', '0']),
    ),
  )
  for (const r of results) {
    assert.equal(r.code, 8, r.stderr)
    assert.match(r.stderr, /binds 127\.0\.0\.1 only; refusing --host/)
    assert.doesNotMatch(r.stdout, /listening/)
  }
  assert.deepEqual(fileStates(f.dataDir), before)
})

function rawGet(
  url: string,
  path: string,
  host: string,
  method = 'GET',
): Promise<{ status: number; body: string }> {
  return new Promise((resolveGet, rejectGet) => {
    const req = request(new URL(path, url), { method, headers: { host } }, res => {
      let body = ''
      res.on('data', chunk => (body += chunk))
      res.on('end', () => resolveGet({ status: res.statusCode ?? 0, body }))
    })
    req.once('error', rejectGet)
    req.end()
  })
}

test('kovo inspect serve: 127.0.0.1-only read-only API with capabilities and in-memory overlay', async t => {
  const f = fixture(t)
  const overlayPath = join(f.dir, 'overlay.json')
  writeFileSync(overlayPath, JSON.stringify(ANNOTATION))
  const before = { ...fileStates(f.dataDir), ...fileStates(f.dir) }
  const sqlite = sqliteState(f.dataDir)
  const { child } = spawnDisposable(
    t,
    process.execPath,
    [
      ...CLI_NODE_FLAGS,
      'scripts/cli.ts',
      'inspect',
      'serve',
      '--port',
      '0',
      '--data-dir',
      f.dataDir,
      '--overlay',
      overlayPath,
      '--ui-build',
      join(f.dir, 'no-build'),
    ],
    {
      cwd: REPO_ROOT,
      env: { ...process.env, KOVO_DATA_DIR: f.dataDir, NODE_ENV: 'test', ...PROBE_OPT_OUT },
      stdio: ['ignore', 'pipe', 'pipe'],
    },
  )
  let stderr = ''
  const { out, err } = pipes(child)
  err.on('data', chunk => (stderr += chunk))
  const exited = new Promise<number | null>(resolveExit => child.once('close', resolveExit))
  const url = await new Promise<string>((resolveUrl, rejectUrl) => {
    let stdout = ''
    out.on('data', chunk => {
      stdout += chunk
      const found = /listening on (http:\/\/127\.0\.0\.1:\d+)/.exec(stdout)
      if (found) resolveUrl(found[1]!)
    })
    void exited.then(code =>
      rejectUrl(new Error(`serve exited ${code} before listening: ${stderr}`)),
    )
  })
  const host = new URL(url).host

  const caps = await rawGet(url, '/api/inspect/capabilities', host)
  assert.equal(caps.status, 200)
  const capsBody = JSON.parse(caps.body)
  assert.equal(capsBody.devMode, true)
  assert.equal(capsBody.mode, 'inspect-serve')
  assert.equal(capsBody.readOnly, true)
  assert.equal(capsBody.host, '127.0.0.1')
  assert.deepEqual(capsBody.overlay, {
    kind: 'overlay',
    path: overlayPath,
    keys: Object.keys(ANNOTATION),
  })
  assert.deepEqual(capsBody.scratch, { kind: 'scratch', roots: [f.scratchDir] })

  // The React UI (`inspect-ui-host.ts`, covered by tests/inspect-s5-ui-dev-gate.test.ts) needs a build; without one
  // its routes answer 503 with the rebuild command while the JSON API keeps serving.
  const page = await rawGet(url, '/', host)
  assert.equal(page.status, 503)
  assert.match(page.body, /npm run build/)

  const summary = JSON.parse((await rawGet(url, `/api/inspect/runs/${f.runId}/summary`, host)).body)
  assert.deepEqual(summary.overlay.annotation, ANNOTATION)
  assert.equal(summary.result.value.runId, f.runId)
  assert.notEqual(summary.result.value.status, 'overlay-status')
  const workspace = await rawGet(url, '/api/inspect/workspace', host)
  assert.equal(workspace.status, 200)
  assert.ok(JSON.parse(workspace.body).result.projects.length >= 1)
  const diff = await rawGet(url, `/api/inspect/runs/${f.runId}/diff/ex-a/ex-b`, host)
  assert.equal(JSON.parse(diff.body).result.value.status.b, 403)
  // `<data-dir>/scratch` is auto-discovered: S2/S3 sidecars (rounds, visits) resolve over HTTP.
  const joined = JSON.parse(
    (await rawGet(url, `/api/inspect/runs/${f.runId}/exchanges/ex-a`, host)).body,
  )
  assert.deepEqual(
    [joined.result.rounds[0].toolCallId, joined.result.visits[0].visitId],
    ['call-1', 'v1'],
  )
  const call = await rawGet(url, `/api/inspect/sessions/${f.sessionId}/tool-calls/call-1`, host)
  assert.equal(call.status, 200)
  assert.deepEqual(
    JSON.parse(call.body).result.visits.map((v: { visitId: string }) => v.visitId),
    ['v1'],
  )
  const noCall = `/api/inspect/sessions/${f.sessionId}/tool-calls/call-missing`
  assert.equal((await rawGet(url, noCall, host)).status, 404)
  assert.equal((await rawGet(url, `/api/inspect/runs/${f.runId}/exchanges/nope`, host)).status, 404)
  assert.equal((await rawGet(url, '/api/inspect/sessions/..%2F..%2Fetc/turns/1', host)).status, 400)
  assert.equal((await rawGet(url, '/api/inspect/capabilities', host, 'POST')).status, 405)
  assert.equal(
    (await rawGet(url, '/api/inspect/capabilities', 'attacker.example')).status,
    421,
    'DNS-rebinding Host refused',
  )

  child.kill('SIGTERM')
  assert.equal(await exited, 0, stderr)
  assert.deepEqual(
    { ...fileStates(f.dataDir), ...fileStates(f.dir) },
    before,
    'serve never writes the data dir or overlay',
  )
  assertSqliteUntouched(sqlite, f.dataDir)
})

test('normal kovo serve never wires inspect mode or capabilities', () => {
  const serve = readFileSync(join(REPO_ROOT, 'scripts/serve.ts'), 'utf8')
  assert.equal(serve.includes('inspect-serve'), false)
  assert.equal(serve.includes('/api/inspect'), false)
  assert.equal(serve.includes('initializeInspect'), false)
})
