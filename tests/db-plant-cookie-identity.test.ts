/**
 * `kovo-db-plant --auto` cookie-persona identity readback (Rung 1, hermetic, `$0`, < 5s, no Docker, no network).
 *
 * A cookie persona's synthetic handle (`tenant_a_member`) names no lab DB row, so before the readback every persona
 * refused `identity_unresolved` and 0 rows planted. Real process: `scripts/kovo-db-plant.mts --auto` over a PATH
 * `docker` shim (node:sqlite) and a 127.0.0.1 app whose operator-declared current-user readback
 * (`--whoami-path` + `--whoami-pointer`) answers per session cookie:
 *   - the readback-attested email replaces the handle, each persona's identity row resolves and FK-owned rows plant;
 *     the app saw ONLY each persona's own cookie, and neither the cookie nor the attested value reaches stdout;
 *   - without the readback the same bundle stays `identity_unresolved` (0 rows; `--expect-plant` exits 1);
 *   - an unmatched attested identity, a non-2xx / redirect readback, or two tenants attesting ONE user all fail
 *     closed: no row is planted for (or to) the wrong user, each failure is a typed per-persona reason;
 *   - `--whoami-path` without `--whoami-pointer` is a usage error (exit 2).
 */
import assert from 'node:assert/strict'
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { delimiter, join } from 'node:path'
import { after, describe, test, type TestContext } from 'node:test'
import { DatabaseSync } from 'node:sqlite'
import { loadPersonaBundleFile } from '../src/server/runtime/lab/persona-bundle.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { spawnAsync } from './helpers/spawn-async.ts'
import { shimArchives } from './helpers/sqlite-archives.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const CONTAINER_DB_FILE = '/srv/app/data/app.db'
const COOKIES = {
  tenant_a_member: 'sid=alpha-41c9e2',
  tenant_b_member: 'sid=bravo-8d07f3',
} as const
type Handle = keyof typeof COOKIES
const MARKER_SHAPE = /^kovo_tc_[0-9a-f]{32}$/

const root = mkdtempSync(join(tmpdir(), 'kovo-db-plant-cookie-id-'))
after(() => rmSync(root, { recursive: true, force: true }))

function seedLabDb(file: string): void {
  const db = new DatabaseSync(file)
  db.exec(`
    CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT NOT NULL UNIQUE, username TEXT NOT NULL UNIQUE);
    CREATE TABLE notes (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), body TEXT);
    INSERT INTO users VALUES (1, 'ana@lab.test', 'ana'), (2, 'ben@lab.test', 'ben');
    INSERT INTO notes VALUES (10, 1, 'ana private note'), (20, 2, 'ben private note');
  `)
  db.close()
}

/** PATH `docker` shim: `ps` lists one app container, `inspect` its SQLite URL, `exec sqlite3` runs node:sqlite. */
function installDockerShim(dir: string, dbFile: string): void {
  const shim = join(dir, 'docker')
  writeFileSync(
    shim,
    `#!/usr/bin/env node
const { DatabaseSync } = require('node:sqlite')
const argv = process.argv.slice(2)
if (argv[0] === 'ps') { process.stdout.write('ctr-app\\n'); process.exit(0) }
if (argv[0] === 'inspect') {
  process.stdout.write(JSON.stringify(['/lab-app-1', ['DATABASE_URL=sqlite://${CONTAINER_DB_FILE}'], '/srv/app']))
  process.exit(0)
}
${shimArchives([CONTAINER_DB_FILE])}
if (argv[0] !== 'exec' || argv[2] !== 'sqlite3' || argv.at(-2) !== ${JSON.stringify(CONTAINER_DB_FILE)}) process.exit(7)
const db = new DatabaseSync(${JSON.stringify(dbFile)})
const sql = argv.at(-1)
if (sql.startsWith('SELECT')) for (const row of db.prepare(sql).all()) console.log(Object.values(row)[0] ?? '')
else db.exec(sql)
db.close()
`,
  )
  chmodSync(shim, 0o755)
}

type WhoamiReply = (handle: Handle) => { status: number; body: unknown }

/** 127.0.0.1 app: `GET /session/current` answers per session cookie; records the cookie each request carried. */
async function startApp(t: TestContext, reply: WhoamiReply, seen: string[]): Promise<string> {
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const cookie = req.headers.cookie ?? ''
    seen.push(`${req.method} ${req.url} ${cookie}`)
    const handle = (Object.keys(COOKIES) as Handle[]).find(h => COOKIES[h] === cookie)
    if (req.url !== '/session/current' || handle === undefined) {
      res.writeHead(401).end()
      return
    }
    const { status, body } = reply(handle)
    res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
  })
  return listener.origin
}

async function runAuto(t: TestContext, reply: WhoamiReply | null, extra: readonly string[] = []) {
  const dir = mkdtempSync(join(root, 'cli-'))
  const dbFile = join(dir, 'lab.sqlite')
  seedLabDb(dbFile)
  installDockerShim(dir, dbFile)
  const seen: string[] = []
  const origin = reply === null ? 'http://127.0.0.1:9' : await startApp(t, reply, seen)
  const input = join(dir, 'personas.json')
  const personas = (Object.keys(COOKIES) as Handle[]).map((handle, i) => ({
    handle,
    roleLabel: 'member',
    tenantRef: `tenant-${'ab'[i]}`,
    authKind: 'cookie',
    originAllowlist: [origin],
    secret: COOKIES[handle],
  }))
  writeFileSync(input, JSON.stringify({ version: 1, personas }), { mode: 0o600 })
  chmodSync(input, 0o600)
  const out = join(dir, 'personas.out.json')
  const whoami =
    reply === null ? [] : ['--whoami-path', '/session/current', '--whoami-pointer', '/user/email']
  const args = ['--auto', '--plant', '--personas', input, '--write-personas', out]
  args.push('--compose-project', 'lab', '--json', ...whoami, ...extra)
  const res = await spawnAsync(t, process.execPath, ['scripts/kovo-db-plant.mts', ...args], {
    cwd: process.cwd(),
    env: {
      ...process.env,
      NODE_TEST_CONTEXT: '',
      PATH: `${dir}${delimiter}${process.env.PATH ?? ''}`,
      DOCKER_HOST: `unix://${join(dir, 'docker.sock')}`,
    },
    signal: t.signal,
  })
  const db = new DatabaseSync(dbFile)
  const notes = db.prepare('SELECT user_id, body FROM notes ORDER BY id').all()
  db.close()
  return { res, out, seen, notes, dbFile }
}

const reportOf = (stdout: string) =>
  JSON.parse(stdout.trim().split('\n').at(-1)!) as Record<string, unknown>
const EMAILS: Record<Handle, string> = {
  tenant_a_member: 'ana@lab.test',
  tenant_b_member: 'ben@lab.test',
}

describe('kovo-db-plant --auto: cookie persona identity from the app current-user readback', () => {
  test('readback-attested email resolves each identity row and plants FK-owned rows', async t => {
    const { res, out, seen, notes } = await runAuto(t, h => ({
      status: 200,
      body: { user: { email: EMAILS[h], id: h === 'tenant_a_member' ? 1 : 2 } },
    }))
    assert.equal(res.status, 0, res.stderr)
    const report = reportOf(res.stdout)
    assert.equal(report['outcome'], 'planted', res.stdout)
    assert.deepEqual(report['telemetry'], {
      rowsPlanted: 2,
      rowsRefused: 0,
      wave2RowsPlanted: 0,
      rowsWithCustody: 2,
      sequencesBumped: 0,
      engines: ['sqlite'],
    })
    // Both planted rows belong to a persona whose identity its own wire readback attested.
    assert.deepEqual(report['counters'], {
      'lab_db_plant.rows_owner_wire_visible': 2,
      'lab_db_plant.rows_with_custody': 2,
      'lab_db_plant.wave2_rows_planted': 0,
      'lab_db_plant.sequences_bumped': 0,
    })
    assert.deepEqual(report['whoami'], [
      { handle: 'tenant_a_member', kind: 'attested' },
      { handle: 'tenant_b_member', kind: 'attested' },
    ])
    // Each readback carried only its own persona cookie (pre-plant identity, then the post-plant re-login liveness
    // re-check); nothing credential- or identity-valued is echoed.
    assert.deepEqual(seen, [
      `GET /session/current ${COOKIES.tenant_a_member}`,
      `GET /session/current ${COOKIES.tenant_b_member}`,
      `GET /session/current ${COOKIES.tenant_a_member}`,
      `GET /session/current ${COOKIES.tenant_b_member}`,
    ])
    assert.deepEqual(report['liveness'], [
      { handle: 'tenant_a_member', kind: 'live' },
      { handle: 'tenant_b_member', kind: 'live' },
    ])
    for (const needle of [...Object.values(COOKIES), ...Object.values(EMAILS), 'kovo_tc_'])
      assert.ok(!res.stdout.includes(needle) && !res.stderr.includes(needle), needle)
    const entries = loadPersonaBundleFile(out)
    const planted = notes.slice(2)
    assert.deepEqual(
      planted.map(n => n['user_id']),
      [1, 2],
    )
    assert.deepEqual(
      entries.map(e => e.canaryMarkers),
      planted.map(n => [n['body']]),
    )
    for (const e of entries) assert.match(e.canaryMarkers[0]!, MARKER_SHAPE)
  })

  test('without the readback the synthetic handles stay identity_unresolved (0 rows, --expect-plant exit 1)', async t => {
    const { res, notes } = await runAuto(t, null, ['--expect-plant'])
    assert.equal(res.status, 1, res.stdout)
    assert.match(res.stderr, /infra_db_plant_skipped:zero_rows_planted/)
    const report = reportOf(res.stdout)
    assert.deepEqual(report['whoami'], [])
    const refusals = (report['databases'] as { identityRefusals: unknown[] }[])[0]!.identityRefusals
    assert.deepEqual(refusals, [
      { persona: 'tenant_a_member', reason: 'identity_unresolved' },
      { persona: 'tenant_b_member', reason: 'identity_unresolved' },
    ])
    assert.equal(notes.length, 2)
  })

  test('unmatched identity and a redirecting readback fail closed with typed reasons, nothing planted', async t => {
    const { res, notes } = await runAuto(t, h =>
      h === 'tenant_a_member'
        ? { status: 200, body: { user: { email: 'nobody@lab.test' } } }
        : { status: 302, body: {} },
    )
    assert.equal(res.status, 0, res.stderr)
    const report = reportOf(res.stdout)
    assert.deepEqual(report['whoami'], [
      { handle: 'tenant_a_member', kind: 'attested' },
      { handle: 'tenant_b_member', kind: 'failed', reason: 'status_302' },
    ])
    assert.deepEqual(report['telemetry'], {
      rowsPlanted: 0,
      rowsRefused: 0,
      wave2RowsPlanted: 0,
      rowsWithCustody: 0,
      sequencesBumped: 0,
      engines: ['sqlite'],
    })
    assert.equal(notes.length, 2)
  })

  test('two tenants attesting ONE user refuse both holders: never planted to the wrong user', async t => {
    const { res, notes } = await runAuto(t, () => ({
      status: 200,
      body: { user: { email: 'ana@lab.test' } },
    }))
    assert.equal(res.status, 0, res.stderr)
    const report = reportOf(res.stdout)
    const refusals = (report['databases'] as { identityRefusals: unknown[] }[])[0]!.identityRefusals
    const shared = { kind: 'cross_tenant_holder_shared', table: 'users' }
    assert.deepEqual(refusals, [
      { persona: 'tenant_a_member', reason: 'identity_shared', shared },
      { persona: 'tenant_b_member', reason: 'identity_shared', shared },
    ])
    assert.equal(notes.length, 2)
  })

  test('--whoami-path without --whoami-pointer is a usage error and never touches the bundle', async t => {
    const dir = mkdtempSync(join(root, 'usage-'))
    const input = join(dir, 'personas.json')
    writeFileSync(input, '[]', { mode: 0o600 })
    const res = await spawnAsync(
      t,
      process.execPath,
      ['scripts/kovo-db-plant.mts', '--auto', '--personas', input, '--whoami-path', '/me'],
      { cwd: process.cwd(), env: { ...process.env, NODE_TEST_CONTEXT: '' }, signal: t.signal },
    )
    assert.equal(res.status, 2)
    assert.match(res.stderr, /--whoami-path and --whoami-pointer must be given together/)
    assert.equal(readFileSync(input, 'utf8'), '[]')
  })
})
