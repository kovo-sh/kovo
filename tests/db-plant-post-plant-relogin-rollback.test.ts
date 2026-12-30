/**
 * D4: `kovo-db-plant --auto --plant` post-plant re-login liveness and rollback (Rung 1, hermetic, `$0`, < 5s).
 *
 * Real process: `scripts/kovo-db-plant.mts --auto --plant` over a PATH `docker` shim (node:sqlite) and a 127.0.0.1 app
 * whose current-user readback (`--whoami-path`) reads the SAME lab DB file. The app's synthetic invariant (a user
 * holding more than `limit` notes cannot sign in) lets a test choose whether the plant breaks a session:
 *   - the plant breaks one persona's session: every planted row is deleted again (the DB equals its seed), the bundle
 *     is written unchanged, the stderr diagnostic names the persona and the rollback, exit 1;
 *   - re-login stays live: the planted rows and bundle markers are kept, the report lists each persona `live`;
 *   - a persona whose readback was never `2xx` before the plant is `unchecked`, never a rollback trigger.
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
const USER_ID: Record<Handle, number> = { tenant_a_member: 1, tenant_b_member: 2 }
const EMAIL: Record<Handle, string> = {
  tenant_a_member: 'ana@lab.test',
  tenant_b_member: 'ben@lab.test',
}

const root = mkdtempSync(join(tmpdir(), 'kovo-db-plant-relogin-'))
after(() => rmSync(root, { recursive: true, force: true }))

function seedLabDb(file: string): void {
  const db = new DatabaseSync(file)
  db.exec(`
    CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT NOT NULL UNIQUE);
    CREATE TABLE notes (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), body TEXT);
    INSERT INTO users VALUES (1, 'ana@lab.test'), (2, 'ben@lab.test');
    INSERT INTO notes VALUES (10, 1, 'ana note'), (20, 2, 'ben note');
  `)
  db.close()
}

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

/** Per-persona note ceiling of the app's sign-in invariant (`null`: no ceiling; `0`: never signed in). */
type Limits = Record<Handle, number | null>

async function startApp(t: TestContext, dbFile: string, limits: Limits): Promise<string> {
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const handle = (Object.keys(COOKIES) as Handle[]).find(h => COOKIES[h] === req.headers.cookie)
    if (req.url !== '/session/current' || handle === undefined) {
      res.writeHead(401).end()
      return
    }
    const db = new DatabaseSync(dbFile)
    const row = db.prepare('SELECT count(*) AS n FROM notes WHERE user_id = ?').get(USER_ID[handle])
    db.close()
    const limit = limits[handle]
    if (limit !== null && Number(row?.['n']) > limit) {
      res.writeHead(500).end()
      return
    }
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(JSON.stringify({ user: { email: EMAIL[handle] } }))
  })
  return listener.origin
}

async function runPlant(t: TestContext, limits: Limits) {
  const dir = mkdtempSync(join(root, 'cli-'))
  const dbFile = join(dir, 'lab.sqlite')
  seedLabDb(dbFile)
  installDockerShim(dir, dbFile)
  const origin = await startApp(t, dbFile, limits)
  const input = join(dir, 'personas.json')
  const personas = (Object.keys(COOKIES) as Handle[]).map((handle, i) => ({
    handle,
    roleLabel: 'member',
    tenantRef: `tenant-${'ab'[i]}`,
    authKind: 'cookie',
    originAllowlist: [origin],
    secret: COOKIES[handle],
  }))
  const bundle = JSON.stringify({ version: 1, personas })
  writeFileSync(input, bundle, { mode: 0o600 })
  chmodSync(input, 0o600)
  const out = join(dir, 'personas.out.json')
  const args = ['--auto', '--plant', '--personas', input, '--write-personas', out]
  args.push('--compose-project', 'lab', '--json')
  args.push('--whoami-path', '/session/current', '--whoami-pointer', '/user/email')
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
  const notes = db.prepare('SELECT id, user_id, body FROM notes ORDER BY id').all()
  db.close()
  const report = JSON.parse(res.stdout.trim().split('\n').at(-1) ?? '{}') as Record<string, unknown>
  return { res, out, notes, report, bundle }
}

describe('kovo-db-plant --auto --plant: post-plant re-login liveness (D4)', () => {
  test('a plant that breaks a persona session rolls every planted row back and fails closed', async t => {
    const { res, out, notes, report, bundle } = await runPlant(t, {
      tenant_a_member: 1,
      tenant_b_member: null,
    })
    assert.equal(res.status, 1, res.stdout)
    assert.match(
      res.stderr,
      /post-plant re-login failed for tenant_a_member \(status_500\); rolled back 2 planted row\(s\)/,
    )
    assert.deepEqual(report['liveness'], [
      { handle: 'tenant_a_member', kind: 'lost', reason: 'status_500' },
      { handle: 'tenant_b_member', kind: 'live' },
    ])
    assert.deepEqual(report['rollback'], { kind: 'rolled_back', rows: 2 })
    // The lab DB equals its seed again (both personas' planted rows deleted) and the bundle is unchanged.
    assert.deepEqual(
      notes.map(n => [n['id'], n['user_id'], n['body']]),
      [
        [10, 1, 'ana note'],
        [20, 2, 'ben note'],
      ],
    )
    assert.deepEqual(JSON.parse(readFileSync(out, 'utf8')), JSON.parse(bundle))
    for (const needle of [...Object.values(COOKIES), 'kovo_tc_'])
      assert.ok(!res.stdout.includes(needle) && !res.stderr.includes(needle), needle)
  })

  test('a live re-login keeps the planted rows and their bundle markers', async t => {
    const { res, out, notes, report } = await runPlant(t, {
      tenant_a_member: null,
      tenant_b_member: null,
    })
    assert.equal(res.status, 0, res.stderr)
    assert.deepEqual(report['liveness'], [
      { handle: 'tenant_a_member', kind: 'live' },
      { handle: 'tenant_b_member', kind: 'live' },
    ])
    assert.equal(notes.length, 4)
    const planted = notes.slice(2).map(n => n['body'])
    assert.deepEqual(
      loadPersonaBundleFile(out).map(e => e.canaryMarkers),
      planted.map(b => [b]),
    )
  })

  test('a persona never signed in before the plant is unchecked, never a rollback trigger', async t => {
    const { res, notes, report } = await runPlant(t, { tenant_a_member: 0, tenant_b_member: null })
    assert.equal(res.status, 0, res.stderr)
    assert.deepEqual(report['liveness'], [
      { handle: 'tenant_a_member', kind: 'unchecked' },
      { handle: 'tenant_b_member', kind: 'live' },
    ])
    // Only the signed-in persona's identity resolved, so only its row was planted (and kept).
    assert.equal(notes.length, 3)
  })
})
