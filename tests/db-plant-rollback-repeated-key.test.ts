/**
 * D4 rollback custody across databases (Rung 1, hermetic, `$0`, < 5s; post-merge P0 pmr-8bbc61e02cb7).
 *
 * Real process: `scripts/kovo-db-plant.mts --auto --plant` over a PATH `docker` shim exposing TWO lab containers whose
 * SQLite databases share one schema and seed. One run's single sequence floor base gives both the SAME planted
 * `(notes, pk)`, each with its own canary. The plant breaks a persona's session, so every planted row must be deleted
 * in BOTH databases: custody keyed only by `[table, pk]` used to delete with the other database's canary, match
 * nothing, and still report `rolled_back` while canary rows stayed in the lab DB.
 */
import assert from 'node:assert/strict'
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { delimiter, join } from 'node:path'
import { after, test } from 'node:test'
import { DatabaseSync } from 'node:sqlite'
import { listenDisposable } from './helpers/disposable.ts'
import { spawnAsync } from './helpers/spawn-async.ts'
import { shimArchives } from './helpers/sqlite-archives.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const CONTAINER_DB_FILE = '/srv/app/data/app.db'
const CONTAINERS = ['ctr-app-a', 'ctr-app-b'] as const
const COOKIE = 'sid=alpha-41c9e2'

const root = mkdtempSync(join(tmpdir(), 'kovo-db-plant-rollback-key-'))
after(() => rmSync(root, { recursive: true, force: true }))

function seedLabDb(file: string): void {
  const db = new DatabaseSync(file)
  db.exec(`
    CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT NOT NULL UNIQUE);
    CREATE TABLE notes (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), body TEXT);
    INSERT INTO users VALUES (1, 'ana@lab.test');
    INSERT INTO notes VALUES (10, 1, 'ana note');
  `)
  db.close()
}

function installDockerShim(dir: string, files: Record<string, string>): void {
  const shim = join(dir, 'docker')
  writeFileSync(
    shim,
    `#!/usr/bin/env node
const { DatabaseSync } = require('node:sqlite')
const files = ${JSON.stringify(files)}
const argv = process.argv.slice(2)
if (argv[0] === 'ps') { process.stdout.write(Object.keys(files).join('\\n') + '\\n'); process.exit(0) }
if (argv[0] === 'inspect') {
  const id = argv.find(a => a in files)
  process.stdout.write(JSON.stringify(['/lab-' + id, ['DATABASE_URL=sqlite://${CONTAINER_DB_FILE}'], '/srv/app']))
  process.exit(0)
}
const file = files[argv[1]]
${shimArchives([CONTAINER_DB_FILE])}
if (argv[0] !== 'exec' || file === undefined || argv[2] !== 'sqlite3' || argv.at(-2) !== ${JSON.stringify(CONTAINER_DB_FILE)}) process.exit(7)
const db = new DatabaseSync(file)
const sql = argv.at(-1)
if (sql.startsWith('SELECT')) for (const row of db.prepare(sql).all()) console.log(Object.values(row)[0] ?? '')
else db.exec(sql)
db.close()
`,
  )
  chmodSync(shim, 0o755)
}

test('rollback deletes a planted (table, pk) repeated across two databases in both', async t => {
  const dir = mkdtempSync(join(root, 'cli-'))
  const files = Object.fromEntries(CONTAINERS.map(c => [c, join(dir, `${c}.sqlite`)]))
  for (const f of Object.values(files)) seedLabDb(f)
  installDockerShim(dir, files)
  // The app signs the persona out once ANY lab database holds more than one note for it (the plant breaks it).
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    if (req.url !== '/session/current' || req.headers.cookie !== COOKIE) {
      res.writeHead(401).end()
      return
    }
    const over = Object.values(files).some(f => {
      const db = new DatabaseSync(f)
      const row = db.prepare('SELECT count(*) AS n FROM notes WHERE user_id = 1').get()
      db.close()
      return Number(row?.['n']) > 1
    })
    if (over) {
      res.writeHead(500).end()
      return
    }
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(JSON.stringify({ user: { email: 'ana@lab.test' } }))
  })
  const input = join(dir, 'personas.json')
  const persona = {
    handle: 'tenant_a_member',
    roleLabel: 'member',
    tenantRef: 'tenant-a',
    authKind: 'cookie',
    originAllowlist: [listener.origin],
    secret: COOKIE,
  }
  writeFileSync(input, JSON.stringify({ version: 1, personas: [persona] }), { mode: 0o600 })
  chmodSync(input, 0o600)
  const args = ['--auto', '--plant', '--personas', input, '--write-personas', join(dir, 'out.json')]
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
  assert.equal(res.status, 1, res.stdout)
  const report = JSON.parse(res.stdout.trim().split('\n').at(-1) ?? '{}') as Record<string, unknown>
  const pks = Object.values(files).map(f => {
    const db = new DatabaseSync(f)
    const ids = db
      .prepare('SELECT id, body FROM notes ORDER BY id')
      .all()
      .map(r => [r['id'], r['body']])
    db.close()
    return ids
  })
  // Precondition of the defect: both databases planted the same (notes, pk), each with its own canary.
  const databases = report['databases'] as { rows: { status: string; pkValue?: string }[] }[]
  const plantedPks = databases.map(d =>
    d.rows.filter(r => r.status === 'planted').map(r => r.pkValue),
  )
  assert.equal(plantedPks.length, 2, res.stdout)
  assert.deepEqual(plantedPks[0], plantedPks[1], 'both databases share the planted (notes, pk)')
  // The claimed rollback is true: every database equals its seed again.
  assert.deepEqual(report['rollback'], { kind: 'rolled_back', rows: 2 })
  for (const rows of pks) assert.deepEqual(rows, [[10, 'ana note']])
})
