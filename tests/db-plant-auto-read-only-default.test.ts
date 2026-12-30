/**
 * `kovo-db-plant --auto` is READ-ONLY by default (DBPLANT-EXEC: a). Rung 1, hermetic, `$0`, < 5s, no Docker.
 *
 *   - real process: `scripts/kovo-db-plant.mts --auto` (PATH `docker` shim -> `node:sqlite`) without `--plant` runs
 *     zero non-SELECT SQL, leaves every lab DB row as seeded, reports `outcome: "adopt_only"` and exits 0;
 *   - the same bundle and DB with `--plant` DO plant (the fixture is plantable, so the read-only run is not vacuous);
 *   - `--expect-plant` without `--plant` is a usage error (exit 2) that never touches the bundle.
 */
import assert from 'node:assert/strict'
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, join } from 'node:path'
import { after, describe, test, type TestContext } from 'node:test'
import { DatabaseSync } from 'node:sqlite'
import { spawnAsync } from './helpers/spawn-async.ts'
import { shimListings } from './helpers/sqlite-archives.ts'

const ORIGIN = 'http://127.0.0.1:4312'
const CONTAINER_DB_FILE = '/srv/app/data/app.db'

const root = mkdtempSync(join(tmpdir(), 'kovo-db-plant-read-only-'))
after(() => rmSync(root, { recursive: true, force: true }))

function seedLabDb(file: string): void {
  const db = new DatabaseSync(file)
  db.exec(`
    CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT NOT NULL UNIQUE);
    CREATE TABLE notes (id INTEGER PRIMARY KEY AUTOINCREMENT, body TEXT NOT NULL,
      userId INTEGER NOT NULL REFERENCES users(id));
    INSERT INTO users (email) VALUES ('alice@lab.test'), ('bob@lab.test');
    INSERT INTO notes (body, userId) VALUES ('seed', 1);
  `)
  db.close()
}

/** Every table's rows plus `sqlite_sequence`: the full observable DB state. */
function dbState(file: string): unknown {
  const db = new DatabaseSync(file)
  try {
    return ['users', 'notes', 'sqlite_sequence'].map(t => db.prepare(`SELECT * FROM ${t}`).all())
  } finally {
    db.close()
  }
}

/** PATH `docker` shim: `exec sqlite3` runs node:sqlite and appends every non-SELECT statement to `writes.log`. */
function installDockerShim(dir: string, dbFile: string): string {
  const writes = join(dir, 'writes.log')
  const shim = join(dir, 'docker')
  writeFileSync(
    shim,
    `#!/usr/bin/env node
const { appendFileSync } = require('node:fs')
const { DatabaseSync } = require('node:sqlite')
const argv = process.argv.slice(2)
if (argv[0] === 'ps') { process.stdout.write('ctr-app\\n'); process.exit(0) }
if (argv[0] === 'inspect') {
  process.stdout.write(JSON.stringify(['/lab-app-1', ['DATABASE_URL=sqlite://${CONTAINER_DB_FILE}'], '/srv/app']))
  process.exit(0)
}
${shimListings([CONTAINER_DB_FILE])}
if (argv[0] !== 'exec' || argv[2] !== 'sqlite3' || argv.at(-2) !== ${JSON.stringify(CONTAINER_DB_FILE)}) process.exit(7)
const db = new DatabaseSync(${JSON.stringify(dbFile)})
const sql = argv.at(-1)
if (sql.startsWith('SELECT')) for (const row of db.prepare(sql).all()) console.log(Object.values(row)[0] ?? '')
else { appendFileSync(${JSON.stringify(writes)}, sql + '\\n'); db.exec(sql) }
db.close()
`,
  )
  chmodSync(shim, 0o755)
  return writes
}

const bundleEntry = (handle: 'alice' | 'bob') => ({
  handle,
  roleLabel: 'member',
  tenantRef: `tenant-${handle}`,
  authKind: 'login',
  originAllowlist: [ORIGIN],
  secret: `pw-${handle}-5c1e9a27`,
  loginConfig: { adapter: 'json', email: `${handle}@lab.test`, loginUrl: `${ORIGIN}/login` },
})

async function runAuto(t: TestContext, flags: readonly string[]) {
  const dir = mkdtempSync(join(root, 'cli-'))
  const dbFile = join(dir, 'lab.sqlite')
  seedLabDb(dbFile)
  const writes = installDockerShim(dir, dbFile)
  const input = join(dir, 'personas.json')
  const bundle = JSON.stringify({
    version: 1,
    personas: [bundleEntry('alice'), bundleEntry('bob')],
  })
  writeFileSync(input, bundle, { mode: 0o600 })
  chmodSync(input, 0o600)
  const out = join(dir, 'personas.out.json')
  const before = dbState(dbFile)
  const res = await spawnAsync(
    t,
    process.execPath,
    [
      'scripts/kovo-db-plant.mts',
      '--auto',
      '--personas',
      input,
      '--write-personas',
      out,
      '--compose-project',
      'lab',
      '--json',
      ...flags,
    ],
    {
      cwd: process.cwd(),
      env: {
        ...process.env,
        NODE_TEST_CONTEXT: '',
        KOVO_ALLOW_LOCAL_LAB: '1',
        PATH: `${dir}${delimiter}${process.env.PATH ?? ''}`,
        DOCKER_HOST: `unix://${join(dir, 'docker.sock')}`,
      },
      signal: t.signal,
    },
  )
  return { res, out, input, bundle, writes, before, after: dbState(dbFile) }
}

describe('scripts/kovo-db-plant.mts --auto defaults to read-only (real process)', () => {
  test('without --plant: zero SQL writes, DB unchanged, outcome adopt_only, exit 0', async t => {
    const r = await runAuto(t, [])
    assert.equal(r.res.status, 0, r.res.stderr)
    const report = JSON.parse(r.res.stdout.trim()) as Record<string, unknown>
    assert.equal(report['outcome'], 'adopt_only', r.res.stdout)
    assert.equal(existsSync(r.writes), false, 'no non-SELECT statement reached the lab DB')
    assert.deepEqual(r.after, r.before)
    const written = JSON.parse(readFileSync(r.out, 'utf8')) as {
      personas: Record<string, unknown>[]
    }
    assert.deepEqual(written, JSON.parse(r.bundle), 'the bundle carries no planted marker')
  })

  test('the same fixture with --plant plants (the read-only twin is not vacuous)', async t => {
    const r = await runAuto(t, ['--plant'])
    assert.equal(r.res.status, 0, r.res.stderr)
    const report = JSON.parse(r.res.stdout.trim()) as Record<string, unknown>
    assert.equal(report['outcome'], 'planted', r.res.stdout)
    assert.ok(readFileSync(r.writes, 'utf8').trim() !== '', 'planting wrote SQL')
    assert.notDeepEqual(r.after, r.before)
  })

  test('--expect-plant without --plant is a usage error that never touches the bundle', async t => {
    const r = await runAuto(t, ['--expect-plant'])
    assert.equal(r.res.status, 2, r.res.stderr)
    assert.match(r.res.stderr, /--expect-plant requires --plant/)
    assert.equal(existsSync(r.out), false)
    assert.equal(readFileSync(r.input, 'utf8'), r.bundle)
    assert.deepEqual(r.after, r.before)
  })
})
