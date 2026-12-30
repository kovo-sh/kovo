/**
 * Lab DB plant on SQLite ORM schemas whose keys are declared `UUID` (Sequelize / TypeORM / Knex `uuid` columns). Rung 1,
 * hermetic, `$0`, < 5s.
 *
 * SQLite has no uuid storage class: a declared `UUID` column has NUMERIC affinity and stores the app's own text form.
 * It must classify `uuid` (never `other`, which refused every such table `insert_unsatisfiable`), its fresh key must
 * take the existing rows' text form (hyphenated or 32-hex; an empty table a hyphenated RFC 4122 uuid), and the key is
 * written as text (a `CAST(... AS UUID)` would apply NUMERIC affinity and store a number prefix).
 *
 *   - in process: `introspect` classifies `UUID` / `guid` / `UNIQUEIDENTIFIER NOT NULL` as `uuid`, `DATETIME` /
 *     `TIMESTAMP` `temporal`, `JSON` `json`, `BOOLEAN` `boolean`, `BIGINT` `signed_int`, `VARCHAR(255)` `text`;
 *   - real process: `scripts/kovo-db-plant.mts --auto` (PATH `docker` shim) plants one marker row per persona into a
 *     `UUID`-keyed table of hyphenated / 32-hex / no rows, with zero refusals and lossless planted-row custody.
 */
import assert from 'node:assert/strict'
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, join } from 'node:path'
import { after, describe, test, type TestContext } from 'node:test'
import { DatabaseSync } from 'node:sqlite'
import { createDbPlant, type DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import { loadPersonaBundleFile } from '../src/server/runtime/lab/persona-bundle.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { spawnAsync } from './helpers/spawn-async.ts'
import { printedRows } from './helpers/fake-sqlite3-cli.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import { shimListings } from './helpers/sqlite-archives.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'http://127.0.0.1:4311'
const CONTAINER_DB_FILE = '/srv/app/data/app.db'
const MARKER_SHAPE = /^kovo_tc_[0-9a-f]{32}$/
const UUID36 = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/

const root = mkdtempSync(join(tmpdir(), 'kovo-db-plant-sqlite-uuid-'))
after(() => rmSync(root, { recursive: true, force: true }))

type KeyForm = 'uuid36' | 'hex32'
const ids = (form: KeyForm) => {
  const at = (n: string) =>
    form === 'uuid36'
      ? `${n.repeat(8)}-${n.repeat(4)}-4${n.repeat(3)}-8${n.repeat(3)}-${n.repeat(12)}`
      : n.repeat(32)
  return { alice: at('a'), bob: at('b'), item: at('c') }
}

/** A Sequelize-shaped SQLite schema: `UUID` keys, `DATETIME` audit columns, optionally one existing item row. */
function seedLabDb(file: string, form: KeyForm, withItem: boolean): void {
  const k = ids(form)
  const db = new DatabaseSync(file)
  db.exec(`
    CREATE TABLE users (id UUID PRIMARY KEY, email VARCHAR(255) NOT NULL UNIQUE, createdAt DATETIME NOT NULL);
    CREATE TABLE items (id UUID PRIMARY KEY, title VARCHAR(255) NOT NULL,
      userId UUID NOT NULL REFERENCES users(id), createdAt DATETIME NOT NULL, updatedAt DATETIME NOT NULL);
    INSERT INTO users VALUES ('${k.alice}', 'alice@lab.test', '2026-01-01 00:00:00.000 +00:00'),
      ('${k.bob}', 'bob@lab.test', '2026-01-01 00:00:00.000 +00:00');
    ${
      withItem
        ? `INSERT INTO items VALUES ('${k.item}', 'seed', '${k.alice}', '2026-01-01 00:00:00.000 +00:00', ` +
          `'2026-01-01 00:00:00.000 +00:00');`
        : ''
    }
  `)
  db.close()
}

const sqliteExecutor = (file: string): DbPlantExecutor => ({
  async run(argv) {
    assertSandboxRuleArgv(argv, 'lab')
    const db = new DatabaseSync(file)
    try {
      return printedRows(db, argv.at(-1)!)
    } finally {
      db.close()
    }
  },
  listSqliteFiles: noSqliteSearch,
  readSession: HERMETIC_READS,
})

describe('SQLite declared ORM types classify by their declared type name', () => {
  test('UUID / GUID / UNIQUEIDENTIFIER are uuid; DATETIME, JSON, BOOLEAN, BIGINT, VARCHAR keep their classes', async () => {
    const file = join(root, 'classes.sqlite')
    const db = new DatabaseSync(file)
    db.exec(`CREATE TABLE t (a UUID PRIMARY KEY, b guid, c UNIQUEIDENTIFIER NOT NULL, d DATETIME, e TIMESTAMP,
      f JSON, g BOOLEAN, h BIGINT, i VARCHAR(255), j CHAR(36), k FLOAT)`)
    db.close()
    const plant = createDbPlant(
      { engine: 'sqlite', container: 'lab-db', file },
      sqliteExecutor(file),
    )
    const graph = await plant.introspect(new AbortController().signal)
    const cls = Object.fromEntries(
      [...graph.tables.get('t')!.columns].map(([n, c]) => [n, c.valueClass]),
    )
    assert.deepEqual(cls, {
      a: 'uuid',
      b: 'uuid',
      c: 'uuid',
      d: 'temporal',
      e: 'temporal',
      f: 'json',
      g: 'boolean',
      h: 'signed_int',
      i: 'text',
      j: 'text',
      k: 'other',
    })
    assert.equal(graph.tables.get('t')!.columns.get('a')!.fill, 'required')
  })
})

// ---------------------------------------------------------------------------------------------- real process

const bundleEntry = (handle: 'alice' | 'bob') => ({
  handle,
  roleLabel: 'member',
  tenantRef: `tenant-${handle}`,
  authKind: 'login',
  originAllowlist: [ORIGIN],
  secret: `pw-${handle}-7d2f4b19`,
  loginConfig: { adapter: 'json', email: `${handle}@lab.test`, loginUrl: `${ORIGIN}/login` },
})

/** PATH `docker` shim: `ps` lists the app container, `inspect` its SQLite URL, `exec sqlite3` runs node:sqlite. */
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
${shimListings([CONTAINER_DB_FILE])}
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

async function runAuto(t: TestContext, form: KeyForm, withItem: boolean) {
  const dir = mkdtempSync(join(root, 'cli-'))
  const dbFile = join(dir, 'lab.sqlite')
  seedLabDb(dbFile, form, withItem)
  installDockerShim(dir, dbFile)
  const input = join(dir, 'personas.json')
  writeFileSync(
    input,
    JSON.stringify({ version: 1, personas: [bundleEntry('alice'), bundleEntry('bob')] }),
    { mode: 0o600 },
  )
  chmodSync(input, 0o600)
  const out = join(dir, 'personas.out.json')
  const args = ['--auto', '--plant', '--personas', input, '--write-personas', out]
  const res = await spawnAsync(
    t,
    process.execPath,
    ['scripts/kovo-db-plant.mts', ...args, '--compose-project', 'lab', '--json'],
    {
      cwd: process.cwd(),
      env: {
        ...process.env,
        NODE_TEST_CONTEXT: '',
        PATH: `${dir}${delimiter}${process.env.PATH ?? ''}`,
        DOCKER_HOST: `unix://${join(dir, 'docker.sock')}`,
      },
      signal: t.signal,
    },
  )
  return { res, out, dbFile }
}

const CASES: readonly { name: string; form: KeyForm; withItem: boolean; shape: RegExp }[] = [
  { name: 'hyphenated existing rows', form: 'uuid36', withItem: true, shape: UUID36 },
  { name: '32-hex existing rows', form: 'hex32', withItem: true, shape: UUID36 },
  {
    name: 'an empty table (RFC 4122 hyphenated default)',
    form: 'hex32',
    withItem: false,
    shape: UUID36,
  },
]

describe('scripts/kovo-db-plant.mts --auto plants UUID-keyed SQLite tables (real process)', () => {
  for (const c of CASES)
    test(`items keyed by a declared UUID column: ${c.name}`, async t => {
      const { res, out, dbFile } = await runAuto(t, c.form, c.withItem)
      assert.equal(res.status, 0, res.stderr)
      const report = JSON.parse(res.stdout.trim()) as Record<string, unknown>
      assert.equal(report['outcome'], 'planted', res.stdout)
      const telemetry = report['telemetry'] as Record<string, unknown>
      assert.equal(telemetry['rowsPlanted'], 2, res.stdout)
      assert.equal(telemetry['rowsRefused'], 0, res.stdout)
      assert.ok(!res.stdout.includes('insert_unsatisfiable'), res.stdout)

      const k = ids(c.form)
      const db = new DatabaseSync(dbFile)
      const planted = db
        .prepare(
          `SELECT id, typeof(id) AS ty, title, userId, createdAt FROM items WHERE title LIKE 'kovo_tc_%' ORDER BY userId`,
        )
        .all()
      db.close()
      assert.equal(planted.length, 2)
      assert.deepEqual(
        planted.map(r => r['userId']),
        [k.alice, k.bob],
      )
      for (const r of planted) {
        assert.equal(r['ty'], 'text', 'the uuid key is stored as text, never NUMERIC-coerced')
        assert.match(String(r['id']), c.shape)
        assert.match(String(r['title']), MARKER_SHAPE)
        assert.notEqual(r['createdAt'], null)
      }

      const entries = loadPersonaBundleFile(out)
      assert.deepEqual(
        entries.map(e => e.canaryMarkers),
        planted.map(r => [r['title']]),
      )
      assert.deepEqual(
        entries.map(e => e.plantedRows),
        planted.map(r => [
          {
            plaintext: r['title'],
            table: 'items',
            pkCol: 'id',
            markerCol: 'title',
            pk: r['id'],
            fkParents: [
              { fkCol: 'userId', parentTable: 'users', parentPkCol: 'id', parentPk: r['userId'] },
            ],
            ownerFkWalk: 'owned',
          },
        ]),
      )
    })
})
