/**
 * Every engine's catalog states the same facts about a column and a key (`db-engine/*.ts`, `db-plant-schema-graph.ts`):
 * its enforced decimal scale, whether it is an IEEE float or a MySQL `TINYINT(1)`, who fills a primary key, and each
 * foreign key's column tuple in key order; and SQLite, which enforces no foreign key by default, is asked whether its
 * rows hold them.
 *
 * SQLite runs on real database files. The Postgres / MySQL / MariaDB statements are scripted here (the rows live servers
 * answer) and run against real servers under `KOVO_REQUIRE_DOCKER_TESTS=1`; unset, those cases are named skips.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, test } from 'node:test'
import { fksTo } from '../src/server/runtime/lab/db-plant-reads.ts'
import { buildSchemaGraph } from '../src/server/runtime/lab/db-plant-schema-graph.ts'
import {
  createDbPlant,
  type DbPlant,
  type DbSchemaGraph,
  type DbTableSchema,
} from '../src/server/runtime/lab/db-plant.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { DB_IMAGES, engineRun, probeEngines } from './helpers/container-engines.ts'
import { catalogRows } from './helpers/db-row-stream.ts'
import { printedRows, runFakeSqlite3Cli } from './helpers/fake-sqlite3-cli.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'

const root = mkdtempSync(join(tmpdir(), 'lab-db-catalog-parity-'))
after(() => rmSync(root, { recursive: true, force: true }))
const signal = new AbortController().signal

let files = 0
function sqliteLab(ddl: string): DbPlant {
  const file = join(root, `lab-${++files}.db`)
  const db = new DatabaseSync(file, { enableForeignKeyConstraints: false })
  db.exec(ddl)
  db.close()
  return createDbPlant(
    { engine: 'sqlite', container: 'ctr-app', file },
    {
      async run(argv) {
        assertSandboxRuleArgv(argv, 'lab')
        return runFakeSqlite3Cli(argv, root, printedRows)
      },
      listSqliteFiles: noSqliteSearch,
      readSession: HERMETIC_READS,
    },
  )
}

const tableOf = (graph: DbSchemaGraph, name: string): DbTableSchema =>
  graph.tables.get(name) ?? assert.fail(`no table ${name}`)

/** `column -> [numericScale, isFloatingPoint, mysqlTinyint1]`. */
const numericFacts = (t: DbTableSchema) =>
  Object.fromEntries(
    [...t.columns].map(([name, c]) => [name, [c.numericScale, c.isFloatingPoint, c.mysqlTinyint1]]),
  )

const fillsOf = (t: DbTableSchema) =>
  Object.fromEntries([...t.columns].map(([name, c]) => [name, c.fill]))

const TENANT_USER_FK = {
  target: 'in_graph',
  refTable: 'users',
  columns: [
    { column: 'tenant_id', refColumn: 'tenant_id' },
    { column: 'user_id', refColumn: 'id' },
  ],
}
const TENANT_FK = {
  target: 'in_graph',
  refTable: 'tenants',
  columns: [{ column: 'tenant_id', refColumn: 'id' }],
}

// ------------------------------------------------------------------------------------------------ scripted servers

describe('the server engines', () => {
  const column = (c: string, more: Readonly<Record<string, unknown>>) => ({
    ...{ t: 'items', c, ty: 'x', cls: 'other', fill: 'nullable' },
    ...more,
  })

  for (const engine of ['postgres', 'mysql', 'mariadb'] as const) {
    test(`${engine}: scale, float and TINYINT(1) reach the graph beside the value class`, () => {
      const columns = [
        column('amount', { scale: 6 }),
        column('soft_ref', { scale: 0 }),
        column('ratio', { flt: 1 }),
        column('flag', { cls: 'boolean', tiny1: 1 }),
        column('small', {}),
      ]
      const items = tableOf(buildSchemaGraph(engine, catalogRows(engine, { columns })), 'items')
      assert.deepEqual(numericFacts(items), {
        amount: [6, false, false],
        soft_ref: [0, false, false],
        ratio: [null, true, false],
        flag: [null, false, true],
        small: [null, false, false],
      })
      assert.equal(items.columns.get('flag')!.valueClass, 'boolean')
    })

    test(`${engine}: a flag that is neither 0 nor 1 fails closed`, () => {
      for (const odd of [{ flt: 2 }, { tiny1: null }, { scale: 'six' }]) {
        const rows = catalogRows(engine, { columns: [column('amount', odd)] })
        assert.throws(() => buildSchemaGraph(engine, rows), /DbPlant protocol error: columns\./)
      }
    })

    test(`${engine}: a composite key keeps its pairs in key order, whatever the row order`, () => {
      const of = (t: string, c: string) => ({ ...column(c, {}), t })
      const fk = { t: 'docs', k: 'docs_user_fk', rt: 'users' }
      const graph = buildSchemaGraph(
        engine,
        catalogRows(engine, {
          columns: [
            ...[of('users', 'id'), of('users', 'tenant_id')],
            ...[of('docs', 'tenant_id'), of('docs', 'user_id')],
          ],
          primaryKeys: [
            { t: 'users', c: 'id', seq: 2 },
            { t: 'users', c: 'tenant_id', seq: 1 },
          ],
          foreignKeys: [
            { ...fk, seq: 2, c: 'user_id', rc: 'id' },
            { ...fk, seq: 1, c: 'tenant_id', rc: 'tenant_id' },
          ],
        }),
      )
      assert.deepEqual(tableOf(graph, 'docs').foreignKeys, [TENANT_USER_FK])
      assert.deepEqual(fksTo(tableOf(graph, 'docs'), 'users'), [TENANT_USER_FK])
      assert.deepEqual(tableOf(graph, 'users').primaryKey, ['tenant_id', 'id'])
    })
  }
})

// ------------------------------------------------------------------------------------------------ SQLite

const TENANCY = `
  CREATE TABLE tenants (id INTEGER PRIMARY KEY, name TEXT);
  CREATE TABLE users (id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL REFERENCES tenants(id), UNIQUE (tenant_id, id));
  CREATE TABLE docs (id INTEGER PRIMARY KEY, user_id INTEGER, tenant_id INTEGER,
    FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id));
  INSERT INTO tenants VALUES (1, 'a'), (2, 'b');
  INSERT INTO users VALUES (11, 1), (12, 2);
  INSERT INTO docs VALUES (21, 11, 1), (22, NULL, 2);`

describe('SQLite', () => {
  test('REAL affinity alone is a float, and no declared scale binds a cell', async () => {
    const plant = sqliteLab(
      'CREATE TABLE items (id INTEGER PRIMARY KEY, n NUMERIC, d DECIMAL(19,6), r REAL, f FLOAT, dp DOUBLE PRECISION, ' +
        'fp "FLOATING POINT", rt "REAL_TEXT", rb "REAL BLOB", tiny TINYINT(1), bare);',
    )
    const items = tableOf(await plant.introspect(signal), 'items')
    const [plain, float] = [
      [null, false, false],
      [null, true, false],
    ]
    assert.deepEqual(numericFacts(items), {
      ...{ id: plain, n: plain, d: plain, r: float, f: float, dp: float },
      ...{ fp: plain, rt: plain, rb: plain, tiny: plain, bare: plain },
    })
  })

  test("the declared float types are the engine's own REAL affinity", () => {
    using db = new DatabaseSync(':memory:')
    db.exec('CREATE TABLE t (r REAL, f FLOAT, dp DOUBLE PRECISION, fp "FLOATING POINT", n NUMERIC)')
    db.exec('INSERT INTO t VALUES (1, 1, 1, 1, 1)')
    const row = db
      .prepare('SELECT typeof(r) r, typeof(f) f, typeof(dp) dp, typeof(fp) fp, typeof(n) n FROM t')
      .get()
    assert.deepEqual({ ...row }, { r: 'real', f: 'real', dp: 'real', fp: 'integer', n: 'integer' })
  })

  test('only the rowid alias is an engine-filled key', async () => {
    const graph = await sqliteLab(`
      CREATE TABLE alias (id INTEGER PRIMARY KEY);
      CREATE TABLE auto (id INTEGER PRIMARY KEY AUTOINCREMENT);
      CREATE TABLE named (id INTEGER, PRIMARY KEY (id));
      CREATE TABLE not_alias (id INT PRIMARY KEY);
      CREATE TABLE descending (id INTEGER PRIMARY KEY DESC);
      CREATE TABLE rowless (id INTEGER PRIMARY KEY) WITHOUT ROWID;
      CREATE TABLE pair (a INTEGER, b INTEGER, PRIMARY KEY (b, a));
      CREATE TABLE handle (id TEXT PRIMARY KEY);`).introspect(signal)
    for (const name of ['alias', 'auto', 'named'])
      assert.deepEqual(fillsOf(tableOf(graph, name)), { id: 'engine_filled' }, name)
    for (const name of ['not_alias', 'descending', 'rowless', 'handle'])
      assert.deepEqual(fillsOf(tableOf(graph, name)), { id: 'required' }, name)
    assert.deepEqual(fillsOf(tableOf(graph, 'pair')), { a: 'required', b: 'required' })
    assert.deepEqual(tableOf(graph, 'pair').primaryKey, ['b', 'a'])
  })

  test('single and composite keys keep their column tuples', async () => {
    const graph = await sqliteLab(TENANCY).introspect(signal)
    assert.deepEqual(tableOf(graph, 'users').foreignKeys, [TENANT_FK])
    assert.deepEqual(tableOf(graph, 'docs').foreignKeys, [TENANT_USER_FK])
  })

  test('foreign keys every row holds are ok; a NULL component references nothing', async () => {
    assert.deepEqual(await sqliteLab(TENANCY).checkForeignKeys(signal), {
      kind: 'probed',
      ok: true,
    })
  })

  test('a dangling row is named once per child and parent, single or composite', async () => {
    // Both parents exist, but no user 12 of tenant 1.
    const broken = `${TENANCY} INSERT INTO docs VALUES (23, 12, 1), (24, 12, 1); INSERT INTO users VALUES (13, 9);`
    assert.deepEqual(await sqliteLab(broken).checkForeignKeys(signal), {
      kind: 'probed',
      ok: false,
      violations: [
        { table: 'docs', refTable: 'users' },
        { table: 'users', refTable: 'tenants' },
      ],
    })
  })

  test('a missing parent table is a violation; a key the engine cannot check rejects', async () => {
    const orphan = 'CREATE TABLE c (id INTEGER PRIMARY KEY, p INTEGER REFERENCES gone(id));'
    assert.deepEqual(
      await sqliteLab(`${orphan} INSERT INTO c VALUES (1, 1);`).checkForeignKeys(signal),
      { kind: 'probed', ok: false, violations: [{ table: 'c', refTable: 'gone' }] },
    )
    const mismatch =
      'CREATE TABLE p (id INTEGER PRIMARY KEY, code TEXT); CREATE TABLE c (code TEXT REFERENCES p(code));'
    await assert.rejects(sqliteLab(mismatch).checkForeignKeys(signal), /foreign key mismatch/)
  })
})

// ------------------------------------------------------------------------------------------------ live servers

const REQUIRE_DOCKER = process.env.KOVO_REQUIRE_DOCKER_TESTS === '1'
const docker = REQUIRE_DOCKER ? probeEngines()[0]! : null
const OPT_IN_SKIP = 'live Docker contract: set KOVO_REQUIRE_DOCKER_TESTS=1 to run'

const KEYS_DDL = [
  'CREATE TABLE tenants (id INT PRIMARY KEY)',
  'CREATE TABLE users (id INT NOT NULL, tenant_id INT NOT NULL, PRIMARY KEY (tenant_id, id), ' +
    'FOREIGN KEY (tenant_id) REFERENCES tenants (id))',
  'CREATE TABLE docs (user_id INT, tenant_id INT, ' +
    'FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, id))',
]
const PLAIN = [null, false, false]
const FLOAT = [null, true, false]
const TINY1 = [null, false, true]

const LIVE = [
  {
    engine: 'postgres',
    ddl: [
      'CREATE DOMAIN money_amount AS NUMERIC(19,6)',
      'CREATE TABLE items (id SERIAL PRIMARY KEY, amount DECIMAL(19,6), dom money_amount, soft_ref NUMERIC(10,0), ' +
        'bare NUMERIC, f4 REAL, f8 DOUBLE PRECISION, flag BOOLEAN, many NUMERIC(5,2)[])',
      'CREATE TABLE idents (id INT GENERATED ALWAYS AS IDENTITY PRIMARY KEY)',
    ],
    items: {
      ...{ id: PLAIN, amount: [6, false, false], dom: [6, false, false] },
      ...{
        soft_ref: [0, false, false],
        bare: PLAIN,
        f4: FLOAT,
        f8: FLOAT,
        flag: PLAIN,
        many: PLAIN,
      },
    },
  },
  ...(['mariadb', 'mysql'] as const).map(engine => ({
    engine,
    ddl: [
      'CREATE TABLE items (id INT AUTO_INCREMENT PRIMARY KEY, amount DECIMAL(19,6), soft_ref NUMERIC(10,0), ' +
        'f4 FLOAT, f42 FLOAT(7,2), f8 DOUBLE, r REAL, flag TINYINT(1), small TINYINT, n INT)',
      'CREATE TABLE idents (id BIGINT AUTO_INCREMENT PRIMARY KEY)',
    ],
    items: {
      ...{ id: PLAIN, amount: [6, false, false], soft_ref: [0, false, false], f4: FLOAT },
      ...{ f42: FLOAT, f8: FLOAT, r: FLOAT, flag: TINY1, small: PLAIN, n: PLAIN },
    },
  })),
] as const

describe('live servers answer the catalog statements', () => {
  for (const { engine, ddl, items } of LIVE)
    test(engine, { skip: REQUIRE_DOCKER ? false : OPT_IN_SKIP }, async t => {
      assert.ok(docker !== null, 'reached only under KOVO_REQUIRE_DOCKER_TESTS=1')
      const run = engineRun(t, docker)
      const image = DB_IMAGES.find(db => db.image.startsWith(`${engine}:`))!
      const container = await run.startDb(image, 'db')
      const database = engine === 'postgres' ? 'postgres' : 'lab'
      const statements = [...ddl, ...KEYS_DDL]
      if (engine === 'postgres') await run.query(container, { db: database }, ...statements)
      else {
        const text = ['CREATE DATABASE lab', 'USE lab', ...statements].join('; ')
        const login = ['--user=root', '--password=root_pw']
        await run.must(['exec', container, engine, ...login, `--execute=${text}`])
      }
      const user = engine === 'postgres' ? 'postgres' : 'root'
      const password = engine === 'postgres' ? 'su_pw' : 'root_pw'
      const auth = { kind: 'password_env', password } as const
      const plant = createDbPlant({ engine, container, user, database, auth }, run.exec)
      const graph = await plant.introspect(t.signal)
      assert.deepEqual(numericFacts(tableOf(graph, 'items')), items)
      assert.equal(tableOf(graph, 'items').columns.get('id')!.fill, 'engine_filled')
      assert.deepEqual(fillsOf(tableOf(graph, 'idents')), { id: 'engine_filled' })
      assert.deepEqual(fillsOf(tableOf(graph, 'tenants')), { id: 'required' })
      const users = tableOf(graph, 'users')
      assert.deepEqual(fillsOf(users), { id: 'required', tenant_id: 'required' })
      assert.deepEqual(users.primaryKey, ['tenant_id', 'id'])
      assert.deepEqual(users.foreignKeys, [TENANT_FK])
      assert.deepEqual(tableOf(graph, 'docs').foreignKeys, [TENANT_USER_FK])
      assert.deepEqual(await plant.checkForeignKeys(t.signal), { kind: 'server_checked' })
    })
})
