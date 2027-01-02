/**
 * Lab DB plant core over the schema shapes that used to abort or blind it. Rung 1, hermetic, `$0`, < 5s.
 *
 *   - R5C-01: a BLOB / BINARY primary key renders as lowercase hex, so distinct keys stay distinct (bytes after a NUL,
 *     bytes that are no UTF-8) and a rendered key addresses its own row again.
 *   - R5C-02: Postgres tables of every schema enter the graph, each addressed as `"schema"."table"`.
 *   - R5C-06: partitions and FTS shadow / virtual tables are storage of another table, never tables of their own.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'
import { DatabaseSync } from 'node:sqlite'
import { DRIVERS } from '../src/server/runtime/lab/db-engine/driver.ts'
import {
  createDbPlant,
  type DbConnection,
  type DbPlant,
  type DbPlantExecutor,
} from '../src/server/runtime/lab/db-plant.ts'
import { readDbScope } from '../src/server/runtime/lab/db-row-digest-stream.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { printedRows, runFakeSqlite3Cli } from './helpers/fake-sqlite3-cli.ts'
import { catalogAnswer, rowLines, sqliteOfPostgres } from './helpers/db-row-stream.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'

const root = mkdtempSync(join(tmpdir(), 'r5-lab-db-core-'))
after(() => rmSync(root, { recursive: true, force: true }))
const signal = new AbortController().signal

function seed(name: string, ddl: string): string {
  const file = join(root, name)
  const db = new DatabaseSync(file)
  db.exec(ddl)
  db.close()
  return file
}

function exec(file: string, sql: string): void {
  const db = new DatabaseSync(file)
  db.exec(sql)
  db.close()
}

/** `intercept` answers a statement in place of the engine (an older release's version), or null to run it. */
function sqlitePlant(
  file: string,
  intercept: (sql: string) => string | null = () => null,
): DbPlant {
  return createDbPlant(
    { engine: 'sqlite', container: 'ctr-app', file },
    {
      async run(argv) {
        assertSandboxRuleArgv(argv, 'lab')
        return runFakeSqlite3Cli(argv, root, (db, sql) => {
          if (sql.startsWith('SELECT')) return intercept(sql) ?? printedRows(db, sql)
          db.exec(sql)
          return ''
        })
      },
      listSqliteFiles: noSqliteSearch,
      readSession: HERMETIC_READS,
    },
  )
}

const digestOf = async (plant: DbPlant): Promise<string> => {
  const graph = await plant.introspect(signal)
  const out = await readDbScope([{ plantIndex: 0, plant, graph }], 'given', signal)
  assert.ok(out.kind === 'attested', JSON.stringify(out))
  return out.digest
}

// Two keys equal up to and past a NUL, one holding bytes no UTF-8 text has.
const KEY_A = '0080ff11223344556677889900aabbcc'
const KEY_B = '0080ff11223344556677889900aabbcd'
const ORG = 'ff00000000000000000000000000fe01'
const ORG_2 = 'ff00000000000000000000000000fe02'

const pgCatalog = DRIVERS.postgres.catalog.reads
assert.ok(pgCatalog.kind === 'any_release')
const pgReads = pgCatalog.reads

describe('R5C-01: binary primary keys', () => {
  const ddl = `
    CREATE TABLE orgs (id BLOB PRIMARY KEY, name TEXT);
    CREATE TABLE docs (id BINARY(16) PRIMARY KEY, org_id BLOB NOT NULL REFERENCES orgs(id), body TEXT);
    CREATE TABLE notes (id INTEGER PRIMARY KEY, org_id BLOB NOT NULL REFERENCES orgs(id), body TEXT NOT NULL);
    INSERT INTO orgs VALUES (X'${ORG}', 'a'), (X'${ORG_2}', 'b');
    INSERT INTO docs VALUES (X'${KEY_A}', X'${ORG}', 'one'), (X'${KEY_B}', X'${ORG_2}', 'two');`
  const scope = { kind: 'cross_tenant', tenantRoot: { table: 'orgs', pk: ORG } } as const

  test('distinct keys locate, plant and roll back their own row only', async () => {
    const file = seed('blob.db', ddl)
    const plant = sqlitePlant(file)
    const lookup = { table: 'docs', columns: ['body'], values: ['one', 'two'] as const }
    const byKey = { table: 'docs', columns: ['id'], values: [KEY_B] as const }
    assert.deepEqual(await plant.lookupKeys([lookup, byKey], signal), [
      { kind: 'keys', keys: [KEY_A, KEY_B] },
      { kind: 'keys', keys: [KEY_B] },
    ])

    const planted = await plant.plant(
      { cell: { table: 'docs', pk: KEY_A, column: 'body' }, scope },
      signal,
    )
    assert.equal(planted.kind, 'planted', JSON.stringify(planted))
    const other = await plant.readback({ table: 'docs', pk: KEY_B, column: 'body' }, signal)
    assert.deepEqual(other, { kind: 'value', value: 'two' })

    const owner = { table: 'orgs', pk: ORG }
    const [fresh] = await plant.insertOwned(
      [{ table: 'notes', column: 'body', owner, scope }],
      signal,
    )
    assert.ok(fresh?.kind === 'planted', JSON.stringify(fresh))
    const { cell, plaintext } = fresh.canary
    await plant.deletePlantedRows([{ ...cell, plaintext }], signal)
    assert.deepEqual(await plant.readback(cell, signal), { kind: 'row_absent' })
  })

  test("clean twin: another tenant's row refuses, and only a write moves the digest", async () => {
    const file = seed('blob-clean.db', ddl)
    const plant = sqlitePlant(file)
    const foreign = { cell: { table: 'docs', pk: KEY_B, column: 'body' }, scope }
    const refused = await plant.plant(foreign, signal)
    assert.deepEqual(refused, { kind: 'refused', reason: 'multi_tenant_closure' })
    const before = await digestOf(plant)
    assert.equal(await digestOf(plant), before)
    exec(file, `UPDATE docs SET body = 'edited' WHERE id = X'${KEY_B}'`)
    assert.notEqual(await digestOf(plant), before)
  })

  test('server catalogs attest the binary types; only a binary column reads as hex', () => {
    const types = "('binary', 'varbinary', 'tinyblob', 'blob', 'mediumblob', 'longblob', "
    for (const engine of ['mysql', 'mariadb'] as const) {
      const d = DRIVERS[engine].sql
      const { reads } = DRIVERS[engine].catalog
      assert.ok(reads.kind === 'any_release')
      assert.ok(reads.reads.columns.sql.includes(`WHEN c.DATA_TYPE IN ${types}`))
      assert.equal(d.column('id', 'bytes_hex').sql, 'LOWER(HEX(`id`))')
      assert.equal(d.column('id', 'text').sql, '`id`')
    }
    const pg = DRIVERS.postgres.sql
    assert.ok(pgReads.columns.sql.includes("CASE WHEN ty.typname = 'bytea' THEN 'bytes_hex'"))
    assert.equal(pg.column('id', 'bytes_hex').sql, `encode("id", 'hex')`)
    assert.equal(pg.column('id', 'text').sql, '"id"')
  })

  test('a mysql read of a BINARY(16) key selects and matches its hex', async () => {
    const log: string[] = []
    const column = (c: string, ty: string, cls: string) => ({
      t: 'docs',
      c,
      ty,
      cls,
      len: null,
      form: ty === 'binary' ? 'bytes_hex' : 'text',
      fill: 'nullable',
    })
    const plant = createDbPlant(server('mysql'), {
      async run(argv) {
        const sql = argv.at(-1)!
        if (sql === '--version') return 'mysql  Ver 8.4.2'
        const scripted = catalogAnswer('mysql', sql.replace(/^--execute=/, ''), {
          columns: [column('id', 'binary', 'other'), column('body', 'text', 'text')],
          primaryKeys: [{ t: 'docs', c: 'id', seq: 1 }],
        })
        if (scripted !== null) return scripted
        log.push(sql)
        return rowLines([{ q: 0, c0: 'one' }])
      },
      listSqliteFiles: noSqliteSearch,
      readSession: HERMETIC_READS,
    })
    await plant.readback({ table: 'docs', pk: KEY_A, column: 'body' }, signal)
    await plant.lookupKeys([{ table: 'docs', columns: ['body'], values: ['one'] }], signal)
    const hexKey = Buffer.from(KEY_A).toString('hex')
    assert.ok(
      log[0]!.includes(
        `CAST(CAST(LOWER(HEX(\`id\`)) AS CHAR) AS BINARY) = CAST(X'${hexKey}' AS BINARY)`,
      ),
      log[0],
    )
    assert.ok(log[1]!.includes('SELECT 0 AS `q`, CAST(LOWER(HEX(`id`)) AS CHAR) AS `c0`'), log[1])
    assert.ok(log[1]!.includes('CAST(CAST(`body` AS CHAR) AS BINARY)'), log[1])
  })
})

const server = (engine: 'postgres' | 'mysql'): DbConnection => ({
  engine,
  container: 'lab-db',
  user: 'app',
  database: 'app',
  auth: { kind: 'password_env', password: 'lab-only' },
})

describe('R5C-02 / R5C-06: the Postgres catalog', () => {
  const { sequences: _sequences, foreignKeyCheck: _foreignKeyCheck, ...catalog } = pgReads

  test('all four reads span every user schema and skip partitions', () => {
    for (const [name, { sql }] of Object.entries(catalog)) {
      assert.ok(sql.includes("cl.relkind IN ('r', 'p') AND NOT cl.relispartition"), name)
      assert.ok(
        sql.includes("ns.nspname NOT IN ('pg_catalog', 'information_schema')"),
        `${name}: system schemas stay out`,
      )
      assert.ok(!sql.includes('relnamespace = (SELECT'), `${name}: no current-schema filter`)
      assert.ok(!sql.includes('table_schema = current_schema()'), name)
    }
    // A view sharing a table's name in another schema: every join is by OID, never by name.
    assert.ok(catalog.columns.sql.includes('cl.oid = a.attrelid'))
    assert.ok(catalog.columns.sql.includes('ns.oid = cl.relnamespace'))
  })

  /** Two schemas as two attached files; `public."a.b"` and `a.b` are two relations. */
  function twoSchemas(name: string): { plant: DbPlant; billing: string } {
    const pub = seed(
      `${name}-public.db`,
      `CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT); INSERT INTO users VALUES (1, 'pub');
       CREATE TABLE "a.b" (id INTEGER PRIMARY KEY); INSERT INTO "a.b" VALUES (5);`,
    )
    const billing = seed(
      `${name}-billing.db`,
      `CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT); INSERT INTO users VALUES (1, 'bill');
       CREATE TABLE invoices (id INTEGER PRIMARY KEY, user_id INTEGER, author_id INTEGER, memo TEXT);
       INSERT INTO invoices VALUES (7, 1, 1, 'due');`,
    )
    const cols = (t: string, ns: string, rel: string, names: readonly string[]) =>
      names.map(c => ({
        t,
        ns,
        rel,
        c,
        len: null,
        fill: 'nullable',
        ...(c.endsWith('id') ? { ty: 'integer', cls: 'signed_int' } : { ty: 'text', cls: 'text' }),
      }))
    const fk = { t: 'billing.invoices', seq: 1, rc: 'id' }
    const executor: DbPlantExecutor = {
      async run(argv) {
        assertSandboxRuleArgv(argv, 'lab')
        const sql = argv.at(-1)!.replace(/^--command=/, '')
        const scripted = catalogAnswer('postgres', sql, {
          foreignKeys: [
            { ...fk, k: 'u', c: 'user_id', rt: 'billing.users' },
            { ...fk, k: 'a', c: 'author_id', rt: 'users' },
          ],
          primaryKeys: ['users', 'public."a.b"', 'billing.users', 'billing.invoices'].map(t => ({
            t,
            c: 'id',
            seq: 1,
          })),
          columns: [
            ...cols('users', 'public', 'users', ['id', 'name']),
            ...cols('public."a.b"', 'public', 'a.b', ['id']),
            ...cols('billing.users', 'billing', 'users', ['id', 'name']),
            ...cols('billing.invoices', 'billing', 'invoices', [
              'id',
              'user_id',
              'author_id',
              'memo',
            ]),
          ],
        })
        if (scripted !== null) return scripted
        const db = new DatabaseSync(':memory:')
        try {
          db.exec(`ATTACH '${pub}' AS public; ATTACH '${billing}' AS billing;`)
          const lite = sqliteOfPostgres(sql)
          if (lite.startsWith('SELECT')) return printedRows(db, lite)
          db.exec(lite)
          return ''
        } finally {
          db.close()
        }
      },
      listSqliteFiles: noSqliteSearch,
      readSession: HERMETIC_READS,
    }
    return { plant: createDbPlant(server('postgres'), executor), billing }
  }

  test('same-named and dotted tables stay apart; foreign keys resolve within and across schemas', async () => {
    const { plant } = twoSchemas('read')
    const graph = await plant.introspect(signal)
    assert.deepEqual(graph.tables.get('billing.invoices')!.foreignKeys, [
      {
        target: 'in_graph',
        refTable: 'billing.users',
        columns: [{ column: 'user_id', refColumn: 'id' }],
      },
      {
        target: 'in_graph',
        refTable: 'users',
        columns: [{ column: 'author_id', refColumn: 'id' }],
      },
    ])
    const rows = await plant.scanRows(
      [
        { table: 'users', columns: ['name'] },
        { table: 'billing.users', columns: ['name'] },
        { table: 'public."a.b"', columns: ['id'] },
      ],
      signal,
    )
    assert.deepEqual(
      rows.map(r => (r.kind === 'rows' ? r.rows : r)),
      [[['pub']], [['bill']], [['5']]],
    )
  })

  test('a billing row plants under its own root, and a wrong root refuses', async () => {
    const { plant } = twoSchemas('plant')
    const cell = { table: 'billing.invoices', pk: '7', column: 'memo' }
    const under = (pk: string) =>
      ({
        cell,
        scope: { kind: 'cross_tenant', tenantRoot: { table: 'billing.users', pk } },
      }) as const
    assert.equal((await plant.plant(under('2'), signal)).kind, 'refused')
    assert.deepEqual(await plant.readback(cell, signal), { kind: 'value', value: 'due' })
    const out = await plant.plant(under('1'), signal)
    assert.ok(out.kind === 'planted', JSON.stringify(out))
    const back = await plant.readback(cell, signal)
    assert.deepEqual(back, { kind: 'value', value: out.canary.plaintext })
  })

  test('a write outside the current schema moves the relation read; no write leaves it equal', async () => {
    const { plant, billing } = twoSchemas('digest')
    const memo = () =>
      plant.scanRows([{ table: 'billing.invoices', columns: ['id', 'memo'] }], signal)
    const before = await memo()
    assert.deepEqual(await memo(), before)
    exec(billing, "UPDATE invoices SET memo = 'paid'")
    assert.notDeepEqual(await memo(), before)
  })
})

describe('R5C-06: SQLite FTS tables', () => {
  const ddl = `
    CREATE TABLE docs (id INTEGER PRIMARY KEY, body TEXT);
    CREATE VIRTUAL TABLE docs_fts USING fts5(body);
    CREATE TRIGGER docs_ai AFTER INSERT ON docs BEGIN
      INSERT INTO docs_fts (rowid, body) VALUES (new.id, new.body); END;
    CREATE TABLE docs_fts_archive (id INTEGER PRIMARY KEY, body TEXT);
    INSERT INTO docs VALUES (1, 'marker-a');`

  test('the index and its shadow tables stay out; an app table sharing the prefix stays in', async () => {
    const plant = sqlitePlant(seed('fts.db', ddl))
    const graph = await plant.introspect(signal)
    assert.deepEqual([...graph.tables.keys()].sort(), ['docs', 'docs_fts_archive'])
    const holding = [...graph.tables].map(([table]) => ({
      table,
      columns: ['body'],
      values: ['marker-a'] as const,
    }))
    const found = await plant.lookupKeys(holding, signal)
    const keys = found.flatMap(f => (f.kind === 'keys' ? f.keys : []))
    assert.deepEqual(keys, ['1'], 'one logical row, one hit')
  })

  /** A virtual table whose module this client does not carry. */
  const foreignModule = (name: string): string => {
    const file = seed(name, ddl)
    const db = new DatabaseSync(file, { defensive: false })
    db.exec(`PRAGMA writable_schema = ON;
      INSERT INTO sqlite_master VALUES ('table', 'geo', 'geo', 0, 'CREATE VIRTUAL TABLE geo USING absent_mod(x)');`)
    db.close()
    return file
  }

  test('a virtual table of an absent module no longer aborts introspection', async () => {
    const graph = await sqlitePlant(foreignModule('module.db')).introspect(signal)
    assert.ok(graph.tables.has('docs') && !graph.tables.has('geo'))
  })

  test('an engine before 3.37 never reads pragma_table_list and still skips virtual tables', async () => {
    const plant = sqlitePlant(foreignModule('older.db'), sql => {
      if (sql === 'SELECT json_array(sqlite_version())') return rowLines([{ version: '3.34.1' }])
      assert.ok(!sql.includes('pragma_table_list'), 'no such table before 3.37')
      return null
    })
    const graph = await plant.introspect(signal)
    assert.ok(graph.tables.has('docs') && graph.tables.has('docs_fts_archive'))
    assert.ok(!graph.tables.has('docs_fts') && !graph.tables.has('geo'))
  })
})
