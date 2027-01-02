/**
 * The lab DB catalog names exactly what the engine's own one does (`db-engine/driver.ts`, `db-plant-schema-graph.ts`).
 * Rung 1, hermetic, `$0`, < 5s. The scripted server catalog rows are the ones live engines answered to these very
 * statements (postgres 16 / 18, mysql 8.0, mariadb 11.4), cut to the tables under test.
 *
 *   - G1: a digest tells storage classes apart; a key or a readback keeps its text form.
 *   - G2: a table the Postgres session may not read is named, never a column-less table of the graph.
 *   - G3: a foreign key resolves to the table the engine means: never a same-named one of another database, and on
 *     SQLite whatever the case it was spelled in.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, test } from 'node:test'
import { type DbCatalogReads, DRIVERS } from '../src/server/runtime/lab/db-engine/driver.ts'
import {
  insertInto,
  readFrom,
  unwalkableFksOf,
  walkableFksOf,
} from '../src/server/runtime/lab/db-plant-reads.ts'
import { buildSchemaGraph } from '../src/server/runtime/lab/db-plant-schema-graph.ts'
import {
  createDbPlant,
  type DbConnection,
  type DbPlant,
  type DbSchemaGraph,
} from '../src/server/runtime/lab/db-plant.ts'
import { readDbScope } from '../src/server/runtime/lab/db-row-digest-stream.ts'
import { locateAddressedRowsAll } from '../src/server/runtime/lab/db-row-locate.ts'
import { captureDbScopeSnapshot } from '../src/server/runtime/lab/db-row-snapshot.ts'
import { classifyRowWithFrontier } from '../src/server/runtime/lab/lab-db-row-frontier.ts'
import { resolveLiveRowOwnership } from '../src/server/runtime/lab/lab-db-row-ownership.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { printedRows, runFakeSqlite3Cli } from './helpers/fake-sqlite3-cli.ts'
import { catalogAnswer, catalogRows, rowLines } from './helpers/db-row-stream.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'

const root = mkdtempSync(join(tmpdir(), 'lab-db-catalog-truth-'))
after(() => rmSync(root, { recursive: true, force: true }))
const signal = new AbortController().signal

function edit(file: string, sql: string): void {
  const db = new DatabaseSync(file, { enableForeignKeyConstraints: false })
  db.exec(sql)
  db.close()
}

let files = 0
function sqliteLab(
  ddl: string,
  intercept: (sql: string) => string | null = () => null,
): { readonly plant: DbPlant; readonly file: string } {
  const file = join(root, `lab-${++files}.db`)
  edit(file, ddl)
  const plant = createDbPlant(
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
  return { plant, file }
}

const digestOf = async (plant: DbPlant): Promise<string> => {
  const graph = await plant.introspect(signal)
  const out = await readDbScope([{ plantIndex: 0, plant, graph }], 'given', signal)
  assert.ok(out.kind === 'attested', JSON.stringify(out))
  return out.digest
}

function serverReads(engine: 'postgres' | 'mysql' | 'mariadb'): DbCatalogReads {
  const { reads } = DRIVERS[engine].catalog
  assert.ok(reads.kind === 'any_release')
  return reads.reads
}

const PERSONAS = [
  { handle: 'alice', tenant: 'tenant_a', identities: ['alice'] },
  { handle: 'bob', tenant: 'tenant_b', identities: ['bob'] },
]

async function frontierOf(plant: DbPlant, table: string, pk: string) {
  const live = await resolveLiveRowOwnership(plant, PERSONAS, signal)
  const owner = { principal: 'bob', tenant: 'tenant_b' }
  const read = await classifyRowWithFrontier(plant, { table, pk, owner }, live, signal)
  return read.kind === 'classified' ? read : assert.fail(`${table}:${pk} is ${read.kind}`)
}

// ------------------------------------------------------------------------------------------------ G1: cell forms

describe('G1: a digest tells every storage class apart', () => {
  const cell = (literal: string): string =>
    `CREATE TABLE notes (id INTEGER PRIMARY KEY, v); INSERT INTO notes VALUES (1, ${literal});`

  for (const [from, to] of [
    ["X'00FF'", "'00ff'"],
    ['1', "'1'"],
    ['1', '1.0'],
    ['0.1 + 0.2', '0.3'],
    ["'null'", 'NULL'],
    ["CAST(X'610062' AS TEXT)", "CAST(X'610063' AS TEXT)"],
    ["CAST(X'80' AS TEXT)", "CAST(X'81' AS TEXT)"],
    ["'integer:1'", '1'],
  ] as const)
    test(`${from} -> ${to} moves it; a rewrite of the same value does not`, async () => {
      const { plant, file } = sqliteLab(cell(from))
      const before = await digestOf(plant)
      edit(file, `UPDATE notes SET v = ${from}`)
      assert.equal(await digestOf(plant), before)
      edit(file, `UPDATE notes SET v = ${to}`)
      assert.notEqual(await digestOf(plant), before)
    })

  test('keys and readbacks keep their text form', async () => {
    const { plant } = sqliteLab(
      "CREATE TABLE blobs (id BLOB PRIMARY KEY, v); INSERT INTO blobs VALUES (X'0080FF', 1);",
    )
    const back = await plant.readback({ table: 'blobs', pk: '0080ff', column: 'v' }, signal)
    assert.deepEqual(back, { kind: 'value', value: '1' })
    const scan = [{ table: 'blobs', columns: ['id', 'v'] as const }]
    assert.deepEqual(await plant.scanRows(scan, signal), [
      { kind: 'rows', rows: [['0080ff', '1']] },
    ])
    assert.deepEqual(await plant.scanDigestRows(scan, signal), [
      { kind: 'rows', rows: [['blob:0080FF', 'integer:1']] },
    ])
  })

  test('each engine types a column by the form its cells read in', async () => {
    const { plant } = sqliteLab('CREATE TABLE t (id INTEGER PRIMARY KEY, b BLOB, s TEXT);')
    const lite = (await plant.introspect(signal)).tables.get('t')!
    for (const c of lite.columns.values()) assert.equal(c.form, 'by_storage_class')
    const row = { t: 't', ty: 'x', len: null, cls: 'other', fill: 'nullable' }
    for (const engine of ['postgres', 'mysql', 'mariadb'] as const) {
      const columns = [
        { ...row, c: 'raw', form: 'bytes_hex' },
        { ...row, c: 'plain', form: 'text' },
      ]
      const t = buildSchemaGraph(engine, catalogRows(engine, { columns })).tables.get('t')!
      assert.equal(t.columns.get('raw')!.form, 'bytes_hex')
      assert.equal(t.columns.get('plain')!.form, 'text')
      assert.throws(() => DRIVERS[engine].sql.column('c', 'by_storage_class'), /no per-cell/)
    }
  })
})

// ------------------------------------------------------------------------------------------------ G2: Postgres

const pgColumn = (t: string, c: string, more: Readonly<Record<string, unknown>> = {}) => {
  const [ns, rel] = t.includes('.') ? t.split('.') : ['public', t]
  const typed = c.endsWith('id')
    ? { ty: 'integer', cls: 'signed_int' }
    : { ty: 'text', cls: 'text' }
  return {
    t,
    ns,
    rel,
    part: 0,
    denied: 0,
    c,
    ...typed,
    form: 'text',
    len: null,
    fill: 'nullable',
    ...more,
  }
}
const pgKey = (t: string) => ({ t, c: 'id', seq: 1 })

/** `users` references the denied `audit.log`; the denied `audit.seen` references `users`. */
function pgGraph(denied: 0 | 1): DbSchemaGraph {
  const columns = [
    pgColumn('users', 'id'),
    pgColumn('users', 'name'),
    pgColumn('users', 'log_id'),
    pgColumn('audit.log', 'id', { denied }),
    pgColumn('audit.log', 'body', { denied }),
    // One column granted, one not: the table cannot be read whole.
    pgColumn('audit.seen', 'id'),
    pgColumn('audit.seen', 'user_id', { denied }),
  ]
  const fk = { seq: 1, rc: 'id' }
  const foreignKeys = [
    { ...fk, t: 'users', k: 'users_log_id_fkey', c: 'log_id', rt: 'audit.log' },
    { ...fk, t: 'audit.seen', k: 'seen_user_id_fkey', c: 'user_id', rt: 'users' },
  ]
  const keys = ['users', 'audit.log', 'audit.seen'].map(pgKey)
  const uniqueKeys = [{ t: 'audit.log', k: 'log_body_key', seq: 1, c: 'body' }]
  const catalog = { columns, primaryKeys: keys, foreignKeys, uniqueKeys }
  return buildSchemaGraph('postgres', catalogRows('postgres', catalog))
}

describe('G2: the Postgres catalog', () => {
  test('columns come from pg_attribute, domains unwrapped, lengths of bpchar / varchar alone', () => {
    const columns = serverReads('postgres').columns.sql
    assert.ok(!columns.includes('information_schema.'), 'no privilege-filtered view')
    assert.ok(columns.includes('a.attnum > 0 AND NOT a.attisdropped'))
    assert.ok(columns.includes("has_column_privilege(cl.oid, a.attnum, 'SELECT')"))
    assert.ok(columns.includes('SELECT dt.typbasetype'))
    assert.ok(columns.includes("ty.typname IN ('bpchar', 'varchar') AND ty.typmod <> -1"))
  })

  test('a denied table is named outside the graph, and the keys to and from it stay known', () => {
    const graph = pgGraph(1)
    assert.deepEqual([...graph.tables.keys()], ['users'])
    assert.deepEqual([...graph.unreadableTables].sort(), ['audit.log', 'audit.seen'])
    const users = graph.tables.get('users')!
    assert.deepEqual(users.foreignKeys, [
      {
        target: 'outside_graph',
        refTable: 'audit.log',
        columns: [{ column: 'log_id', refColumn: 'id' }],
      },
    ])
    assert.deepEqual(users.unreadableReferrers, ['audit.seen'])
    assert.deepEqual(walkableFksOf(graph, users), [])
    assert.deepEqual(
      unwalkableFksOf(graph, users).map(f => f.refTable),
      ['audit.log'],
    )
  })

  test('clean twin: the same catalog under a role that may read it is walked whole', () => {
    const graph = pgGraph(0)
    assert.deepEqual([...graph.tables.keys()], ['users', 'audit.log', 'audit.seen'])
    assert.equal(graph.unreadableTables.size, 0)
    const users = graph.tables.get('users')!
    assert.deepEqual(users.unreadableReferrers, [])
    assert.deepEqual(
      walkableFksOf(graph, users).map(f => [f.refTable, f.target]),
      [['audit.log', 'in_graph']],
    )
  })

  test('a constraint of a table with no column row never conjures a table', () => {
    const catalog = { columns: [pgColumn('users', 'id')], primaryKeys: [pgKey('ghost')] }
    const graph = buildSchemaGraph('postgres', catalogRows('postgres', catalog))
    assert.deepEqual([...graph.tables.keys()], ['users'])
    assert.deepEqual([...graph.unreadableTables], ['ghost'])
  })

  test('a plain table is read ONLY for its own rows; a partitioned one and an INSERT never are', () => {
    const columns = [pgColumn('billing.items', 'id'), pgColumn('events', 'id', { part: 1 })]
    const graph = buildSchemaGraph('postgres', catalogRows('postgres', { columns }))
    const d = DRIVERS.postgres.sql
    assert.equal(readFrom(d, graph, 'billing.items'), 'ONLY "billing"."items"')
    assert.equal(insertInto(d, graph, 'billing.items'), '"billing"."items"')
    assert.equal(readFrom(d, graph, 'events'), '"public"."events"')
    assert.equal(insertInto(d, graph, 'events'), '"public"."events"')
  })

  test('every statement of the port addresses the relation in its own form', async () => {
    const log: string[] = []
    const conn: DbConnection = {
      engine: 'postgres',
      container: 'lab-db',
      user: 'app',
      database: 'app',
      auth: { kind: 'password_env', password: 'lab-only' },
    }
    let memo = 'due'
    const plant = createDbPlant(conn, {
      async run(argv) {
        assertSandboxRuleArgv(argv, 'lab')
        const sql = argv.at(-1)!.replace(/^--command=/, '')
        const scripted = catalogAnswer('postgres', sql, {
          columns: [pgColumn('items', 'id'), pgColumn('items', 'memo')],
          primaryKeys: [pgKey('items')],
        })
        if (scripted !== null) return scripted
        log.push(sql)
        if (!sql.startsWith('UPDATE')) return rowLines([{ q: 0, c0: memo }])
        memo = Buffer.from(/decode\('([0-9a-f]+)'/.exec(sql)![1]!, 'hex').toString('utf8')
        return ''
      },
      listSqliteFiles: noSqliteSearch,
      readSession: HERMETIC_READS,
    })
    const cell = { table: 'items', pk: '1', column: 'memo' }
    const out = await plant.plant({ cell, scope: { kind: 'intra_tenant' } }, signal)
    assert.equal(out.kind, 'planted', JSON.stringify(out))
    assert.ok(log[0]!.includes('FROM ONLY "public"."items" WHERE'), log[0])
    assert.ok(log[1]!.startsWith('UPDATE ONLY "public"."items" SET "memo" = '), log[1])
  })
})

describe('G2: a claim over every row refuses while a table is unreadable', () => {
  const ddl = `
    CREATE TABLE tenants (id INTEGER PRIMARY KEY, name TEXT);
    CREATE TABLE users (id INTEGER PRIMARY KEY, tenant_id INTEGER REFERENCES tenants(id), handle TEXT);
    CREATE TABLE notes (id INTEGER PRIMARY KEY, user_id INTEGER REFERENCES users(id), body TEXT);
    CREATE TABLE shares (id INTEGER PRIMARY KEY, note_id INTEGER REFERENCES notes(id));
    INSERT INTO tenants VALUES (1, 'tenant_a'), (2, 'tenant_b');
    INSERT INTO users VALUES (11, 1, 'alice'), (12, 2, 'bob');
    INSERT INTO notes VALUES (21, 12, 'mine');
    INSERT INTO shares VALUES (31, 21);`
  /** The live catalog with every column of `shares` hidden: its constraints alone name it. */
  const hideShares = (sql: string): string | null => {
    const { reads } = DRIVERS.sqlite.catalog
    assert.ok(reads.kind === 'by_release')
    if (sql !== reads.readsOf('3.54.0').columns.sql) return null
    const db = new DatabaseSync(':memory:')
    try {
      db.exec(ddl)
      const lines = printedRows(db, sql).split('\n')
      return lines.filter(line => !line.startsWith('["shares"')).join('\n')
    } finally {
      db.close()
    }
  }

  test('digest, scope capture and addressed locate name the table; a keyed read still answers', async () => {
    const { plant } = sqliteLab(ddl, hideShares)
    const graph = await plant.introspect(signal)
    assert.deepEqual([...graph.unreadableTables], ['shares'])
    const reason = 'unreadable_tables:shares'
    const plants = [{ plantIndex: 0, plant, graph }]
    assert.deepEqual(await readDbScope(plants, 'given', signal), {
      kind: 'unattested',
      reason: 'scan_refused',
      detail: reason,
    })
    const scope = await captureDbScopeSnapshot(plant, graph, signal)
    assert.deepEqual(scope.capture, { kind: 'refused', reason })
    const located = await locateAddressedRowsAll(plants, ['21'], signal)
    assert.deepEqual(located, { kind: 'refused', reason })
    const back = await plant.readback({ table: 'notes', pk: '21', column: 'body' }, signal)
    assert.deepEqual(back, { kind: 'value', value: 'mine' })
  })

  test("a row's frontier names the unreadable table referencing it, and only then", async () => {
    const hidden = await frontierOf(sqliteLab(ddl, hideShares).plant, 'notes', '21')
    assert.equal(hidden.custody.kind, 'owned')
    assert.deepEqual(hidden.omitted, [{ table: 'shares', reason: 'fk_unwalkable' }])
    const { plant } = sqliteLab(ddl)
    assert.deepEqual((await frontierOf(plant, 'notes', '21')).omitted, [])
    await digestOf(plant)
  })
})

// ------------------------------------------------------------------------------------------------ G3: foreign keys

describe('G3: a MySQL-family foreign key into another database', () => {
  const column = (t: string, c: string) => ({
    ...{ t, c, ty: 'int', len: null, cls: 'signed_int' },
    fill: c === 'id' ? 'required' : 'nullable',
  })
  const columns = [column('orders', 'id'), column('orders', 'user_id'), column('users', 'id')]
  const keys = [
    { t: 'orders', c: 'id', seq: 1 },
    { t: 'users', c: 'id', seq: 1 },
  ]
  const graphOf = (engine: 'mysql' | 'mariadb', inside: 0 | 1, rns: string) => {
    const fk = { t: 'orders', k: 'x', seq: 1, c: 'user_id', in: inside, rns, rt: 'users', rc: 'id' }
    const catalog = { columns, primaryKeys: keys, foreignKeys: [fk] }
    return buildSchemaGraph(engine, catalogRows(engine, catalog))
  }

  for (const engine of ['mysql', 'mariadb'] as const) {
    test(`${engine}: never aliases the same-named table of this database`, () => {
      const graph = graphOf(engine, 0, 'auth')
      const orders = graph.tables.get('orders')!
      assert.deepEqual(orders.foreignKeys, [
        {
          target: 'outside_graph',
          refTable: '`auth`.`users`',
          columns: [{ column: 'user_id', refColumn: 'id' }],
        },
      ])
      assert.deepEqual(walkableFksOf(graph, orders), [])
      assert.equal(unwalkableFksOf(graph, orders).length, 1, 'the key is named, never dropped')
      assert.equal(graph.unreadableTables.size, 0)
    })

    test(`${engine}: clean twin: the same key within this database is walked`, () => {
      // The server judged the two names equal under its own collation, whatever their case.
      const graph = graphOf(engine, 1, 'APP_A')
      const [fk] = walkableFksOf(graph, graph.tables.get('orders')!)
      assert.deepEqual([fk?.target, fk?.refTable], ['in_graph', 'users'])
    })

    test(`${engine}: the server itself compares the schemas; a row without its verdict throws`, () => {
      const { sql } = serverReads(engine).foreignKeys
      assert.ok(sql.includes('CASE WHEN REFERENCED_TABLE_SCHEMA = TABLE_SCHEMA THEN 1'))
      const fk = { t: 'orders', k: 'x', seq: 1, c: 'user_id', in: null, rt: 'users', rc: 'id' }
      const bare = catalogRows(engine, { columns, primaryKeys: keys, foreignKeys: [fk] })
      assert.throws(
        () => buildSchemaGraph(engine, bare),
        /foreignKeys\.in: expected text, got NULL/,
      )
    })
  }
})

describe('G3: a SQLite foreign key in any case', () => {
  const ddl = `
    CREATE TABLE Tenants (Id INTEGER PRIMARY KEY, name TEXT);
    CREATE TABLE Users (id INTEGER PRIMARY KEY, tenant_id INTEGER REFERENCES tenants(ID), handle TEXT);
    CREATE TABLE notes (id INTEGER PRIMARY KEY, user_id INTEGER REFERENCES USERS, body TEXT);
    INSERT INTO Tenants VALUES (1, 'tenant_a'), (2, 'tenant_b');
    INSERT INTO Users VALUES (11, 1, 'alice'), (12, 2, 'bob');
    INSERT INTO notes VALUES (21, 12, 'mine'), (22, 11, 'theirs');`

  test('resolves to the declared table and column, and custody walks it', async () => {
    const { plant } = sqliteLab(ddl)
    const { tables } = await plant.introspect(signal)
    assert.deepEqual(tables.get('Users')!.foreignKeys, [
      {
        target: 'in_graph',
        refTable: 'Tenants',
        columns: [{ column: 'tenant_id', refColumn: 'Id' }],
      },
    ])
    assert.deepEqual(tables.get('notes')!.foreignKeys, [
      { target: 'in_graph', refTable: 'Users', columns: [{ column: 'user_id', refColumn: 'id' }] },
    ])
    assert.equal((await frontierOf(plant, 'notes', '21')).custody.kind, 'owned')
    assert.equal((await frontierOf(plant, 'notes', '22')).custody.kind, 'unowned')
  })

  test('only ASCII letters fold, and a missing parent stays outside the graph', async () => {
    const { plant } = sqliteLab(`
      CREATE TABLE "É" (id INTEGER PRIMARY KEY);
      CREATE TABLE a (id INTEGER PRIMARY KEY, x INTEGER REFERENCES "é"(id), y INTEGER REFERENCES gone(id));`)
    const { tables } = await plant.introspect(signal)
    assert.deepEqual(
      tables
        .get('a')!
        .foreignKeys.map(f => [f.columns[0].column, f.target, f.refTable])
        .sort(),
      [
        ['x', 'outside_graph', 'é'],
        ['y', 'outside_graph', 'gone'],
      ],
    )
  })
})

describe('the SQLite release picks its catalog', () => {
  const answered = async (version: string): Promise<boolean> => {
    let listed = false
    const { plant } = sqliteLab('CREATE TABLE t (id INTEGER PRIMARY KEY);', sql => {
      if (sql === 'SELECT json_array(sqlite_version())') return rowLines([{ version }])
      listed ||= sql.includes('pragma_table_list')
      return null
    })
    assert.ok((await plant.introspect(signal)).tables.has('t'))
    return listed
  }

  test('by its major and minor numbers', async () => {
    for (const v of ['3.37.0', '3.54.0', '4.0.0', '10.1.0'])
      assert.equal(await answered(v), true, v)
    for (const v of ['3.36.0', '3.7.17']) assert.equal(await answered(v), false, v)
    await assert.rejects(answered('unknown'), /catalog_version: "unknown" is no version/)
  })
})
