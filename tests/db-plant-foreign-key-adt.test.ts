/**
 * The one foreign-key and relation-key representation of the lab DB plane (Rung 1, hermetic `node:sqlite`, `$0`):
 *   - a foreign key of any width is one `DbForeignKey`, and one naming no parent column is typed `key_unresolved`;
 *   - a closure follows a tuple that is not the parent's primary key, and a partly NULL one references nothing;
 *   - composite keys are compared in SQL, whole tuples at a time, and an oversized read splits between tuples;
 *   - a Postgres graph key is a function of the catalog row, never of the session reading it.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, test } from 'node:test'
import { DB_PLANT_READ_SQL_MAX_BYTES } from '../src/server/core/budgets/run-safety-budgets-lab.ts'
import { DRIVERS } from '../src/server/runtime/lab/db-engine/driver.ts'
import { decodeStreamQuery } from '../src/server/runtime/lab/db-engine/stream.ts'
import {
  type QueryRows,
  type ReadMany,
  readSelectMany,
  rowKey,
  type SelectSpec,
  walkClosures,
} from '../src/server/runtime/lab/db-plant-reads.ts'
import { createDbPlant, type DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import { compositeRowPk } from '../src/server/core/ids/custody-ids.ts'
import { keyedRowSelect } from '../src/server/runtime/lab/lab-db-row-frontier.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { printedRows, runFakeSqlite3Cli } from './helpers/fake-sqlite3-cli.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'

const signal = new AbortController().signal
const dir = mkdtempSync(join(tmpdir(), 'kovo-fk-adt-'))
after(() => rmSync(dir, { recursive: true, force: true }))

let seq = 0
async function lab(ddl: string) {
  const file = join(dir, `db-${seq++}.sqlite`)
  const db = new DatabaseSync(file)
  db.exec(`PRAGMA foreign_keys = OFF; ${ddl}`)
  db.close()
  const log: string[] = []
  const executor: DbPlantExecutor = {
    async run(argv) {
      assertSandboxRuleArgv(argv, 'lab')
      return runFakeSqlite3Cli(argv, dir, (open, sql) => {
        log.push(sql)
        if (sql.startsWith('SELECT')) return printedRows(open, sql)
        open.exec(sql)
        return ''
      })
    },
    listSqliteFiles: noSqliteSearch,
    readSession: HERMETIC_READS,
  }
  const plant = createDbPlant({ engine: 'sqlite', container: 'lab-db', file }, executor)
  const graph = await plant.introspect(signal)
  log.length = 0
  const query: QueryRows = async (q, what) => {
    log.push(q.sql)
    using open = new DatabaseSync(file)
    return decodeStreamQuery(q, printedRows(open, q.sql), what)
  }
  const read: ReadMany = specs =>
    readSelectMany(DRIVERS.sqlite.sql, graph, specs, query, signal, 'text')
  return { file, plant, graph, log, read }
}

const DDL = `
  CREATE TABLE tenants (id INTEGER PRIMARY KEY, name TEXT);
  CREATE TABLE notes (id INTEGER PRIMARY KEY, tenant_id INTEGER REFERENCES tenants(id), code TEXT,
    UNIQUE (tenant_id, code));
  CREATE TABLE marks (id INTEGER PRIMARY KEY, tenant_id INTEGER, code TEXT, body TEXT,
    FOREIGN KEY (tenant_id, code) REFERENCES notes (tenant_id, code));
  CREATE TABLE cells (x INTEGER, y INTEGER, body TEXT, PRIMARY KEY (x, y));
  CREATE TABLE pins (id INTEGER PRIMARY KEY, x INTEGER, y INTEGER, FOREIGN KEY (x, y) REFERENCES cells);
  INSERT INTO tenants VALUES (1, 'ta'), (2, 'tb');
  INSERT INTO notes VALUES (10, 1, 'n'), (20, 2, 'n'), (21, 2, 'm');
  INSERT INTO marks VALUES (5, 2, 'n', 'whole'), (6, 1, 'n', 'other'), (7, NULL, 'n', 'partial'), (8, 2, 'gone', 'x');
  INSERT INTO cells VALUES (1, 1, 'a'), (1, 2, 'b'), (2, 1, 'c'), (2, 2, 'd');
  INSERT INTO pins VALUES (1, 1, 2), (2, 1, NULL);`

describe('one DbForeignKey of any width', () => {
  test('an implicit reference names the parent key, or is typed as naming none', async () => {
    const { graph } = await lab(`
      CREATE TABLE pair (x INTEGER, y INTEGER, PRIMARY KEY (x, y));
      CREATE TABLE a (id INTEGER PRIMARY KEY, p INTEGER, q INTEGER, FOREIGN KEY (p, q) REFERENCES pair);
      CREATE TABLE b (id INTEGER PRIMARY KEY, p INTEGER REFERENCES pair);
      CREATE TABLE c (id INTEGER PRIMARY KEY, p INTEGER REFERENCES gone);`)
    assert.deepEqual(graph.tables.get('a')!.foreignKeys, [
      {
        target: 'in_graph',
        refTable: 'pair',
        columns: [
          { column: 'p', refColumn: 'x' },
          { column: 'q', refColumn: 'y' },
        ],
      },
    ])
    const unnamed = [{ column: 'p', refColumn: null }]
    assert.deepEqual(graph.tables.get('b')!.foreignKeys, [
      { target: 'key_unresolved', refTable: 'pair', columns: unnamed },
    ])
    assert.deepEqual(graph.tables.get('c')!.foreignKeys, [
      { target: 'outside_graph', refTable: 'gone', columns: unnamed },
    ])
  })
})

describe('closures over composite foreign keys', () => {
  test('the whole tuple names the one parent row; a partly NULL tuple names none', async () => {
    const { graph, read } = await lab(DDL)
    const start = (table: string, pk: string) => ({ table, pk })
    const starts = [
      ...['5', '6', '7', '8'].map(pk => start('marks', pk)),
      ...['1', '2'].map(pk => start('pins', pk)),
    ]
    const closures = await walkClosures(graph, starts, read, signal)
    const of = (table: string, pk: string) => {
      const c = closures.get(rowKey({ table, pk }))!
      return c.kind === 'refused' ? c.reason : c.rows.map(r => `${r.table}:${r.pk}`)
    }
    assert.deepEqual(of('marks', '5'), ['marks:5', 'notes:20', 'tenants:2'])
    assert.deepEqual(of('marks', '6'), ['marks:6', 'notes:10', 'tenants:1'])
    assert.deepEqual(of('marks', '7'), ['marks:7'])
    assert.equal(of('marks', '8'), 'row_absent')
    assert.equal(of('pins', '1'), 'composite_foreign_key', 'a parent row no single key names')
    assert.deepEqual(of('pins', '2'), ['pins:2'])
  })

  test('insertOwned copies a tuple that is not the parent key, under the right tenant alone', async () => {
    const { file, plant } = await lab(DDL)
    const under = (tenant: string) =>
      ({
        ...{ table: 'marks', column: 'body', owner: { table: 'notes', pk: '21' } },
        scope: { kind: 'cross_tenant', tenantRoot: { table: 'tenants', pk: tenant } },
      }) as const
    const [wrong, right] = await plant.insertOwned([under('1'), under('2')], signal)
    assert.deepEqual(wrong, { kind: 'refused', reason: 'multi_tenant_closure' })
    assert.equal(right?.kind, 'planted', JSON.stringify(right))
    using db = new DatabaseSync(file)
    const fresh = db
      .prepare("SELECT tenant_id, code FROM marks WHERE body LIKE 'kovo_tc_%'")
      .all()
      .map(r => Object.values(r))
    assert.deepEqual(fresh, [[2, 'm']])
  })
})

describe('composite keys are compared in SQL', () => {
  test('a composite primary key reads its one row, never its siblings', async () => {
    const { plant, graph, log } = await lab(DDL)
    const pk = compositeRowPk([
      ['x', '1'],
      ['y', '2'],
    ])
    const keyed = keyedRowSelect(graph, 'cells', pk)
    assert.ok(keyed.kind === 'select')
    const [out] = await plant.selectRows(
      [{ table: 'cells', key: keyed.key, columns: ['body'] }],
      signal,
    )
    assert.deepEqual(out, { kind: 'rows', rows: [['b']] })
    const { equals, column } = DRIVERS.sqlite.sql
    const cell = (name: string, value: string) => equals(column(name, 'by_storage_class'), value)
    assert.ok(log.at(-1)!.includes(`((${cell('x', '1')} AND ${cell('y', '2')}))`), log.at(-1) ?? '')
  })

  test('an oversized tuple read is halved between tuples, and loses and crosses none', async () => {
    const { read, log } = await lab(DDL)
    const pad = (i: number) => `${i}-${'z'.repeat(1_000)}`
    const count = Math.ceil(DB_PLANT_READ_SQL_MAX_BYTES / 1_000)
    const absent = Array.from({ length: count }, (_, i): [string, string] => [pad(i), '1'])
    const spec: SelectSpec = {
      ...{ table: 'cells', columns: ['body'], match: 'exact', on: [['x', 'y']] },
      tuples: [['1', '2'], ...absent, ['2', '1']],
    }
    const [rows] = await read([spec], signal)
    // `(1, 1)` and `(2, 2)` hold a value of each tuple, yet neither whole tuple.
    assert.deepEqual(rows, [['b'], ['c']])
    assert.ok(log.length > 1, 'one statement cannot carry every tuple')
    assert.ok(log.every(sql => Buffer.byteLength(sql) <= DB_PLANT_READ_SQL_MAX_BYTES))
  })
})

describe('canonicalRelationKey', () => {
  const { reads } = DRIVERS.postgres.catalog
  assert.ok(reads.kind === 'any_release')
  const catalog = reads.reads

  test('no catalog read asks the session for its schema or quoting', () => {
    for (const read of ['columns', 'primaryKeys', 'foreignKeys', 'uniqueKeys'] as const)
      assert.doesNotMatch(catalog[read].sql, /current_schema|search_path|quote_ident/, read)
  })

  test('public is bare, every other schema qualifies, and no two relations share a key', () => {
    const { sql } = catalog.primaryKeys
    const key = sql.slice(sql.indexOf('ARRAY[') + 'ARRAY['.length, sql.indexOf(', a.attname'))
    using db = new DatabaseSync(':memory:')
    db.function('strpos', (text, part) => String(text).indexOf(String(part)) + 1)
    const keyOf = db.prepare(
      `SELECT ${key} AS k FROM (SELECT ? AS nspname) AS ns, (SELECT ? AS relname) AS cl`,
    )
    const cases = [
      ['public', 'users', 'users'],
      ['app', 'users', 'app.users'],
      ['public', 'app.users', 'public."app.users"'],
      ['a.b', 'c', '"a.b".c'],
      ['a', 'b.c', 'a."b.c"'],
      ['a"', 'b', '"a""".b'],
    ] as const
    for (const [schema, name, want] of cases)
      assert.equal(keyOf.get(schema, name)?.['k'], want, `${schema} / ${name}`)
  })
})
