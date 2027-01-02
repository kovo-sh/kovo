/**
 * A MySQL `TINYINT(1)` column that holds another row's key (Rung 1, `$0`, < 5s). MySQL declares a flag and a small number
 * alike, so the undeclared-reference scan must see the number without taking every set flag for a reference to row 1.
 * The schema goes through the real MySQL catalog decoder, the rows through the production plant over a real SQLite file.
 * Synthetic names only.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, it } from 'node:test'
import type { DbOmittedTable, DbRowObservation } from '../src/server/host-db-snapshot-log.ts'
import {
  mayReference,
  projectLinkCatalog,
  undeclaredReferenceColumnsOf,
} from '../src/server/runtime/lab/db-catalog-facts.ts'
import { createDbPlant, type DbEngine } from '../src/server/runtime/lab/db-plant.ts'
import { buildSchemaGraph } from '../src/server/runtime/lab/db-plant-schema-graph.ts'
import { upkeepRowsOf } from '../src/server/runtime/lab/lab-db-judged-dependents.ts'
import { softLinkedRowsOf } from '../src/server/runtime/lab/lab-db-row-frontier.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { catalogRows } from './helpers/db-row-stream.ts'
import { printedRows, runFakeSqlite3Cli } from './helpers/fake-sqlite3-cli.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const signal = new AbortController().signal
const dir = mkdtempSync(join(tmpdir(), 'kovo-tinyint1-'))
after(() => rmSync(dir, { recursive: true, force: true }))

const INT = { ty: 'int', cls: 'signed_int' }
const TINY1 = { ty: 'tinyint', cls: 'boolean', tiny1: 1 }
const column = (t: string, c: string, type: object, fill = 'nullable') => ({ t, c, fill, ...type })

/** `docs` is judged; `doc_tenants` and `seats` declare no FK; `slots` keys on a `tinyint(1)`. */
const graphOf = (engine: DbEngine) =>
  buildSchemaGraph(
    engine,
    catalogRows(engine, {
      columns: [
        column('docs', 'id', INT, 'engine_filled'),
        column('doc_tenants', 'id', INT, 'engine_filled'),
        column('doc_tenants', 'doc_id', TINY1),
        column('doc_tenants', 'tenant_id', TINY1),
        column('doc_tenants', 'is_active', TINY1),
        column('slots', 'doc_id', TINY1, 'required'),
        column('slots', 'n', INT, 'required'),
        column('tenants', 'id', INT, 'engine_filled'),
        column('seats', 'id', INT, 'engine_filled'),
        column('seats', 'member', INT),
        column('seats', 'team', TINY1),
        column('doc_teams', 'id', INT, 'engine_filled'),
        column('doc_teams', 'doc_id', INT),
        column('doc_teams', 'team', INT),
      ],
      primaryKeys: [
        ...['docs', 'doc_tenants', 'tenants', 'seats', 'doc_teams'].map(t => ({
          t,
          c: 'id',
          seq: 1,
        })),
        { t: 'slots', c: 'doc_id', seq: 1 },
        { t: 'slots', c: 'n', seq: 2 },
      ],
    }),
  )
const GRAPH = graphOf('mysql')
const schemaOf = (table: string) => GRAPH.tables.get(table) ?? assert.fail(table)

let seq = 0
function plantOf(rows: string) {
  const file = join(dir, `lab-${++seq}.sqlite`)
  const db = new DatabaseSync(file)
  db.exec(`
    CREATE TABLE docs (id INTEGER PRIMARY KEY);
    CREATE TABLE doc_tenants (id INTEGER PRIMARY KEY, doc_id TINYINT, tenant_id TINYINT, is_active TINYINT);
    CREATE TABLE slots (doc_id TINYINT, n INTEGER, PRIMARY KEY (doc_id, n));
    CREATE TABLE tenants (id INTEGER PRIMARY KEY);
    CREATE TABLE seats (id INTEGER PRIMARY KEY, member INTEGER, team TINYINT);
    CREATE TABLE doc_teams (id INTEGER PRIMARY KEY, doc_id INTEGER, team INTEGER);
    ${rows}`)
  db.close()
  return createDbPlant(
    { engine: 'sqlite', container: 'lab-db', file },
    {
      async run(argv: readonly string[]) {
        assertSandboxRuleArgv(argv, 'lab')
        return runFakeSqlite3Cli(argv, dir, printedRows)
      },
      listSqliteFiles: noSqliteSearch,
      readSession: HERMETIC_READS,
    },
  )
}

async function softLinks(rows: string, table: string, pk: string) {
  const omitted: DbOmittedTable[] = []
  const found = await softLinkedRowsOf(plantOf(rows), GRAPH, [{ table, pk }], signal, omitted)
  assert.deepEqual(omitted, [])
  return found.map(f => f.row)
}
const namesOf = (rows: readonly DbRowObservation[]): string[] =>
  rows.map(r => `${r.table}:${r.pk}`).sort()

describe('undeclaredReferenceColumnsOf over tinyint(1)', () => {
  for (const engine of ['mysql', 'mariadb'] as const)
    it(`${engine}: keeps every tinyint(1) for its cells to decide`, () => {
      const t = graphOf(engine).tables.get('doc_tenants') ?? assert.fail()
      assert.deepEqual(undeclaredReferenceColumnsOf(t), ['doc_id', 'tenant_id', 'is_active'])
    })

  it('a real boolean stays out', () => {
    const graph = buildSchemaGraph(
      'postgres',
      catalogRows('postgres', {
        columns: [
          column('t', 'on', { ty: 'boolean', cls: 'boolean' }),
          column('t', 'ref', { ty: 'integer', cls: 'signed_int' }),
        ],
      }),
    )
    const t = graph.tables.get('t') ?? assert.fail()
    assert.deepEqual(undeclaredReferenceColumnsOf(t), ['ref'])
    assert.equal(mayReference(t, 'on', '7'), false)
  })

  it('a cell is a number in a key, or when it holds anything but 0 / 1', () => {
    const cells = ['0', '1', '7', '-1'].map(v => mayReference(schemaOf('doc_tenants'), 'doc_id', v))
    assert.deepEqual(cells, [false, false, true, true])
    assert.equal(mayReference(schemaOf('slots'), 'doc_id', '1'), true)
  })
})

describe('softLinkedRowsOf over tinyint(1)', () => {
  it('holds the row naming the target in a tinyint(1), and the signed catalog calls that column no flag', async () => {
    const rows = await softLinks(
      `INSERT INTO docs VALUES (4), (5);
       INSERT INTO doc_tenants VALUES (61, 4, 7, 1), (62, 5, 7, 1);`,
      'docs',
      '4',
    )
    assert.deepEqual(namesOf(rows), ['doc_tenants:61'])
    const catalog = projectLinkCatalog(GRAPH, rows, { kind: 'server_enforced' })
    const table = catalog.tables.find(t => t.table === 'doc_tenants')
    assert.deepEqual(table?.nonBoolTinyint1Columns, ['doc_id', 'tenant_id'])
  })

  it('a tenant reference is held alike', async () => {
    const rows = await softLinks(
      'INSERT INTO doc_tenants VALUES (61, 4, 7, 1), (62, 4, 8, 0);',
      'tenants',
      '7',
    )
    assert.deepEqual(namesOf(rows), ['doc_tenants:61'])
  })

  it('a set flag never names row 1, while a keyed tinyint(1) does', async () => {
    const rows = await softLinks(
      `INSERT INTO doc_tenants VALUES (61, 0, 0, 1), (62, 0, 0, 1);
       INSERT INTO slots VALUES (1, 30), (2, 30);`,
      'docs',
      '1',
    )
    assert.equal(rows.length, 1)
    assert.equal(rows[0]?.table, 'slots')
    assert.equal(rows[0]?.cells.find(c => c.column === 'doc_id')?.value.kind, 'text')
  })
})

describe('upkeepRowsOf over tinyint(1)', () => {
  /** The rows left out as upkeep of `docs:4`, whose actor is the tenant 9101. */
  async function upkeepOf(rows: string): Promise<string[]> {
    const plant = plantOf(rows)
    const judged = { table: 'docs', pk: '4' }
    const soft = await softLinkedRowsOf(plant, GRAPH, [judged], signal, [])
    const actor: DbRowObservation = {
      ...{ table: 'tenants', pk: '9101', presence: 'present', owner: { kind: 'no_owner_fk' } },
      cells: [
        { column: 'id', valueClass: 'signed_int', value: { kind: 'text', spelling: '9101' } },
      ],
    }
    const upkeep = await upkeepRowsOf(
      plant,
      GRAPH,
      { target: judged, cells: new Map([['id', '4']]) },
      { refs: [{ table: 'tenants', pk: '9101' }], identity: [actor], inbound: [] },
      soft,
      signal,
    )
    return [...upkeep.values()].map(u => `${u.row.table}:${u.row.pk}`).sort()
  }

  it("a share through the actor's team is held when the membership spells the team in a tinyint(1)", async () => {
    // Paired: team 41 is nobody the actor belongs to, so its row is still left out on watch.
    const left = await upkeepOf(`
      INSERT INTO seats VALUES (501, 9101, 40), (502, 9102, 41);
      INSERT INTO doc_teams VALUES (71, 4, 40), (72, 4, 41);`)
    assert.deepEqual(left, ['doc_teams:72'])
  })

  it('a row naming the judged row in a tinyint(1) is never upkeep', async () => {
    assert.deepEqual(await upkeepOf('INSERT INTO doc_tenants VALUES (61, 4, 7, 1);'), [])
  })
})
