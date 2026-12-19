/**
 * `attestedIdentityTables` costs ONE select branch (one table scan) per FK-reachable plantable table, every persona value
 * riding that branch, instead of one branch per (table, value) over the whole catalog: on a ~250-table schema the old
 * product spawned thousands of scans and timed the startup plant out. The attested set over the reachable candidates
 * is exactly the per-value scan's, and a multi-value branch over the argv byte ceiling splits by keys losslessly. Real
 * SQLite via node:sqlite behind the SANDBOX-RULE admission.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import { DatabaseSync } from 'node:sqlite'
import { DB_PLANT_READ_SQL_MAX_BYTES } from '../src/server/core/budgets/run-safety-budgets-lab.ts'
import {
  createDbPlant,
  type DbPlant,
  type DbPlantExecutor,
  type DbSchemaGraph,
} from '../src/server/runtime/lab/db-plant.ts'
import {
  attestedIdentityTables,
  plantableTables,
} from '../src/server/runtime/lab/lab-db-plant-targets.ts'
import type { LabPlantPersona } from '../src/server/runtime/lab/lab-db-plant-startup.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'

const signal = new AbortController().signal
const dir = mkdtempSync(join(tmpdir(), 'kovo-db-plant-attested-'))
after(() => rmSync(dir, { recursive: true, force: true }))

function sqliteExecutor(reads: string[]): DbPlantExecutor {
  return {
    async run(argv) {
      assertSandboxRuleArgv(argv, 'lab')
      const sql = argv.at(-1)!
      if (Buffer.byteLength(sql) + 1 > 128 * 1024) throw new Error('spawn E2BIG')
      const db = new DatabaseSync(argv.at(-2)!)
      try {
        if (sql.endsWith(') AS b')) reads.push(sql)
        return db
          .prepare(sql)
          .all()
          .map(row => String(Object.values(row)[0]))
          .join('\n')
      } finally {
        db.close()
      }
    },
  }
}

const FILLERS = 20
const ALICE = 'alice@lab.test'
const BOB = 'bob@lab.test'

/** users (anchor) -> addresses / notes / fillers -> comments; audit_log (no FK) and orphans (unreachable) off-graph. */
function seed(file: string, bobAddress = BOB): void {
  const db = new DatabaseSync(file)
  db.exec(`
    CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT NOT NULL, name TEXT);
    CREATE TABLE addresses (id INTEGER PRIMARY KEY, user_id INTEGER REFERENCES users(id), address TEXT);
    CREATE TABLE notes (id INTEGER PRIMARY KEY, user_id INTEGER REFERENCES users(id), body TEXT);
    CREATE TABLE comments (id INTEGER PRIMARY KEY, note_id INTEGER REFERENCES notes(id), text TEXT);
    CREATE TABLE audit_log (id INTEGER PRIMARY KEY, actor TEXT);
    CREATE TABLE kinds (id INTEGER PRIMARY KEY, label TEXT);
    CREATE TABLE orphans (id INTEGER PRIMARY KEY, kind_id INTEGER REFERENCES kinds(id), label TEXT);
    INSERT INTO users VALUES (1, '${ALICE}', 'Alice'), (2, '${BOB}', 'Bob');
    INSERT INTO addresses VALUES (1, 1, '${ALICE}');
    INSERT INTO notes VALUES (1, 1, 'hello ${ALICE}');
    INSERT INTO comments VALUES (1, 1, '${bobAddress}');
    INSERT INTO audit_log VALUES (1, '${ALICE}');
    INSERT INTO kinds VALUES (1, '${ALICE}');
    INSERT INTO orphans VALUES (1, 1, '${BOB}');
  `)
  for (let i = 0; i < FILLERS; i++)
    db.exec(`CREATE TABLE filler_${i} (id INTEGER PRIMARY KEY, user_id INTEGER REFERENCES users(id), v TEXT);
      INSERT INTO filler_${i} VALUES (1, 1, 'row-${i}');`)
  db.close()
}

const personas: LabPlantPersona[] = [
  { handle: 'alice', tenant: null, identities: [ALICE, 'alice'] },
  { handle: 'bob', tenant: null, identities: [BOB, ` ${BOB} `] },
]

/** The per-(table, value) reference scan the batch replaces, one single-value lookup each. */
async function perValueScan(
  plant: DbPlant,
  graph: DbSchemaGraph,
  tables: ReadonlySet<string>,
): Promise<Set<string>> {
  const attested = new Set<string>()
  for (const table of tables) {
    const t = graph.tables.get(table)!
    const pk = t.primaryKey[0]!
    const columns = [...t.columns]
      .filter(([n, c]) => n !== pk && c.valueClass === 'text')
      .map(([n]) => n)
    for (const value of [ALICE, BOB]) {
      const [out] = await plant.lookupKeys([{ table, columns, values: [value] }], signal)
      if (out?.kind === 'keys' && out.keys.length > 0) attested.add(table)
    }
  }
  return attested
}

const branchesOf = (reads: readonly string[]): number =>
  reads.reduce((n, sql) => n + (sql.match(/SELECT \d+ AS "q"/g) ?? []).length, 0)

async function setup(name: string, bobAddress?: string) {
  const file = join(dir, `${name}.db`)
  seed(file, bobAddress)
  const reads: string[] = []
  const plant = createDbPlant(
    { engine: 'sqlite', container: 'lab-db', file },
    sqliteExecutor(reads),
  )
  const graph = await plant.introspect(signal)
  return { plant, graph, reads }
}

describe('attestedIdentityTables (batched per FK-reachable plantable table)', () => {
  it('scopes candidates to FK-reachable plantable tables of the anchors', async () => {
    const { graph } = await setup('scope')
    const candidates = plantableTables(graph, new Set(['users']))
    const fillers = Array.from({ length: FILLERS }, (_, i) => `filler_${i}`)
    assert.deepEqual([...candidates].sort(), ['addresses', 'comments', ...fillers, 'notes'].sort())
    assert.deepEqual(plantableTables(graph, new Set()), new Set())
  })

  it('matches the per-value scan with one branch per candidate table in one read', async () => {
    const { plant, graph, reads } = await setup('batch')
    const candidates = plantableTables(graph, new Set(['users']))
    const attested = await attestedIdentityTables(plant, graph, personas, candidates, signal)
    assert.deepEqual([...attested].sort(), ['addresses', 'comments'])
    assert.equal(reads.length, 1)
    assert.equal(branchesOf(reads), candidates.size)
    reads.length = 0
    assert.deepEqual(attested, await perValueScan(plant, graph, candidates))
    assert.equal(branchesOf(reads), candidates.size * 2)
  })

  it('reads nothing when no persona holds an attested value or no table is a candidate', async () => {
    const { plant, graph, reads } = await setup('empty')
    const handleOnly = [{ handle: 'alice', tenant: null, identities: ['alice', '  '] }]
    const all = plantableTables(graph, new Set(['users']))
    assert.deepEqual(await attestedIdentityTables(plant, graph, handleOnly, all, signal), new Set())
    assert.deepEqual(
      await attestedIdentityTables(plant, graph, personas, new Set(), signal),
      new Set(),
    )
    assert.deepEqual(reads, [])
  })

  it('splits a multi-value branch over the byte ceiling by keys, losslessly', async () => {
    const huge = (tag: string): string => `${tag}-${'z'.repeat(DB_PLANT_READ_SQL_MAX_BYTES / 8)}`
    const { plant, graph, reads } = await setup('split', huge('b'))
    const wide: LabPlantPersona[] = [
      { handle: 'a', tenant: null, identities: [huge('a'), huge('c')] },
      { handle: 'b', tenant: null, identities: [huge('b'), huge('d')] },
    ]
    const attested = await attestedIdentityTables(plant, graph, wide, new Set(['comments']), signal)
    assert.deepEqual([...attested], ['comments'])
    assert.ok(reads.length > 1)
    for (const sql of reads) assert.ok(Buffer.byteLength(sql) <= DB_PLANT_READ_SQL_MAX_BYTES)
  })
})
