/**
 * R5C-05: every MySQL-family catalog and row read is one statement printing one JSON array per row, never one
 * aggregated cell (MariaDB cuts `JSON_ARRAYAGG` at `group_concat_max_len`, 1 MiB by default). Reads over 1 MiB parse
 * whole, a cut row throws, and every statement stays under the argv ceiling. The scripted executor stands in for the
 * container engine only; that a stream cut between two rows never reaches its sentinel is the live clients' fact
 * (`lab-db-stream-kill-docker.test.ts`). Synthetic names only.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { DB_PLANT_READ_SQL_MAX_BYTES } from '../src/server/core/budgets/run-safety-budgets-lab.ts'
import { DbPlantProtocolError } from '../src/server/runtime/lab/db-engine/stream.ts'
import { createDbPlant, type DbConnection } from '../src/server/runtime/lab/db-plant.ts'
import { expandServerSiblingDatabases } from '../src/server/runtime/lab/lab-db-anchor.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { catalogAnswer, rowLines } from './helpers/db-row-stream.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'

const MIB = 1024 * 1024
const signal = new AbortController().signal
const CONN = {
  engine: 'mariadb',
  container: 'lab-maria',
  user: 'app',
  database: 'app',
  auth: { kind: 'container_local' },
} as const satisfies DbConnection

type Row = Readonly<Record<string, unknown>>

const column = (t: string, c: string): Row => ({
  t,
  c,
  ty: 'varchar',
  len: 200,
  cls: 'text',
  fill: 'nullable',
})
const NOTES: readonly Row[] = [column('notes', 'id'), column('notes', 'body')]

/** A MariaDB container whose catalog holds `columns` and whose row reads print `rows(sql)`. */
function mariadb(columns: readonly Row[], rows: (sql: string) => string) {
  const statements: string[] = []
  const run = async (argv: readonly string[]): Promise<string> => {
    assertSandboxRuleArgv(argv, 'lab')
    if (argv[0] === 'inspect') return JSON.stringify(['/lab-maria', [], '/', [], {}])
    if (argv.at(-1) === '--version') return 'mariadb Ver 15.1\n'
    const sql = argv.at(-1)!.replace(/^--execute=/, '')
    statements.push(sql)
    const scripted = catalogAnswer('mariadb', sql, {
      columns,
      primaryKeys: [...new Set(columns.map(c => c['t']))].map(t => ({ t, c: 'id', seq: 1 })),
    })
    if (scripted !== null) return scripted
    if (sql.includes('information_schema.')) return ''
    return rows(sql)
  }
  return { statements, exec: { run, listSqliteFiles: noSqliteSearch, readSession: HERMETIC_READS } }
}

const SCAN = { table: 'notes', columns: ['id', 'body'] } as const
/** 3000 rows of ~700 bytes, each holding what a line framing must survive: quotes, a newline, U+2028. */
const wide = Array.from({ length: 3000 }, (_, i) => ({
  q: 0,
  c0: String(i),
  c1: `"${'x'.repeat(700)}"\n ${i}`,
}))

describe('MySQL-family reads over 1 MiB', () => {
  it('a table scan returns every row in order', async () => {
    const out = rowLines(wide)
    assert.ok(out.length > 2 * MIB)
    const plant = createDbPlant(CONN, mariadb(NOTES, () => out).exec)
    const scan = await plant.scanRows([SCAN], signal)
    assert.deepEqual(scan, [{ kind: 'rows', rows: wide.map(r => [r.c0, r.c1]) }])
  })

  it('a wide schema is introspected whole', async () => {
    const columns = Array.from({ length: 2400 }, (_, t) =>
      ['id', ...Array.from({ length: 9 }, (_, c) => `column_number_${c}`)].map(c =>
        column(`table_number_${t}`, c),
      ),
    ).flat()
    assert.ok(rowLines(columns).length > MIB)
    const graph = await createDbPlant(CONN, mariadb(columns, () => '').exec).introspect(signal)
    assert.equal(graph.tables.size, 2400)
    for (const table of graph.tables.values()) assert.equal(table.columns.size, 10)
  })

  it('a scan cut inside a row, or holding a line that is no row, throws', async () => {
    const out = rowLines(wide)
    for (const cut of [out.slice(0, MIB), out.slice(0, -1), `${out}NULL\n`, `${out}ERROR 2013\n`])
      await assert.rejects(
        createDbPlant(CONN, mariadb(NOTES, () => cut).exec).scanRows([SCAN], signal),
        DbPlantProtocolError,
      )
  })
})

describe('MySQL-family statements', () => {
  it('every read is one plain stream, and none aggregates its rows into one cell', async () => {
    const lab = mariadb(NOTES, () => '')
    const plant = createDbPlant(CONN, lab.exec)
    await plant.scanRows([SCAN], signal)
    await plant.raiseSequenceFloors(4_100_000, signal)
    await expandServerSiblingDatabases([CONN], lab.exec, signal)
    // Four catalog reads, the scan, the counter catalog and the sibling listing.
    assert.equal(lab.statements.length, 7)
    for (const sql of lab.statements) {
      assert.match(sql, /^SELECT JSON_ARRAY\(/)
      assert.doesNotMatch(sql, /ARRAYAGG|GROUP_CONCAT|COUNT\(|;/i)
    }
  })

  it('a batch splits by its bytes, results aligned', async () => {
    const lab = mariadb(NOTES, sql => {
      const rows = sql.split(' UNION ALL ')
      return rowLines(
        rows.map(branch => ({
          q: Number(/SELECT (\d+) AS `q`/.exec(branch)![1]),
          c0: Buffer.from(/X'([0-9a-f]+)'/.exec(branch)![1]!, 'hex').toString('utf8'),
        })),
      )
    })
    const values = Array.from({ length: 200 }, (_, i) => `${'k'.repeat(500)}-${i}`)
    const out = await createDbPlant(CONN, lab.exec).lookupKeys(
      values.map(v => ({ table: 'notes', columns: ['body'], values: [v] as const })),
      signal,
    )
    assert.deepEqual(
      out,
      values.map(v => ({ kind: 'keys', keys: [v] })),
    )
    const reads = lab.statements.filter(sql => sql.includes('FROM `notes`'))
    assert.ok(reads.length > 1)
    for (const sql of reads) assert.ok(Buffer.byteLength(sql) <= DB_PLANT_READ_SQL_MAX_BYTES)
  })
})
