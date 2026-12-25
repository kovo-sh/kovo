/**
 * R5C-05: every MySQL-family catalog and row read is one statement printing a JSON object per row and one row count,
 * never one aggregated cell (MariaDB cuts `JSON_ARRAYAGG` at `group_concat_max_len`, 1 MiB by default). Reads over 1 MiB
 * parse whole, a cut stream throws, and every statement stays under the argv ceiling. The scripted executor stands in
 * for the container engine only. Synthetic names only.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { DB_PLANT_READ_SQL_MAX_BYTES } from '../src/server/core/budgets/run-safety-budgets-lab.ts'
import { DbPlantProtocolError, rowsOf } from '../src/server/runtime/lab/db-plant-reads.ts'
import { createDbPlant, type DbConnection } from '../src/server/runtime/lab/db-plant.ts'
import { expandServerSiblingDatabases } from '../src/server/runtime/lab/lab-db-server-siblings.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { mysqlRowLines } from './helpers/mysql-row-stream.ts'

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
  bin: 0,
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
    if (sql.includes("'cls'")) return mysqlRowLines(columns)
    if (sql.includes("CONSTRAINT_NAME = 'PRIMARY'"))
      return mysqlRowLines(
        [...new Set(columns.map(c => c['t']))].map(t => ({ t, c: 'id', seq: 1 })),
      )
    if (sql.includes('information_schema.')) return mysqlRowLines([])
    return rows(sql)
  }
  return { statements, exec: { run } }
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
    const out = mysqlRowLines(wide)
    assert.ok(out.length > 2 * MIB)
    const plant = createDbPlant(CONN, mariadb(NOTES, () => out).exec)
    const scan = await plant.scanRows([SCAN], signal)
    assert.deepEqual(scan, [{ kind: 'rows', rows: wide.map(r => [r.c0, r.c1]) }])
  })

  it('a wide schema is introspected whole', async () => {
    const columns = Array.from({ length: 1200 }, (_, t) =>
      ['id', ...Array.from({ length: 9 }, (_, c) => `column_number_${c}`)].map(c =>
        column(`table_number_${t}`, c),
      ),
    ).flat()
    assert.ok(mysqlRowLines(columns).length > MIB)
    const graph = await createDbPlant(CONN, mariadb(columns, () => '').exec).introspect(signal)
    assert.equal(graph.tables.size, 1200)
    for (const table of graph.tables.values()) assert.equal(table.columns.size, 10)
  })

  it('a scan cut at 1 MiB, losing a line or its count, throws', async () => {
    const out = mysqlRowLines(wide)
    const lines = out.trimEnd().split('\n')
    for (const cut of [
      out.slice(0, MIB),
      lines.toSpliced(1500, 1).join('\n'),
      lines.slice(0, -1).join('\n'),
      '',
    ])
      await assert.rejects(
        createDbPlant(CONN, mariadb(NOTES, () => cut).exec).scanRows([SCAN], signal),
        DbPlantProtocolError,
      )
  })
})

describe('row stream framing (`rowsOf`)', () => {
  it('finds the row count at any position; zero rows still need one', () => {
    assert.deepEqual(rowsOf('{"__kovo_rows": 2}\n{"n": 1}\n{"n": 2}\n', 'r'), [{ n: 1 }, { n: 2 }])
    assert.deepEqual(rowsOf('{"__kovo_rows": 0}\n', 'r'), [])
  })

  it('refuses a missing, repeated, wrong or malformed count and any line that is no object', () => {
    for (const [out, detail] of [
      ['', /expected one row count, got 0/],
      ['{"n": 1}\n', /expected one row count, got 0/],
      ['{"n": 1}\n{"__kovo_rows": 1}\n{"__kovo_rows": 1}\n', /expected one row count, got 2/],
      ['{"n": 1}\n{"__kovo_rows": 2}\n', /read 1 of 2 rows/],
      ['{"n": 1}\n{"n": 2}\n{"__kovo_rows": 1}\n', /read 2 of 1 rows/],
      ['{"n": 1}\n{"__kovo_rows": "1"}\n', /expected an integer/],
      ['{"n": 1}\nNULL\n{"__kovo_rows": 2}\n', /not JSON/],
      ['{"n": 1}\n7\n{"__kovo_rows": 2}\n', /expected JSON object rows/],
      ['[{"n": 1}, {"n"', /not JSON/],
    ] as const)
      assert.throws(
        () => rowsOf(out, 'r'),
        (err: unknown) => err instanceof DbPlantProtocolError && detail.test(err.message),
        out,
      )
  })
})

describe('MySQL-family statements', () => {
  it('every read is one counted stream, and none aggregates its rows into one cell', async () => {
    const lab = mariadb(NOTES, () => mysqlRowLines([]))
    const plant = createDbPlant(CONN, lab.exec)
    await plant.scanRows([SCAN], signal)
    await plant.raiseSequenceFloors(4_100_000, signal)
    await expandServerSiblingDatabases([CONN], lab.exec, signal)
    // Four catalog reads, the scan, the counter catalog and the sibling listing.
    assert.equal(lab.statements.length, 7)
    for (const sql of lab.statements) {
      assert.doesNotMatch(sql, /ARRAYAGG|GROUP_CONCAT|;/i)
      // The counted source is, byte for byte, the source the rows come from.
      const parts =
        /^SELECT JSON_OBJECT\(.*?\) FROM (.*) UNION ALL SELECT COALESCE\(JSON_OBJECT\('__kovo_rows', COUNT\(\*\)\), REPEAT\(' ', 4294967295\)\) FROM (.*)$/.exec(
          sql,
        )
      assert.ok(parts !== null, sql)
      assert.ok(parts[1]!.endsWith(parts[2]!), sql)
    }
  })

  it('a batch splits by the bytes of both source copies, results aligned', async () => {
    const lab = mariadb(NOTES, sql => {
      const rows = sql.split(' UNION ALL SELECT COALESCE(')[0]!.split(' UNION ALL ')
      return mysqlRowLines(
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
