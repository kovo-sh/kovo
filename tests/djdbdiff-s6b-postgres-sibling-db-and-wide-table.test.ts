/**
 * DJ-DBDIFF S6b: the lab DB row snapshot port over PostgreSQL finds an app schema living in a sibling catalog database
 * of the server (`POSTGRES_DB=postgres`, tables in `app_default`) and reads a 65-column row, whose JSON object never
 * passes more than PostgreSQL's 100 (`FUNC_MAX_ARGS`) arguments to one function. A server whose databases cannot be
 * listed refuses the capture (never a single-database guess).
 * Postgres-dialect SQL runs over node:sqlite (one file per `--dbname`), the catalog JSON answered per database.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, test } from 'node:test'
import type { DbConnection, DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import { dialectOf } from '../src/server/runtime/lab/db-plant-dialects.ts'
import { bindLabDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const signal = new AbortController().signal
const root = mkdtempSync(join(tmpdir(), 'kovo-djdbdiff-s6b-'))
after(() => rmSync(root, { recursive: true, force: true }))

const WIDE = Array.from({ length: 64 }, (_, i) => `f${i}`)

/** The largest argument count of any function call in `sql` (quotes and identifiers skipped). */
function maxCallArgs(sql: string): number {
  const stack: { call: boolean; args: number; empty: boolean }[] = []
  let max = 0
  for (let i = 0; i < sql.length; i++) {
    const ch = sql[i]!
    if (ch === "'" || ch === '"') {
      const end = sql.indexOf(ch, i + 1)
      i = end
      while (sql[i + 1] === ch) i = sql.indexOf(ch, i + 2)
      if (stack.length > 0) stack.at(-1)!.empty = false
    } else if (ch === '(') {
      if (stack.length > 0) stack.at(-1)!.empty = false
      stack.push({ call: /[A-Za-z_]$/.test(sql.slice(0, i)), args: 1, empty: true })
    } else if (ch === ')') {
      const top = stack.pop()!
      if (top.call && !top.empty) max = Math.max(max, top.args)
    } else if (ch === ',' && stack.length > 0) stack.at(-1)!.args++
    else if (ch.trim() !== '' && stack.length > 0) stack.at(-1)!.empty = false
  }
  return max
}

/** Postgres-dialect SQL over node:sqlite; a chunked jsonb merge flattens back to one `json_object` (no arg limit). */
const sqliteOfPostgres = (sql: string): string =>
  sql
    .replace(/convert_from\(decode\('([0-9a-f]*)', 'hex'\), 'UTF8'\)/g, "CAST(X'$1' AS TEXT)")
    .replace(/\b(FROM|UPDATE) ONLY /g, '$1 ')
    .replaceAll('json_agg((json_build_object(', 'json_agg(json_build_object(')
    .replaceAll(')::jsonb || json_build_object(', ', ')
    .replaceAll(')::jsonb)::json)', '))')
    .replaceAll('COALESCE(json_agg(', 'COALESCE(json_group_array(')
    .replaceAll('json_build_object(', 'json_object(')
    .replaceAll("'[]'::json", "'[]'")
    .replaceAll(' COLLATE "C"', ' COLLATE BINARY')
    .replaceAll(' COLLATE "default"', '')

interface PgServer {
  readonly files: ReadonlyMap<string, string>
  readonly listFails: boolean
  readonly seen: string[]
}

let servers = 0

function server(listFails: boolean): PgServer {
  const dir = mkdtempSync(join(root, `server-${++servers}-`))
  const empty = join(dir, 'postgres.db')
  const app = join(dir, 'app_default.db')
  new DatabaseSync(empty).close()
  const db = new DatabaseSync(app)
  db.exec(`CREATE TABLE wide (id INTEGER PRIMARY KEY, ${WIDE.map(c => `${c} TEXT`).join(', ')})`)
  db.prepare(
    `INSERT INTO wide (id, ${WIDE.join(', ')}) VALUES (?, ${WIDE.map(() => '?').join(', ')})`,
  ).run(7, ...WIDE.map((c, i) => (i % 2 === 0 ? `v-${c}` : null)))
  db.close()
  return {
    files: new Map([
      ['postgres', empty],
      ['app_default', app],
    ]),
    listFails,
    seen: [],
  }
}

const columnsOf = (database: string): unknown[] =>
  database === 'app_default'
    ? [
        { t: 'wide', c: 'id', ty: 'bigint', len: null, cls: 'signed_int', fill: 'engine_filled' },
        ...WIDE.map(c => ({ t: 'wide', c, ty: 'text', len: null, cls: 'text', fill: 'nullable' })),
      ]
    : []

function pgExec(pg: PgServer): DbPlantExecutor {
  return {
    async run(argv) {
      assertSandboxRuleArgv(argv, 'lab')
      assert.ok(argv.includes('psql'), JSON.stringify(argv))
      const database = argv.find(a => a.startsWith('--dbname='))!.slice('--dbname='.length)
      const sql = argv.at(-1)!.replace(/^--command=/, '')
      pg.seen.push(sql)
      if (sql.includes('pg_catalog.pg_database')) {
        if (pg.listFails) throw new Error('psql: permission denied for table pg_database')
        return JSON.stringify([...pg.files.keys()].filter(n => n !== database).map(n => ({ n })))
      }
      if (sql.includes('pg_index')) return '[]'
      if (sql.includes("contype = 'f'")) return '[]'
      if (sql.includes("contype = 'p'"))
        return JSON.stringify(database === 'app_default' ? [{ t: 'wide', c: 'id', seq: 1 }] : [])
      if (sql.includes('attisdropped')) return JSON.stringify(columnsOf(database))
      const db = new DatabaseSync(pg.files.get(database)!)
      try {
        return String(Object.values(db.prepare(sqliteOfPostgres(sql)).get() ?? {})[0] ?? '')
      } finally {
        db.close()
      }
    },
  }
}

const CONN: DbConnection = {
  engine: 'postgres',
  container: 'ctr-pg',
  user: 'app',
  database: 'postgres',
  auth: { kind: 'container_local' },
}

test('a 66-pair Postgres row object never passes more than 100 arguments to one function', () => {
  const d = dialectOf('postgres')
  const pairs = Array.from({ length: 66 }, (_, i) => [`c${i}`, `b."c${i}"`] as const)
  const sql = d.jsonRows(pairs, 't AS b')
  assert.ok(maxCallArgs(sql) <= 100, sql)
  for (const [k] of pairs) assert.ok(sql.includes(`'${k}', b."${k}"`), k)
  // A row object that fits one call keeps the single `json_build_object` form.
  const narrow = d.jsonRows(pairs.slice(0, 50), 't AS b')
  assert.equal(maxCallArgs(narrow), 100)
  assert.ok(!narrow.includes('jsonb'), narrow)
})

test('the snapshot port reads a 65-column row from the sibling catalog database of POSTGRES_DB', async () => {
  const pg = server(false)
  const port = bindLabDbSnapshotPort({
    exec: pgExec(pg),
    connections: async () => ({ conns: [CONN], gaps: [] }),
  })
  assert.equal(port.kind, 'bound')
  if (port.kind !== 'bound') return
  const read = await port.capture(
    [{ table: 'wide', pk: '7', owner: null }],
    { personas: [] },
    signal,
  )
  assert.equal(read.capture.kind, 'complete', JSON.stringify(read.capture))
  if (read.capture.kind !== 'complete') return
  const [row] = read.capture.rows
  assert.equal(row?.presence, 'present')
  assert.equal(row?.pk, '7')
  assert.equal(row?.cells.length, 65)
  const cell = (column: string) => row!.cells.find(c => c.column === column)?.value
  assert.deepEqual(cell('f0'), { kind: 'text', spelling: 'v-f0' })
  assert.deepEqual(cell('f63'), { kind: 'null' })
  assert.deepEqual(cell('f62'), { kind: 'text', spelling: 'v-f62' })
  for (const sql of pg.seen) assert.ok(maxCallArgs(sql) <= 100, sql)
})

test('a server whose databases cannot be listed refuses the capture (fail closed)', async () => {
  const pg = server(true)
  const port = bindLabDbSnapshotPort({
    exec: pgExec(pg),
    connections: async () => ({ conns: [CONN], gaps: [] }),
  })
  if (port.kind !== 'bound') return assert.fail('unbound port')
  const read = await port.capture(
    [{ table: 'wide', pk: '7', owner: null }],
    { personas: [] },
    signal,
  )
  assert.equal(read.capture.kind, 'refused')
  if (read.capture.kind !== 'refused') return
  assert.match(
    read.capture.reason,
    /^lab_db_discovery_failed: postgres@ctr-pg databases: psql: permission denied/,
  )
})

test('a sibling database reached through two connections is one candidate (no lab_db_ambiguous)', async () => {
  const pg = server(false)
  const twice: DbConnection[] = [CONN, { ...CONN, database: 'app_default' }]
  const port = bindLabDbSnapshotPort({
    exec: pgExec(pg),
    connections: async () => ({ conns: twice, gaps: [] }),
  })
  if (port.kind !== 'bound') return assert.fail('unbound port')
  const read = await port.capture(
    [{ table: 'wide', pk: '7', owner: null }],
    { personas: [] },
    signal,
  )
  assert.equal(read.capture.kind, 'complete', JSON.stringify(read.capture))
})
