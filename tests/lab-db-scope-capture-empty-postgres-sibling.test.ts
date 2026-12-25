/**
 * P1 proof (candidate 9): the whole-scope read (`captureScope`, the KU-3 insert bracket) over a PostgreSQL lab whose
 * server also holds the table-less default `postgres` maintenance database. An empty sibling holds no row, exactly as
 * the owner-create span (`createPlantsOf`) already treats it, so the scope read rides the ONE database holding tables
 * instead of refusing `lab_db_ambiguous`. Clean twin: the same app database alone completes; two databases that both
 * hold tables still refuse `lab_db_ambiguous` (fail closed).
 * Postgres-dialect SQL runs over node:sqlite (one file per `--dbname`), the catalog JSON answered per database.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, test } from 'node:test'
import type { DbConnection, DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import { bindLabDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { printedRows } from './helpers/fake-sqlite3-cli.ts'
import { catalogAnswer, rowLines, sqliteOfPostgres } from './helpers/db-row-stream.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const signal = new AbortController().signal
const root = mkdtempSync(join(tmpdir(), 'kovo-scope-empty-sibling-'))
after(() => rmSync(root, { recursive: true, force: true }))

let servers = 0

/** One server: each named database is a sqlite file; `withTables` databases hold a `notes` table with one row. */
function server(
  databases: readonly string[],
  withTables: ReadonlySet<string>,
): Map<string, string> {
  const dir = mkdtempSync(join(root, `server-${++servers}-`))
  const files = new Map<string, string>()
  for (const name of databases) {
    const file = join(dir, `${name}.db`)
    const db = new DatabaseSync(file)
    if (withTables.has(name)) {
      db.exec('CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)')
      db.prepare('INSERT INTO notes (id, body) VALUES (?, ?)').run(1, 'hello')
    }
    db.close()
    files.set(name, file)
  }
  return files
}

const NOTES = {
  columns: [
    { t: 'notes', c: 'id', ty: 'bigint', cls: 'signed_int', fill: 'engine_filled' },
    { t: 'notes', c: 'body', ty: 'text', cls: 'text', fill: 'nullable' },
  ],
  primaryKeys: [{ t: 'notes', c: 'id', seq: 1 }],
}

function pgExec(
  files: ReadonlyMap<string, string>,
  withTables: ReadonlySet<string>,
): DbPlantExecutor {
  return {
    async run(argv) {
      assertSandboxRuleArgv(argv, 'lab')
      const database = argv.find(a => a.startsWith('--dbname='))!.slice('--dbname='.length)
      const sql = argv.at(-1)!.replace(/^--command=/, '')
      if (sql.includes('pg_catalog.pg_database'))
        return rowLines([...files.keys()].filter(n => n !== database).map(n => ({ n })))
      const scripted = catalogAnswer('postgres', sql, withTables.has(database) ? NOTES : {})
      if (scripted !== null) return scripted
      const db = new DatabaseSync(files.get(database)!)
      try {
        return printedRows(db, sqliteOfPostgres(sql))
      } finally {
        db.close()
      }
    },
    readSession: HERMETIC_READS,
  }
}

/** `POSTGRES_DB=app`: discovery names the app database; the server also lists `postgres` as a sibling. */
const CONN: DbConnection = {
  engine: 'postgres',
  container: 'ctr-pg',
  user: 'app',
  database: 'app',
  auth: { kind: 'container_local' },
}

async function scopeOf(databases: readonly string[], tabled: readonly string[]) {
  const withTables = new Set(tabled)
  const port = bindLabDbSnapshotPort({
    exec: pgExec(server(databases, withTables), withTables),
    connections: async () => ({ conns: [CONN], gaps: [] }),
  })
  if (port.kind !== 'bound') return assert.fail('unbound port')
  return (await port.captureScope(signal)).capture
}

test('clean twin: a lone Postgres app database completes the whole-scope read', async () => {
  const capture = await scopeOf(['app'], ['app'])
  assert.equal(capture.kind, 'complete', JSON.stringify(capture))
})

test('a table-less `postgres` maintenance sibling never makes the whole-scope read ambiguous', async () => {
  const capture = await scopeOf(['app', 'postgres'], ['app'])
  assert.equal(capture.kind, 'complete', JSON.stringify(capture))
})

test('two sibling databases that both hold tables still refuse lab_db_ambiguous (fail closed)', async () => {
  const capture = await scopeOf(['app', 'other'], ['app', 'other'])
  assert.deepEqual(capture, { kind: 'refused', reason: 'lab_db_ambiguous' })
})
