/**
 * Batched DB plant reads stay inside the engine's physical limits: a batch larger than SQLite's compound-SELECT term
 * limit (500) or one argv string's byte limit (Linux `MAX_ARG_STRLEN`, 128 KiB) is split losslessly across consecutive
 * engine reads, and results stay aligned with the request order. Real SQLite via node:sqlite behind the SANDBOX-RULE
 * admission; the executor rejects an oversize argv string the way `execve` does (E2BIG).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import { DatabaseSync } from 'node:sqlite'
import {
  DB_PLANT_READ_MAX_COMPOUND_TERMS,
  DB_PLANT_READ_SQL_MAX_BYTES,
} from '../src/server/core/budgets/run-safety-budgets-lab.ts'
import {
  createDbPlant,
  type DbConnection,
  type DbPlantExecutor,
} from '../src/server/runtime/lab/db-plant.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { printedRows } from './helpers/fake-sqlite3-cli.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'

const MAX_ARG_STRLEN = 128 * 1024
const signal = new AbortController().signal
const dir = mkdtempSync(join(tmpdir(), 'kovo-db-plant-reads-'))
after(() => rmSync(dir, { recursive: true, force: true }))

function sqliteExecutor(reads: string[]): DbPlantExecutor {
  return {
    async run(argv) {
      assertSandboxRuleArgv(argv, 'lab')
      for (const arg of argv)
        if (Buffer.byteLength(arg) + 1 > MAX_ARG_STRLEN) throw new Error('spawn E2BIG')
      const sql = argv.at(-1)!
      const db = new DatabaseSync(argv.at(-2)!)
      try {
        if (!sql.startsWith('SELECT')) {
          db.exec(sql)
          return ''
        }
        if (sql.endsWith(') AS b')) reads.push(sql)
        return printedRows(db, sql)
      } finally {
        db.close()
      }
    },
    listSqliteFiles: noSqliteSearch,
    readSession: HERMETIC_READS,
  }
}

const USERS = 750

function seed(file: string): void {
  const db = new DatabaseSync(file)
  db.exec('CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT NOT NULL, name TEXT)')
  const insert = db.prepare('INSERT INTO users VALUES (?, ?, ?)')
  db.exec('BEGIN')
  for (let i = 1; i <= USERS; i++) insert.run(i, `user-${i}@bench.local`, `n${i}`)
  db.exec('COMMIT')
  db.close()
}

describe('DbPlant batched reads under engine ceilings', () => {
  it('splits a lookup batch over the compound-SELECT term limit into aligned reads', async () => {
    const file = join(dir, 'terms.db')
    seed(file)
    const conn: DbConnection = { engine: 'sqlite', container: 'lab-db', file }
    const reads: string[] = []
    const reqs = Array.from({ length: USERS }, (_, i) => ({
      table: 'users',
      columns: ['email'],
      values: [`user-${USERS - i}@bench.local`] as const,
    }))
    const out = await createDbPlant(conn, sqliteExecutor(reads)).lookupKeys(reqs, signal)
    assert.deepEqual(
      out,
      reqs.map((_, i) => ({ kind: 'keys', keys: [String(USERS - i)] })),
    )
    assert.equal(reads.length, Math.ceil(USERS / DB_PLANT_READ_MAX_COMPOUND_TERMS))
    for (const sql of reads)
      assert.ok(sql.split(' UNION ALL ').length <= DB_PLANT_READ_MAX_COMPOUND_TERMS)
  })

  it('splits a batch whose SQL is over one argv string into reads under the byte ceiling', async () => {
    const file = join(dir, 'bytes.db')
    seed(file)
    const conn: DbConnection = { engine: 'sqlite', container: 'lab-db', file }
    const reads: string[] = []
    const long = 'x'.repeat(1_500)
    const reqs = Array.from({ length: 200 }, (_, i) => ({
      table: 'users',
      columns: ['email', 'name'],
      values: [i % 2 === 0 ? `user-${i + 1}@bench.local` : `${long}-${i}`] as const,
    }))
    const out = await createDbPlant(conn, sqliteExecutor(reads)).lookupKeys(reqs, signal)
    assert.deepEqual(
      out,
      reqs.map((_, i) => ({ kind: 'keys', keys: i % 2 === 0 ? [String(i + 1)] : [] })),
    )
    assert.ok(reads.length > 1)
    for (const sql of reads) assert.ok(Buffer.byteLength(sql) <= DB_PLANT_READ_SQL_MAX_BYTES)
  })

  it('fails fast before any exec when one spec alone is over the byte ceiling', async () => {
    const file = join(dir, 'single.db')
    seed(file)
    const conn: DbConnection = { engine: 'sqlite', container: 'lab-db', file }
    const reads: string[] = []
    const plant = createDbPlant(conn, sqliteExecutor(reads))
    await plant.introspect(signal)
    const huge = 'y'.repeat(DB_PLANT_READ_SQL_MAX_BYTES)
    await assert.rejects(
      plant.lookupKeys([{ table: 'users', columns: ['email'], values: [huge] }], signal),
      /engine argv ceiling/,
    )
    assert.deepEqual(reads, [])
  })
})
