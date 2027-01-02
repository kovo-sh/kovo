/**
 * The out-of-scope SQL canary of a disposable fork (`lab-sql-canary-plant.ts`), over a real SQLite file and scripted
 * servers (`<5s`, no Docker). The grants run on real servers in `lab-fork-statement-journal-real.test.ts`.
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { chmodSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { describe, it, type TestContext } from 'node:test'
import { promisify } from 'node:util'
import { outOfScopeSqlTableOf } from '../src/server/core/ports/guest-witness-ports.ts'
import type { DbConnection } from '../src/server/runtime/lab/db-plant.ts'
import type { ForkDbExecutor } from '../src/server/runtime/lab/lab-fork-coordinator.ts'
import {
  plantSqlCanary,
  readSqlCanaryCell,
} from '../src/server/runtime/lab/lab-sql-canary-plant.ts'
import { noSqliteSearch } from './helpers/hermetic-db-reads.ts'

const execFileAsync = promisify(execFile)
const NO_SIGNAL = new AbortController().signal

/** An executor over `run`, and every argv it was handed. */
function executor(run: (argv: readonly string[]) => Promise<string>) {
  const calls: string[][] = []
  const dbExecutor: ForkDbExecutor = {
    endpoint: { kind: 'host' },
    run: argv => (calls.push([...argv]), run(argv)),
    listSqliteFiles: noSqliteSearch,
    readSession: { kind: 'startup_one_shot' },
  }
  return { calls, dbExecutor }
}

/** A fork's own SQLite file, whose container's `python3` is the host's. */
function sqliteFork(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-sqc-'))
  t.after(() => {
    chmodSync(dir, 0o700)
    rmSync(dir, { recursive: true, force: true })
  })
  const file = join(dir, 'app.sqlite')
  const db = new DatabaseSync(file)
  db.exec(
    "CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT); INSERT INTO notes VALUES (1, 'a')",
  )
  db.close()
  const { calls, dbExecutor } = executor(async argv => {
    const at = argv.indexOf('python3')
    if (at < 0) throw new Error('no such client')
    return (await execFileAsync('python3', argv.slice(at + 1))).stdout
  })
  const conn = { engine: 'sqlite', container: 'app-a', file } as const
  const query = (sql: string) => {
    const at = new DatabaseSync(file)
    try {
      return at
        .prepare(sql)
        .all()
        .map(r => ({ ...r }))
    } finally {
      at.close()
    }
  }
  return { file, conn, calls, query, fork: { connections: [conn], dbExecutor } as const }
}

const input = (planter: DbConnection, value = "kovo_'secret") =>
  ({ planter, appRoles: ['app'], value }) as const

describe('SQLite canary', () => {
  it("is one fresh table beside the app's, which it leaves as they were", async t => {
    const { fork, conn, query } = sqliteFork(t)
    const planted = await plantSqlCanary(fork, input(conn), NO_SIGNAL)
    assert.ok(planted.kind === 'planted', JSON.stringify(planted))
    assert.equal(outOfScopeSqlTableOf(planted.table), planted.table)
    assert.deepEqual(planted.s0Tables, ['notes'])
    assert.deepEqual(query('SELECT * FROM notes'), [{ id: 1, body: 'a' }])
    assert.deepEqual(query(`SELECT * FROM ${planted.table}`), [{ id: 1, canary: "kovo_'secret" }])
  })

  it('reads its cell back as text, SQL NULL or unread, never one for another', async t => {
    const { fork, conn, query } = sqliteFork(t)
    const planted = await plantSqlCanary(fork, input(conn), NO_SIGNAL)
    assert.ok(planted.kind === 'planted')
    const cell = () => readSqlCanaryCell(fork, conn, planted.table, NO_SIGNAL)
    query(`UPDATE ${planted.table} SET canary = '1234'`)
    assert.deepEqual(await cell(), { kind: 'text', text: '1234' })
    query(`UPDATE ${planted.table} SET canary = ''`)
    assert.deepEqual(await cell(), { kind: 'text', text: '' })
    query(`UPDATE ${planted.table} SET canary = NULL`)
    assert.deepEqual(await cell(), { kind: 'sql_null' })
    query(`DELETE FROM ${planted.table}`)
    assert.deepEqual(await cell(), { kind: 'unread' })
    query(`DROP TABLE ${planted.table}`)
    assert.deepEqual(await cell(), { kind: 'unread' })
  })

  it('refuses a file it cannot write, and touches no table of the app instead', async t => {
    const { fork, conn, file, query } = sqliteFork(t)
    chmodSync(file, 0o400)
    const refused = await plantSqlCanary(fork, input(conn), NO_SIGNAL)
    assert.equal(refused.kind === 'refused' && refused.reason, 'sql_canary_unplantable')
    assert.deepEqual(query("SELECT name FROM sqlite_master WHERE type = 'table'"), [
      { name: 'notes' },
    ])
    assert.deepEqual(query('SELECT * FROM notes'), [{ id: 1, body: 'a' }])
  })

  it("refuses a database that is not the fork's before it runs anything", async t => {
    const { fork, conn, calls } = sqliteFork(t)
    const live = { ...conn, container: 'app-a-live' }
    const refused = await plantSqlCanary(fork, input(live), NO_SIGNAL)
    assert.equal(refused.kind === 'refused' && refused.reason, 'sql_canary_unplantable')
    assert.deepEqual(calls, [])
  })
})

describe('server canary', () => {
  const pg = {
    engine: 'postgres',
    container: 'kovo-lab-forkpg-a',
    user: 'app',
    database: 'app',
    auth: { kind: 'container_local' },
  } as const
  const sqlOf = (argv: readonly string[]) =>
    argv.find(arg => arg.startsWith('--command='))?.slice('--command='.length) ?? ''

  for (const [refused, privilege] of [
    ['CREATE TABLE', 'may not create'],
    ['GRANT SELECT, UPDATE', 'may not grant'],
  ] as const)
    it(`a login that ${privilege} is unplantable, and its table is dropped`, async () => {
      const { calls, dbExecutor } = executor(async argv => {
        if (sqlOf(argv).startsWith(refused)) throw new Error('permission denied')
        return ''
      })
      const fork = { connections: [pg], dbExecutor } as const
      const out = await plantSqlCanary(fork, input(pg), NO_SIGNAL)
      assert.ok(out.kind === 'refused')
      assert.equal(out.reason, 'sql_canary_unplantable')
      assert.match(out.detail, /permission denied/)
      const writes = calls.map(sqlOf).filter(sql => !sql.startsWith('SELECT'))
      assert.match(writes.at(-1) ?? '', /^DROP TABLE IF EXISTS "kovo_sqc_[0-9a-f]{16}"$/)
      assert.ok(
        writes.every(sql => sql.includes('kovo_sqc_')),
        writes.join('\n'),
      )
    })

  it('an aborted plant rejects: it is no refusal of the clone', async () => {
    const abort = new AbortController()
    const { dbExecutor } = executor(async () => {
      abort.abort(new Error('round over'))
      throw new Error('killed')
    })
    const fork = { connections: [pg], dbExecutor } as const
    await assert.rejects(plantSqlCanary(fork, input(pg), abort.signal), /round over/)
  })
})
