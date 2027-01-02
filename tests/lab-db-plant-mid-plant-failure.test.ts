/**
 * Canary-less custody W2: a lab-startup DB plant whose engine fails AFTER catalog introspection (the persona identity
 * lookup exec dies; an owned `INSERT` the database refuses is a typed `insert_rejected` row refusal) is a typed, non-fatal skip of that database: `runLabDbPlantStartup` resolves a `skipped`
 * outcome (`db_unreachable`, detail naming the plant failure), never rejects into lab startup, and hands no persona a
 * planted-row handle for the failed database. An operator abort still propagates. Rung 1, hermetic, `$0`, < 5s: a
 * real temp SQLite lab DB behind a SANDBOX-RULE-admitting stub engine (`ps` / `inspect` / `exec sqlite3`).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'
import { DatabaseSync } from 'node:sqlite'
import type { DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import { runLabDbPlantStartup } from '../src/server/runtime/lab/lab-db-plant-startup.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { printedRows } from './helpers/fake-sqlite3-cli.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'
import { sqliteFiles } from './helpers/sqlite-archives.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const CONTAINER_DB_FILE = '/srv/app/data/app.db'
const root = mkdtempSync(join(tmpdir(), 'kovo-db-plant-midfail-'))
after(() => rmSync(root, { recursive: true, force: true }))

function seedLabDb(file: string): void {
  const db = new DatabaseSync(file)
  db.exec(`
    CREATE TABLE accounts (id INTEGER PRIMARY KEY, email TEXT NOT NULL UNIQUE);
    CREATE TABLE notes (id INTEGER PRIMARY KEY, account_id INTEGER NOT NULL REFERENCES accounts(id), body TEXT);
    INSERT INTO accounts VALUES (1, 'alice@lab.test'), (2, 'bob@lab.test');
  `)
  db.close()
}

/**
 * One app container naming the SQLite file; the batched persona identity lookup (the first keyed row query, after
 * catalog introspection succeeded) fails through `failIdentity`.
 */
function stubEngine(
  dbFile: string,
  failIdentity: () => void,
  failWrite: () => void = () => {},
): DbPlantExecutor {
  return {
    async run(argv) {
      assertSandboxRuleArgv(argv, 'lab')
      const [verb] = argv
      if (verb === 'ps') return 'ctr-app'
      if (verb === 'inspect')
        return JSON.stringify([
          '/lab-app-1',
          [`DATABASE_URL=sqlite://${CONTAINER_DB_FILE}`],
          '/srv/app',
        ])
      assert.equal(verb, 'exec')
      if (argv[2] !== 'sqlite3')
        throw new Error(`Docker command failed (exec): ${argv[2]} not found`)
      const sql = argv.at(-1)!
      if (sql.startsWith('SELECT json_array(b."q"')) failIdentity()
      if (!argv.includes('-readonly')) failWrite()
      const db = new DatabaseSync(dbFile)
      try {
        if (!sql.startsWith('SELECT')) {
          db.exec(sql)
          return ''
        }
        return printedRows(db, sql)
      } finally {
        db.close()
      }
    },
    listSqliteFiles: sqliteFiles([CONTAINER_DB_FILE]),
    readSession: HERMETIC_READS,
  }
}

const PERSONAS = (['alice', 'bob'] as const).map(handle => ({
  handle,
  tenant: `tenant-${handle}`,
  identities: [`${handle}@lab.test`],
}))
const SCOPE = { kind: 'compose_project', project: 'lab', runtime: 'docker' } as const

describe('lab-startup DB plant: an engine failure mid-plant is a non-fatal typed skip', () => {
  test('a dying identity-lookup exec resolves db_unreachable with no planted-row custody, never a throw', async () => {
    const dbFile = join(mkdtempSync(join(root, 'db-')), 'lab.sqlite')
    seedLabDb(dbFile)
    const outcome = await runLabDbPlantStartup({
      exec: stubEngine(dbFile, () => {
        throw new Error('Docker command failed (exec): container ctr-app is restarting')
      }),
      scope: SCOPE,
      personas: PERSONAS,
      signal: AbortSignal.timeout(4_000),
    })
    assert.equal(outcome.kind, 'skipped')
    if (outcome.kind !== 'skipped') return
    assert.equal(outcome.reason, 'db_unreachable')
    assert.match(outcome.detail, /sqlite@ctr-app: plant failed: .*container ctr-app is restarting/)
  })

  test('a client that starts for reads and not for writes is unreachable, not a database that rejects rows', async () => {
    const dbFile = join(mkdtempSync(join(root, 'db-')), 'lab.sqlite')
    seedLabDb(dbFile)
    const plantOver = (failWrite: () => void) =>
      runLabDbPlantStartup({
        exec: stubEngine(dbFile, () => {}, failWrite),
        scope: SCOPE,
        personas: PERSONAS,
        signal: AbortSignal.timeout(4_000),
      })
    const outcome = await plantOver(() => {
      throw new Error('Docker command failed (exec): cannot start another process')
    })
    assert.equal(outcome.kind, 'skipped', JSON.stringify(outcome))
    if (outcome.kind !== 'skipped') return
    assert.equal(outcome.reason, 'db_unreachable')
    assert.match(outcome.detail, /plant failed: .*cannot start another process/)
    const healthy = await plantOver(() => {})
    assert.equal(healthy.kind, 'planted', JSON.stringify(healthy))
  })

  test('an operator abort mid-plant still propagates', async () => {
    const dbFile = join(mkdtempSync(join(root, 'db-')), 'lab.sqlite')
    seedLabDb(dbFile)
    const ctl = new AbortController()
    await assert.rejects(
      runLabDbPlantStartup({
        exec: stubEngine(dbFile, () => {
          ctl.abort(new Error('operator abort'))
          throw new Error('exec interrupted')
        }),
        scope: SCOPE,
        personas: PERSONAS,
        signal: ctl.signal,
      }),
      /operator abort/,
    )
  })
})
