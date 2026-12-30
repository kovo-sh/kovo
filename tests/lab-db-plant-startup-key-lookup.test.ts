/**
 * Lab-startup DB plant key lookups ride the `DbPlant` port (`lookupKeys`): one engine argv / auth env / SQL dialect
 * path shared with plant, readback and introspect, never a second copy in `lab-db-plant-startup.ts`. Rung 1, hermetic,
 * `$0`, < 5s over a real temp SQLite DB (node:sqlite) and a scripted Postgres catalog.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'
import { DatabaseSync } from 'node:sqlite'
import {
  createDbPlant,
  type DbConnection,
  type DbPlantExecutor,
} from '../src/server/runtime/lab/db-plant.ts'
import { runLabDbPlantStartup } from '../src/server/runtime/lab/lab-db-plant-startup.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { printedRows } from './helpers/fake-sqlite3-cli.ts'
import { catalogAnswer, rowLines } from './helpers/db-row-stream.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import { realPath, sqliteFiles } from './helpers/sqlite-archives.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const signal = new AbortController().signal
const root = mkdtempSync(join(tmpdir(), 'kovo-lab-db-key-lookup-'))
after(() => rmSync(root, { recursive: true, force: true }))

function seed(file: string): void {
  const db = new DatabaseSync(file)
  db.exec(`
    CREATE TABLE accounts (id INTEGER PRIMARY KEY, email TEXT, alias TEXT);
    CREATE TABLE notes (id INTEGER PRIMARY KEY, account_id INTEGER REFERENCES accounts(id), body TEXT);
    CREATE TABLE pairs (a INTEGER, b INTEGER, label TEXT, PRIMARY KEY (a, b));
    INSERT INTO accounts VALUES (1, 'alice@lab.test', 'ally'), (2, 'bob@lab.test', 'alice@lab.test'),
      (3, 'Alice@lab.test', NULL);
    INSERT INTO notes VALUES (10, 1, 'n'), (11, 1, 'm'), (20, 2, 'o');
  `)
  db.close()
}

/** `exec <ctr> sqlite3 ... <file> <sql>` over node:sqlite, after SANDBOX-RULE admission; logs every argv. */
function sqliteExec(argvLog: string[][]): DbPlantExecutor {
  return {
    async run(argv) {
      assertSandboxRuleArgv(argv, 'lab')
      argvLog.push([...argv])
      const db = new DatabaseSync(argv.at(-2)!)
      try {
        const sql = argv.at(-1)!
        if (!sql.startsWith('SELECT')) {
          db.exec(sql)
          return ''
        }
        return printedRows(db, sql)
      } finally {
        db.close()
      }
    },
    listSqliteFiles: noSqliteSearch,
    readSession: HERMETIC_READS,
  }
}

describe('DbPlant.lookupKeys (the startup plant attribution primitive)', () => {
  const file = join(root, 'lookup.db')
  seed(file)
  const conn: DbConnection = { engine: 'sqlite', container: 'lab-db', file }

  test('binary-exact OR match across catalog columns, deduplicated primary keys', async () => {
    const plant = createDbPlant(conn, sqliteExec([]))
    const [hit, notes, none] = await plant.lookupKeys(
      [
        { table: 'accounts', columns: ['id', 'email', 'alias'], values: ['alice@lab.test'] },
        { table: 'notes', columns: ['account_id'], values: ['1'] },
        { table: 'accounts', columns: [], values: ['1'] },
      ],
      signal,
    )
    assert.equal(hit?.kind, 'keys')
    assert.deepEqual([...(hit?.kind === 'keys' ? hit.keys : [])].sort(), ['1', '2'])
    assert.deepEqual(notes?.kind === 'keys' && [...notes.keys].sort(), ['10', '11'])
    assert.deepEqual(none, { kind: 'keys', keys: [] })
  })

  test('fails closed off-catalog instead of splicing caller names into SQL', async () => {
    const argvLog: string[][] = []
    const plant = createDbPlant(conn, sqliteExec(argvLog))
    await plant.introspect(signal)
    const before = argvLog.length
    for (const [req, reason] of [
      [{ table: 'ghost', columns: ['id'], values: ['1'] }, 'table_unknown'],
      [{ table: 'accounts', columns: ['email', 'x" OR 1=1 --'], values: ['1'] }, 'column_unknown'],
      [{ table: 'pairs', columns: ['label'], values: ['1'] }, 'no_single_primary_key'],
    ] as const)
      assert.deepEqual(await plant.lookupKeys([req], signal), [{ kind: 'refused', reason }])
    assert.equal(argvLog.length, before, 'a refused lookup never reaches the engine')
  })

  test('server engines reuse the port auth custody (password env) on lookup argv', async () => {
    const argvLog: string[][] = []
    const pg: DbConnection = {
      engine: 'postgres',
      container: 'lab-pg',
      user: 'app',
      database: 'app',
      auth: { kind: 'password_env', password: 'lab-only' },
    }
    const catalog = {
      columns: [
        { t: 'users', c: 'id', ty: 'integer', len: null, cls: 'other', fill: 'engine_filled' },
        { t: 'users', c: 'email', ty: 'text', len: null, cls: 'text', fill: 'nullable' },
      ],
      primaryKeys: [{ t: 'users', c: 'id', seq: 1 }],
    }
    const plant = createDbPlant(pg, {
      async run(argv) {
        assertSandboxRuleArgv(argv, 'lab')
        argvLog.push([...argv])
        const sql = argv.at(-1)!
        const scripted = catalogAnswer('postgres', sql.replace(/^--command=/, ''), catalog)
        if (scripted !== null) return scripted
        return rowLines([{ q: 0, c0: '7' }])
      },
      listSqliteFiles: noSqliteSearch,
      readSession: HERMETIC_READS,
    })
    assert.deepEqual(
      await plant.lookupKeys(
        [{ table: 'users', columns: ['email'], values: ['a@lab.test'] }],
        signal,
      ),
      [{ kind: 'keys', keys: ['7'] }],
    )
    const lookup = argvLog.at(-1)!
    assert.deepEqual(lookup.slice(0, 3), ['exec', '--env', 'PGPASSWORD=lab-only'])
    assert.equal(lookup[lookup.indexOf('psql') - 1], 'lab-pg')
    assert.equal(lookup.at(-1)!.includes('a@lab.test'), false, 'the value rides hex-encoded')
  })
})

describe('runLabDbPlantStartup attributes rows through the port lookup', () => {
  test('identity + owned-row resolution plants the owner and never the other persona', async () => {
    const file = join(root, 'startup.db')
    seed(file)
    const argvLog: string[][] = []
    const db = sqliteExec(argvLog)
    const exec: DbPlantExecutor = {
      async run(argv, s) {
        if (argv[0] === 'ps') return 'ctr-app'
        if (argv[0] === 'inspect')
          return JSON.stringify(['/lab-app-1', [`DATABASE_URL=sqlite://${file}`], '/'])
        return realPath(argv) ?? db.run(argv, s)
      },
      listSqliteFiles: sqliteFiles([file]),
      readSession: HERMETIC_READS,
    }
    const outcome = await runLabDbPlantStartup({
      exec,
      scope: { kind: 'compose_project', project: 'lab', runtime: 'docker' },
      personas: [{ handle: 'bob', tenant: null, identities: ['bob@lab.test'] }],
      signal,
    })
    assert.equal(outcome.kind, 'planted', JSON.stringify(outcome))
    if (outcome.kind !== 'planted') return
    assert.deepEqual(
      outcome.databases[0]!.rows.map(r => [r.table, r.status === 'planted' && r.pkValue, r.status]),
      [['notes', '21', 'planted']],
    )
    assert.equal(outcome.plantedRowsByPersona.get('bob')?.map(r => r.plaintext)?.length, 1)
  })

  test('raises serial floors before the first insert: a planted key never lands beside low seeded ones', async () => {
    const file = join(root, 'floors.db')
    const seedDb = new DatabaseSync(file)
    seedDb.exec(`
      CREATE TABLE accounts (id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT);
      CREATE TABLE notes (id INTEGER PRIMARY KEY AUTOINCREMENT, account_id INTEGER REFERENCES accounts(id), body TEXT);
      INSERT INTO accounts VALUES (1, 'alice@lab.test'), (2, 'bob@lab.test');
      INSERT INTO notes VALUES (1, 1, 'n'), (2, 2, 'o');
    `)
    seedDb.close()
    const argvLog: string[][] = []
    const db = sqliteExec(argvLog)
    const outcome = await runLabDbPlantStartup({
      exec: {
        async run(argv, s) {
          if (argv[0] === 'ps') return 'ctr-app'
          if (argv[0] === 'inspect')
            return JSON.stringify(['/lab-app-1', [`DATABASE_URL=sqlite://${file}`], '/'])
          return realPath(argv) ?? db.run(argv, s)
        },
        listSqliteFiles: sqliteFiles([file]),
        readSession: HERMETIC_READS,
      },
      scope: { kind: 'compose_project', project: 'lab', runtime: 'docker' },
      personas: [{ handle: 'bob', tenant: null, identities: ['bob@lab.test'] }],
      signal,
    })
    assert.equal(outcome.kind, 'planted', JSON.stringify(outcome))
    if (outcome.kind !== 'planted') return
    const { sequenceFloor, rows } = outcome.databases[0]!
    assert.equal(sequenceFloor.sequencesBumped, 2)
    assert.deepEqual(sequenceFloor.skipped, [])
    const [row] = rows
    assert.ok(row?.status === 'planted' && Number(row.pkValue) >= sequenceFloor.floorBase)
    const firstWrite = (needle: string): number =>
      argvLog.findIndex(argv => argv.at(-1)!.includes(needle))
    const raisedAt = firstWrite('UPDATE sqlite_sequence')
    assert.ok(raisedAt >= 0 && raisedAt < firstWrite('INSERT INTO'))
    const after = new DatabaseSync(file, { readOnly: true })
    const seeded = after.prepare('SELECT id, account_id, body FROM notes WHERE id < 100').all()
    after.close()
    assert.deepEqual(
      seeded.map(r => ({ ...r })),
      [
        { id: 1, account_id: 1, body: 'n' },
        { id: 2, account_id: 2, body: 'o' },
      ],
    )
  })
})
