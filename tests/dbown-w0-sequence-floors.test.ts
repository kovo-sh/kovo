/**
 * Lab-boot sequence floors of a pre-seeded lab (`raiseLabBootSequenceFloors`). Rung 1, hermetic, `$0`, < 5s.
 *
 * A pre-seeded lab is adopted, not planted: `runLabSeedAdoption` stays read-only, and the CLI's separate lab-boot step
 * then raises every integer key counter, so the app's next record never takes a seeded row's small key. A counter with
 * no raise (a SQLite rowid alias, a `SMALLINT` / `TINYINT` key) is a typed skip, and a refused one is named on stderr.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'
import { DatabaseSync } from 'node:sqlite'
import {
  raiseLabBootSequenceFloors,
  sequenceFloorsDiagnostic,
  sequenceFloorsReport,
} from '../scripts/lib/db-plant-adopt.mts'
import {
  createDbPlant,
  type DbConnection,
  type DbPlantExecutor,
} from '../src/server/runtime/lab/db-plant.ts'
import type { LabDbScope } from '../src/server/runtime/lab/lab-db-plant-startup.ts'
import { runLabSeedAdoption } from '../src/server/runtime/lab/lab-db-seed-adoption-run.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { runSqliteAdopt } from './helpers/db-plant-adopt-sqlite-harness.ts'
import { catalogAnswer, rowLines } from './helpers/db-row-stream.ts'
import { printedRows } from './helpers/fake-sqlite3-cli.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import { sqliteFiles } from './helpers/sqlite-archives.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const signal = new AbortController().signal
const MARKER = 'kovo_tc_7d2f4b8a1c6e4f0d9b3a5c7e8f1a2b4d'
const DB_FILE = '/srv/app/lab.db'
const SCOPE: LabDbScope = { kind: 'compose_project', project: 'lab', runtime: 'docker' }
const root = mkdtempSync(join(tmpdir(), 'kovo-boot-floors-'))
after(() => rmSync(root, { recursive: true, force: true }))

/** `notes` and `accounts` have counters; `flags` is a rowid alias without `AUTOINCREMENT`. */
const SEED_SQL = `
  CREATE TABLE accounts (id INTEGER PRIMARY KEY AUTOINCREMENT, email VARCHAR(255) NOT NULL UNIQUE);
  CREATE TABLE notes (id INTEGER PRIMARY KEY AUTOINCREMENT, body TEXT NOT NULL,
    account_id INTEGER NOT NULL REFERENCES accounts(id));
  CREATE TABLE flags (id INTEGER PRIMARY KEY, on_off INTEGER NOT NULL);
  INSERT INTO accounts VALUES (5, 'alice@lab.test'), (6, 'bob@lab.test');
  INSERT INTO notes VALUES (5, '${MARKER}', 5);
  INSERT INTO flags VALUES (1, 0);
`

function withDb<T>(file: string, body: (db: DatabaseSync) => T): T {
  const db = new DatabaseSync(file)
  try {
    return body(db)
  } finally {
    db.close()
  }
}

const rowsOf = (file: string): unknown =>
  withDb(file, db =>
    ['accounts', 'notes', 'flags'].map(t => db.prepare(`SELECT * FROM ${t} ORDER BY id`).all()),
  )

const nextIds = (file: string): { note: number; account: number } =>
  withDb(file, db => ({
    note: Number(
      db.prepare("INSERT INTO notes (body, account_id) VALUES ('new', 5) RETURNING id").get()![
        'id'
      ],
    ),
    account: Number(
      db.prepare("INSERT INTO accounts (email) VALUES ('new@lab.test') RETURNING id").get()!['id'],
    ),
  }))

/** One app container over a seeded SQLite file; every non-SELECT statement is recorded, and refused under `locked`. */
function sqliteLab(name: string, mode: 'writable' | 'locked') {
  const file = join(root, name)
  withDb(file, db => db.exec(SEED_SQL))
  const writes: string[] = []
  const exec: DbPlantExecutor = {
    async run(argv) {
      assertSandboxRuleArgv(argv, 'lab')
      if (argv[0] === 'ps')
        return argv.at(-1) === 'label=com.docker.compose.project=lab' ? 'ctr-app\n' : ''
      if (argv[0] === 'inspect')
        return JSON.stringify(['/lab-app-1', [`DATABASE_URL=sqlite://${DB_FILE}`], '/srv'])
      assert.equal(argv[2], 'sqlite3')
      const sql = argv.at(-1)!
      return withDb(file, db => {
        if (sql.startsWith('SELECT')) return printedRows(db, sql)
        writes.push(sql)
        if (mode === 'locked') throw new Error('database is locked')
        db.exec(sql)
        return ''
      })
    },
    listSqliteFiles: sqliteFiles([DB_FILE]),
    readSession: HERMETIC_READS,
  }
  return { file, writes, exec }
}

describe('seed adoption reads, the lab-boot step writes', () => {
  test('runLabSeedAdoption adopts the seeded row with zero writes; the boot step then raises', async () => {
    const lab = sqliteLab('adopt.db', 'writable')
    const seeded = rowsOf(lab.file)
    const outcome = await runLabSeedAdoption({
      exec: lab.exec,
      scope: SCOPE,
      personas: ['alice', 'bob'].map(handle => ({
        handle,
        tenant: `tenant-${handle}`,
        identities: [`${handle}@lab.test`],
      })),
      requests: [{ persona: 'alice', plaintext: MARKER }],
      ownerReadback: { kind: 'undeclared' },
      signal,
    })
    assert.equal(outcome.kind === 'adopted' && outcome.rows[0]?.status, 'adopted')
    assert.equal(lab.writes.length, 0, 'adoption sent no write')

    const floors = await raiseLabBootSequenceFloors(lab.exec, SCOPE, signal)
    assert.ok(floors.kind === 'raised')
    const { floor } = floors.databases[0]!
    assert.equal(floor.sequencesBumped, 2)
    assert.deepEqual(floor.skipped, [
      { sequence: 'flags', reason: 'sqlite_rowid_untracked', detail: null },
    ])
    assert.equal(sequenceFloorsDiagnostic(floors), '', 'an unraisable rowid is no failure')
    assert.ok(lab.writes.every(sql => sql.startsWith('UPDATE sqlite_sequence ')))
    assert.deepEqual(rowsOf(lab.file), seeded, 'no app row was written')
    // Each table has its own floor: accounts (rank 0) and notes (rank 1) never share a fresh key.
    assert.deepEqual(nextIds(lab.file), {
      account: floor.floorBase,
      note: floor.floorBase + 10_007,
    })
  })

  test('a refused raise is a typed skip named on stderr, never swallowed', async () => {
    const lab = sqliteLab('locked.db', 'locked')
    const floors = await raiseLabBootSequenceFloors(lab.exec, SCOPE, signal)
    const report = sequenceFloorsReport(floors)
    assert.deepEqual(report['counters'], { 'lab_db_boot.sequences_bumped': 0 })
    assert.deepEqual(report['skippedByReason'], { bump_rejected: 2, sqlite_rowid_untracked: 1 })
    const lines = sequenceFloorsDiagnostic(floors).trimEnd().split('\n')
    assert.equal(lines.length, 2)
    for (const line of lines) assert.match(line, /bump_rejected .*database is locked/)
  })

  test('a scope outside the lab raises nothing and says why', async () => {
    const lab = sqliteLab('outside.db', 'writable')
    const scope: LabDbScope = { kind: 'outside_lab', reason: 'not a lab origin' }
    const floors = await raiseLabBootSequenceFloors(lab.exec, scope, signal)
    assert.equal(floors.kind === 'skipped' && floors.reason, 'outside_lab_provenance')
    assert.match(sequenceFloorsDiagnostic(floors), /not a lab origin/)
    assert.deepEqual(lab.writes, [])
  })
})

describe('scripts/kovo-db-plant.mts --auto --adopt-markers raises the floors (real process)', () => {
  test("the app's next record gets a 7-digit key and the report counts the raise", async t => {
    const run = await runSqliteAdopt(t, root, SEED_SQL, [{ persona: 'alice', plaintext: MARKER }])
    assert.equal(run.res.status, 0, run.res.stderr)
    assert.equal(run.report.adoption['rowsAdopted'], 1, run.res.stdout)
    const { sequenceFloors } = JSON.parse(run.res.stdout.trim()) as {
      sequenceFloors: {
        counters: Record<string, number>
        skippedByReason: Record<string, number>
        databases: { floor: { floorBase: number } }[]
      }
    }
    assert.equal(sequenceFloors.counters['lab_db_boot.sequences_bumped'], 2)
    assert.deepEqual(sequenceFloors.skippedByReason, { sqlite_rowid_untracked: 1 })
    const base = sequenceFloors.databases[0]!.floor.floorBase
    assert.ok(base >= 4_100_000 && base <= 8_900_000, String(base))
    assert.deepEqual(nextIds(run.dbFile), { account: base, note: base + 10_007 })
  })
})

describe('small integer keys are never raised past their type', () => {
  const server = (engine: 'postgres' | 'mysql'): DbConnection => ({
    engine,
    container: 'ctr-db',
    user: 'app',
    database: 'app',
    auth: { kind: 'container_local' },
  })

  /** A server whose tables `types` names hold one row each, and whose counters are the catalog rows `counters`. */
  function scripted(
    engine: 'postgres' | 'mysql',
    types: Readonly<Record<string, string>>,
    counters: readonly Record<string, unknown>[],
  ) {
    const writes: string[] = []
    const names = Object.keys(types)
    const ns = engine === 'postgres' ? 'public' : null
    const fill = 'engine_filled'
    const columns = names.map(t => ({ ns, t, c: 'id', ty: types[t], fill, cls: 'signed_int' }))
    const primaryKeys = names.map(t => ({ t, c: 'id', seq: 1 }))
    const exec: DbPlantExecutor = {
      async run(argv) {
        assertSandboxRuleArgv(argv, 'lab')
        if (argv.at(-1) === '--version') return `${engine} Ver 8.4\n`
        const sql = argv.at(-1)!.replace(/^--(command|execute)=/, '')
        const schema = catalogAnswer(engine, sql, { columns, primaryKeys })
        if (schema !== null) return schema
        if (sql.includes('pg_sequences') || sql.includes('CAST(tb.AUTO_INCREMENT'))
          return rowLines(counters)
        if (sql.includes('MAX(')) return rowLines(counters.map((_, q) => ({ q, m: '5' })))
        writes.push(sql)
        return ''
      },
      listSqliteFiles: noSqliteSearch,
      readSession: HERMETIC_READS,
    }
    return { writes, plant: createDbPlant(server(engine), exec) }
  }

  test('Postgres: a bigint sequence owned by a smallint column is above_type_ceiling', async () => {
    const seq = (t: string, oid: string) => ({
      ns: 'public',
      s: `${t}_id_seq`,
      oid,
      last: '5',
      start: '1',
      max: '9223372036854775807',
      inc: '1',
      tns: 'public',
      t,
      c: 'id',
      denied: 0,
    })
    const types = { kinds: 'smallint', notes: 'integer' }
    const lab = scripted('postgres', types, [seq('kinds', '11'), seq('notes', '12')])
    const report = await lab.plant.raiseSequenceFloors(4_730_112, signal)
    assert.equal(report.sequencesBumped, 1)
    assert.deepEqual(report.skipped, [
      {
        sequence: 'public.kinds_id_seq',
        reason: 'above_type_ceiling',
        detail: 'floor 4730112 > ceiling 32767',
      },
    ])
    assert.equal(lab.writes.length, 1)
    assert.ok(lab.writes[0]!.includes('CAST(12 AS oid)') && !lab.writes[0]!.includes('CAST(11 AS'))
  })

  test('MySQL: tinyint and smallint counters are above_type_ceiling, the int one is raised', async () => {
    const types = { kinds: 'tinyint', levels: 'smallint', notes: 'int' }
    const lab = scripted('mysql', types, [
      { t: 'kinds', ai: '6', c: 'id', w: 1, u: 0 },
      { t: 'levels', ai: '6', c: 'id', w: 2, u: 1 },
      { t: 'notes', ai: '6', c: 'id', w: 4, u: 0 },
    ])
    const report = await lab.plant.raiseSequenceFloors(4_730_112, signal)
    assert.equal(report.sequencesBumped, 1)
    assert.deepEqual(
      report.skipped.map(s => [s.sequence, s.reason]),
      [
        ['kinds', 'above_type_ceiling'],
        ['levels', 'above_type_ceiling'],
      ],
    )
    assert.deepEqual(lab.writes, ['ALTER TABLE `notes` AUTO_INCREMENT = 4750126'])
  })
})
