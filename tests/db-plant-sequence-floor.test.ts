/**
 * Lab DB sequence floors (`db-plant-sequence-floor.ts` via `DbPlant.raiseSequenceFloors`): every engine-allocated
 * integer key counter is raised upward to a high-entropy 7-digit floor before planting, so keys an app mints for fresh
 * records never repeat the 1-2 digit tokens of warmup bytes. Existing rows are never written, a counter already at its
 * floor is never lowered, the signed 32-bit range is never crossed, and a refused counter is a typed skip.
 */
import assert from 'node:assert/strict'
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, join } from 'node:path'
import { after, describe, test } from 'node:test'
import { DatabaseSync } from 'node:sqlite'
import {
  createDbPlant,
  type DbConnection,
  type DbPlantExecutor,
} from '../src/server/runtime/lab/db-plant.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { rowLines } from './helpers/db-row-stream.ts'
import { spawnAsync } from './helpers/spawn-async.ts'
import { printedRows } from './helpers/fake-sqlite3-cli.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'
import { shimArchives, sqliteListing } from './helpers/sqlite-archives.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
const signal = new AbortController().signal
const INT32_SAFE_CEILING = 2_147_483_646
const root = mkdtempSync(join(tmpdir(), 'kovo-seq-floor-'))
after(() => rmSync(root, { recursive: true, force: true }))

/** `exec <ctr> sqlite3 ... <file> <sql>` over node:sqlite (reads return the one JSON cell, writes run as a script). */
function sqliteExec(file: string, writes: string[]): DbPlantExecutor {
  return {
    async run(argv) {
      assertSandboxRuleArgv(argv, 'lab')
      const listing = sqliteListing(argv, [CONTAINER_DB_FILE])
      if (listing !== null) return listing
      assert.equal(argv[2], 'sqlite3')
      const db = new DatabaseSync(file)
      try {
        const sql = argv.at(-1)!
        if (!sql.startsWith('SELECT')) {
          assert.ok(!argv.includes('-readonly'), 'writes never ride a read-only open')
          writes.push(sql)
          db.exec(sql)
          return ''
        }
        return printedRows(db, sql)
      } finally {
        db.close()
      }
    },
    readSession: HERMETIC_READS,
  }
}

describe('SQLite AUTOINCREMENT counters (real node:sqlite file)', () => {
  test('the next insert lands at the floor, existing rows stay intact, a re-run never lowers seq', async () => {
    const file = join(root, 'lite.db')
    const db = new DatabaseSync(file)
    db.exec(`
      CREATE TABLE items (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL);
      CREATE TABLE tags (id INTEGER PRIMARY KEY, label TEXT);
      INSERT INTO items (name) VALUES ('first');
      INSERT INTO tags (label) VALUES ('t');
    `)
    assert.equal(
      db.prepare("INSERT INTO items (name) VALUES ('before') RETURNING id").get()!['id'],
      2,
    )
    db.close()
    const writes: string[] = []
    const conn: DbConnection = { engine: 'sqlite', container: 'ctr-app', file }
    const report = await createDbPlant(conn, sqliteExec(file, writes)).raiseSequenceFloors(
      4_100_000,
      signal,
    )
    assert.equal(report.sequencesBumped, 1)
    assert.equal(report.sequencesAtFloor, 0)
    // `tags` is a rowid alias without AUTOINCREMENT: no upward-only lever, reported, never touched.
    assert.deepEqual(report.skipped, [
      { sequence: 'tags', reason: 'sqlite_rowid_untracked', detail: null },
    ])
    assert.equal(writes.length, 1)
    assert.match(writes[0]!, /^UPDATE sqlite_sequence SET seq = 4099999 WHERE name = /)
    const after1 = new DatabaseSync(file)
    const fresh = after1.prepare("INSERT INTO items (name) VALUES ('fresh') RETURNING id").get()!
    assert.equal(fresh['id'], 4_100_000)
    assert.deepEqual(
      after1
        .prepare('SELECT id, name FROM items ORDER BY id')
        .all()
        .map(r => [r['id'], r['name']]),
      [
        [1, 'first'],
        [2, 'before'],
        [4_100_000, 'fresh'],
      ],
    )
    after1.close()

    // Idempotent: a lower (or equal) floor never lowers `seq`; nothing is written.
    const again = await createDbPlant(conn, sqliteExec(file, writes)).raiseSequenceFloors(
      4_100_000,
      signal,
    )
    assert.equal(again.sequencesBumped, 0)
    assert.equal(again.sequencesAtFloor, 1)
    assert.equal(writes.length, 1)
    const after2 = new DatabaseSync(file)
    assert.equal(
      after2.prepare("SELECT seq FROM sqlite_sequence WHERE name = 'items'").get()!['seq'],
      4_100_000,
    )
    after2.close()
  })

  test('a file with no AUTOINCREMENT table reads no sqlite_sequence and writes nothing', async () => {
    const file = join(root, 'plain.db')
    const db = new DatabaseSync(file)
    db.exec(
      "CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT); INSERT INTO notes VALUES (1, 'x')",
    )
    db.close()
    const writes: string[] = []
    const conn: DbConnection = { engine: 'sqlite', container: 'ctr-app', file }
    const report = await createDbPlant(conn, sqliteExec(file, writes)).raiseSequenceFloors(
      5_000_000,
      signal,
    )
    assert.equal(report.sequencesBumped, 0)
    assert.deepEqual(writes, [])
    assert.deepEqual(
      report.skipped.map(s => s.reason),
      ['sqlite_rowid_untracked'],
    )
  })
})

// ------------------------------------------------------------------------------------------------ scripted engines

interface Scripted {
  readonly exec: DbPlantExecutor
  readonly writes: string[]
  readonly reads: string[]
}

/**
 * A server engine answering the catalog read with `catalog`, the key-max read from `keyMax` (by table fragment), and
 * refusing any write naming one of `refuse`.
 */
function scripted(
  client: 'psql' | 'mysql',
  catalog: readonly Record<string, unknown>[] | Error,
  keyMax: Readonly<Record<string, string | null>>,
  refuse: readonly string[] = [],
): Scripted {
  const writes: string[] = []
  const reads: string[] = []
  const exec: DbPlantExecutor = {
    async run(argv) {
      assertSandboxRuleArgv(argv, 'lab')
      assert.ok(argv.includes(client), JSON.stringify(argv))
      // The MySQL-family client ladder's presence probe (`resolveMysqlFamilyBin`).
      if (argv.at(-1) === '--version') return `${client} Ver 8.4\n`
      const sql = argv.at(-1)!.replace(/^--(command|execute)=/, '')
      if (sql.includes('pg_sequences') || sql.includes('CAST(tb.AUTO_INCREMENT')) {
        reads.push(sql)
        if (catalog instanceof Error) throw catalog
        return rowLines(catalog)
      }
      if (sql.includes('MAX(')) {
        reads.push(sql)
        const branches = sql.split(' UNION ALL ')
        return rowLines(
          branches.map(b => {
            const q = Number(/SELECT (\d+) AS/.exec(b)![1])
            const from = Object.keys(keyMax).find(t => b.includes(`FROM ${t}`))
            assert.ok(from !== undefined, b)
            return { q, m: keyMax[from] }
          }),
        )
      }
      // Schema introspection (the port reads the catalog graph first): an empty schema.
      if (sql.startsWith('SELECT') && !sql.includes('setval')) return rowLines([])
      if (refuse.some(r => sql.includes(r))) throw new Error(`permission denied (${refuse.join()})`)
      writes.push(sql)
      return ''
    },
    readSession: HERMETIC_READS,
  }
  return { exec, writes, reads }
}

const PG: DbConnection = {
  engine: 'postgres',
  container: 'ctr-pg',
  user: 'app',
  database: 'app',
  auth: { kind: 'container_local' },
}
const MY: DbConnection = {
  engine: 'mysql',
  container: 'ctr-my',
  user: 'app',
  database: 'app',
  auth: { kind: 'container_local' },
}

const pgSeq = (s: string, oid: number, over: Record<string, unknown> = {}) => ({
  ns: 'public',
  s,
  oid: String(oid),
  last: '10',
  start: '1',
  max: '9223372036854775807',
  inc: '1',
  tns: 'public',
  t: s.replace(/_id_seq$/, ''),
  c: 'id',
  denied: 0,
  ...over,
})

describe('Postgres sequences (setval by OID, guarded by the sequence state)', () => {
  test('floors per rank, quoting, MAX headroom, type / int32 ceilings, descending and refused sequences', async () => {
    const lab = scripted(
      'psql',
      [
        pgSeq('a_id_seq', 101),
        // Explicit-id seed above the sequence: target is MAX + 1000 (past the rank floor).
        pgSeq('b_id_seq', 102, { last: null, start: '1' }),
        pgSeq('c_id_seq', 103, { max: '32767' }),
        pgSeq('d_id_seq', 104, { inc: '-1', last: '-5', start: '-1' }),
        pgSeq('e_id_seq', 105, { t: 'we"ird', s: 'e_id_seq' }),
        pgSeq('f_id_seq', 106),
        // A standalone sequence (no owning column): floor only.
        pgSeq('g_seq', 107, { t: null, c: null, tns: null }),
      ],
      {
        '"public"."a"': '10',
        '"public"."b"': '4109500',
        '"public"."c"': '3',
        '"public"."d"': null,
        '"public"."we""ird"': '7',
        '"public"."f"': '12',
      },
      ['CAST(106 AS oid)'],
    )
    const report = await createDbPlant(PG, lab.exec).raiseSequenceFloors(4_100_000, signal)
    // Ranks (sorted): a=0 b=1 c=2 d=3 e=4 f=5 g=6; floor = 4100000 + rank * 10007.
    assert.equal(report.floorBase, 4_100_000)
    assert.equal(report.sequencesBumped, 4)
    assert.equal(report.sequencesAtFloor, 0)
    assert.deepEqual(
      report.skipped.map(s => [s.sequence, s.reason]),
      [
        ['public.c_id_seq', 'above_type_ceiling'],
        ['public.d_id_seq', 'not_ascending'],
        ['public.f_id_seq', 'bump_rejected'],
      ],
    )
    assert.match(report.skipped[2]!.detail!, /permission denied/)
    // The batch was refused as a whole, so every raise was replayed alone (the refused one never recorded).
    const setvals = lab.writes.filter(w => !w.includes(';'))
    assert.deepEqual(setvals, [
      'SELECT setval(CAST(101 AS oid)::regclass, 4100000, false) FROM "public"."a_id_seq" ' +
        'WHERE last_value < 4100000 - CASE WHEN is_called THEN 1 ELSE 0 END',
      'SELECT setval(CAST(102 AS oid)::regclass, 4110500, false) FROM "public"."b_id_seq" ' +
        'WHERE last_value < 4110500 - CASE WHEN is_called THEN 1 ELSE 0 END',
      'SELECT setval(CAST(105 AS oid)::regclass, 4140028, false) FROM "public"."e_id_seq" ' +
        'WHERE last_value < 4140028 - CASE WHEN is_called THEN 1 ELSE 0 END',
      'SELECT setval(CAST(107 AS oid)::regclass, 4160042, false) FROM "public"."g_seq" ' +
        'WHERE last_value < 4160042 - CASE WHEN is_called THEN 1 ELSE 0 END',
    ])
    // The key-max read quotes the owning relation (an embedded quote doubled) and skips the standalone sequence.
    const maxRead = lab.reads.find(r => r.includes('MAX('))!
    assert.ok(maxRead.includes('FROM "public"."we""ird"'))
    assert.ok(!maxRead.includes('g_seq'))
  })

  test('a sequence already at its floor is untouched; the signed 32-bit range is never crossed', async () => {
    const lab = scripted(
      'psql',
      [pgSeq('a_id_seq', 201), pgSeq('b_id_seq', 202), pgSeq('c_id_seq', 203)],
      { '"public"."a"': '1', '"public"."b"': '1', '"public"."c"': '1' },
    )
    // b (rank 1) lands exactly on the last safe int4 key; c (rank 2) would cross it.
    const base = INT32_SAFE_CEILING - 10_007
    const report = await createDbPlant(PG, lab.exec).raiseSequenceFloors(base, signal)
    assert.equal(report.sequencesBumped, 2)
    assert.equal(report.sequencesAtFloor, 0)
    assert.deepEqual(
      report.skipped.map(s => [s.sequence, s.reason]),
      [['public.c_id_seq', 'above_type_ceiling']],
    )
    assert.equal(lab.writes.length, 1)
    assert.ok(lab.writes[0]!.includes(`, ${base}, false)`))
    assert.ok(lab.writes[0]!.includes(`, ${INT32_SAFE_CEILING}, false)`))
    assert.ok(!lab.writes[0]!.includes('CAST(203 AS oid)'))

    const low = scripted('psql', [pgSeq('a_id_seq', 301, { last: '4200000' })], {
      '"public"."a"': '4200000',
    })
    const atFloor = await createDbPlant(PG, low.exec).raiseSequenceFloors(4_100_000, signal)
    assert.equal(atFloor.sequencesAtFloor, 1)
    assert.equal(atFloor.sequencesBumped, 0)
    assert.deepEqual(low.writes, [])
  })

  test('a denied sequence is skipped by name, and its key is never read with the others', async () => {
    const lab = scripted(
      'psql',
      [pgSeq('a_id_seq', 401), pgSeq('b_id_seq', 402, { denied: 1, last: null })],
      { '"public"."a"': '10' },
    )
    const report = await createDbPlant(PG, lab.exec).raiseSequenceFloors(4_100_000, signal)
    assert.equal(report.sequencesBumped, 1)
    assert.deepEqual(report.skipped, [
      { sequence: 'public.b_id_seq', reason: 'access_denied', detail: null },
    ])
    assert.ok(!lab.writes.join().includes('CAST(402 AS oid)'))
  })

  test('an unreadable catalog is a typed skip, never a thrown plant failure', async () => {
    const lab = scripted('psql', new Error('permission denied for view pg_sequences'), {})
    const report = await createDbPlant(PG, lab.exec).raiseSequenceFloors(4_100_000, signal)
    assert.equal(report.sequencesBumped, 0)
    assert.deepEqual(
      report.skipped.map(s => [s.sequence, s.reason]),
      [['*', 'catalog_unreadable']],
    )
    assert.match(report.skipped[0]!.detail!, /pg_sequences/)
    assert.deepEqual(lab.writes, [])
  })

  test('the floor base is validated against the int32 key range', async () => {
    const lab = scripted('psql', [], {})
    const plant = createDbPlant(PG, lab.exec)
    await assert.rejects(plant.raiseSequenceFloors(0, signal), RangeError)
    await assert.rejects(plant.raiseSequenceFloors(2 ** 31, signal), RangeError)
  })
})

describe('MySQL / MariaDB AUTO_INCREMENT', () => {
  test('backtick quoting, integer type widths, NULL counters and one batched ALTER per table', async () => {
    const lab = scripted(
      'mysql',
      [
        { t: 'a`b', ai: '3', c: 'id', w: 4, u: 0 },
        { t: 'm_signed', ai: '5', c: 'id', w: 3, u: 0 },
        { t: 'm_unsigned', ai: '5', c: 'id', w: 3, u: 1 },
        { t: 'n_null', ai: null, c: 'id', w: 8, u: 0 },
        { t: 'o_float', ai: '2', c: 'id', w: 0, u: 0 },
        { t: 'p_tiny', ai: '2', c: 'id', w: 1, u: 1 },
      ],
      {
        '`a``b`': '2',
        '`m_signed`': '4',
        '`m_unsigned`': '4',
        '`n_null`': null,
        '`o_float`': '1',
        '`p_tiny`': '1',
      },
    )
    const report = await createDbPlant(MY, lab.exec).raiseSequenceFloors(8_380_000, signal)
    // Ranks: a`b=0 m_signed=1 (8390007 > signed mediumint 8388607) m_unsigned=2 n_null=3 o_float=4 p_tiny=5.
    assert.equal(report.sequencesBumped, 3)
    assert.deepEqual(
      report.skipped.map(s => [s.sequence, s.reason]),
      [
        ['m_signed', 'above_type_ceiling'],
        ['o_float', 'above_type_ceiling'],
        ['p_tiny', 'above_type_ceiling'],
      ],
    )
    // One fail-stop write carries every raise.
    assert.deepEqual(lab.writes, [
      'ALTER TABLE `a``b` AUTO_INCREMENT = 8380000;\n' +
        'ALTER TABLE `m_unsigned` AUTO_INCREMENT = 8400014;\n' +
        'ALTER TABLE `n_null` AUTO_INCREMENT = 8410021',
    ])
  })
})

// ------------------------------------------------------------------------------------------------ real process

const ORIGIN = 'http://127.0.0.1:4311'
const CONTAINER_DB_FILE = '/srv/app/data/app.db'

describe('scripts/kovo-db-plant.mts --auto raises sequence floors before planting (real process)', () => {
  test('planted rows land at the 7-digit floor and the report counts the raised counters', async t => {
    const dir = mkdtempSync(join(root, 'cli-'))
    const dbFile = join(dir, 'lab.sqlite')
    const db = new DatabaseSync(dbFile)
    db.exec(`
      CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT NOT NULL);
      CREATE TABLE notes (id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL REFERENCES users(id), body TEXT);
      INSERT INTO users (email) VALUES ('user-a@bench.local'), ('user-b@bench.local');
      INSERT INTO notes (user_id, body) VALUES (1, 'seeded');
    `)
    db.close()
    writeFileSync(
      join(dir, 'docker'),
      `#!/usr/bin/env node
const { DatabaseSync } = require('node:sqlite')
const argv = process.argv.slice(2)
if (argv[0] === 'ps') { process.stdout.write(argv.includes('label=com.docker.compose.project=lab') ? 'ctr-app\\n' : ''); process.exit(0) }
if (argv[0] === 'inspect') { process.stdout.write(JSON.stringify(['/lab-app-1', ['DATABASE_URL=sqlite://${CONTAINER_DB_FILE}'], '/srv'])); process.exit(0) }
${shimArchives([CONTAINER_DB_FILE])}
if (argv[0] !== 'exec' || argv[2] !== 'sqlite3') process.exit(7)
const db = new DatabaseSync(${JSON.stringify(dbFile)})
const sql = argv.at(-1)
if (sql.startsWith('SELECT')) for (const row of db.prepare(sql).all()) console.log(Object.values(row)[0] ?? '')
else db.exec(sql)
db.close()
`,
    )
    chmodSync(join(dir, 'docker'), 0o755)
    const entry = (handle: string, tenantRef: string, email: string) => ({
      handle,
      email,
      roleLabel: 'member',
      tenantRef,
      authKind: 'bearer',
      originAllowlist: [ORIGIN],
      secret: `secret-${handle}-9f3c`,
    })
    const input = join(dir, 'personas.json')
    writeFileSync(
      input,
      JSON.stringify({
        version: 1,
        personas: [
          entry('user_a', 'tenant-a', 'user-a@bench.local'),
          entry('user_b', 'tenant-b', 'user-b@bench.local'),
        ],
      }),
      { mode: 0o600 },
    )
    chmodSync(input, 0o600)
    const run = await spawnAsync(
      t,
      process.execPath,
      [
        'scripts/kovo-db-plant.mts',
        '--auto',
        '--plant',
        '--personas',
        input,
        '--compose-project',
        'lab',
        '--json',
      ],
      {
        cwd: process.cwd(),
        env: {
          ...process.env,
          NODE_TEST_CONTEXT: '',
          PATH: `${dir}${delimiter}${process.env.PATH ?? ''}`,
          DOCKER_HOST: `unix://${join(dir, 'docker.sock')}`,
        },
        signal: t.signal,
      },
    )
    assert.equal(run.status, 0, run.stderr)
    const report = JSON.parse(run.stdout.trim()) as {
      telemetry: { rowsPlanted: number; sequencesBumped: number }
      counters: Record<string, number>
      databases: {
        sequenceFloor: { floorBase: number; sequencesBumped: number }
        rows: { status: string; table: string; pkValue?: string }[]
      }[]
    }
    assert.equal(report.telemetry.sequencesBumped, 2)
    assert.equal(report.counters['lab_db_plant.sequences_bumped'], 2)
    const [database] = report.databases
    const base = database!.sequenceFloor.floorBase
    assert.ok(base >= 4_100_000 && base <= 8_900_000, String(base))
    assert.equal(report.telemetry.rowsPlanted, 2)
    // Every planted row's key is a fresh 7-digit value at or above the run's floor (never a 1-2 digit key).
    for (const r of database!.rows.filter(row => row.status === 'planted')) {
      assert.equal(r.table, 'notes')
      assert.ok(Number(r.pkValue) >= base && Number(r.pkValue) < base + 20_014, String(r.pkValue))
    }
    // Seeded rows are untouched.
    const check = new DatabaseSync(dbFile)
    assert.deepEqual(
      check
        .prepare('SELECT id, email FROM users ORDER BY id')
        .all()
        .map(u => [u['id'], u['email']]),
      [
        [1, 'user-a@bench.local'],
        [2, 'user-b@bench.local'],
      ],
    )
    assert.equal(check.prepare('SELECT body FROM notes WHERE id = 1').get()!['body'], 'seeded')
    check.close()
  })
})
