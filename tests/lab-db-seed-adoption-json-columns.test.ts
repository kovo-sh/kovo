/**
 * Seed adoption over JSON / JSONB columns (`lab-db-seed-adoption.ts` rule 2). Rung 1, hermetic, `$0`, < 5s.
 *
 * Real process (PATH `docker` shim -> `node:sqlite`): a marker stored as a string value inside a SQLite `JSON` /
 * `JSONB`-declared cell (nested object, nested array) is located through the containment fallback over the cell's text
 * form and adopted as `embedded_token` custody only on an owner-FK-proven row. Fail closed (0 FP): a JSON value that
 * only extends the marker (`mk-1` inside `"mk-10"`) is `row_absent`, another persona's JSON row is `owner_fk_foreign`,
 * and a JSON row whose FK parent may be an unresolved outsider's identity row is `owner_fk_unproven`.
 *
 * Scripted catalog (postgres `jsonb` / mysql `json`): every lookup and select over a JSON column rides the dialect's
 * text cast with the marker hex-encoded (never `col = $1` / `LIKE` on the JSON type, never the plaintext in SQL).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'
import { createDbPlant, type DbConnection } from '../src/server/runtime/lab/db-plant.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { runSqliteAdopt } from './helpers/db-plant-adopt-sqlite-harness.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const M = {
  nested: 'kovo_tc_1a2b3c4d5e6f70819a2b3c4d5e6f7081',
  array: 'kovo_tc_2b3c4d5e6f70819a2b3c4d5e6f708192',
  prefix: 'kovo_tc_3c4d5e6f70819a2b3c4d5e6f7081923a',
  bob: 'kovo_tc_4d5e6f70819a2b3c4d5e6f7081923a4b',
  staff: 'kovo_tc_5e6f70819a2b3c4d5e6f7081923a4b5c',
} as const

const root = mkdtempSync(join(tmpdir(), 'kovo-db-adopt-json-'))
after(() => rmSync(root, { recursive: true, force: true }))

const SEED_SQL = `
  CREATE TABLE users (id INTEGER PRIMARY KEY, email VARCHAR(255) NOT NULL UNIQUE);
  CREATE TABLE documents (id INTEGER PRIMARY KEY, data JSON NOT NULL, user_id INTEGER NOT NULL REFERENCES users(id));
  CREATE TABLE profiles (id INTEGER PRIMARY KEY, settings JSONB, user_id INTEGER NOT NULL REFERENCES users(id));
  INSERT INTO users VALUES (5101, 'alice@lab.test'), (5102, 'bob@lab.test'), (5199, 'staff@lab.test');
  INSERT INTO documents VALUES
    (8101, '{"description": "${M.nested}", "meta": {"tag": "x"}}', 5101),
    (8102, '{"v": "${M.prefix}0"}', 5101),
    (8103, '{"description": "${M.bob}"}', 5102),
    (8104, '{"description": "${M.staff}"}', 5199);
  INSERT INTO profiles VALUES (8201, '{"theme": {"notes": ["${M.array}", "y"]}}', 5101);
`

/** alice, bob, and the unresolved outsider carol (own tenant, no `users` row). */
const HANDLES = ['alice', 'bob', 'carol'] as const

const aliceFk = [{ fkCol: 'user_id', parentTable: 'users', parentPkCol: 'id', parentPk: '5101' }]

describe('kovo-db-plant --adopt-markers over JSON columns (real process, sqlite)', () => {
  test("a marker inside the owner's JSON / JSONB cell adopts as embedded-token custody (exit 0)", async t => {
    const { res, report, entries } = await runSqliteAdopt(
      t,
      root,
      SEED_SQL,
      [M.nested, M.array].map(plaintext => ({ persona: 'alice', plaintext })),
      HANDLES,
    )
    assert.equal(res.status, 0, res.stderr + res.stdout)
    assert.equal(report.adoption['rowsAdopted'], 2, res.stdout)
    for (const m of [M.nested, M.array]) assert.ok(!res.stdout.includes(m), 'never echoes a marker')
    const rows = report.adoption['rows'] as { table: string; pk: string; markerCol: string }[]
    assert.deepEqual(
      rows.map(r => [r.table, r.pk, r.markerCol, (r as { markerMatch?: string }).markerMatch]),
      [
        ['documents', '8101', 'data', 'embedded_token'],
        ['profiles', '8201', 'settings', 'embedded_token'],
      ],
    )
    const alice = entries.find(e => e.handle === 'alice')!
    assert.deepEqual(
      (alice.plantedRows ?? []).filter(r => r.plaintext === M.nested || r.plaintext === M.array),
      [
        { plaintext: M.nested, table: 'documents', pkCol: 'id', markerCol: 'data', pk: '8101' },
        { plaintext: M.array, table: 'profiles', pkCol: 'id', markerCol: 'settings', pk: '8201' },
      ].map(r => ({ ...r, fkParents: aliceFk, ownerFkWalk: 'owned' })),
    )
  })

  test('prefix-only, foreign and unproven JSON rows refuse fail closed (exit 1, 0 adopted)', async t => {
    const refusedMarkers = [M.prefix, M.bob, M.staff]
    const { res, report, entries } = await runSqliteAdopt(
      t,
      root,
      SEED_SQL,
      refusedMarkers.map(plaintext => ({ persona: 'alice', plaintext })),
      HANDLES,
    )
    assert.equal(res.status, 1, res.stdout)
    assert.equal(report.adoption['rowsAdopted'], 0, res.stdout)
    assert.deepEqual(report.adoption['refusalsByReason'], {
      owner_fk_foreign: 1,
      owner_fk_unproven: 1,
      row_absent: 1,
    })
    assert.deepEqual(report.adoption['refusalsByTableReason'], {
      owner_fk_foreign: { documents: 1 },
      owner_fk_unproven: { documents: 1 },
      row_absent: { '(unlocated)': 1 },
    })
    for (const e of entries)
      for (const m of refusedMarkers)
        assert.ok(
          !e.canaryMarkers.includes(m) && !(e.plantedRows ?? []).some(r => r.plaintext === m),
          `${e.handle} never receives a refused marker`,
        )
  })
})

const HEX = Buffer.from(M.nested).toString('hex')
const signal = new AbortController().signal

/** One scripted server engine: a `documents` table whose `data` column is the engine's JSON type. */
function scriptedJsonPlant(conn: DbConnection, log: string[]) {
  const pg = conn.engine === 'postgres'
  return createDbPlant(conn, {
    async run(argv) {
      assertSandboxRuleArgv(argv, 'lab')
      const sql = argv.at(-1)!
      log.push(sql)
      const catalog = (pgNeedle: string, myNeedle: string): boolean =>
        sql.includes(pg ? pgNeedle : myNeedle)
      if (sql.includes('pg_policies') || catalog("contype = 'f'", 'REFERENCED_TABLE_NAME'))
        return '[]'
      if (catalog('pg_index', 'information_schema.STATISTICS')) return '[]'
      if (catalog("contype = 'p'", "CONSTRAINT_NAME = 'PRIMARY'"))
        return JSON.stringify([{ t: 'documents', c: 'id', seq: 1 }])
      if (catalog('information_schema.columns', 'information_schema.COLUMNS'))
        return JSON.stringify([
          {
            t: 'documents',
            c: 'id',
            ty: 'integer',
            len: null,
            cls: 'signed_int',
            fill: 'engine_filled',
          },
          {
            t: 'documents',
            c: 'data',
            ty: pg ? 'jsonb' : 'json',
            len: null,
            cls: 'json',
            fill: 'required',
          },
        ])
      return JSON.stringify([{ q: 0, c0: '8101' }])
    },
  })
}

describe('JSON-column lookups render the engine text cast (scripted postgres jsonb / mysql json)', () => {
  const engines: readonly (DbConnection & { readonly engine: 'postgres' | 'mysql' })[] = [
    {
      engine: 'postgres',
      container: 'lab-pg',
      user: 'app',
      database: 'app',
      auth: { kind: 'container_local' },
    },
    {
      engine: 'mysql',
      container: 'lab-my',
      user: 'app',
      database: 'app',
      auth: { kind: 'container_local' },
    },
  ]
  const expected = {
    postgres: {
      exact: `CAST("data" AS text) COLLATE "C" = convert_from(decode('${HEX}', 'hex'), 'UTF8')`,
      contains: `strpos(CAST("data" AS text) COLLATE "C", convert_from(decode('${HEX}', 'hex'), 'UTF8')) > 0`,
      select: 'CAST("data" AS text)',
    },
    mysql: {
      exact: `CAST(CAST(\`data\` AS CHAR) AS BINARY) = CAST(X'${HEX}' AS BINARY)`,
      contains: `LOCATE(CAST(X'${HEX}' AS BINARY), CAST(CAST(\`data\` AS CHAR) AS BINARY)) > 0`,
      select: 'CAST(`data` AS CHAR)',
    },
  } as const
  for (const conn of engines)
    test(`${conn.engine}: exact, containment and select over a JSON column cast it to text`, async () => {
      const log: string[] = []
      const plant = scriptedJsonPlant(conn, log)
      const req = { table: 'documents', columns: ['data'], values: [M.nested] as const }
      const keys = [{ kind: 'keys', keys: ['8101'] }]
      assert.deepEqual(await plant.lookupKeys([req], signal), keys)
      const exactSql = log.at(-1)!
      assert.deepEqual(await plant.lookupContainingKeys([req], signal), keys)
      const containsSql = log.at(-1)!
      const select = {
        table: 'documents',
        keyColumn: 'id',
        key: '8101',
        columns: ['data'] as [string],
      }
      assert.deepEqual(await plant.selectRows([select], signal), [
        { kind: 'rows', rows: [['8101']] },
      ])
      const selectSql = log.at(-1)!
      const want = expected[conn.engine]
      assert.ok(exactSql.includes(want.exact), exactSql)
      assert.ok(containsSql.includes(want.contains), containsSql)
      assert.ok(selectSql.includes(want.select), selectSql)
      for (const sql of [exactSql, containsSql, selectSql]) {
        assert.ok(!sql.includes(M.nested), 'the marker rides hex-encoded, never spliced')
        assert.ok(!sql.toUpperCase().includes(' LIKE '), sql)
        assert.ok(!/(?:"data"|`data`) =/.test(sql), `no raw JSON-typed equality: ${sql}`)
      }
    })
})
