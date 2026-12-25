/**
 * Lab DB plant `insertOwned` on Postgres `uuid` / `jsonb` columns. Rung 1, hermetic, `$0`, < 5s.
 *
 * Postgres assigns a `text` expression into a `uuid` / `json` / `jsonb` column of an `INSERT ... SELECT` only through an
 * explicit cast (no assignment cast exists from text to them), so a bare hex text literal refuses every table whose
 * uuid primary key has no default and every required uuid / json column without a same-tenant sibling row.
 *
 * The Postgres-dialect SQL runs over node:sqlite with that typing rule emulated: the typed columns `CHECK` that the
 * stored value is not text-typed, and only an explicit `CAST(... AS UUID | JSON)` renders a non-text (`BLOB`) value.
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
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const signal = new AbortController().signal
const root = mkdtempSync(join(tmpdir(), 'kovo-db-plant-pg-typed-'))
after(() => rmSync(root, { recursive: true, force: true }))

const notText = (c: string): string => `CHECK (typeof(${c}) <> 'text')`

function seed(file: string): void {
  const db = new DatabaseSync(file, { enableForeignKeyConstraints: false })
  db.exec(`
    CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT NOT NULL);
    CREATE TABLE docs (id BLOB PRIMARY KEY ${notText('id')},
      user_id INTEGER NOT NULL REFERENCES users(id), body TEXT,
      meta BLOB NOT NULL ${notText('meta')}, ref BLOB NOT NULL ${notText('ref')});
    INSERT INTO users VALUES (1, 'alice@a.test'), (2, 'bob@b.test');
  `)
  db.close()
}

/** The Postgres catalog JSON of `seed`'s schema, classified as `PG_VALUE_CLASS` does (`uuid`, `jsonb` -> `json`). */
const CATALOG = {
  columns: [
    { t: 'users', c: 'id', ty: 'bigint', len: null, cls: 'signed_int', fill: 'engine_filled' },
    { t: 'users', c: 'email', ty: 'text', len: null, cls: 'text', fill: 'required' },
    { t: 'docs', c: 'id', ty: 'uuid', len: null, cls: 'uuid', fill: 'required' },
    { t: 'docs', c: 'user_id', ty: 'bigint', len: null, cls: 'signed_int', fill: 'required' },
    { t: 'docs', c: 'body', ty: 'text', len: null, cls: 'text', fill: 'nullable' },
    { t: 'docs', c: 'meta', ty: 'jsonb', len: null, cls: 'json', fill: 'required' },
    { t: 'docs', c: 'ref', ty: 'uuid', len: null, cls: 'uuid', fill: 'required' },
  ],
  primaryKeys: [
    { t: 'users', c: 'id', seq: 1 },
    { t: 'docs', c: 'id', seq: 1 },
  ],
  foreignKeys: [{ t: 'docs', k: 'user_fk', seq: 1, c: 'user_id', rt: 'users', rc: 'id' }],
}

/** Postgres-dialect SQL over node:sqlite: hex text literals stay text, explicit uuid / json casts become BLOB. */
const sqliteOfPostgres = (sql: string): string =>
  sql
    .replace(/convert_from\(decode\('([0-9a-f]*)', 'hex'\), 'UTF8'\)/g, "CAST(X'$1' AS TEXT)")
    .replace(/\b(FROM|UPDATE) ONLY /g, '$1 ')
    .replaceAll(' AS UUID)', ' AS BLOB)')
    .replaceAll(' AS JSON)', ' AS BLOB)')
    .replaceAll('COALESCE(json_agg(', 'COALESCE(json_group_array(')
    .replaceAll('json_build_object(', 'json_object(')
    .replaceAll("'[]'::json", "'[]'")
    .replaceAll(' COLLATE "C"', ' COLLATE BINARY')
    .replaceAll(' COLLATE "default"', '')

function pgExec(file: string): DbPlantExecutor {
  return {
    async run(argv) {
      assertSandboxRuleArgv(argv, 'lab')
      if (argv[0] === 'ps') return 'ctr-pg'
      if (argv[0] === 'inspect')
        return JSON.stringify(['/lab-db-1', ['POSTGRES_USER=app', 'POSTGRES_DB=app'], '/'])
      assert.ok(argv.includes('psql'), JSON.stringify(argv))
      const sql = argv.at(-1)!.replace(/^--command=/, '')
      if (sql.includes('pg_index')) return '[]'
      if (sql.includes("contype = 'f'")) return JSON.stringify(CATALOG.foreignKeys)
      if (sql.includes("contype = 'p'")) return JSON.stringify(CATALOG.primaryKeys)
      if (sql.includes('attisdropped')) return JSON.stringify(CATALOG.columns)
      const db = new DatabaseSync(file)
      try {
        const lite = sqliteOfPostgres(sql)
        if (!lite.startsWith('SELECT')) {
          db.exec(lite)
          return ''
        }
        return String(Object.values(db.prepare(lite).get() ?? {})[0] ?? '')
      } finally {
        db.close()
      }
    },
  }
}

const PG: DbConnection = {
  engine: 'postgres',
  container: 'ctr-pg',
  user: 'app',
  database: 'app',
  auth: { kind: 'password_env', password: 'lab-only' },
}

describe('DbPlant.insertOwned Postgres uuid / json fills', () => {
  test('a default-less uuid key and sibling-less uuid / jsonb columns are filled with typed casts', async () => {
    const file = join(root, 'typed.db')
    seed(file)
    const alice = { table: 'users', pk: '1' }
    const plant = createDbPlant(PG, pgExec(file))
    const [out] = await plant.insertOwned(
      [
        {
          table: 'docs',
          column: 'body',
          owner: alice,
          scope: { kind: 'cross_tenant', tenantRoot: alice },
        },
      ],
      signal,
    )
    assert.equal(out?.kind, 'planted', JSON.stringify(out))
    if (out?.kind !== 'planted') return
    const db = new DatabaseSync(file)
    const row = db
      .prepare(
        'SELECT CAST(id AS TEXT) AS id, user_id, body, CAST(meta AS TEXT) AS meta, CAST(ref AS TEXT) AS ref FROM docs',
      )
      .get()
    db.close()
    const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/
    assert.match(String(row?.['id']), uuid)
    assert.equal(row?.['id'], out.canary.cell.pk)
    assert.match(String(row?.['ref']), uuid)
    assert.equal(row?.['meta'], '{}')
    assert.equal(row?.['user_id'], 1)
    assert.equal(row?.['body'], out.canary.plaintext)
  })
})
