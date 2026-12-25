/**
 * Lab DB plant `insertOwned`: engine-filled columns (GENERATED, defaulted) are never sibling-copied. Rung 1, hermetic,
 * `$0`, < 5s.
 *
 * A Postgres / MySQL GENERATED ALWAYS column is nullable-looking in the catalog (no NOT NULL, no default), so a planner
 * that copies every optional cell from a same-tenant sibling names it in the INSERT and the engine refuses the row
 * (`cannot insert a non-DEFAULT value into column`): the plant then refuses `insert_rejected`. A defaulted creation
 * timestamp or initial enum state copied verbatim from the (oldest) sibling also back-dates / re-states the fresh row.
 * The catalog's `fill` verdict (`engine_filled`) keeps both out of the INSERT; a nullable cell still copies.
 *
 * The Postgres-dialect SQL runs over node:sqlite, which refuses naming a generated column exactly as Postgres does.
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
const root = mkdtempSync(join(tmpdir(), 'kovo-db-plant-engine-filled-'))
after(() => rmSync(root, { recursive: true, force: true }))

const SCHEMA = `
  CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT NOT NULL);
  CREATE TABLE docs (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id),
    body TEXT,
    title TEXT,
    title_upper TEXT GENERATED ALWAYS AS (upper(title)) STORED,
    status TEXT NOT NULL DEFAULT 'draft',
    created_at TEXT DEFAULT '2099-01-01'
  );
  INSERT INTO users VALUES (1, 'alice@a.test'), (2, 'bob@b.test');
  INSERT INTO docs (id, user_id, body, title, status, created_at)
    VALUES (1, 1, 'sibling body', 'quarterly', 'archived', '2001-01-01');
`

function seed(file: string): void {
  const db = new DatabaseSync(file, { enableForeignKeyConstraints: false })
  db.exec(SCHEMA)
  db.close()
}

/** The Postgres catalog JSON of `SCHEMA` as `PG_FILL` classifies it (the generated column is `engine_filled`). */
const CATALOG = {
  columns: [
    { t: 'users', c: 'id', ty: 'bigint', len: null, cls: 'signed_int', fill: 'engine_filled' },
    { t: 'users', c: 'email', ty: 'text', len: null, cls: 'text', fill: 'required' },
    { t: 'docs', c: 'id', ty: 'bigint', len: null, cls: 'signed_int', fill: 'engine_filled' },
    { t: 'docs', c: 'user_id', ty: 'bigint', len: null, cls: 'signed_int', fill: 'required' },
    { t: 'docs', c: 'body', ty: 'text', len: null, cls: 'text', fill: 'nullable' },
    { t: 'docs', c: 'title', ty: 'text', len: null, cls: 'text', fill: 'nullable' },
    { t: 'docs', c: 'title_upper', ty: 'text', len: null, cls: 'text', fill: 'engine_filled' },
    { t: 'docs', c: 'status', ty: 'USER-DEFINED', len: null, cls: 'enum', fill: 'engine_filled' },
    {
      t: 'docs',
      c: 'created_at',
      ty: 'timestamp',
      len: null,
      cls: 'temporal',
      fill: 'engine_filled',
    },
  ],
  primaryKeys: [
    { t: 'users', c: 'id', seq: 1 },
    { t: 'docs', c: 'id', seq: 1 },
  ],
  foreignKeys: [{ t: 'docs', k: 'user_fk', seq: 1, c: 'user_id', rt: 'users', rc: 'id' }],
}

/** Postgres-dialect SQL over node:sqlite (hex text literals, JSON aggregation, collations). */
const sqliteOfPostgres = (sql: string): string =>
  sql
    .replace(/convert_from\(decode\('([0-9a-f]*)', 'hex'\), 'UTF8'\)/g, "CAST(X'$1' AS TEXT)")
    .replace(/\b(FROM|UPDATE) ONLY /g, '$1 ')
    .replaceAll('COALESCE(json_agg(', 'COALESCE(json_group_array(')
    .replaceAll('json_build_object(', 'json_object(')
    .replaceAll("'[]'::json", "'[]'")
    .replaceAll(' COLLATE "C"', ' COLLATE BINARY')
    .replaceAll(' COLLATE "default"', '')

function pgExec(file: string, statements: string[]): DbPlantExecutor {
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
          statements.push(lite)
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

describe('DbPlant.insertOwned engine-filled columns', () => {
  test('a GENERATED column and defaulted timestamp / enum stay engine-filled; a nullable cell copies the sibling', async () => {
    const file = join(root, 'generated.db')
    seed(file)
    const statements: string[] = []
    const alice = { table: 'users', pk: '1' }
    const plant = createDbPlant(PG, pgExec(file, statements))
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
    const insert = statements.find(s => s.startsWith('INSERT INTO "docs"'))
    assert.ok(insert !== undefined, JSON.stringify(statements))
    for (const engineOwned of ['"title_upper"', '"status"', '"created_at"'])
      assert.ok(!insert.includes(engineOwned), `${engineOwned} named in ${insert}`)
    const db = new DatabaseSync(file)
    const row = db.prepare('SELECT * FROM docs WHERE CAST(id AS TEXT) = ?').get(out.canary.cell.pk)
    db.close()
    assert.equal(row?.['body'], out.canary.plaintext)
    assert.equal(row?.['user_id'], 1)
    assert.equal(row?.['title'], 'quarterly')
    assert.equal(row?.['title_upper'], 'QUARTERLY')
    assert.equal(row?.['status'], 'draft')
    assert.equal(row?.['created_at'], '2099-01-01')
  })

  test('sqlite introspection: a default or rowid alias is engine-filled, NOT NULL required, else nullable', async () => {
    const file = join(root, 'introspect.db')
    seed(file)
    const conn: DbConnection = { engine: 'sqlite', container: 'lab-db', file }
    const plant = createDbPlant(conn, {
      async run(argv) {
        assertSandboxRuleArgv(argv, 'lab')
        const db = new DatabaseSync(argv.at(-2)!)
        try {
          return String(Object.values(db.prepare(argv.at(-1)!).get() ?? {})[0] ?? '')
        } finally {
          db.close()
        }
      },
    })
    const docs = (await plant.introspect(signal)).tables.get('docs')!
    const fills = Object.fromEntries([...docs.columns].map(([name, c]) => [name, c.fill]))
    assert.deepEqual(fills, {
      id: 'engine_filled',
      user_id: 'required',
      body: 'nullable',
      title: 'nullable',
      status: 'engine_filled',
      created_at: 'engine_filled',
    })
  })
})
