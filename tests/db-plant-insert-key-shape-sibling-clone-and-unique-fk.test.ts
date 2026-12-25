/**
 * Lab DB plant `insertOwned` rows an ORM-backed app can read back. Rung 1, hermetic, `$0`, < 5s (real SQLite via
 * node:sqlite behind the SANDBOX-RULE admission; the Postgres catalog / SQL path over node:sqlite).
 *
 * 1. A text primary key takes the shape the table's existing keys share: a `CHAR(32)` table of undashed uuids gets a
 *    fresh 32-hex uuid (never `kovo_pk_<16hex>`, which an app's uuid type decoder rejects), a hyphenated-uuid table an
 *    RFC 4122 uuid; a table of other text keys, or an empty one (no existing key, no grammar to keep), takes the
 *    plant's own prefixed key.
 * 2. Optional non-key columns are copied from a same-tenant sibling row (a JSON blob, a boolean, an instant, free
 *    text), so a response model that defaults them never meets NULL; UNIQUE columns stay engine-filled, a copied cell
 *    holding an earlier plant's canary takes this row's canary, and a sibling-less table leaves them NULL.
 * 3. A table whose owner FK is alone a UNIQUE key (a 1:1 per-tenant settings row) and that already holds the owner's
 *    row refuses as `unique_fk_1to1` without any INSERT; an owner with no row yet is planted.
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
  type DbInsertRequest,
  type DbPlantExecutor,
  type DbRowRef,
} from '../src/server/runtime/lab/db-plant.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'

const signal = new AbortController().signal
const dir = mkdtempSync(join(tmpdir(), 'kovo-db-plant-key-shape-'))
after(() => rmSync(dir, { recursive: true, force: true }))

const HEX32 = /^[0-9a-f]{32}$/
const PREFIXED = /^kovo_pk_[0-9a-f]{16}$/
const UUID36 = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/
const GROUP_A = 'aa'.repeat(16)
const GROUP_B = 'bb'.repeat(16)
const ALICE = 'a1'.repeat(16)

function runSqlite(file: string, sql: string): string {
  const db = new DatabaseSync(file)
  try {
    if (!sql.startsWith('SELECT')) {
      db.exec(sql)
      return ''
    }
    return String(Object.values(db.prepare(sql).get() ?? {})[0] ?? '')
  } finally {
    db.close()
  }
}

const sqliteExecutor: DbPlantExecutor = {
  async run(argv) {
    assertSandboxRuleArgv(argv, 'lab')
    return runSqlite(argv.at(-2)!, argv.at(-1)!)
  },
}

/** A uuid-keyed app schema: groups own users and 1:1 preferences, users own recipes. */
const SCHEMA = `
  PRAGMA foreign_keys = ON;
  CREATE TABLE groups (id CHAR(32) NOT NULL PRIMARY KEY, name TEXT);
  CREATE TABLE users (id CHAR(32) NOT NULL PRIMARY KEY, group_id CHAR(32) NOT NULL REFERENCES groups(id),
    email TEXT);
  CREATE TABLE group_preferences (id CHAR(32) NOT NULL PRIMARY KEY,
    group_id CHAR(32) NOT NULL UNIQUE REFERENCES groups(id), theme TEXT, private_group BOOLEAN);
  CREATE TABLE recipes (id CHAR(32) NOT NULL PRIMARY KEY, user_id CHAR(32) NOT NULL REFERENCES users(id),
    name TEXT NOT NULL, description TEXT, settings JSON, is_public BOOLEAN, rating INTEGER,
    created_at DATETIME, slug VARCHAR(64) UNIQUE, note TEXT);
  CREATE TABLE comments (id VARCHAR(36) NOT NULL PRIMARY KEY, user_id CHAR(32) NOT NULL REFERENCES users(id),
    body TEXT);
  CREATE TABLE tags (code TEXT NOT NULL PRIMARY KEY, user_id CHAR(32) NOT NULL REFERENCES users(id), body TEXT);
  CREATE TABLE shopping_lists (id CHAR(32) NOT NULL PRIMARY KEY, user_id CHAR(32) NOT NULL REFERENCES users(id),
    body TEXT);
  INSERT INTO groups VALUES ('${GROUP_A}', 'home'), ('${GROUP_B}', 'other');
  INSERT INTO users VALUES ('${ALICE}', '${GROUP_A}', 'alice@a.test');
  INSERT INTO group_preferences VALUES ('${'c1'.repeat(16)}', '${GROUP_A}', 'dark', 0);
  INSERT INTO comments VALUES ('0f0e0d0c-0b0a-4908-8706-050403020100', '${ALICE}', 'hi');
  INSERT INTO tags VALUES ('tag-1', '${ALICE}', 'x');
`

let seq = 0
function lab(extra = ''): { file: string; conn: DbConnection } {
  const file = join(dir, `db-${seq++}.sqlite`)
  const db = new DatabaseSync(file)
  db.exec(`${SCHEMA}${extra}`)
  db.close()
  return { file, conn: { engine: 'sqlite', container: 'lab-db', file } }
}

function rows(file: string, sql: string): Record<string, unknown>[] {
  const db = new DatabaseSync(file)
  try {
    return db.prepare(sql).all() as Record<string, unknown>[]
  } finally {
    db.close()
  }
}

const under = (
  owner: DbRowRef,
  table: string,
  column: string,
  root: DbRowRef,
): DbInsertRequest => ({
  table,
  column,
  owner,
  scope: { kind: 'cross_tenant', tenantRoot: root },
})
const alice = { table: 'users', pk: ALICE }
const groupA = { table: 'groups', pk: GROUP_A }
const groupB = { table: 'groups', pk: GROUP_B }

describe('insertOwned text primary keys take the grammar of the existing ones', () => {
  test('undashed-uuid, hyphenated-uuid, other-text and empty CHAR(32) tables', async () => {
    const { file, conn } = lab(
      `INSERT INTO recipes (id, user_id, name) VALUES ('${'d1'.repeat(16)}', '${ALICE}', 'soup');`,
    )
    const out = await createDbPlant(conn, sqliteExecutor).insertOwned(
      [
        under(alice, 'recipes', 'name', groupA),
        under(alice, 'comments', 'body', groupA),
        under(alice, 'tags', 'body', groupA),
        under(alice, 'shopping_lists', 'body', groupA),
      ],
      signal,
    )
    const pks = out.map(o => (o.kind === 'planted' ? o.canary.cell.pk : `refused:${o.reason}`))
    assert.match(pks[0]!, HEX32, 'undashed uuid rows: a 32-hex key')
    assert.match(pks[1]!, UUID36, 'hyphenated uuid rows: an RFC 4122 key')
    assert.match(pks[2]!, PREFIXED, 'other text keys: the prefixed key')
    assert.match(pks[3]!, PREFIXED, 'an empty table: never guessed from its declared length')
    const stored = rows(file, `SELECT id FROM recipes WHERE id = '${pks[0]}'`)
    assert.equal(stored.length, 1, 'the planted key is the stored key')
  })
})

describe('insertOwned copies optional columns from a same-tenant sibling row', () => {
  test('JSON / boolean / instant / text cells are copied; UNIQUE and integer cells stay engine-filled', async () => {
    const prior = `kovo_tc_${'9'.repeat(32)}`
    const { file, conn } = lab(`
      INSERT INTO recipes VALUES ('${'d1'.repeat(16)}', '${ALICE}', 'soup', 'hot soup', '{"servings":2}', 1, 5,
        '2026-01-02 03:04:05', 'soup', '${prior}');
    `)
    const [out] = await createDbPlant(conn, sqliteExecutor).insertOwned(
      [under(alice, 'recipes', 'name', groupA)],
      signal,
    )
    assert.equal(out?.kind, 'planted', JSON.stringify(out))
    if (out?.kind !== 'planted') return
    const [row] = rows(file, `SELECT * FROM recipes WHERE id = '${out.canary.cell.pk}'`)
    assert.equal(row?.['name'], out.canary.plaintext)
    assert.equal(row?.['description'], 'hot soup')
    assert.equal(row?.['settings'], '{"servings":2}')
    assert.equal(row?.['is_public'], 1)
    assert.equal(row?.['created_at'], '2026-01-02 03:04:05')
    assert.equal(row?.['slug'], null, 'a UNIQUE column is never copied (it would collide)')
    assert.equal(row?.['rating'], null, 'an integer cell may be a soft reference: never copied')
    assert.equal(
      row?.['note'],
      out.canary.plaintext,
      "an earlier plant's canary is never duplicated",
    )
    assert.equal(rows(file, `SELECT id FROM recipes WHERE note = '${prior}'`).length, 1)
  })

  test('a sibling of another owner is never the template; sibling-less optional cells stay NULL', async () => {
    const { file, conn } = lab(`
      INSERT INTO users VALUES ('${'b2'.repeat(16)}', '${GROUP_B}', 'bob@b.test');
      INSERT INTO recipes (id, user_id, name, description, is_public)
        VALUES ('${'e1'.repeat(16)}', '${'b2'.repeat(16)}', 'bob soup', 'bob only', 1);
    `)
    const [out] = await createDbPlant(conn, sqliteExecutor).insertOwned(
      [under(alice, 'recipes', 'name', groupA)],
      signal,
    )
    assert.equal(out?.kind, 'planted', JSON.stringify(out))
    if (out?.kind !== 'planted') return
    const [row] = rows(file, `SELECT * FROM recipes WHERE id = '${out.canary.cell.pk}'`)
    assert.equal(row?.['description'], null)
    assert.equal(row?.['is_public'], null)
  })
})

describe('insertOwned never adds a second row to a 1:1 owner table', () => {
  test('UNIQUE(group_id) with the owner row present refuses; an owner without one is planted', async () => {
    const { file, conn } = lab()
    const plant = createDbPlant(conn, sqliteExecutor)
    const graph = await plant.introspect(signal)
    assert.deepEqual(graph.tables.get('group_preferences')!.uniqueKeys, [['group_id']])
    assert.deepEqual(graph.tables.get('recipes')!.uniqueKeys, [['slug']])
    const [held, fresh] = await plant.insertOwned(
      [
        under(groupA, 'group_preferences', 'theme', groupA),
        under(groupB, 'group_preferences', 'theme', groupB),
      ],
      signal,
    )
    assert.deepEqual(held, { kind: 'refused', reason: 'unique_fk_1to1' })
    assert.equal(fresh?.kind, 'planted', JSON.stringify(fresh))
    if (fresh?.kind === 'planted') assert.match(fresh.canary.cell.pk, HEX32)
    const prefs = rows(file, 'SELECT group_id FROM group_preferences ORDER BY group_id')
    assert.deepEqual(
      prefs.map(r => r['group_id']),
      [GROUP_A, GROUP_B],
      'exactly one preferences row per group',
    )
  })
})

/** Postgres-dialect SQL over node:sqlite (hex text literals, JSON aggregates). */
const sqliteOfPostgres = (sql: string): string =>
  sql
    .replace(/convert_from\(decode\('([0-9a-f]*)', 'hex'\), 'UTF8'\)/g, "CAST(X'$1' AS TEXT)")
    .replace(/\b(FROM|UPDATE) ONLY /g, '$1 ')
    .replaceAll('COALESCE(json_agg(', 'COALESCE(json_group_array(')
    .replaceAll('json_build_object(', 'json_object(')
    .replaceAll("'[]'::json", "'[]'")
    .replaceAll(' COLLATE "C"', ' COLLATE BINARY')
    .replaceAll(' COLLATE "default"', '')

const PG_CATALOG = {
  columns: [
    ['groups', 'id', 'bpchar', 32, 'text', true],
    ['groups', 'name', 'text', null, 'text', false],
    ['group_preferences', 'id', 'bpchar', 32, 'text', true],
    ['group_preferences', 'group_id', 'bpchar', 32, 'text', true],
    ['group_preferences', 'theme', 'text', null, 'text', false],
    ['group_preferences', 'private_group', 'bool', null, 'boolean', false],
  ].map(([t, c, ty, len, cls, req]) => ({
    t,
    c,
    ty,
    len,
    cls,
    fill: req ? 'required' : 'nullable',
  })),
  primaryKeys: [
    { t: 'groups', c: 'id', seq: 1 },
    { t: 'group_preferences', c: 'id', seq: 1 },
  ],
  foreignKeys: [
    { t: 'group_preferences', k: 'gp_fk', seq: 1, c: 'group_id', rt: 'groups', rc: 'id' },
  ],
  uniqueKeys: [{ t: 'group_preferences', k: 'gp_group_key', seq: 1, c: 'group_id' }],
}

describe('Postgres: pg_index unique keys feed the 1:1 guard and the key shape', () => {
  test('the catalog reads unique non-primary plain-column indexes; the 1:1 table refuses, the fresh one plants', async () => {
    const { file } = lab()
    const catalogSql: string[] = []
    const exec: DbPlantExecutor = {
      async run(argv) {
        assertSandboxRuleArgv(argv, 'lab')
        assert.ok(argv.includes('psql'), JSON.stringify(argv))
        const sql = argv.at(-1)!.replace(/^--command=/, '')
        if (sql.includes('pg_index')) {
          catalogSql.push(sql)
          return JSON.stringify(PG_CATALOG.uniqueKeys)
        }
        if (sql.includes("contype = 'f'")) return JSON.stringify(PG_CATALOG.foreignKeys)
        if (sql.includes("contype = 'p'")) return JSON.stringify(PG_CATALOG.primaryKeys)
        if (sql.includes('attisdropped')) return JSON.stringify(PG_CATALOG.columns)
        return runSqlite(file, sqliteOfPostgres(sql))
      },
    }
    const conn: DbConnection = {
      engine: 'postgres',
      container: 'lab-db',
      user: 'app',
      database: 'app',
      auth: { kind: 'container_local' },
    }
    const [held, fresh] = await createDbPlant(conn, exec).insertOwned(
      [
        under(groupA, 'group_preferences', 'theme', groupA),
        under(groupB, 'group_preferences', 'theme', groupB),
      ],
      signal,
    )
    const [sql] = catalogSql
    for (const clause of [
      'i.indisunique',
      'NOT i.indisprimary',
      'i.indexprs IS NULL',
      'i.indnkeyatts',
    ])
      assert.ok(sql?.includes(clause), `${clause} in ${sql}`)
    assert.deepEqual(held, { kind: 'refused', reason: 'unique_fk_1to1' })
    assert.equal(fresh?.kind, 'planted', JSON.stringify(fresh))
    if (fresh?.kind === 'planted') assert.match(fresh.canary.cell.pk, HEX32)
    assert.equal(rows(file, 'SELECT id FROM group_preferences').length, 2)
  })
})
