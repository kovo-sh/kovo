/**
 * `DbPlant.insertOwned` walks the INSERTED row's own outbound FK closure before recording a planted canary: the engine
 * fills every column the INSERT omits (DEFAULT, trigger), so an owner row that sits under one tenant root proves
 * nothing about the new row. A defaulted FK reaching another tenant root refuses with `multi_tenant_closure` and the
 * canary is never recorded (real SQLite via node:sqlite behind the SANDBOX-RULE admission). The defaulted FK is a text
 * key here: an integer / uuid default naming an existing key is rolled back earlier (`default_attached_key`, covered by
 * the sibling-fill suite below).
 *
 * Required non-key columns are filled from a same-tenant sibling row (verbatim, so a real app-valid polarity such as
 * `is_private = 1` survives); sibling-less signed integers take a fresh negative value, a sibling-less boolean /
 * short-text polarity refuses as `insert_unsatisfiable` (never guessed), and a fresh row whose omitted DEFAULT-filled
 * integer lands on an existing primary key is deleted and refused (`default_attached_key`).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import { DatabaseSync } from 'node:sqlite'
import {
  createDbPlant,
  type DbConnection,
  type DbInsertRequest,
  type DbPlantExecutor,
} from '../src/server/runtime/lab/db-plant.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { printedRows } from './helpers/fake-sqlite3-cli.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'

const signal = new AbortController().signal
const dir = mkdtempSync(join(tmpdir(), 'kovo-db-plant-insert-'))
after(() => rmSync(dir, { recursive: true, force: true }))

const sqliteExecutor: DbPlantExecutor = {
  async run(argv) {
    assertSandboxRuleArgv(argv, 'lab')
    const sql = argv.at(-1)!
    const db = new DatabaseSync(argv.at(-2)!)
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
  listSqliteFiles: noSqliteSearch,
  readSession: HERMETIC_READS,
}

function seed(file: string, projectDefault: string): void {
  const db = new DatabaseSync(file)
  db.exec(`
    PRAGMA foreign_keys = ON;
    CREATE TABLE tenants (id INTEGER PRIMARY KEY, name TEXT);
    CREATE TABLE projects (code TEXT PRIMARY KEY, tenant_id INTEGER REFERENCES tenants(id), title TEXT);
    CREATE TABLE notes (
      id INTEGER PRIMARY KEY,
      tenant_id INTEGER REFERENCES tenants(id),
      project_code TEXT DEFAULT '${projectDefault}' REFERENCES projects(code),
      body TEXT
    );
    INSERT INTO tenants VALUES (1, 'alpha'), (2, 'beta');
    INSERT INTO projects VALUES ('p-alpha', 1, 'alpha'), ('p-beta', 2, 'beta');
  `)
  db.close()
}

function count(file: string): number {
  const db = new DatabaseSync(file)
  try {
    const row = db.prepare('SELECT count(*) AS n FROM notes').get() as { n: number }
    return row.n
  } finally {
    db.close()
  }
}

const owner = { table: 'tenants', pk: '1' }
const request = {
  table: 'notes',
  column: 'body',
  owner,
  scope: { kind: 'cross_tenant', tenantRoot: owner },
} as const

describe('DbPlant.insertOwned closure of the inserted row', () => {
  it('refuses a fresh row whose DEFAULT-filled non-owner FK reaches another tenant root (never recorded)', async () => {
    const file = join(dir, 'spans.sqlite')
    seed(file, 'p-beta')
    const conn: DbConnection = { engine: 'sqlite', container: 'lab-db', file }
    const [out] = await createDbPlant(conn, sqliteExecutor).insertOwned([request], signal)
    assert.deepEqual(out, { kind: 'refused', reason: 'multi_tenant_closure' })
    assert.equal(count(file), 1, 'the INSERT ran; only the closure walk of the new row refuses it')
  })

  it('plants when the DEFAULT-filled non-owner FK stays under the owner tenant root', async () => {
    const file = join(dir, 'same.sqlite')
    seed(file, 'p-alpha')
    const conn: DbConnection = { engine: 'sqlite', container: 'lab-db', file }
    const [out] = await createDbPlant(conn, sqliteExecutor).insertOwned([request], signal)
    assert.equal(out?.kind, 'planted', JSON.stringify(out))
  })
})

let seq = 0
function lab(schema: string): { file: string; conn: DbConnection } {
  const file = join(dir, `db-${seq++}.sqlite`)
  const db = new DatabaseSync(file)
  db.exec(`PRAGMA foreign_keys = ON;
    CREATE TABLE tenants (id INTEGER PRIMARY KEY, name TEXT);
    INSERT INTO tenants VALUES (1, 'alpha'), (2, 'beta');
    ${schema}`)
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

const insertFor = (tenant: string, table: string): DbInsertRequest => {
  const owner = { table: 'tenants', pk: tenant }
  return { table, column: 'body', owner, scope: { kind: 'cross_tenant', tenantRoot: owner } }
}

const DOCS = `CREATE TABLE docs (id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL REFERENCES tenants(id),
  is_private BOOLEAN NOT NULL, status VARCHAR(8) NOT NULL, body TEXT, created_at DATETIME NOT NULL);`

describe('DbPlant.insertOwned sibling-row template fills and post-insert key guard', () => {
  it('reads engine-attested value classes (INT signed, DATETIME temporal as residual debt, BOOLEAN boolean)', async () => {
    const { conn } = lab(DOCS)
    const docs = (await createDbPlant(conn, sqliteExecutor).introspect(signal)).tables.get('docs')!
    assert.deepEqual(
      [...docs.columns].map(([n, c]) => [n, c.valueClass]),
      [
        ['id', 'signed_int'],
        ['tenant_id', 'signed_int'],
        ['is_private', 'boolean'],
        ['status', 'text'],
        ['body', 'text'],
        ['created_at', 'temporal'],
      ],
    )
  })

  it("copies the same tenant's sibling polarity verbatim, never another tenant's", async () => {
    const { file, conn } = lab(`${DOCS}
      INSERT INTO docs VALUES (7, 1, 1, 'active', 'a', '2026-01-01'), (8, 2, 0, 'closed', 'b', '2026-01-01');`)
    const outs = await createDbPlant(conn, sqliteExecutor).insertOwned(
      [insertFor('1', 'docs'), insertFor('2', 'docs')],
      signal,
    )
    assert.deepEqual(
      outs.map(o => o.kind),
      ['planted', 'planted'],
      JSON.stringify(outs),
    )
    const fresh = rows(
      file,
      "SELECT tenant_id, is_private, status FROM docs WHERE body LIKE 'kovo_tc_%' ORDER BY tenant_id",
    )
    assert.deepEqual(
      fresh.map(r => [r['tenant_id'], r['is_private'], r['status']]),
      [
        [1, 1, 'active'],
        [2, 0, 'closed'],
      ],
    )
  })

  it('skips a sibling whose own closure reaches another tenant root', async () => {
    const { file, conn } = lab(`
      CREATE TABLE folders (id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL REFERENCES tenants(id));
      CREATE TABLE items (id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL REFERENCES tenants(id),
        folder_id INTEGER REFERENCES folders(id), shared BOOLEAN NOT NULL, body TEXT);
      INSERT INTO folders VALUES (5, 2);
      INSERT INTO items VALUES (1, 1, 5, 1, 'x'), (2, 1, NULL, 0, 'y');`)
    const [out] = await createDbPlant(conn, sqliteExecutor).insertOwned(
      [insertFor('1', 'items')],
      signal,
    )
    assert.equal(out?.kind, 'planted', JSON.stringify(out))
    const [fresh] = rows(file, "SELECT shared FROM items WHERE body LIKE 'kovo_tc_%'")
    assert.equal(
      fresh?.['shared'],
      0,
      'the multi-tenant sibling 1 is skipped; sibling 2 is the template',
    )
  })

  it('refuses a sibling-less boolean / short-text polarity as insert_unsatisfiable (nothing written)', async () => {
    const { file, conn } = lab(
      `${DOCS} INSERT INTO docs VALUES (8, 2, 0, 'closed', 'b', '2026-01-01');`,
    )
    const [out] = await createDbPlant(conn, sqliteExecutor).insertOwned(
      [insertFor('1', 'docs')],
      signal,
    )
    assert.deepEqual(out, { kind: 'refused', reason: 'insert_unsatisfiable' })
    assert.equal(rows(file, 'SELECT count(*) AS n FROM docs')[0]?.['n'], 1)
  })

  it('fills sibling-less signed integers (non-rowid key included) with fresh negative values', async () => {
    const { file, conn } = lab(`CREATE TABLE counters (id BIGINT PRIMARY KEY,
      tenant_id INTEGER NOT NULL REFERENCES tenants(id), weight INTEGER NOT NULL, body TEXT);`)
    const [out] = await createDbPlant(conn, sqliteExecutor).insertOwned(
      [insertFor('1', 'counters')],
      signal,
    )
    assert.equal(out?.kind, 'planted', JSON.stringify(out))
    const [fresh] = rows(file, 'SELECT id, weight FROM counters')
    assert.ok(Number(fresh?.['id']) < 0 && Number(fresh?.['weight']) < 0, JSON.stringify(fresh))
    assert.equal(out?.kind === 'planted' && out.canary.cell.pk, String(fresh?.['id']))
  })

  it('gives a text key a short fresh key that fits, and refuses one too short for it', async () => {
    const { file, conn } = lab(`
      CREATE TABLE tags (code VARCHAR(30) PRIMARY KEY, tenant_id INTEGER NOT NULL REFERENCES tenants(id), body TEXT);
      CREATE TABLE stubs (code VARCHAR(20) PRIMARY KEY, tenant_id INTEGER NOT NULL REFERENCES tenants(id), body TEXT);`)
    const outs = await createDbPlant(conn, sqliteExecutor).insertOwned(
      [insertFor('1', 'tags'), insertFor('1', 'stubs')],
      signal,
    )
    assert.equal(outs[0]?.kind, 'planted', JSON.stringify(outs[0]))
    assert.match(String(rows(file, 'SELECT code FROM tags')[0]?.['code']), /^kovo_pk_[0-9a-f]{16}$/)
    assert.deepEqual(outs[1], { kind: 'refused', reason: 'insert_unsatisfiable' })
  })

  it('deletes and refuses a fresh row whose omitted DEFAULT integer names an existing primary key', async () => {
    const schema = (dflt: number) => `
      CREATE TABLE boards (id INTEGER PRIMARY KEY, title TEXT);
      INSERT INTO boards VALUES (40, 'shared');
      CREATE TABLE cards (id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL REFERENCES tenants(id),
        board_id INTEGER DEFAULT ${dflt}, body TEXT);`
    const attached = lab(schema(40))
    const [out] = await createDbPlant(attached.conn, sqliteExecutor).insertOwned(
      [insertFor('1', 'cards')],
      signal,
    )
    assert.deepEqual(out, { kind: 'refused', reason: 'default_attached_key' })
    assert.equal(
      rows(attached.file, 'SELECT count(*) AS n FROM cards')[0]?.['n'],
      0,
      'the fresh row is rolled back',
    )
    const clean = lab(schema(4000))
    const [twin] = await createDbPlant(clean.conn, sqliteExecutor).insertOwned(
      [insertFor('1', 'cards')],
      signal,
    )
    assert.equal(twin?.kind, 'planted', JSON.stringify(twin))
  })
})
