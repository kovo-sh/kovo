/**
 * `db-plant-text-key.ts` database-wide key grammar. Rung 1, hermetic, `$0`, < 5s (real SQLite via node:sqlite behind
 * the SANDBOX-RULE admission).
 *
 * An EMPTY table's text primary key has no row to shape its fresh key, so it inherits the structured grammar its
 * FK-connected same-key-name peers share (20-char `xid`, hyphenated / undashed uuid): an app decoding every key with
 * one grammar (`xid.FromString`) reads the planted row back. Unstructured key / value tables never veto; conflicting
 * structured FK peers keep the plant's own prefixed key (never guess), a table's own rows always win, and an empty
 * `uuid`-classed or declared-length column keeps its own shape (precedence: `db-plant-text-key-fk-component.test.ts`).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'
import { DatabaseSync } from 'node:sqlite'
import {
  createDbPlant,
  type DbColumnSchema,
  type DbInsertRequest,
  type DbPlantExecutor,
} from '../src/server/runtime/lab/db-plant.ts'
import { textKeyShapeOf } from '../src/server/runtime/lab/db-plant-text-key.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'

const signal = new AbortController().signal
const dir = mkdtempSync(join(tmpdir(), 'kovo-db-plant-db-wide-key-'))
after(() => rmSync(dir, { recursive: true, force: true }))

const ALPHABET = '0123456789abcdefghijklmnopqrstuv'
const XID = /^[0-9a-v]{20}$/
const UUID36 = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/
const PREFIXED = /^kovo_pk_[0-9a-f]{16}$/

/** Whether `s` decodes as an `xid` (mirrors `xid.FromString`: 20 base32hex chars, 4 zero pad bits). */
const decodesAsXid = (s: string): boolean => XID.test(s) && (ALPHABET.indexOf(s[19]!) & 0x0f) === 0

const XIDS = {
  orgA: '9m4e2mr0ui3e8a215n4g',
  orgB: 'cv9g6n2te1kb4q7e0lr0',
  alice: 'cv9g6n2te1kb4q7e0lsg',
}
const UUIDS = {
  orgA: '3f1c2b4a-9d8e-4f7a-b6c5-1e2d3c4b5a69',
  orgB: '4f1c2b4a-9d8e-4f7a-b6c5-1e2d3c4b5a69',
  alice: '5f1c2b4a-9d8e-4f7a-b6c5-1e2d3c4b5a69',
}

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

/** Two populated text-keyed tables (`ids`' grammar), one EMPTY text-keyed table, plus `extra` DDL / rows. */
let seq = 0
function lab(ids: typeof XIDS, extra = ''): string {
  const file = join(dir, `db-${seq++}.sqlite`)
  const db = new DatabaseSync(file)
  db.exec(`
    PRAGMA foreign_keys = ON;
    CREATE TABLE orgs (id TEXT NOT NULL PRIMARY KEY, name TEXT);
    CREATE TABLE users (id TEXT NOT NULL PRIMARY KEY, org_id TEXT NOT NULL REFERENCES orgs(id), email TEXT);
    CREATE TABLE approvals (id TEXT NOT NULL PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id),
      note TEXT NOT NULL);
    INSERT INTO orgs VALUES ('${ids.orgA}', 'a'), ('${ids.orgB}', 'b');
    INSERT INTO users VALUES ('${ids.alice}', '${ids.orgA}', 'alice@a.test');
    ${extra}
  `)
  db.close()
  return file
}

async function plantedPk(file: string, ids: typeof XIDS, table = 'approvals'): Promise<string> {
  const req: DbInsertRequest = {
    table,
    column: 'note',
    owner: { table: 'users', pk: ids.alice },
    scope: { kind: 'cross_tenant', tenantRoot: { table: 'orgs', pk: ids.orgA } },
  }
  const plant = createDbPlant({ engine: 'sqlite', container: 'lab-db', file }, sqliteExecutor)
  const [out] = await plant.insertOwned([req], signal)
  assert.equal(out?.kind, 'planted', JSON.stringify(out))
  if (out?.kind !== 'planted') throw new Error('unreachable')
  const stored = runSqlite(file, `SELECT id FROM ${table} WHERE id = '${out.canary.cell.pk}'`)
  assert.equal(stored, out.canary.cell.pk, 'the planted key is the stored key')
  return out.canary.cell.pk
}

describe('an empty text-keyed table inherits the database-wide key grammar', () => {
  test('unanimous xid tables: the empty table gets a valid 20-char xid', async () => {
    const pk = await plantedPk(lab(XIDS), XIDS)
    assert.ok(decodesAsXid(pk), pk)
  })

  test('unanimous hyphenated-uuid tables: the empty table gets an RFC 4122 uuid', async () => {
    assert.match(await plantedPk(lab(UUIDS), UUIDS), UUID36)
  })

  test('an isolated unstructured settings row never vetoes the xid FK component', async () => {
    const extra = `CREATE TABLE settings (id TEXT NOT NULL PRIMARY KEY, body TEXT);
      INSERT INTO settings VALUES ('app_system', 'x');`
    assert.ok(decodesAsXid(await plantedPk(lab(XIDS, extra), XIDS)))
  })

  test('xid and uuid FK peers disagree: the safe prefixed key, never a guessed grammar', async () => {
    const extra = `CREATE TABLE notes (id TEXT NOT NULL PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id), body TEXT);
      INSERT INTO notes VALUES ('${UUIDS.orgA}', '${XIDS.alice}', 'x');`
    assert.match(await plantedPk(lab(XIDS, extra), XIDS), PREFIXED)
  })

  test("a populated table keeps its own rows' grammar over the database-wide one", async () => {
    const extra = `CREATE TABLE posts (id TEXT NOT NULL PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id),
        note TEXT NOT NULL);
      INSERT INTO posts VALUES ('${UUIDS.orgA}', '${XIDS.alice}', 'hi');`
    assert.match(await plantedPk(lab(XIDS, extra), XIDS, 'posts'), UUID36)
  })
})

describe('textKeyShapeOf database-wide grammar precedence', () => {
  const col = (valueClass: 'text' | 'uuid', maxLength: number | null): DbColumnSchema => ({
    declaredType: valueClass === 'text' ? 'TEXT' : 'UUID',
    valueClass,
    maxLength,
    fill: 'required',
  })
  const empty = { lo: null, hi: null }

  test('own rows win; an empty column takes its declared length, then the fitting database-wide grammar', () => {
    const slug = { lo: 'user_alice', hi: 'user_bob' }
    assert.equal(textKeyShapeOf(col('text', null), slug, 'xid20'), 'prefixed')
    assert.equal(
      textKeyShapeOf(col('text', null), { lo: UUIDS.orgA, hi: UUIDS.orgB }, 'xid20'),
      'uuid36',
    )
    assert.equal(textKeyShapeOf(col('text', null), empty, 'xid20'), 'xid20')
    assert.equal(textKeyShapeOf(col('text', 20), empty, 'xid20'), 'xid20')
    assert.equal(textKeyShapeOf(col('text', 32), empty, 'xid20'), 'hex32', 'declared length first')
    assert.equal(
      textKeyShapeOf(col('text', 16), empty, 'xid20'),
      'prefixed',
      'an xid never overflows',
    )
    assert.equal(textKeyShapeOf(col('text', null), empty, null), 'prefixed')
    assert.equal(
      textKeyShapeOf(col('uuid', null), empty, 'xid20'),
      'uuid36',
      'a uuid column keeps uuid36',
    )
  })
})
