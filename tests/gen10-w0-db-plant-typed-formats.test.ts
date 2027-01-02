/**
 * Format-preserving typed marker columns (`db-plant-insert.ts`). Rung 1, hermetic, `$0`, < 5s.
 *
 * A marker column whose engine constraint rejects the `kovo_tc_` token (an email / slug CHECK), or whose engine type is
 * `uuid` / `json`, previously refused (`insert_rejected` / `column_not_text`). The plant now lays the SAME fresh CSPRNG
 * draw out in the kernel mint grammar (`slug`, `email`, v4 `uuid`) or as a JSON string literal, and a text column moves
 * to its next layout ONLY when the engine itself rejects the row. Clean twins: an unplantable constraint still refuses
 * with no row written, a non-text / non-uuid / non-json column still refuses before any write, and a bare-slug canary
 * a sibling row holds is never copied into a second row.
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
import { mintFormattedCanary } from '../src/server/runtime/lab/db-plant-insert.ts'
import { locateDbCanaries } from '../src/server/runtime/lab/db-row-canary-locate.ts'
import { formattedCanaryFormatOf } from '../src/server/kernel/support/formatted-canary-custody.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { printedRows, runFakeSqlite3Cli } from './helpers/fake-sqlite3-cli.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'

const signal = new AbortController().signal
const dir = mkdtempSync(join(tmpdir(), 'kovo-db-plant-typed-'))
after(() => rmSync(dir, { recursive: true, force: true }))

const sqliteExecutor: DbPlantExecutor = {
  async run(argv) {
    assertSandboxRuleArgv(argv, 'lab')
    return runFakeSqlite3Cli(argv, dir, (db, sql) => {
      if (!sql.startsWith('SELECT')) {
        db.exec(sql)
        return ''
      }
      return printedRows(db, sql)
    })
  },
  listSqliteFiles: noSqliteSearch,
  readSession: HERMETIC_READS,
}

let seq = 0
/** A lab DB whose `items` table carries `columns` (SQL column definitions) beside its tenant FK. */
function lab(columns: string): { file: string; conn: DbConnection } {
  const file = join(dir, `db-${seq++}.sqlite`)
  const db = new DatabaseSync(file)
  db.exec(`PRAGMA foreign_keys = ON;
    CREATE TABLE tenants (id INTEGER PRIMARY KEY, name TEXT);
    INSERT INTO tenants VALUES (1, 'alpha'), (2, 'beta');
    CREATE TABLE items (id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL REFERENCES tenants(id), ${columns});`)
  db.close()
  return { file, conn: { engine: 'sqlite', container: 'lab-db', file } }
}

const rows = (file: string, column: string): unknown[] => {
  const db = new DatabaseSync(file)
  try {
    return db
      .prepare(`SELECT ${column} AS v FROM items ORDER BY id`)
      .all()
      .map(r => r.v)
  } finally {
    db.close()
  }
}

const owner = { table: 'tenants', pk: '1' }
const request = (column: string): DbInsertRequest => ({
  table: 'items',
  column,
  owner,
  scope: { kind: 'cross_tenant', tenantRoot: owner },
})

async function plantOne(conn: DbConnection, column: string): Promise<string> {
  const [out] = await createDbPlant(conn, sqliteExecutor).insertOwned([request(column)], signal)
  assert.equal(out?.kind, 'planted', JSON.stringify(out))
  if (out?.kind !== 'planted') throw new Error('unreachable')
  return out.canary.plaintext
}

const EMAIL_CHECK = (c: string) => `CHECK (${c} LIKE '%_@_%._%' AND instr(${c}, '_') = 0)`
const SLUG_CHECK = (c: string) => `CHECK (${c} NOT GLOB '*[^a-z0-9-]*')`

describe('typed marker columns take a format-preserving high-entropy canary', () => {
  it('TP email: an email-CHECKed text column takes `<32hex>@kovo-mint.invalid` after the engine rejects the token', async () => {
    const { file, conn } = lab(`contact TEXT ${EMAIL_CHECK('contact')}`)
    const canary = await plantOne(conn, 'contact')
    assert.equal(formattedCanaryFormatOf(canary), 'email', canary)
    assert.match(canary, /^[0-9a-f]{32}@kovo-mint\.invalid$/)
    assert.deepEqual(rows(file, 'contact'), [canary], 'exactly one row, holding the canary')
  })

  it('TP slug: a slug-CHECKed VARCHAR(32) column takes the bare 32-hex draw', async () => {
    const { file, conn } = lab(`handle VARCHAR(32) ${SLUG_CHECK('handle')}`)
    const canary = await plantOne(conn, 'handle')
    assert.equal(formattedCanaryFormatOf(canary), 'slug', canary)
    assert.deepEqual(rows(file, 'handle'), [canary])
  })

  it('TP uuid_v4: an engine-typed UUID column takes a v4 UUID (formerly column_not_text)', async () => {
    const { file, conn } = lab(
      `ref UUID CHECK (ref IS NULL OR (length(ref) = 36 AND substr(ref, 15, 1) = '4'))`,
    )
    const canary = await plantOne(conn, 'ref')
    assert.equal(formattedCanaryFormatOf(canary), 'uuid', canary)
    assert.deepEqual(rows(file, 'ref'), [canary])
  })

  it('TP json_string: an engine-typed JSON column takes a JSON string literal of a kovo_tc_ seed', async () => {
    const { file, conn } = lab(`doc JSON CHECK (doc IS NULL OR json_valid(doc))`)
    const canary = await plantOne(conn, 'doc')
    assert.match(canary, /^"kovo_tc_[0-9a-f]{32}"$/)
    assert.equal(typeof JSON.parse(canary), 'string')
    assert.deepEqual(rows(file, 'doc'), [canary])
  })

  it('a canary planted in a JSON column is located at its row; a quoted value that is no host canary is not', async () => {
    const { file, conn } = lab(`doc JSON CHECK (doc IS NULL OR json_valid(doc))`)
    const db = new DatabaseSync(file)
    db.exec(`INSERT INTO items (id, tenant_id, doc) VALUES (40, 2, '"kovo_tc_short"')`)
    db.close()
    const plant = createDbPlant(conn, sqliteExecutor)
    const [out] = await plant.insertOwned([request('doc')], signal)
    if (out?.kind !== 'planted') return assert.fail(JSON.stringify(out))
    const located = await locateDbCanaries(
      [plant],
      [out.canary.plaintext, '"kovo_tc_short"'].map(plaintext => ({ owner: 'alice', plaintext })),
      { personas: [] },
      signal,
      'one',
    )
    assert.deepEqual(located, [
      { kind: 'row', table: 'items', pk: out.canary.cell.pk, plantIndex: 0 },
      { kind: 'refused', reason: 'canary_untokened' },
    ])
  })

  it('an unconstrained text column keeps the kovo_tc_ hex layout (the first layout the engine accepts)', async () => {
    const { conn } = lab('label TEXT')
    assert.match(await plantOne(conn, 'label'), /^kovo_tc_[0-9a-f]{32}$/)
  })

  it('every minted layout is a fresh distinct draw', () => {
    for (const format of ['slug', 'email', 'uuid_v4', 'json_string'] as const) {
      const seen = new Set(Array.from({ length: 32 }, () => mintFormattedCanary(format)))
      assert.equal(seen.size, 32, format)
    }
  })
})

describe('clean twins: unplantable constraints and foreign cells fail closed', () => {
  it('a constraint every layout violates refuses insert_rejected with no row written', async () => {
    const { file, conn } = lab(`code TEXT CHECK (code GLOB '[0-9]*' AND length(code) = 10)`)
    const [out] = await createDbPlant(conn, sqliteExecutor).insertOwned([request('code')], signal)
    assert.deepEqual(out, { kind: 'refused', reason: 'insert_rejected' })
    assert.deepEqual(rows(file, 'code'), [])
  })

  it('a boolean marker column still refuses column_not_text before any write', async () => {
    const { file, conn } = lab('flag BOOLEAN')
    const [out] = await createDbPlant(conn, sqliteExecutor).insertOwned([request('flag')], signal)
    assert.deepEqual(out, { kind: 'refused', reason: 'column_not_text' })
    assert.deepEqual(rows(file, 'flag'), [])
  })

  it('an email-CHECKed column too short for the email layout refuses insert_rejected', async () => {
    const { file, conn } = lab(`contact VARCHAR(40) ${EMAIL_CHECK('contact')}`)
    const [out] = await createDbPlant(conn, sqliteExecutor).insertOwned(
      [request('contact')],
      signal,
    )
    assert.deepEqual(out, { kind: 'refused', reason: 'insert_rejected' })
    assert.deepEqual(rows(file, 'contact'), [])
  })

  it('a sibling row holding an earlier bare-slug canary never copies it into the next planted row', async () => {
    const { file, conn } = lab(
      `a VARCHAR(32) ${SLUG_CHECK('a')}, b VARCHAR(32) NOT NULL ${SLUG_CHECK('b')}`,
    )
    const plant = createDbPlant(conn, sqliteExecutor)
    const [first] = await plant.insertOwned([request('a')], signal)
    assert.equal(first?.kind, 'planted', JSON.stringify(first))
    const [second] = await plant.insertOwned([request('b')], signal)
    assert.equal(second?.kind, 'planted', JSON.stringify(second))
    if (first?.kind !== 'planted' || second?.kind !== 'planted') return
    const firstCanary = first.canary.plaintext
    const holding = [rows(file, 'a'), rows(file, 'b')].map(col =>
      col.flatMap((v, row) => (v === firstCanary ? [row] : [])),
    )
    assert.deepEqual(
      [...new Set(holding.flat())],
      [0],
      'the first canary sits in the first row only, never the sibling copy',
    )
    assert.deepEqual(rows(file, 'b')[1], second.canary.plaintext)
  })
})
