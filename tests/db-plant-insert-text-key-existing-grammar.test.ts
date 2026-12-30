/**
 * `insertOwned` text primary keys an app can decode (`db-plant-text-key.ts`). Rung 1, hermetic, `$0`, < 5s.
 *
 * TP: a table whose existing keys are uuids (`CHAR(32)` / `VARCHAR(36)`) or 20-char `xid`s gets a fresh key of the same
 * grammar; a `kovo_pk_<16hex>` there breaks the app's own key decoder, and is too long for the `xid` column.
 * Clean twins: free-text, near-miss and mixed keys show no grammar: a column too short for the prefixed key refuses with
 * no row written, a wide one keeps the prefixed key.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import { DatabaseSync } from 'node:sqlite'
import {
  createDbPlant,
  type DbPlantExecutor,
  type DbPlantOutcome,
} from '../src/server/runtime/lab/db-plant.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { printedRows, runFakeSqlite3Cli } from './helpers/fake-sqlite3-cli.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'

const signal = new AbortController().signal
const dir = mkdtempSync(join(tmpdir(), 'kovo-db-plant-text-key-'))
after(() => rmSync(dir, { recursive: true, force: true }))

const executor: DbPlantExecutor = {
  async run(argv) {
    assertSandboxRuleArgv(argv, 'lab')
    return runFakeSqlite3Cli(argv, dir, (db, sql) => {
      if (sql.startsWith('SELECT')) return printedRows(db, sql)
      db.exec(sql)
      return ''
    })
  },
  listSqliteFiles: noSqliteSearch,
  readSession: HERMETIC_READS,
}

let seq = 0
/** Plants one `items` row under tenant 1; `existing` keys belong to tenant 2 (no sibling of the owner is needed). */
async function plantKeyed(
  keyType: string,
  existing: readonly string[],
): Promise<{ out: DbPlantOutcome; fresh: string[] }> {
  const file = join(dir, `db-${seq++}.sqlite`)
  const db = new DatabaseSync(file)
  try {
    db.exec(`CREATE TABLE tenants (id INTEGER PRIMARY KEY, name TEXT);
      INSERT INTO tenants VALUES (1, 'alpha'), (2, 'beta');
      CREATE TABLE items (id ${keyType} NOT NULL PRIMARY KEY,
        tenant_id INTEGER NOT NULL REFERENCES tenants(id), body TEXT);`)
    for (const key of existing) db.prepare('INSERT INTO items VALUES (?, 2, NULL)').run(key)
    const owner = { table: 'tenants', pk: '1' }
    const scope = { kind: 'cross_tenant', tenantRoot: owner } as const
    const [out] = await createDbPlant(
      { engine: 'sqlite', container: 'lab-db', file },
      executor,
    ).insertOwned([{ table: 'items', column: 'body', owner, scope }], signal)
    const rows = db.prepare('SELECT id FROM items WHERE tenant_id = 1').all()
    return { out: out!, fresh: rows.map(r => String(r['id'])) }
  } finally {
    db.close()
  }
}

async function freshKey(keyType: string, existing: readonly string[]): Promise<string> {
  const { out, fresh } = await plantKeyed(keyType, existing)
  assert.equal(out.kind, 'planted', JSON.stringify(out))
  assert.equal(fresh.length, 1)
  if (out.kind === 'planted') assert.equal(out.canary.cell.pk, fresh[0])
  assert.ok(!existing.includes(fresh[0]!))
  return fresh[0]!
}

const UUID_V4 = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/
const PREFIXED = /^kovo_pk_[0-9a-f]{16}$/
const UUIDS = ['0f0e0d0c-0b0a-4908-8706-050403020100', 'f3a1c2b4-9d8e-4f7a-b6c5-1e2d3c4b5a69']
const XIDS = ['9m4e2mr0ui3e8a215n4g', 'cv9g6n2te1kb4q7e0lr0']

/** A reference `xid.FromString`: the 12 bytes as hex; throws on a foreign char, length or nonzero pad bits. */
function decodeXid(v: string): string {
  assert.match(v, /^[0-9a-v]{19}[0g]$/)
  const bits = [...v].reduce((acc, ch) => acc * 32n + BigInt(Number.parseInt(ch, 32)), 0n)
  return (bits >> 4n).toString(16).padStart(24, '0')
}

describe('a fresh text primary key takes the grammar the existing keys share', () => {
  it('TP: undashed uuids in CHAR(32) get a 32-hex v4 uuid', async () => {
    const key = await freshKey(
      'CHAR(32)',
      UUIDS.map(u => u.replaceAll('-', '')),
    )
    assert.match(key.replace(/^(.{8})(.{4})(.{4})(.{4})(.{12})$/, '$1-$2-$3-$4-$5'), UUID_V4)
  })

  it('TP: hyphenated uuids in VARCHAR(36) get a hyphenated v4 uuid, from a single row too', async () => {
    assert.match(await freshKey('VARCHAR(36)', UUIDS), UUID_V4)
    assert.match(await freshKey('VARCHAR(36)', UUIDS.slice(0, 1)), UUID_V4)
  })

  it('TP: xids in VARCHAR(20), shorter than the prefixed key, get a decodable current xid', async () => {
    const seconds = Number.parseInt(decodeXid(await freshKey('VARCHAR(20)', XIDS)).slice(0, 8), 16)
    assert.ok(Math.abs(seconds - Date.now() / 1000) < 60, String(seconds))
  })
})

describe('clean twins: keys that share no grammar', () => {
  const refused = { kind: 'refused', reason: 'insert_unsatisfiable' }

  it('free-text keys in a VARCHAR(8) column refuse with no row written', async () => {
    assert.deepEqual(await plantKeyed('VARCHAR(8)', ['billing', 'theme']), {
      out: refused,
      fresh: [],
    })
  })

  it('20-char keys that are no xid (pad bits set, all decimal) refuse in VARCHAR(20)', async () => {
    for (const key of ['9m4e2mr0ui3e8a215n4h', '10000000000000000000'])
      assert.deepEqual((await plantKeyed('VARCHAR(20)', [key])).out, refused, key)
  })

  it('mixed grammars, free text and an empty table keep the prefixed key', async () => {
    const mixed = [UUIDS[0]!, 'settings']
    for (const existing of [mixed, ['settings'], []])
      assert.match(await freshKey('VARCHAR(36)', existing), PREFIXED)
  })
})
