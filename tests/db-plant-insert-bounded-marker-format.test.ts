/**
 * Format-preserving marker canary for bounded text columns (`mintFormattedCanary`). Rung 1, hermetic, `$0`, < 5s.
 *
 * A `VARCHAR(32)` marker column (here also length-CHECKed, as a typed schema enforces it) cannot hold the 40-char
 * `kovo_tc_<32hex>` canary; it previously refused the whole table `column_too_short`. It now takes the SAME 128-bit draw
 * as a 22-char base64url body under the `kovo_tc_` prefix (30 chars), via both `insertOwned` and `plant`. A column too
 * short for that (`VARCHAR(24)`) still refuses before any write (clean twin: no row, no recorded canary), and a wide
 * column keeps the hex layout.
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
  type DbPlantExecutor,
} from '../src/server/runtime/lab/db-plant.ts'
import { HOST_MARKER_RE } from '../src/domain/seed-recipe.ts'
import { isHighEntropyTenancyCanary } from '../src/server/kernel/support/value-provenance.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { printedRows } from './helpers/fake-sqlite3-cli.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'

const signal = new AbortController().signal
const dir = mkdtempSync(join(tmpdir(), 'kovo-db-plant-bounded-'))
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

let seq = 0
function lab(codeType: string): { file: string; conn: DbConnection } {
  const file = join(dir, `db-${seq++}.sqlite`)
  const db = new DatabaseSync(file)
  db.exec(`PRAGMA foreign_keys = ON;
    CREATE TABLE tenants (id INTEGER PRIMARY KEY, name TEXT);
    INSERT INTO tenants VALUES (1, 'alpha'), (2, 'beta');
    CREATE TABLE tags (
      id INTEGER PRIMARY KEY,
      tenant_id INTEGER NOT NULL REFERENCES tenants(id),
      code ${codeType} CHECK (code IS NULL OR length(code) <= ${/\d+/.exec(codeType)?.[0] ?? 255})
    );
    INSERT INTO tags VALUES (10, 2, 'beta-tag');`)
  db.close()
  return { file, conn: { engine: 'sqlite', container: 'lab-db', file } }
}

const codes = (file: string): unknown[] => {
  const db = new DatabaseSync(file)
  try {
    return db
      .prepare('SELECT code FROM tags WHERE tenant_id = 1 ORDER BY id')
      .all()
      .map(r => r.code)
  } finally {
    db.close()
  }
}

const owner = { table: 'tenants', pk: '1' }
const request = {
  table: 'tags',
  column: 'code',
  owner,
  scope: { kind: 'cross_tenant', tenantRoot: owner },
} as const
const BOUNDED = /^kovo_tc_[A-Za-z0-9_-]{22}$/
const HEX = /^kovo_tc_[0-9a-f]{32}$/

describe('bounded text marker columns take the 30-char base64url canary', () => {
  it('TP: insertOwned plants a VARCHAR(32) marker row whose canary fits, reads back and keeps the seed grammar', async () => {
    const { file, conn } = lab('VARCHAR(32)')
    const [out] = await createDbPlant(conn, sqliteExecutor).insertOwned([request], signal)
    assert.equal(out?.kind, 'planted', JSON.stringify(out))
    if (out?.kind !== 'planted') return
    const canary = out.canary.plaintext
    assert.match(canary, BOUNDED)
    assert.equal(
      Buffer.from(canary.slice('kovo_tc_'.length), 'base64url').length,
      16,
      '128-bit draw',
    )
    assert.ok(HOST_MARKER_RE.test(canary))
    assert.deepEqual(codes(file), [canary], 'exactly the planted row holds the canary')
  })

  it('TP: plant() UPDATEs an existing VARCHAR(30) cell with the bounded canary', async () => {
    const { file, conn } = lab('VARCHAR(30)')
    const db = new DatabaseSync(file)
    db.exec(`INSERT INTO tags VALUES (11, 1, 'alpha-tag')`)
    db.close()
    const out = await createDbPlant(conn, sqliteExecutor).plant(
      {
        cell: { table: 'tags', pk: '11', column: 'code' },
        scope: { kind: 'cross_tenant', tenantRoot: owner },
      },
      signal,
    )
    assert.equal(out.kind, 'planted', JSON.stringify(out))
    if (out.kind !== 'planted') return
    assert.match(out.canary.plaintext, BOUNDED)
    assert.deepEqual(codes(file), [out.canary.plaintext])
  })

  it('clean twin: a VARCHAR(24) marker column still refuses column_too_short before any write', async () => {
    const { file, conn } = lab('VARCHAR(24)')
    const [out] = await createDbPlant(conn, sqliteExecutor).insertOwned([request], signal)
    assert.deepEqual(out, { kind: 'refused', reason: 'column_too_short' })
    assert.deepEqual(codes(file), [], 'no row was written')
  })

  it('a wide marker column keeps the 32-hex layout', async () => {
    const { conn } = lab('VARCHAR(255)')
    const [out] = await createDbPlant(conn, sqliteExecutor).insertOwned([request], signal)
    assert.equal(out?.kind, 'planted', JSON.stringify(out))
    if (out?.kind === 'planted') assert.match(out.canary.plaintext, HEX)
  })

  it('every bounded draw is a kernel-admissible high-entropy seed and distinct', async () => {
    const seen = new Set<string>()
    for (let i = 0; i < 16; i++) {
      const { conn } = lab('VARCHAR(32)')
      const [out] = await createDbPlant(conn, sqliteExecutor).insertOwned([request], signal)
      assert.equal(out?.kind, 'planted')
      if (out?.kind !== 'planted') return
      seen.add(out.canary.plaintext)
      assert.ok(isHighEntropyTenancyCanary(out.canary.plaintext), out.canary.plaintext)
    }
    assert.equal(seen.size, 16)
  })
})
