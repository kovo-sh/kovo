/**
 * Typed SQLite row decoding (`storage/repos/decode-row.ts`): valid rows come back unchanged, malformed rows fail
 * closed at the repository boundary, and a codec that disagrees with its row type does not compile.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test, type TestContext } from 'node:test'

import {
  decodeCount,
  decodeOptionalRow,
  decodeRow,
  decodeRows,
  isRow,
  sqlNullable,
  sqlNumber,
  sqlOneOf,
  sqlText,
  type RowCodec,
} from '../src/server/storage/repos/decode-row.ts'
import { FrontierStore } from '../src/server/storage/repos/frontier-store.ts'
import { OobRelayRepo } from '../src/server/storage/repos/oob-relay-repo.ts'
import { openPrimedStore } from './helpers/store-template.ts'

interface SampleRow {
  id: string
  count: number
  note: string | null
  kind: 'a' | 'b'
}

const sampleCodec: RowCodec<SampleRow> = {
  source: 'sample',
  columns: {
    id: sqlText,
    count: sqlNumber,
    note: sqlNullable(sqlText),
    kind: sqlOneOf(['a', 'b']),
  },
}

function tempDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-decode-row-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function sampleDb(t: TestContext): DatabaseSync {
  const db = new DatabaseSync(':memory:')
  t.after(() => db.close())
  db.exec('CREATE TABLE sample (id TEXT, count INTEGER, note TEXT, kind TEXT)')
  return db
}

test('valid SQLite rows decode to the same row object', t => {
  const db = sampleDb(t)
  db.exec("INSERT INTO sample VALUES ('x', 1, NULL, 'a'), ('y', 2, 'n', 'b')")
  const raw = db.prepare("SELECT * FROM sample WHERE id = 'x'").get()
  const row = decodeRow(sampleCodec, raw)
  assert.equal(row, raw)
  assert.deepEqual({ ...row }, { id: 'x', count: 1, note: null, kind: 'a' })
  assert.deepEqual(
    decodeRows(sampleCodec, db.prepare('SELECT * FROM sample').all()).map(r => r.id),
    ['x', 'y'],
  )
  assert.equal(decodeCount(db.prepare('SELECT COUNT(*) AS n FROM sample').get()), 2)
  const absent = db.prepare("SELECT * FROM sample WHERE id = 'z'").get()
  assert.equal(decodeOptionalRow(sampleCodec, absent), undefined)
  assert.throws(() => decodeRow(sampleCodec, absent), /sample returned no row/)
})

test('malformed SQLite rows fail closed and name the column without the stored value', t => {
  const db = sampleDb(t)
  const cases: [string, RegExp][] = [
    ["NULL, 1, NULL, 'a'", /sample\.id has an invalid value \(null\)/],
    ["x'00ff', 1, NULL, 'a'", /sample\.id has an invalid value \(blob\)/],
    ["'x', 'stored-value', NULL, 'a'", /sample\.count has an invalid value \(string\)/],
    ["'x', 1, x'00', 'a'", /sample\.note has an invalid value \(blob\)/],
    ["'x', 1, NULL, 'stored-value'", /sample\.kind has an invalid value \(string\)/],
  ]
  for (const [values, expected] of cases) {
    db.exec(`DELETE FROM sample; INSERT INTO sample VALUES (${values})`)
    const raw = db.prepare('SELECT * FROM sample').get()
    assert.ok(raw)
    assert.equal(isRow(sampleCodec, raw), false)
    assert.throws(
      () => decodeOptionalRow(sampleCodec, raw),
      (error: unknown) => {
        assert.ok(error instanceof Error)
        assert.match(error.message, expected)
        assert.doesNotMatch(error.message, /stored-value/)
        return true
      },
    )
  }
  const partial = db.prepare('SELECT id, count, kind FROM sample').get()
  assert.throws(
    () => decodeRow(sampleCodec, partial),
    /sample\.note has an invalid value \(missing\)/,
  )
  assert.throws(() => decodeCount(undefined), /count returned no row/)
})

test('OobRelayRepo round-trips rows and rejects a corrupted column', t => {
  const dir = tempDir(t)
  const repo = new OobRelayRepo(dir)
  t.after(() => repo.close())
  repo.upsertBinding('tok', 'canary', 'run', 'assignment', 5)
  assert.deepEqual(
    { ...repo.bindingForToken('tok') },
    {
      token: 'tok',
      canary_id: 'canary',
      run_id: 'run',
      assignment_id: 'assignment',
      created_at: 5,
    },
  )
  assert.equal(repo.bindingForToken('other'), undefined)
  repo.insertRejection(
    { callbackId: 'cb', token: null, reason: 'quota', detail: null, createdAt: 7 },
    10,
  )
  assert.equal(repo.recentRejections(10)[0]?.token, null)
  assert.deepEqual(repo.statusCounts(), {
    pending: 0,
    delivered: 0,
    promoted: 0,
    expired: 0,
    rejected: 1,
    bindings: 1,
    lastCallbackAt: null,
  })

  const external = new DatabaseSync(join(dir, 'oob-relay.sqlite'))
  external.exec(
    "UPDATE oob_bindings SET run_id = x'00'; UPDATE oob_rejections SET created_at = 'later'",
  )
  external.close()
  assert.throws(
    () => repo.bindingForToken('tok'),
    /oob_bindings\.run_id has an invalid value \(blob\)/,
  )
  assert.throws(
    () => repo.recentRejections(10),
    /oob_rejections\.created_at has an invalid value \(string\)/,
  )
})

test('FrontierStore round-trips an item and rejects a corrupted column on get and scan', t => {
  const db = new DatabaseSync(':memory:')
  t.after(() => db.close())
  const store = new FrontierStore({ db, runId: 'run' })
  const item = {
    itemKey: 'k',
    lane: 'lead',
    protocol: 'rest',
    origin: 'http://app.test',
    classSig: 'c',
    status: 'open',
    score: 0.5,
    tieKey: '',
    features: { depth: 1 },
    payload: { path: '/a' },
    attempts: 2,
  }
  store.put(item)
  assert.deepEqual(store.get('k'), item)
  assert.deepEqual([...store.scan()], [item])
  assert.equal(store.count({ status: 'open' }), 1)

  db.exec("UPDATE frontier_items SET score = 'high'")
  assert.throws(() => store.get('k'), /frontier_items\.score has an invalid value \(string\)/)
  assert.throws(() => [...store.scan()], /frontier_items\.score has an invalid value \(string\)/)
})

test('a tampered audit column breaks the chain report and fails the listing closed', t => {
  const store = openPrimedStore(tempDir(t))
  t.after(() => store.close())
  for (const action of ['first', 'second']) {
    store.appendTenantAuditLog({
      tenantId: 'tenant-a',
      actor: 'operator',
      action,
      resourceKind: 'run',
      outcome: 'allowed',
      detail: {},
    })
  }
  assert.deepEqual(store.verifyTenantAuditLogChain('tenant-a'), { valid: true, count: 2 })
  const second = store.listTenantAuditLog('tenant-a')[1]
  assert.equal(second?.action, 'second')

  store.session.client.exec('DROP TRIGGER tenant_audit_log_no_update')
  store.session.client
    .prepare("UPDATE tenant_audit_log SET actor = x'00' WHERE seq = ?")
    .run(second.seq)
  assert.deepEqual(store.verifyTenantAuditLogChain('tenant-a'), {
    valid: false,
    count: 2,
    brokenAtSeq: second.seq,
  })
  assert.throws(
    () => store.listTenantAuditLog('tenant-a'),
    /tenant_audit_log\.actor has an invalid value \(blob\)/,
  )
})

/** Compile-time negatives: `tsc` reports an unused directive if any of these starts to type-check. */
test('a codec that disagrees with its row type does not compile', () => {
  const columns = sampleCodec.columns
  const negatives: RowCodec<SampleRow>[] = [
    // @ts-expect-error a NOT NULL column cannot use a nullable guard
    { source: 'sample', columns: { ...columns, id: sqlNullable(sqlText) } },
    // @ts-expect-error a number column cannot use a text guard
    { source: 'sample', columns: { ...columns, count: sqlText } },
    // @ts-expect-error a closed union cannot use the unrestricted text guard
    { source: 'sample', columns: { ...columns, kind: sqlText } },
    // @ts-expect-error a member outside the union is rejected
    { source: 'sample', columns: { ...columns, kind: sqlOneOf(['a', 'c']) } },
    // @ts-expect-error every column needs a guard
    { source: 'sample', columns: { id: sqlText, count: sqlNumber, note: sqlNullable(sqlText) } },
    // @ts-expect-error a column the row type does not declare is rejected
    { source: 'sample', columns: { ...columns, extra: sqlText } },
  ]
  assert.equal(negatives.length, 6)
  const missing: Record<string, unknown> | undefined = undefined
  // @ts-expect-error a lookup result may be undefined, so it is not a SampleRow
  const row: SampleRow = decodeOptionalRow(sampleCodec, missing)
  assert.equal(row, undefined)
})
