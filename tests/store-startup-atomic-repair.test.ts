/**
 * Store-open hardening pins: `repairKnownSchemaDrift` commits or rolls back atomically, the JSON1
 * probe fails closed (confirmation-evidence triggers are never silently skipped), and the v7 UNIQUE
 * index step tolerates only the typed `SQLITE_CONSTRAINT_UNIQUE` result over legacy duplicate rows.
 */
import assert from 'node:assert/strict'
import { DatabaseSync } from 'node:sqlite'
import { test } from 'node:test'
import {
  SqliteJson1UnavailableError,
  assertSqliteJsonSupport,
} from '../src/server/storage/store-facade-schema.ts'
import { buildStoreMigrations } from '../src/server/storage/store-facade-migrations.ts'
import { repairKnownSchemaDrift } from '../src/server/storage/store-facade-startup.ts'
import { sqliteMigrationContext } from '../src/server/storage/store-session.ts'

function columns(db: DatabaseSync, table: string): string[] {
  return (db.prepare(`PRAGMA table_info(${table})`).all() as Array<{ name: string }>).map(
    r => r.name,
  )
}

function indexExists(db: DatabaseSync, name: string): boolean {
  return (
    db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'index' AND name = ?").get(name) !==
    undefined
  )
}

test('schema drift repair rolls back every step when a later step fails', () => {
  const db = new DatabaseSync(':memory:')
  db.exec('CREATE TABLE operations (id TEXT PRIMARY KEY); CREATE TABLE runs (id TEXT PRIMARY KEY);')
  const boom = new Error('guard install failed')
  assert.throws(
    () =>
      repairKnownSchemaDrift(db, () => {
        throw boom
      }),
    err => err === boom,
  )
  assert.equal(db.isTransaction, false)
  assert.ok(!columns(db, 'operations').includes('created_at'), 'partial ALTER must roll back')
  assert.ok(!columns(db, 'runs').includes('allow_web_search'))
  assert.equal(
    db.prepare("SELECT 1 FROM sqlite_master WHERE name = 'kernel_input_snapshots'").get(),
    undefined,
  )

  let guardsInstalled = 0
  repairKnownSchemaDrift(db, () => {
    guardsInstalled += 1
  })
  assert.equal(guardsInstalled, 1)
  assert.equal(db.isTransaction, false)
  assert.ok(columns(db, 'operations').includes('created_at'))
  assert.ok(columns(db, 'runs').includes('allow_web_search'))
  db.close()
})

test('JSON1 probe fails closed instead of skipping confirmation triggers', () => {
  const db = new DatabaseSync(':memory:')
  assert.doesNotThrow(() => assertSqliteJsonSupport(db))
  db.close()

  const missing = new Error('no such function: json_extract')
  const throwing = {
    prepare: () => {
      throw missing
    },
  } as unknown as DatabaseSync
  assert.throws(
    () => assertSqliteJsonSupport(throwing),
    err => err instanceof SqliteJson1UnavailableError && err.cause === missing,
  )
  const wrongShape = {
    prepare: () => ({ get: () => ({ ok: null, kind: null }) }),
  } as unknown as DatabaseSync
  assert.throws(() => assertSqliteJsonSupport(wrongShape), SqliteJson1UnavailableError)
})

function v7Fixture(): DatabaseSync {
  const db = new DatabaseSync(':memory:')
  db.exec(`
    CREATE TABLE project_assets (id TEXT PRIMARY KEY);
    CREATE TABLE projects (id TEXT PRIMARY KEY);
    CREATE TABLE runs (id TEXT PRIMARY KEY);
    CREATE TABLE chain_steps (id TEXT PRIMARY KEY, run_id TEXT NOT NULL, seq INTEGER NOT NULL);
  `)
  return db
}

const v7 = buildStoreMigrations({ installConfirmationGuards: () => {} }).find(s => s.version === 7)!

test('v7 unique index tolerates only typed SQLITE_CONSTRAINT_UNIQUE over legacy duplicates', t => {
  const warn = t.mock.method(process, 'emitWarning', () => {})
  const db = v7Fixture()
  db.exec("INSERT INTO chain_steps VALUES ('a', 'r1', 1), ('b', 'r1', 1);")
  v7.up(sqliteMigrationContext(db))
  assert.ok(indexExists(db, 'tenant_audit_log_chain_unique'))
  assert.equal(indexExists(db, 'chain_steps_run_seq'), false)
  assert.equal(warn.mock.callCount(), 1)
  assert.match(String(warn.mock.calls[0]!.arguments[0]), /chain_steps_run_seq/)
  db.close()

  const clean = v7Fixture()
  clean.exec("INSERT INTO chain_steps VALUES ('a', 'r1', 1), ('b', 'r1', 2);")
  v7.up(sqliteMigrationContext(clean))
  assert.ok(indexExists(clean, 'chain_steps_run_seq'))
  assert.equal(warn.mock.callCount(), 1)
  clean.close()
})

test('v7 unique index step propagates non-constraint SQLite failures', t => {
  const warn = t.mock.method(process, 'emitWarning', () => {})
  const db = v7Fixture()
  db.exec('DROP TABLE chain_steps;')
  assert.throws(
    () => v7.up(sqliteMigrationContext(db)),
    err => (err as { errcode?: unknown }).errcode === 1,
  )
  assert.equal(warn.mock.callCount(), 0)
  db.close()
})
