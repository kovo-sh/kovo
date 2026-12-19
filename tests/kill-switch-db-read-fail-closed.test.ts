/**
 * SL-KS-04 parity for the DB backing: when the kill-switch SQLite rows cannot be read, a DB-only
 * GlobalKillSwitch (no filePath) must fail closed exactly like the unreadable-file case
 * (`state_unreadable`), instead of treating the read error as "no external state".
 *
 *  - global row tripped by a sibling connection, then SELECT hits SQLITE_BUSY (sibling holds an
 *    EXCLUSIVE lock in rollback-journal mode) => this process must report tripped
 *  - tenant row tripped by a sibling, then only the kill_switch_tenants SELECT throws => the tenant
 *    trip must not silently vanish (tripped for that tenant, or global state_unreadable)
 *  - clean twin: readable DB with no trips stays inactive
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { describe, test } from 'node:test'
import { GlobalKillSwitch } from '../src/server/kill-switch.ts'
import { DbContext } from '../src/server/storage/db-context.ts'

function withDbPath(fn: (dbPath: string) => void): void {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-ks-dbread-'))
  try {
    fn(join(dir, 'kovo.sqlite'))
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

/** DbContext whose client throws on SELECTs matching `failSql` once `armed.on` is set. */
function failingReadContext(
  client: DatabaseSync,
  armed: { on: boolean },
  failSql: (sql: string) => boolean,
): DbContext {
  const proxied = new Proxy(client, {
    get(target, prop, receiver) {
      if (prop === 'prepare') {
        return (sql: string) => {
          if (armed.on && /^\s*SELECT/i.test(sql) && failSql(sql)) {
            throw Object.assign(new Error('database disk image is malformed'), {
              code: 'ERR_SQLITE_ERROR',
              errcode: 11,
            })
          }
          return target.prepare(sql)
        }
      }
      const value: unknown = Reflect.get(target, prop, receiver)
      return typeof value === 'function'
        ? (value as (...a: unknown[]) => unknown).bind(target)
        : value
    },
  })
  return new DbContext(proxied)
}

describe('kill-switch DB backing: fail-closed reads (no file path)', () => {
  test('sibling global trip + SQLITE_BUSY on read => tripped with state_unreadable', () => {
    withDbPath(dbPath => {
      const writerDb = new DatabaseSync(dbPath)
      const readerDb = new DatabaseSync(dbPath, { timeout: 0 })
      try {
        const writer = new GlobalKillSwitch({ db: new DbContext(writerDb), pollIntervalMs: 0 })
        const reader = new GlobalKillSwitch({ db: new DbContext(readerDb), pollIntervalMs: 0 })
        assert.equal(reader.isActive(), false, 'precondition: reader starts inactive')

        writer.trip({ reason: 'sibling-trip', trippedBy: 'sibling-process' })
        writerDb.exec('BEGIN EXCLUSIVE')
        try {
          assert.throws(
            () => readerDb.prepare('SELECT 1 FROM kill_switch_state').get(),
            /locked|busy/i,
          )
          reader.syncFromExternal(true)
          assert.equal(
            reader.isActive(),
            true,
            'unreadable DB kill-switch state must fail closed, not stay clear',
          )
          assert.equal(reader.status().reason, 'state_unreadable')
        } finally {
          writerDb.exec('ROLLBACK')
        }
      } finally {
        readerDb.close()
        writerDb.close()
      }
    })
  })

  test('sibling tenant trip + kill_switch_tenants SELECT throws => tenant trip does not vanish', () => {
    withDbPath(dbPath => {
      const writerDb = new DatabaseSync(dbPath)
      const readerDb = new DatabaseSync(dbPath)
      const armed = { on: false }
      try {
        const writer = new GlobalKillSwitch({ db: new DbContext(writerDb), pollIntervalMs: 0 })
        const reader = new GlobalKillSwitch({
          db: failingReadContext(readerDb, armed, sql => sql.includes('kill_switch_tenants')),
          pollIntervalMs: 0,
        })
        writer.trip({ reason: 'tenant-trip', trippedBy: 'sibling-process', tenantId: 'tenant-a' })
        armed.on = true
        reader.syncFromExternal(true)
        assert.equal(
          reader.isActive('tenant-a'),
          true,
          'tenant trip silently dropped when tenants read fails',
        )
        assert.equal(reader.status().reason, 'state_unreadable')
      } finally {
        readerDb.close()
        writerDb.close()
      }
    })
  })

  test('clean twin: readable DB with no trips stays inactive', () => {
    withDbPath(dbPath => {
      const writerDb = new DatabaseSync(dbPath)
      const readerDb = new DatabaseSync(dbPath)
      try {
        const writer = new GlobalKillSwitch({ db: new DbContext(writerDb), pollIntervalMs: 0 })
        writer.trip({ reason: 'transient', trippedBy: 'sibling-process' })
        writer.reset()
        const reader = new GlobalKillSwitch({ db: new DbContext(readerDb), pollIntervalMs: 0 })
        reader.syncFromExternal(true)
        assert.equal(reader.isActive(), false)
        assert.equal(reader.isActive('tenant-a'), false)
      } finally {
        readerDb.close()
        writerDb.close()
      }
    })
  })
})
