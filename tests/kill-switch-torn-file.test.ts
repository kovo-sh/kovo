/**
 * SL-KS-04 / SL-TX-05: the kill-switch JSON backing file is written crash-safely and read fail-closed.
 *
 *  - torn/truncated JSON, wrong-shape JSON, or an unreadable path => tripped with `state_unreadable`
 *  - a missing file => untripped
 *  - write/read round-trips leave no temp files behind
 *  - DB persistence goes through the shared DbContext (own transaction, or joining an outer one)
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { describe, test } from 'node:test'
import { GlobalKillSwitch, KillSwitchTrippedError } from '../src/server/kill-switch.ts'
import { DbContext } from '../src/server/storage/db-context.ts'

function withDir(fn: (dir: string) => void): void {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-ks-torn-'))
  try {
    fn(dir)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

function assertUnreadableTrip(ks: GlobalKillSwitch): void {
  assert.equal(ks.isActive(), true)
  assert.equal(ks.isActive('any-tenant'), true)
  assert.equal(ks.status().reason, 'state_unreadable')
  assert.equal(ks.signal.aborted, true)
  assert.throws(() => ks.assertAllowed(), KillSwitchTrippedError)
}

describe('kill-switch state file: fail-closed reads', () => {
  test('torn/truncated JSON trips with state_unreadable', () => {
    withDir(dir => {
      const filePath = join(dir, 'kill-switch.json')
      writeFileSync(filePath, '{"active":false,"generation":3,"tena')
      assertUnreadableTrip(new GlobalKillSwitch({ filePath, pollIntervalMs: 0 }))
    })
  })

  test('empty file trips with state_unreadable', () => {
    withDir(dir => {
      const filePath = join(dir, 'kill-switch.json')
      writeFileSync(filePath, '')
      assertUnreadableTrip(new GlobalKillSwitch({ filePath, pollIntervalMs: 0 }))
    })
  })

  test('valid JSON with the wrong shape trips with state_unreadable', () => {
    const shapes: unknown[] = [
      null,
      42,
      [],
      {},
      { active: 'false' },
      { active: false, generation: '7' },
      { active: false, trippedAt: 'yesterday' },
      { active: false, tenants: [] },
      { active: false, tenants: { acme: { reason: 'no active flag' } } },
    ]
    for (const shape of shapes) {
      withDir(dir => {
        const filePath = join(dir, 'kill-switch.json')
        writeFileSync(filePath, JSON.stringify(shape))
        const ks = new GlobalKillSwitch({ filePath, pollIntervalMs: 0 })
        assert.equal(ks.status().reason, 'state_unreadable', `shape ${JSON.stringify(shape)}`)
        assert.equal(ks.isActive(), true, `shape ${JSON.stringify(shape)}`)
      })
    }
  })

  test('a non-ENOENT read error (path is a directory) fails closed', () => {
    withDir(dir => {
      const filePath = join(dir, 'kill-switch.json')
      mkdirSync(filePath)
      assertUnreadableTrip(new GlobalKillSwitch({ filePath, pollIntervalMs: 0 }))
    })
  })

  test('missing file is untripped', () => {
    withDir(dir => {
      const ks = new GlobalKillSwitch({
        filePath: join(dir, 'nested', 'kill-switch.json'),
        pollIntervalMs: 0,
      })
      assert.equal(ks.isActive(), false)
      assert.equal(ks.status().reason, null)
      assert.doesNotThrow(() => ks.assertAllowed())
    })
  })

  test('a newer inactive DB row cannot override an unreadable file (no fail-open via merge)', () => {
    withDir(dir => {
      const db = new DatabaseSync(join(dir, 'ks.db'))
      try {
        const seed = new GlobalKillSwitch({ db: new DbContext(db), pollIntervalMs: 0 })
        for (let i = 0; i < 5; i += 1) {
          seed.trip({ reason: 'cycle' })
          seed.reset()
        }
        const filePath = join(dir, 'kill-switch.json')
        writeFileSync(filePath, '{"active":fal')
        assertUnreadableTrip(
          new GlobalKillSwitch({ filePath, db: new DbContext(db), pollIntervalMs: 0 }),
        )
      } finally {
        db.close()
      }
    })
  })

  test('an operator reset repairs a corrupt file', () => {
    withDir(dir => {
      const filePath = join(dir, 'kill-switch.json')
      writeFileSync(filePath, '{"active":tr')
      const ks = new GlobalKillSwitch({ filePath, pollIntervalMs: 0 })
      assertUnreadableTrip(ks)
      ks.reset()
      assert.equal(ks.isActive(), false)
      const persisted = JSON.parse(readFileSync(filePath, 'utf8')) as { active: boolean }
      assert.equal(persisted.active, false)
      assert.equal(new GlobalKillSwitch({ filePath, pollIntervalMs: 0 }).isActive(), false)
    })
  })
})

describe('kill-switch state file: durable writes', () => {
  test('trip/reset round-trip through the file and leaves no temp files', () => {
    withDir(dir => {
      const filePath = join(dir, 'kill-switch.json')
      const ks = new GlobalKillSwitch({ filePath, pollIntervalMs: 0 })
      ks.trip({ reason: 'drill', trippedBy: 'ops' })
      ks.trip({ reason: 'tenant drill', tenantId: 'acme' })

      const sibling = new GlobalKillSwitch({ filePath, pollIntervalMs: 0 })
      assert.equal(sibling.isActive(), true)
      assert.equal(sibling.status().reason, 'drill')
      assert.equal(sibling.status().trippedBy, 'ops')
      assert.deepEqual(
        sibling.activeTenants().map(s => s.tenantId),
        ['acme'],
      )

      ks.resetAll()
      sibling.syncFromExternal(true)
      assert.equal(sibling.isActive('acme'), false)
      assert.deepEqual(readdirSync(dir), ['kill-switch.json'])
    })
  })
})

describe('kill-switch DB persistence via DbContext', () => {
  test('trip and reset commit through the injected DbContext', () => {
    withDir(dir => {
      const dbPath = join(dir, 'ks.db')
      const db = new DatabaseSync(dbPath)
      const reader = new DatabaseSync(dbPath)
      try {
        const ks = new GlobalKillSwitch({ db: new DbContext(db), pollIntervalMs: 0 })
        ks.trip({ reason: 'db drill' })
        assert.equal(db.isTransaction, false)
        assert.equal(
          new GlobalKillSwitch({ db: new DbContext(reader), pollIntervalMs: 0 }).status().reason,
          'db drill',
        )
        ks.reset()
        assert.equal(
          new GlobalKillSwitch({ db: new DbContext(reader), pollIntervalMs: 0 }).isActive(),
          false,
        )
      } finally {
        reader.close()
        db.close()
      }
    })
  })

  test('joins an outer transaction on the same connection and follows its commit/rollback', () => {
    withDir(dir => {
      const db = new DatabaseSync(join(dir, 'ks.db'))
      try {
        const ks = new GlobalKillSwitch({ db: new DbContext(db), pollIntervalMs: 0 })
        const outer = new DbContext(db)
        outer.write(() => {
          ks.trip({ reason: 'inside outer tx' })
        })
        assert.equal(db.isTransaction, false)
        assert.equal(
          new GlobalKillSwitch({ db: new DbContext(db), pollIntervalMs: 0 }).status().reason,
          'inside outer tx',
        )

        assert.throws(
          () =>
            outer.write(() => {
              ks.trip({ reason: 'rolled back', tenantId: 'acme' })
              throw new Error('outer abort')
            }),
          /outer abort/,
        )
        assert.equal(db.isTransaction, false)
        assert.equal(
          new GlobalKillSwitch({ db: new DbContext(db), pollIntervalMs: 0 }).activeTenants().length,
          0,
        )
      } finally {
        db.close()
      }
    })
  })
})
