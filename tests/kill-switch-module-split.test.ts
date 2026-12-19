/**
 * The global kill switch is a facade over cohesive `core/kill-switch/kill-switch-*.ts` sub-modules.
 * These tests pin the backward-compatible public surface (same runtime keys, identical bindings)
 * and walk the moved snapshot parse/merge/read paths once through both the sub-modules and the
 * facade so the wiring cannot drift.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { DbContext } from '../src/server/storage/db-context.ts'
import { describe, test } from 'node:test'
import { KILL_SWITCH_POLL_BUDGETS } from '../src/server/core/budgets/run-safety-budgets-kill-switch.ts'
import * as snapshot from '../src/server/core/kill-switch/kill-switch-snapshot.ts'
import * as state from '../src/server/core/kill-switch/kill-switch-state.ts'
import * as facade from '../src/server/kill-switch.ts'
import type { KillSwitchState } from '../src/server/kill-switch.ts'

function entry(overrides: Partial<KillSwitchState> = {}): KillSwitchState {
  return { ...state.emptyState(0), ...overrides }
}

describe('kill-switch facade surface', () => {
  test('exports exactly the pre-split runtime symbols', () => {
    assert.deepEqual(Object.keys(facade).sort(), [
      'GlobalKillSwitch',
      'KillSwitchTrippedError',
      'configureGlobalKillSwitch',
      'globalKillSwitch',
    ])
  })

  test('re-exported error is the sub-module original and keeps its shape', () => {
    assert.strictEqual(facade.KillSwitchTrippedError, state.KillSwitchTrippedError)
    const err = new facade.KillSwitchTrippedError(
      entry({ active: true, reason: 'drill', tenantId: 'acme', trippedAt: 7 }),
    )
    assert.equal(err.code, 'KILL_SWITCH_TRIPPED')
    assert.equal(err.name, 'KillSwitchTrippedError')
    assert.equal(err.message, 'Kill switch active (tenant "acme"): drill')
    assert.equal(err.trippedAt, 7)
  })

  test('globalKillSwitch singleton is shared via the process-wide symbol', () => {
    assert.ok(facade.globalKillSwitch instanceof facade.GlobalKillSwitch)
    assert.strictEqual(
      (globalThis as Record<symbol, unknown>)[Symbol.for('kovo.globalKillSwitch')],
      facade.globalKillSwitch,
    )
  })
})

describe('kill-switch state + snapshot sub-modules', () => {
  test('normalizeTenantId trims and maps blanks to global', () => {
    assert.equal(state.normalizeTenantId('  t1 '), 't1')
    assert.equal(state.normalizeTenantId('   '), null)
    assert.equal(state.normalizeTenantId(undefined), null)
  })

  test('mergeExternalSnapshots: higher generation wins, equal generation fails closed', () => {
    const base = { global: entry({ generation: 3 }), tenants: new Map(), generation: 3 }
    const stale = {
      global: entry({ active: true, generation: 2 }),
      tenants: new Map([['t1', entry({ active: true, tenantId: 't1', generation: 2 })]]),
      generation: 2,
    }
    const merged = snapshot.mergeExternalSnapshots(base, stale)
    assert.equal(merged.global.active, false)
    assert.equal(merged.tenants.get('t1')?.active, true)
    assert.equal(merged.generation, 3)
    const tie = snapshot.mergeExternalSnapshots(base, {
      ...stale,
      global: entry({ active: true, generation: 3 }),
    })
    assert.equal(tie.global.active, true)
  })

  test('decodeFileSnapshotPayload: one-pass validate + decode; legacy single-slot tenant never overwrites global', () => {
    const decoded = (raw: unknown) => {
      const snap = snapshot.decodeFileSnapshotPayload(raw, 4)
      assert.notEqual(snap, 'unreadable')
      return snap as Exclude<typeof snap, 'unreadable'>
    }
    const legacy = decoded({ active: true, tenantId: 'acme' })
    assert.equal(legacy.global.active, false)
    assert.equal(legacy.tenants.get('acme')?.generation, 5)
    const current = decoded({
      active: true,
      reason: 'drill',
      trippedBy: 'ops',
      trippedAt: 7,
      generation: 9,
      globalGeneration: 8,
      tenants: {
        acme: { active: true, reason: null, generation: 11 },
        ' default ': { active: true },
      },
    })
    assert.deepEqual(current.global, {
      active: true,
      reason: 'drill',
      trippedBy: 'ops',
      trippedAt: 7,
      tenantId: null,
      generation: 8,
    })
    assert.deepEqual(current.tenants.get('acme'), {
      active: true,
      reason: null,
      trippedBy: null,
      trippedAt: null,
      tenantId: 'acme',
      generation: 11,
    })
    assert.equal(current.tenants.size, 1, 'the implicit default tenant is the global scope')
    assert.equal(current.generation, 11)
    // Fail closed on every malformed shape (previously split across a validator and a lenient parser).
    for (const bad of [
      null,
      [],
      'x',
      { tenants: {} },
      { active: 'yes' },
      { active: false, reason: 3 },
      { active: false, trippedAt: 'now' },
      { active: false, generation: null },
      { active: false, generation: Number.NaN },
      { active: false, globalGeneration: null },
      { active: false, tenants: [] },
      { active: false, tenants: { acme: { active: 1 } } },
      { active: false, tenants: { '': null } },
    ]) {
      assert.equal(snapshot.decodeFileSnapshotPayload(bad, 0), 'unreadable', JSON.stringify(bad))
    }
  })

  test('readDbSnapshot: unreadable before tables exist, absent when empty, tenant rows after a trip', () => {
    const db = new DatabaseSync(':memory:')
    try {
      const missing = snapshot.readDbSnapshot(db)
      assert.equal(
        missing.kind,
        'unreadable',
        'a SELECT error must fail closed, not read as "no state"',
      )
      assert.ok(
        missing.kind === 'unreadable' && missing.cause instanceof Error,
        'the SQLite error is kept',
      )
      const ks = new facade.GlobalKillSwitch({ db: new DbContext(db) })
      assert.deepEqual(snapshot.readDbSnapshot(db), { kind: 'absent' })
      ks.trip({ reason: 'tenant drill', tenantId: 'acme', now: 1 })
      const read = snapshot.readDbSnapshot(db)
      assert.equal(read.kind, 'present')
      assert.equal(read.kind === 'present' && read.snapshot.global.active, false)
      assert.equal(read.kind === 'present' && read.snapshot.tenants.get('acme')?.active, true)
    } finally {
      db.close()
    }
  })

  test('readDbSnapshot: a closed connection is unreadable and the facade fails closed', () => {
    const db = new DatabaseSync(':memory:')
    const ks = new facade.GlobalKillSwitch({ db: new DbContext(db), pollIntervalMs: 0 })
    assert.equal(ks.isActive(), false)
    db.close()
    assert.equal(snapshot.readDbSnapshot(db).kind, 'unreadable')
    assert.equal(ks.isActive(), true)
    assert.equal(ks.status().reason, 'state_unreadable')
  })

  test('default external poll interval is the registered KILL_SWITCH_POLL_BUDGETS bound', () => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-ks-poll-'))
    try {
      const filePath = join(dir, 'kill-switch.json')
      const interval = KILL_SWITCH_POLL_BUDGETS.pollIntervalMs
      let t = 1_000
      const ks = new facade.GlobalKillSwitch({ filePath, now: () => t })
      assert.equal(ks.isActive(), false, 'first poll reads (no file yet)')
      writeFileSync(filePath, JSON.stringify({ active: true, reason: 'sibling', generation: 9 }))
      t += interval - 1
      assert.equal(
        ks.isActive(),
        false,
        'inside the registered interval the external state is not re-read',
      )
      t += 1
      assert.equal(ks.isActive(), true, 'at the registered interval the sibling trip is adopted')
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test('facade adopts an externally written file trip through the moved parser', () => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-ks-split-'))
    try {
      const filePath = join(dir, 'kill-switch.json')
      const ks = new facade.GlobalKillSwitch({ filePath, pollIntervalMs: 0 })
      assert.equal(ks.isActive(), false)
      writeFileSync(
        filePath,
        JSON.stringify({ active: true, reason: 'sibling', tenantId: null, generation: 9 }),
      )
      ks.syncFromExternal(true)
      assert.equal(ks.isActive('anyone'), true)
      assert.throws(() => ks.assertAllowed(), facade.KillSwitchTrippedError)
      assert.equal(ks.signal.aborted, true)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})
