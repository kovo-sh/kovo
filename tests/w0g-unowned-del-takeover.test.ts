import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { settleDbEffect } from '../src/server/core/ports/sealed-effect-witness.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import {
  dbRowDeletionOf,
  dbRowEffectOf,
} from '../src/server/verify/policy-corroboration/db-row-effect.ts'
import { wireEffectOf } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import {
  inlineKernelInputSnapshot,
  readKernelInputSnapshot,
  type KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { captureCausalProofSnapshot } from '../src/server/verify/replay/kis-extended-capsules.ts'
import { KIS_INLINE_ONLY } from '../src/server/verify/replay/kis-v3-store-codec.ts'
import { exportSnapshotOf } from './fixtures/c111-open-by-design/timestamped-export-twin.ts'
import {
  ACTOR,
  OWNER,
  bracketScenario,
  owned,
  row,
  type BracketScenario,
  type Cells,
} from './helpers/dj-dbop-bracket.ts'

describe('deletion of a pre-existing row with an empty owner reference', () => {
  const blank = (value: string | null): Cells => ({
    owner: ['text', value],
    title: ['text', 'Shared draft'],
  })
  const catalog: NonNullable<BracketScenario['linkCatalog']> = {
    tables: [
      {
        table: 'records',
        primaryKey: ['id'],
        pkEngineFilled: false,
        foreignKeys: [{ columns: ['owner'], refTable: 'users', refColumns: ['id'] }],
        fractionalOrFloatColumns: [],
      },
    ],
  }
  const snapshotOf = (initial: Cells, options: BracketScenario = {}) => {
    const { req } = bracketScenario({
      mode: 'write',
      planted: false,
      owner: { kind: 'owner_fk_unproven', reason: 'U6' },
      linkCatalog: catalog,
      frontier: [row('users', 'owner-id', owned(OWNER), { id: ['text', 'owner-id'] })],
      target: { s0: initial, s1: initial, s2: 'absent', s3: 'absent' },
      ...options,
    })
    const sealed = captureCausalProofSnapshot(req, createKernel().evaluateCausalProof(req))
    const read = readKernelInputSnapshot(
      JSON.stringify(inlineKernelInputSnapshot(sealed)),
      KIS_INLINE_ONLY,
    )
    assert.ok(read.ok)
    return read.snapshot
  }

  for (const value of ['', null]) {
    test(`DB bracket upgrades a deletion with an ${value === null ? 'explicit null' : 'empty'} owner`, () => {
      const snapshot = snapshotOf(blank(value))
      const fact = dbRowEffectOf(snapshot)
      assert.equal(fact?.kind, 'db_row_mutation')
      assert.deepEqual(dbRowDeletionOf(snapshot), fact)
      const probeExchangeId = snapshot.claims.probe
      assert.ok(probeExchangeId)
      const result = settleDbEffect({ kind: 'bound', effectForProbe: () => fact }, 'run', {
        kind: 'served_only',
        probeExchangeId,
        status: 200,
      })
      assert.deepEqual(result, {
        kind: 'stands',
        bearing: 'upgraded',
        witness: {
          kind: 'state_delta',
          plane: 'db_row',
          probeExchangeId,
          changed: ['owner', 'title'],
        },
      })
    })
  }

  test('a missing owner cell, unknown owner, or absent catalog gives no DB effect', () => {
    assert.equal(dbRowEffectOf(snapshotOf({ title: ['text', 'Shared draft'] })), null)
    assert.equal(dbRowEffectOf(snapshotOf(blank('unresolved-id'))), null)
    assert.equal(dbRowEffectOf(snapshotOf(blank(''), { linkCatalog: { tables: [] } })), null)
    assert.equal(dbRowEffectOf(snapshotOf(blank(''), { frontier: [] })), null)
  })

  test('an actor-held row or a row that appeared after the opening read gives no DB effect', () => {
    const legacy = blank('')
    assert.equal(dbRowEffectOf(snapshotOf(legacy, { owner: owned(ACTOR) })), null)
    assert.equal(
      dbRowEffectOf(
        snapshotOf(legacy, {
          target: { s0: 'absent', s1: legacy, s2: 'absent', s3: 'absent' },
        }),
      ),
      null,
    )
  })

  test('an update of an unowned row gives no DB effect', () => {
    const legacy = blank('')
    const updated: Cells = { ...legacy, title: ['text', 'Edited draft'] }
    assert.equal(
      dbRowEffectOf(
        snapshotOf(legacy, {
          target: { s0: legacy, s1: legacy, s2: updated, s3: updated },
        }),
      ),
      null,
    )
  })
})

describe('append to a destination named by a recorded write', () => {
  const destination = '/collections/drafts'
  const original = { entries: [{ name: 'outline.txt' }] }
  const appended = {
    entries: [...original.entries, { name: 'summary.txt', added: '2026-01-01T10:00:00Z' }],
  }
  const json = { 'content-type': 'application/json' }
  const fact = (seq: number, response: unknown, over: Partial<KisFact> = {}): KisFact => ({
    exchangeId: `x${seq}`,
    seq,
    sentOrder: seq * 10,
    doneOrder: seq * 10 + 1,
    origin: 'http://app-a.test',
    path: destination,
    method: 'GET',
    status: 200,
    stateUniverse: { kind: 'canonical' },
    actorPersona: 'owner',
    actorTenant: 'team-a',
    responseHeaders: json,
    responseBody: JSON.stringify(response),
    ...over,
  })
  const probe = (over: Partial<KisFact> = {}) =>
    fact(
      5,
      { ok: true },
      {
        actorPersona: 'member',
        actorTenant: 'team-b',
        method: 'POST',
        path: '/archive/import',
        requestHeaders: json,
        requestBody: JSON.stringify({ destination }),
        ...over,
      },
    )
  const effectOf = (facts: readonly KisFact[], p = probe()) => {
    const effect = wireEffectOf(exportSnapshotOf([...facts, p], p.exchangeId), p)
    return effect?.kind === 'state_delta' ? effect.changed : null
  }

  test('an exact destination in the request body or query binds the appended entry', () => {
    const direct = [fact(1, original), fact(2, original), fact(8, appended)]
    assert.deepEqual(effectOf(direct), ['entries.1.name'])
    const query = { destination }
    assert.deepEqual(effectOf(direct, probe({ query, requestBody: undefined })), ['entries.1.name'])
    const selected = direct.map(f => ({
      ...f,
      path: '/collections',
      query: { select: destination },
    }))
    assert.deepEqual(effectOf(selected), ['entries.1.name'])
    assert.deepEqual(effectOf([fact(1, []), fact(2, []), fact(8, ['summary.txt'])]), ['0'])
  })

  test('a no-op or clock-only append gives no state delta', () => {
    assert.equal(effectOf([fact(1, original), fact(2, original), fact(8, original)]), null)
    const clock = { entries: [...original.entries, { added: '2026-01-01T10:00:00Z' }] }
    assert.equal(effectOf([fact(1, original), fact(2, original), fact(8, clock)]), null)
  })

  test('an intervening or unordered write gives no state delta, even if it reports failure', () => {
    for (const write of [
      fact(3, {}, { method: 'POST', path: '/jobs', status: 500 }),
      fact(6, {}, { method: 'POST', path: '/jobs' }),
      fact(6, {}, { method: 'POST', path: '/jobs', sentOrder: 20, doneOrder: 82 }),
    ])
      assert.equal(effectOf([fact(1, original), fact(2, original), write, fact(8, appended)]), null)
  })

  test('different baselines, diverging later views, or a different collection give no state delta', () => {
    assert.equal(effectOf([fact(1, { entries: [] }), fact(2, original), fact(8, appended)]), null)
    assert.equal(
      effectOf([fact(1, original), fact(2, original), fact(8, appended), fact(9, original)]),
      null,
    )
    const other = { path: '/collections/reviews' }
    assert.equal(
      effectOf([fact(1, original, other), fact(2, original, other), fact(8, appended, other)]),
      null,
    )
  })

  test('ambiguous destinations, partial views, and missing host order give no state delta', () => {
    const direct = [fact(1, original), fact(2, original), fact(8, appended)]
    const ambiguous = probe({
      queryPairs: [
        ['destination', destination],
        ['destination', '/collections/reviews'],
      ],
      requestBody: undefined,
    })
    assert.equal(effectOf(direct, ambiguous), null)
    assert.equal(
      effectOf([fact(1, original), fact(2, original), fact(8, appended, { status: 206 })]),
      null,
    )
    assert.equal(effectOf(direct, probe({ sentOrder: undefined })), null)
  })

  test('a replacement, a new array field, or the caller reading their own view gives no state delta', () => {
    const rewritten = { entries: [{ name: 'replaced.txt' }, ...appended.entries] }
    const direct = [fact(1, original), fact(2, original), fact(8, appended)]
    assert.equal(effectOf([fact(1, original), fact(2, original), fact(8, rewritten)]), null)
    assert.equal(effectOf([fact(1, {}), fact(2, {}), fact(8, appended)]), null)
    assert.equal(effectOf(direct, probe({ actorPersona: 'owner', actorTenant: 'team-a' })), null)
  })
})
