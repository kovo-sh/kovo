// pmr-d65b685c0dfd: a row's exact `id` / `_id` is its identity; sibling alias keys (`slug`, `uuid`, `key`, `ref`)
// holding other values never veto the binding, while an own row referencing the target still never binds.
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import {
  evaluateDualTenantAbac,
  findNonErrorBatchRecord,
  type HostSignedRecord,
} from '../src/server/v8-oracle-families.ts'

const T0 = 1_760_000_000_000
const rec = (o: Partial<HostSignedRecord> & { id: string }): HostSignedRecord => ({
  hostSignature: `hmac-sha256:${o.id}:deadbeefcafebabe`,
  timestampMs: T0,
  status: 200,
  method: 'GET',
  route: '/api/resource',
  surface: 'http',
  ...o,
})
const batchClaim = (json: unknown) =>
  evaluateDualTenantAbac({
    mode: 'batch_partial_authz',
    actor: { actorId: 'member_alpha', rolesByTenant: { org_alpha: 'member' } },
    ownTenantId: 'org_alpha',
    foreignTenantId: 'org_beta',
    ownRecordId: 'sec_own_1',
    foreignRecordId: 'sec_foreign_2',
    requestedIds: ['sec_own_1', 'sec_foreign_2'],
    singleForeignControlDenied: rec({
      id: 'sc-1',
      method: 'POST',
      status: 403,
      requestBody: JSON.stringify({ ids: ['sec_foreign_2'] }),
    }),
    batchRequest: rec({
      id: 'b-1',
      method: 'POST',
      requestBody: JSON.stringify({ ids: ['sec_own_1', 'sec_foreign_2'] }),
      timestampMs: T0 + 100,
      actorId: 'member_alpha',
      json,
    }),
    returnedForeignIds: ['sec_foreign_2'],
  })

describe('findNonErrorBatchRecord: exact id is the row identity, aliases are attributes', () => {
  test('a row bound by its id binds despite a differing slug / uuid / key / ref / guid', () => {
    for (const [pk, alias] of [
      ['id', 'slug'],
      ['id', 'uuid'],
      ['ID', 'key'],
      ['_id', 'ref'],
      ['Id', 'guid'],
    ] as const) {
      const row = { [pk]: '42', [alias]: 'some-title-or-v4', secret: 'v' }
      assert.equal(
        findNonErrorBatchRecord({ items: [row] }, undefined, '42'),
        row,
        `${pk}+${alias}`,
      )
    }
    const numeric = { id: 7, uuid: '0b6e3c1a-4c2d-4e8f-9a1b-2c3d4e5f6a7b', secret: 'v' }
    assert.equal(findNonErrorBatchRecord({ items: [numeric] }, undefined, '7'), numeric)
  })

  test('batch_partial_authz confirms a foreign row whose slug differs from its id', () => {
    const own = { id: 'sec_own_1', slug: 'own-title', val: 'a' }
    const foreign = { id: 'sec_foreign_2', slug: 'foreign-title', val: 'secret-value' }
    assert.equal(batchClaim({ items: [own, foreign] }).satisfied, true)
  })

  test('own rows that only reference the target still never bind', () => {
    const rows: Record<string, unknown>[] = [
      { id: 'sec_own_1', slug: 'sec_foreign_2', val: 'own' },
      { id: 'sec_own_1', uuid: 'sec_foreign_2', val: 'own' },
      { _id: 'sec_own_1', ref: 'sec_foreign_2', val: 'own' },
      { id: 'sec_own_1', linkedSecretId: 'sec_foreign_2', val: 'own' },
      { uuid: 'sec_own_1', linkedSecretId: 'sec_foreign_2', val: 'own' },
      { slug: 'sec_own_1', ref: 'sec_foreign_2', val: 'own' },
      // R3-05 review: the case-folded id arm still outranks an exact alias naming the target, and two
      // disagreeing id spellings (`id` beside `_id`) are an ambiguous identity that never binds.
      { ID: 'sec_own_1', uuid: 'sec_foreign_2', slug: 'own-title', val: 'own' },
      { _id: 'sec_foreign_2', id: 'sec_own_1', val: 'own' },
      { id: 'sec_foreign_2', _ID: 'sec_own_1', val: 'own' },
    ]
    for (const row of rows) {
      const k = JSON.stringify(Object.keys(row))
      assert.equal(findNonErrorBatchRecord({ items: [row] }, undefined, 'sec_foreign_2'), null, k)
      assert.equal(batchClaim({ items: [row] }).satisfied, false, k)
    }
  })
})
