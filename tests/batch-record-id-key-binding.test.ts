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

describe('findNonErrorBatchRecord binds the protected id only through identifier-shaped keys', () => {
  test('non-identifier keys that merely end in "id" never bind the record', () => {
    for (const k of ['paid', 'valid', 'void', 'grid', 'Invalid']) {
      const batch = { results: [{ [k]: 'rec_99', title: 'own row' }] }
      assert.equal(findNonErrorBatchRecord(batch, undefined, 'rec_99'), null, k)
    }
  })

  test('denial echo keys never bind the record', () => {
    const batch = {
      results: [
        { requested_id: 'rec_99', note: 'not returned' },
        { input_id: 'rec_99', note: 'x' },
      ],
    }
    assert.equal(findNonErrorBatchRecord(batch, undefined, 'rec_99'), null)
  })

  test('a reference key on a record with a different primary id does not bind', () => {
    const batch = { results: [{ id: 'c_own_1', postId: 'rec_99', body: 'own comment' }] }
    assert.equal(findNonErrorBatchRecord(batch, undefined, 'rec_99'), null)
  })

  test('identity and identifier-suffix keys still bind the returned record', () => {
    const cases: Record<string, unknown>[] = [
      { id: 'rec_99', secret: 'v' },
      { uuid: 'rec_99', secret: 'v' },
      { secret_id: 'rec_99', value: 'v' },
      { recordId: 'rec_99', value: 'v' },
      { USER_ID: 'rec_99', value: 'v' },
      { id: 'rec_99', slug: 'rec_99', value: 'v' },
    ]
    for (const rec of cases) {
      assert.equal(
        findNonErrorBatchRecord({ results: [rec] }, undefined, 'rec_99'),
        rec,
        JSON.stringify(Object.keys(rec)),
      )
    }
  })

  test('batch_partial_authz rejects an own row that only references or echoes the foreign id', () => {
    const own = { id: 'sec_own_1', val: 'a' }
    assert.equal(
      batchClaim({ items: [own, { id: 'sec_foreign_2', val: 'secret-value' }] }).satisfied,
      true,
    )
    assert.equal(
      batchClaim({ items: [{ ...own, linkedSecretId: 'sec_foreign_2' }] }).satisfied,
      false,
    )
    assert.equal(batchClaim({ items: [own, { paid: 'sec_foreign_2', val: 'x' }] }).satisfied, false)
    assert.equal(
      batchClaim({ items: [own, { requested_id: 'sec_foreign_2', val: 'x' }] }).satisfied,
      false,
    )
  })

  test('R3-05 review: any primary identity spelling marks a referencing row as the own row', () => {
    for (const pk of ['_id', 'ID', 'Id', 'uuid', 'slug']) {
      const row = { [pk]: 'sec_own_1', linkedSecretId: 'sec_foreign_2', val: 'own-val' }
      assert.equal(findNonErrorBatchRecord({ items: [row] }, undefined, 'sec_foreign_2'), null, pk)
      assert.equal(batchClaim({ items: [row] }).satisfied, false, pk)
    }
    for (const k of ['ref', 'key']) {
      const row = { id: 'sec_own_1', [k]: 'sec_foreign_2', val: 'own-val' }
      assert.equal(batchClaim({ items: [row] }).satisfied, false, k)
    }
    for (const pk of ['_id', 'ID', 'uuid']) {
      const row = { [pk]: 'sec_foreign_2', val: 'secret-value' }
      assert.equal(findNonErrorBatchRecord({ items: [row] }, undefined, 'sec_foreign_2'), row, pk)
    }
  })
})
