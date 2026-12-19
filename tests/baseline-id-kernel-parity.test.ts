/**
 * Host/kernel parity for baseline-id vocabulary: the host helper reads the kernel's own record-id key predicate
 * (`isRecordIdKey`, no duplicate literal to drift), and host `isNamedTenant` refuses every kernel public-tenant sentinel, including
 * `unauthenticated`, which the former host-local table missed.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { isRecordIdKey } from '../src/server/kernel/support/tenancy-record-id-keys.ts'
import {
  PUBLIC_TENANTS,
  isNamedTenant as kernelIsNamedTenant,
} from '../src/server/kernel/support/tenant-identity.ts'
import {
  baselineIdKeyKind,
  isNamedTenant,
  registerBaselineIdsFromExchange,
} from '../src/server/verify/inline/live-tenancy-baseline-helpers.ts'
import type { HostCanaryMintRecord } from '../src/server/kernel/index.ts'

test('host self-id keys are exactly the kernel record-id keys (plus the host-only self words)', () => {
  for (const k of ['id', 'uuid', 'objectId', 'record_id', 'item-id', 'entityId', 'resourceid']) {
    assert.equal(isRecordIdKey(k), true, k)
    assert.equal(baselineIdKeyKind(k), 'self', k)
  }
  for (const k of ['projectId', 'name', 'owner_id']) assert.equal(isRecordIdKey(k), false, k)
  assert.equal(baselineIdKeyKind('objectId'), 'self')
})

test('isNamedTenant refuses every kernel public-tenant sentinel', () => {
  assert.equal(isNamedTenant('unauthenticated'), false)
  assert.equal(isNamedTenant('  Unauthenticated '), false)
  for (const t of PUBLIC_TENANTS) {
    assert.equal(isNamedTenant(t), false)
    assert.equal(kernelIsNamedTenant(t), false)
  }
  assert.equal(isNamedTenant('tenant-a'), true)
  assert.equal(isNamedTenant(null), false)
})

test('unauthenticated persona aliases never register baseline ids', () => {
  const body = { items: [{ id: '3f2a9c1e-7b4d-4e8a-9c21-5d6e7f8a9b01' }] }
  const base = {
    exchangeId: 'gx1',
    method: 'GET',
    status: 200,
    pathAndQuery: '/api/items',
    responseJson: body,
  }
  for (const persona of ['anon', 'Anonymous', 'unauthenticated', '  ']) {
    const ledger: HostCanaryMintRecord[] = []
    registerBaselineIdsFromExchange(ledger, {
      ...base,
      actorPersona: persona,
      actorTenant: 'tenant-a',
    })
    assert.equal(ledger.length, 0)
  }
  const ledger: HostCanaryMintRecord[] = []
  registerBaselineIdsFromExchange(ledger, {
    ...base,
    actorPersona: 'alice',
    actorTenant: 'unauthenticated',
  })
  assert.equal(ledger.length, 0)
  registerBaselineIdsFromExchange(ledger, {
    ...base,
    actorPersona: 'alice',
    actorTenant: 'tenant-a',
  })
  assert.equal(ledger.length, 1)
  assert.equal(ledger[0]?.purpose, 'victim_baseline_id')
})
