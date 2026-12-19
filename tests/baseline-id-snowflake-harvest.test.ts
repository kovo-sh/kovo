/**
 * Host baseline-id admission is the kernel's `isValidBaselineObjectId`: an 18-digit string snowflake is harvested into
 * the victim baseline ledger, while short numerics, lossy double renderings and ms-scaled `...000` tails stay refused
 * (and the host gate agrees with the kernel gate on every case).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { HostCanaryMintRecord } from '../src/server/kernel/index.ts'
import { isValidBaselineObjectId } from '../src/server/kernel/oracles/tenancy-secondary-fk.ts'
import {
  baselineIdIneligibility,
  isValidBaselineId,
  registerBaselineIdsFromExchange,
} from '../src/server/verify/inline/live-tenancy-baseline-helpers.ts'

const SNOWFLAKE = '418273956102847365'
const REFUSED = [
  '12345',
  '1234567890',
  '1712345678901',
  String(Number('9007199254740993')),
  '418273956102847000',
]

function harvest(id: string): HostCanaryMintRecord[] {
  const ledger: HostCanaryMintRecord[] = []
  registerBaselineIdsFromExchange(ledger, {
    exchangeId: 'gx1',
    method: 'GET',
    status: 200,
    pathAndQuery: '/api/items',
    responseJson: { items: [{ id }] },
    actorPersona: 'alice',
    actorTenant: 'tenant-a',
  })
  return ledger
}

test('host gate is the kernel baseline gate', () => {
  assert.equal(isValidBaselineId, isValidBaselineObjectId)
})

test('an 18-digit string snowflake is harvested as a victim baseline id', () => {
  assert.equal(isValidBaselineId(SNOWFLAKE), true)
  assert.equal(baselineIdIneligibility(SNOWFLAKE), null)
  const ledger = harvest(SNOWFLAKE)
  assert.equal(ledger.length, 1)
  assert.equal(ledger[0]?.purpose, 'victim_baseline_id')
})

test('short numerics, lossy doubles and ...000 tails stay refused', () => {
  for (const id of REFUSED) {
    assert.equal(isValidBaselineId(id), false, `digits(${id.length}) must be refused`)
    assert.equal(isValidBaselineObjectId(id), false)
    assert.equal(baselineIdIneligibility(id), 'numeric_id_ineligible')
    assert.equal(harvest(id).length, 0)
  }
  assert.equal(isValidBaselineId(Number(SNOWFLAKE.slice(0, 15))), false)
})
