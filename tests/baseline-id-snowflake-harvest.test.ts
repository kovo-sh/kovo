/**
 * Host baseline-id admission is the kernel's `isValidBaselineObjectId`: an 18-digit string snowflake is harvested as
 * a baseline object id, while short numerics, lossy double renderings and ms-scaled `...000` tails stay refused
 * (and the host gate agrees with the kernel gate on every case).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { isValidBaselineObjectId } from '../src/server/kernel/oracles/tenancy-secondary-fk.ts'
import {
  baselineIdIneligibility,
  extractBaselineObjectIds,
  isValidBaselineId,
} from '../src/server/verify/inline/live-tenancy-baseline-helpers.ts'

const SNOWFLAKE = '418273956102847365'
const REFUSED = [
  '12345',
  '1234567890',
  '1712345678901',
  String(Number('9007199254740993')),
  '418273956102847000',
]

const harvest = (id: string): string[] => extractBaselineObjectIds({ items: [{ id }] })

test('host gate is the kernel baseline gate', () => {
  assert.equal(isValidBaselineId, isValidBaselineObjectId)
})

test('an 18-digit string snowflake is harvested as a victim baseline id', () => {
  assert.equal(isValidBaselineId(SNOWFLAKE), true)
  assert.equal(baselineIdIneligibility(SNOWFLAKE), null)
  assert.deepEqual(harvest(SNOWFLAKE), [SNOWFLAKE])
})

test('short numerics, lossy doubles and ...000 tails stay refused', () => {
  for (const id of REFUSED) {
    assert.equal(isValidBaselineId(id), false, `digits(${id.length}) must be refused`)
    assert.equal(isValidBaselineObjectId(id), false)
    assert.equal(baselineIdIneligibility(id), 'numeric_id_ineligible')
    assert.deepEqual(harvest(id), [])
  }
  assert.equal(isValidBaselineId(Number(SNOWFLAKE.slice(0, 15))), false)
})
