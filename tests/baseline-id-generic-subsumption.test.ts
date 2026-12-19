/**
 * Host baseline-id eligibility no longer carries its own generic-word regex: every generic / placeholder token the old
 * word table refused is still refused by the structural rules alone (shape, numeric, periodic body, entropy floor), and
 * the kernel's public-tenant sentinels still read `generic_id_ineligible`. Real server ids stay eligible.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  baselineIdIneligibility,
  isValidBaselineId,
} from '../src/server/verify/inline/live-tenancy-baseline-helpers.ts'
import { PUBLIC_TENANTS } from '../src/server/kernel/support/tenant-identity.ts'

const PLACEHOLDERS = [
  'default',
  'example',
  'sample',
  'public',
  'shared',
  'global',
  'system',
  'template',
  'welcome',
  'onboarding',
  'demo',
  'test',
  'null',
  'undefined',
  '0',
  '00000000',
  '0000000000000000',
  'TEMPLATE',
  'Onboarding',
  'UNDEFINED',
]

test('placeholder tokens stay ineligible through structural rules alone', () => {
  for (const tok of PLACEHOLDERS) {
    assert.equal(
      isValidBaselineId(tok),
      false,
      `placeholder #${PLACEHOLDERS.indexOf(tok)} must stay refused`,
    )
    assert.notEqual(baselineIdIneligibility(tok), null)
  }
})

test('kernel public-tenant sentinels of baseline shape read generic_id_ineligible', () => {
  const shaped = [...PUBLIC_TENANTS].filter(t => t.length >= 8)
  assert.ok(shaped.includes('unauthenticated'), 'kernel set carries the unauthenticated sentinel')
  for (const t of shaped) {
    assert.equal(isValidBaselineId(t), false)
    assert.equal(baselineIdIneligibility(t), 'generic_id_ineligible')
    assert.equal(baselineIdIneligibility(t.toUpperCase()), 'generic_id_ineligible')
  }
})

test('server-generated ids stay eligible', () => {
  for (const id of [
    '3f2a9c1e-7b4d-4e8a-9c21-5d6e7f8a9b01',
    'ckv9x2m3p0001qz8r',
    'usr_7Hq2Lm9Xa4',
  ]) {
    assert.equal(isValidBaselineId(id), true)
    assert.equal(baselineIdIneligibility(id), null)
  }
})
