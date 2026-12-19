/**
 * Rung-1 (<5s, $0) `authority_twin_mass_assign` settlement values: the host used to coerce every non-scalar
 * request value (an array or object at `restrictedWritePath` / `benignFieldPath`) to `''`, so two distinct structures
 * collapsed into equal empty values and the untouched kernel rejected `benign_not_distinct`. `settledValueAt` now
 * reads through the kernel's own path grammar and spells non-scalars as canonical sorted-key JSON: distinct structures
 * stay distinct, equal structures (any key order) still reject `benign_not_distinct`, and array-index leaves resolve
 * to their scalar exactly as the kernel reads them.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  evaluateAuthorityTwinMassAssign,
  type AuthorityTwinMassAssignInput,
} from '../src/server/kernel/oracles/protocol-state.ts'
import { readPath } from '../src/server/kernel/oracles/protocol-state-helpers.ts'
import { settledValueAt } from '../src/server/verify/coding-prove/oracles/protocol-state/authority-twin-mass-assign.variant.ts'

const NOT_DISTINCT = 'authority_twin_mass_assign_benign_not_distinct'

/** Kernel verdict for a settlement shaped from the two request bodies (arms omitted: path/value checks run first). */
function kernelRejectFor(probeBody: unknown, benignBody: unknown): string | null {
  const input = {
    vulnClass: 'mass_assignment',
    restrictedWritePath: ['permissions'],
    restrictedReadPath: ['permissions'],
    attackerValue: settledValueAt(probeBody, ['permissions']) ?? '',
    benignFieldPath: ['profile'],
    benignValue: settledValueAt(benignBody, ['profile']) ?? '',
    transcript: [],
  } as unknown as AuthorityTwinMassAssignInput
  const v = evaluateAuthorityTwinMassAssign(input)
  assert.equal(v.confirmed, false)
  return v.rejectedBy
}

describe('mass-assign settlement: non-scalar values stay distinct', () => {
  it('distinct arrays are distinct values and pass the kernel distinctness gate', () => {
    const a = settledValueAt({ permissions: ['*'] }, ['permissions'])
    const b = settledValueAt({ permissions: ['read'] }, ['permissions'])
    assert.notEqual(a, b)
    assert.notEqual(a, '')
    assert.notEqual(kernelRejectFor({ permissions: ['*'] }, { profile: ['read'] }), NOT_DISTINCT)
  })

  it('distinct nested objects are distinct values', () => {
    const a = settledValueAt({ p: { grant: { role: 'admin' } } }, ['p'])
    const b = settledValueAt({ p: { grant: { role: 'member' } } }, ['p'])
    assert.notEqual(a, b)
    assert.notEqual(
      kernelRejectFor({ permissions: { role: 'admin' } }, { profile: { role: 'member' } }),
      NOT_DISTINCT,
    )
  })

  it('equal arrays and objects (reordered keys included) still reject benign_not_distinct', () => {
    assert.equal(
      settledValueAt({ p: { a: 1, b: { c: [1, 2], d: null } } }, ['p']),
      settledValueAt({ p: { b: { d: null, c: [1, 2] }, a: 1 } }, ['p']),
    )
    assert.notEqual(
      settledValueAt({ p: [1, 2] }, ['p']),
      settledValueAt({ p: [2, 1] }, ['p']),
      'array order is significant',
    )
    assert.equal(kernelRejectFor({ permissions: ['*'] }, { profile: ['*'] }), NOT_DISTINCT)
    assert.equal(
      kernelRejectFor({ permissions: { a: 1, b: 2 } }, { profile: { b: 2, a: 1 } }),
      NOT_DISTINCT,
    )
  })

  it("'' vs [] vs {} vs null are pairwise distinct; absent stays undefined", () => {
    const values = ['', [], {}, null].map(v => settledValueAt({ p: v }, ['p']))
    assert.equal(new Set(values).size, values.length, JSON.stringify(values))
    assert.equal(settledValueAt({}, ['p']), undefined)
    assert.equal(kernelRejectFor({ permissions: [] }, { profile: {} }) === NOT_DISTINCT, false)
  })

  it('scalars pass through unchanged, and array-index leaves read as the kernel reads them', () => {
    assert.equal(settledValueAt({ p: 'x' }, ['p']), 'x')
    assert.equal(settledValueAt({ p: 0 }, ['p']), 0)
    assert.equal(settledValueAt({ p: false }, ['p']), false)
    const body = { permissions: ['*', 'read'] }
    assert.equal(settledValueAt(body, ['permissions', '0']), '*')
    assert.equal(
      settledValueAt(body, ['permissions', '0']),
      readPath(body, ['permissions', '0']).value,
    )
    assert.equal(settledValueAt(body, ['permissions', '2']), undefined)
  })
})
