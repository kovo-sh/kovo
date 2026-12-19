/**
 * Recorded-exchange core port: `core/ports/recorded-exchange.ts` is the canonical, dependency-free home of the wire
 * record type, the duplicate-JSON-key scanner, and the role-effect readback field table. Pins (1) the core effect-field
 * table stays key-total against the kernel's `RoleDefiningEffectKind` union and (2) the duplicate-key scanner. That the
 * live engine/lead importers and the verify role-premise projection read the core port (its only effect-field table)
 * instead of a legacy compiler / live-verifier module is `scripts/static-invariants/recorded-exchange-port-canonical.mts`
 * (`check-repo-invariants`).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { RoleDefiningEffectKind } from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import {
  DEFAULT_EFFECT_FIELD,
  hasDuplicateJsonKey,
} from '../src/server/core/ports/recorded-exchange.ts'

type CoreEffectKind = keyof typeof DEFAULT_EFFECT_FIELD
// Compile-time key totality in both directions against the kernel union.
const coreCoversKernel: Readonly<Record<RoleDefiningEffectKind, string>> = DEFAULT_EFFECT_FIELD
const kernelCoversCore: readonly RoleDefiningEffectKind[] = Object.keys(
  DEFAULT_EFFECT_FIELD,
) as CoreEffectKind[]

test('core effect-field table is key-total vs the kernel union', () => {
  assert.equal(Object.isFrozen(DEFAULT_EFFECT_FIELD), true)
  assert.deepEqual(kernelCoversCore.toSorted(), Object.keys(coreCoversKernel).toSorted())
  const fields = Object.values(DEFAULT_EFFECT_FIELD)
  assert.equal(new Set(fields).size, fields.length, 'inverse map field -> kind must be unambiguous')
})

test('core duplicate-key scanner detects repeated object keys', () => {
  assert.equal(hasDuplicateJsonKey('{"a":1,"a":2}'), true)
  assert.equal(hasDuplicateJsonKey('{"a":1,"b":2}'), false)
  assert.equal(hasDuplicateJsonKey('{"sub":1,"s\\u0075b":2}'), true)
  assert.equal(hasDuplicateJsonKey('{"\\u0073ub":1,"sub":2}'), true)
  assert.equal(hasDuplicateJsonKey('{"a\\"b":1,"a\\u0022b":2}'), true)
  assert.equal(hasDuplicateJsonKey('{"a\\qb":1}'), true)
  assert.equal(hasDuplicateJsonKey('{"sub":1,"s\\u0076b":2}'), false)
})
