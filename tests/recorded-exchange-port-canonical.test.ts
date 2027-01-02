/**
 * Recorded-exchange core port: `core/ports/recorded-exchange.ts` is the canonical, dependency-free home of the wire
 * record type, the duplicate-JSON-key scanner, and the role-effect readback field table. Pins (1) the core effect-field
 * table inverts to one kind per field and (2) the duplicate-key scanner. That the
 * live engine importers read the core port (its only effect-field table)
 * instead of a legacy compiler / live-verifier module is `scripts/static-invariants/recorded-exchange-port-canonical.mts`
 * (`check-repo-invariants`).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  DEFAULT_EFFECT_FIELD,
  hasDuplicateJsonKey,
} from '../src/server/core/ports/recorded-exchange.ts'

test('core effect-field table inverts to one kind per field', () => {
  assert.equal(Object.isFrozen(DEFAULT_EFFECT_FIELD), true)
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
