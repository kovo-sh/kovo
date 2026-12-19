/**
 * OB-W1-A: the object-binding wire controls (`outsiderControl`, `sameOwnerReadPlane` and their private helpers) live
 * in `object-binding-controls.ts` only. `object-binding-audience.ts` forwards the two public symbols verbatim (same function
 * objects), so the graph resolves the one implementation and no second copy can drift. Behavioural equivalence of the move is
 * pinned by the existing C106 corpus suites (`object-binding-audience-write-body-full-value`, `-grant-window`) and
 * `tests/kernel-parity-pin.test.ts`.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import * as audience from '../src/server/kernel/support/object-binding-audience.ts'
import * as controls from '../src/server/kernel/support/object-binding-controls.ts'

test('audience forwards the control primitives by identity', () => {
  assert.equal(audience.outsiderControl, controls.outsiderControl)
  assert.equal(audience.sameOwnerReadPlane, controls.sameOwnerReadPlane)
})
