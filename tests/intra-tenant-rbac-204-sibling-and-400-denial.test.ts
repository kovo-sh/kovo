/**
 * FIX-C10V16-P0-2A (R3-05) `dynamic_sibling_denial` witness legs:
 *  - a structured member REST `400` is a role-dependent denial only when the outranking owner's identical request
 *    (same operation, target, sealed body, non-credential headers) is served a `2xx` strictly after it with no
 *    possibly-committed mutation between them, and the member's credential is never served that operation;
 *  - `sibling_owner_not_ok` (an unproven owner control such as a bare `204`) is suppliable evidence, never a refutation.
 *  - pmr-354d1d8d987a: the member-credential contradiction veto keeps the any-2xx reading, so a substantive per-item
 *    `207` / `208` on the denied sibling operation still vetoes (pin `r305-pmr-207-sibling-member-veto-354d1d8d987a-fp`).
 * Rejecting FP corpus pins: `tests/parity/corpus/r305-c10v16-p02a-validation-400-not-role-denial-fp.json` and
 * `tests/parity/corpus/r305-c10v16-p02a-review-foreign-minted-400-material-fp.json` (R3-05 review).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  classifyKernelRejectCode,
  isKernelRefutation,
} from '../src/server/verify/leads/reject-lattice.ts'

test('c10v16-p02a: sibling_owner_not_ok is suppliable owner-control evidence, never a target refutation', () => {
  assert.equal(classifyKernelRejectCode('sibling_owner_not_ok'), 'flash_suppliable')
  assert.equal(isKernelRefutation('sibling_owner_not_ok'), false)
})
