/**
 * `scripts/lib/kernel-cosmetic-claim.ts` only parses the `Kernel-cosmetic:` trailer; the claim itself is verified in
 * one place (`scripts/check-kernel-review.ts`). Pins the module surface so no hollow second verifier reappears
 * (post-merge P0 pmr-7ea10f64cc56), plus the trailer grammar.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import * as claim from '../scripts/lib/kernel-cosmetic-claim.ts'

test('kernel-cosmetic-claim exposes only the trailer parser consumed by check-kernel-review', () => {
  assert.deepEqual(Object.keys(claim).sort(), [
    'MALFORMED_COSMETIC_HINT',
    'parseKernelCosmeticTrailer',
  ])
})

test('parseKernelCosmeticTrailer: absent / claimed / malformed', () => {
  assert.deepEqual(claim.parseKernelCosmeticTrailer('fix: x\n\nCo-Authored-By: a'), {
    kind: 'absent',
  })
  assert.deepEqual(claim.parseKernelCosmeticTrailer('Kernel-cosmetic: jsdoc typo fix'), {
    kind: 'claimed',
    reason: 'jsdoc typo fix',
  })
  assert.deepEqual(claim.parseKernelCosmeticTrailer('Kernel-cosmetic: ok'), {
    kind: 'malformed',
    raw: 'ok',
  })
  assert.deepEqual(claim.parseKernelCosmeticTrailer('Kernel-cosmetic:'), {
    kind: 'malformed',
    raw: '(empty)',
  })
})
