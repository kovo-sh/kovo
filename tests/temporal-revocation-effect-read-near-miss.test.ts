/**
 * R3-05 independent review pin (2B-4 temporal effect-read gate): beside the author's POST / PATCH twins, a `DELETE`
 * effect pair and both half-read pairs (only one of `servedBefore` / `deniedAfter` a read) never witness the revocation
 * effect; the unchanged read/read twin still confirms through the kernel facade.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import type { TemporalRevocationCausalRequest } from '../src/server/kernel/causal/adapters/causal-request-sealer.ts'
import { createKernel } from '../src/server/kernel/index.ts'

const CASE = 'r305-p2-2b4-temporal-effect-arm-delete-mixed-fp'
interface Pin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly request: TemporalRevocationCausalRequest
  readonly expected: {
    readonly confirmed: boolean
    readonly rejectCode?: string
    readonly reason?: string
  }
}
const corpus = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${CASE}.json`, import.meta.url), 'utf8'),
) as {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly causalSealerPins: readonly Pin[]
}
const missOf = (u: object): string =>
  'cause' in u
    ? String((u as { readonly code?: unknown }).code)
    : String((u as { readonly reason?: unknown }).reason)

describe('temporal_revocation: DELETE and half-read effect pairs never witness a revocation (@kernel)', () => {
  test('the corpus is a rejecting fp case with one confirming twin and >= 3 rejecting twins', () => {
    assert.equal(corpus.id, CASE)
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.equal(corpus.causalSealerPins.filter(p => p.side === 'tp').length, 1)
    assert.ok(corpus.causalSealerPins.filter(p => p.side === 'fp').length >= 3)
  })

  const kernel = createKernel()
  for (const p of corpus.causalSealerPins)
    test(`${p.side} ${p.id}`, () => {
      const r = kernel.evaluateCausalProof(p.request)
      assert.equal(r.ok, p.expected.confirmed, JSON.stringify(r))
      if (r.ok) return
      assert.equal(r.rejectCode, p.expected.rejectCode)
      assert.equal(missOf(r.unsat), p.expected.reason)
    })
})
