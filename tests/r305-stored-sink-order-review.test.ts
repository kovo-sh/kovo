/**
 * @kernel
 * Independent R3-05 review boundary pins for `browser-sink-effect.ts` (`samePageRoute` evaluated last):
 * replays every `causalSealerPins` entry of `r305-stored-sink-order-review-fp` across all four delivery modes
 * (`stored`, `reflected`, `dom`, `cross_origin_message`) through `kernel.evaluateCausalProof`, and verifies
 * `clean_twin_not_same_page` classifies as `inconclusive` (never a kernel refutation).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import { browserSinkEffectModule } from '../src/server/kernel/causal/effects/browser-sink-effect.ts'
import {
  createKernel,
  type CausalProofRequest,
  type CausalRejectCode,
} from '../src/server/kernel/index.ts'
import {
  classifyKernelRejectCode,
  isKernelRefutation,
} from '../src/server/verify/leads/reject-lattice.ts'

const CASE = 'r305-stored-sink-order-review-fp'
const kernel = createKernel()

interface SealerPin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly request: CausalProofRequest
  readonly expected: {
    readonly confirmed: boolean
    readonly rejectCode?: CausalRejectCode
    readonly reason?: string
  }
}

const corpus = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${CASE}.json`, import.meta.url), 'utf8'),
) as {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly causalSealerPins: readonly SealerPin[]
}

describe(`R3-05 review boundary pins (${CASE})`, () => {
  test('TP anchors: all four delivery modes (including noisy stored 204/422 traffic) confirm on one page', () => {
    assert.equal(browserSinkEffectModule.kind, 'browser_sink')
    assert.equal(corpus.id, CASE)
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.ok(
      corpus.covers.files.includes('src/server/kernel/causal/effects/browser-sink-effect.ts'),
    )
    const tpPins = corpus.causalSealerPins.filter(p => p.side === 'tp')
    assert.equal(tpPins.length, 4)
    for (const pin of tpPins) {
      const r = kernel.evaluateCausalProof(pin.request)
      assert.equal(r.ok, true, `${pin.id}: ${JSON.stringify(r)}`)
    }
  })

  for (const pin of corpus.causalSealerPins.filter(p => p.side === 'fp'))
    test(`FP pin: ${pin.id}`, () => {
      const r = kernel.evaluateCausalProof(pin.request)
      assert.equal(r.ok, false, `${pin.id}: expected reject, got ${JSON.stringify(r)}`)
      if (r.ok) return
      assert.equal(r.rejectCode, pin.expected.rejectCode, JSON.stringify(r.unsat))
      const u = r.unsat as { readonly reason?: string; readonly code?: string }
      const reason = u.reason ?? u.code
      assert.equal(reason, pin.expected.reason, JSON.stringify(u))
      if (reason === 'clean_twin_not_same_page') {
        assert.equal(classifyKernelRejectCode(reason), 'inconclusive')
        assert.equal(isKernelRefutation(reason), false)
      }
    })
})
