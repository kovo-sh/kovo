/**
 * @kernel
 * Independent kernel review pins for W1-K2 (`browser-sink-effect.ts` credential-free visitor custody):
 * replays every `causalSealerPins` entry of `r305-w1k2-anon-stored-viewer-near-miss-fp` (both the noisy confirming
 * TP twin and every rejecting FP near-miss) through `kernel.evaluateCausalProof` and checks each exact reject code
 * and reason.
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

const CASE = 'r305-w1k2-anon-stored-viewer-near-miss-fp'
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

describe(`W1-K2 review boundary pins (${CASE})`, () => {
  test('TP twin: noisy PRG write with prior 422 retry confirms on credential-free visitor arm', () => {
    assert.equal(browserSinkEffectModule.kind, 'browser_sink')
    assert.equal(corpus.id, CASE)
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.ok(
      corpus.covers.files.includes('src/server/kernel/causal/effects/browser-sink-effect.ts'),
    )
    const tpPins = corpus.causalSealerPins.filter(p => p.side === 'tp')
    assert.ok(tpPins.length >= 1, 'must carry at least one confirming TP twin')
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
      assert.equal(u.reason ?? u.code, pin.expected.reason, JSON.stringify(u))
    })
})
