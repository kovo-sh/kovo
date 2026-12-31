/**
 * @kernel
 * Independent kernel review boundary pins for S3-D (`auth-lifecycle-causal-adapter.ts` `carriedTokenGap`):
 * replays every `causalSealerPins` entry of `r305-a2102-s3d-second-jws-review-fp` (confirming noisy TP twins on
 * custom-header and query-slot carriers, and rejecting FP near-misses carrying a second distinct JWS in an embedded
 * shaping/proxy header, beside cookie or query-slot carriers, or with non-canonical base64url) through
 * `kernel.evaluateCausalProof`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import {
  createKernel,
  type CausalProofRequest,
  type CausalRejectCode,
} from '../src/server/kernel/index.ts'

const CASE = 'r305-a2102-s3d-second-jws-review-fp'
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

describe(`S3-D review boundary pins (${CASE})`, () => {
  test('TP twins: noisy headers, RFC 3339, bare %, charset=utf-8, _id, and prior 4xx setup retry confirm', () => {
    assert.equal(corpus.id, CASE)
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.ok(
      corpus.covers.files.includes(
        'src/server/kernel/causal/adapters/auth-lifecycle-causal-adapter.ts',
      ),
    )
    const tpPins = corpus.causalSealerPins.filter(p => p.side === 'tp')
    assert.ok(tpPins.length >= 2, 'must carry confirming noisy-TP twins')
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
