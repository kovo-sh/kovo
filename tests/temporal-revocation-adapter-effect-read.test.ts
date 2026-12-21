/**
 * R3-05 fix-forward (2B-4 temporal cutover): the legacy `temporal-revocation.ts` oracle required both revocation-effect
 * arms (`servedBefore` / `deniedAfter`) to be idempotent reads; the causal `temporal_revocation` adapter dropped it, so
 * a write refused after the revoke for its own reasons (a consumed / rotated single-use token) posed as the effect and a
 * clean twin with no revocation at all confirmed. Every pin of the corpus settles through the kernel facade.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import type { TemporalRevocationCausalRequest } from '../src/server/kernel/causal/adapters/causal-request-sealer.ts'
import type { CausalRejectCode } from '../src/server/kernel/causal/evaluator.ts'
import { createKernel } from '../src/server/kernel/index.ts'

const CASE = 'r305-p2-2b4-temporal-write-effect-arm-876fafa78bb0-fp'
interface Pin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly request: TemporalRevocationCausalRequest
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
  readonly causalSealerPins: readonly Pin[]
}
const missOf = (u: object): string =>
  'cause' in u
    ? String((u as { readonly code?: unknown }).code)
    : String((u as { readonly reason?: unknown }).reason)

describe('temporal_revocation: revocation-effect arms are idempotent reads (@kernel)', () => {
  const tp = corpus.causalSealerPins.find(p => p.side === 'tp')
  const fps = corpus.causalSealerPins.filter(p => p.side === 'fp')

  test('the corpus is a rejecting fp case beside one confirming read-effect twin', () => {
    assert.equal(corpus.id, CASE)
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.ok(
      corpus.covers.files.includes(
        'src/server/kernel/causal/adapters/temporal-revocation-adapter.ts',
      ),
    )
    assert.ok(tp)
    assert.ok(fps.length >= 2)
  })

  test('each fp twin edits only the two effect arms, into a non-read method', () => {
    assert.ok(tp)
    const w = tp.request.effectWitness
    assert.equal(w.kind, 'served_then_denied')
    if (w.kind !== 'served_then_denied') return
    const effectIds = new Set([w.servedBefore, w.deniedAfter])
    const tpRequest: TemporalRevocationCausalRequest = tp.request
    const { ledger: base, ...baseRest } = tpRequest
    for (const fp of fps) {
      const { ledger, ...rest } = fp.request
      assert.deepEqual(rest, baseRest, fp.id)
      assert.equal(ledger.length, base.length, fp.id)
      for (const [i, x] of ledger.entries()) {
        if (!effectIds.has(x.exchangeId!)) {
          assert.deepEqual(x, base[i], fp.id)
          continue
        }
        assert.notEqual(x.method.toUpperCase(), 'GET', fp.id)
        assert.equal(x.status, base[i]!.status, fp.id)
      }
    }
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
