/**
 * Gap 4a (<1s, `$0`): the causal kernel's denial-arm order (`armOrderOf`) fails closed. The cross-tenant typed delta
 * (the `tenancy_canary` victim-canary family) is the sole `either_side` order; `count_dose`, `twin_delete`,
 * `read_disclosure` and any future (or cast) dimension-bounded effect kind get `control_first`, so an unsafe-method
 * denial arm recorded after the probe is `control_after_probe`, never a control. The corpus pins
 * (`r305-gap4a-count-dose-control-after-probe-fp`) replay a repeated-transition `count_dose` through the facade.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import type { BoundaryDimension } from '../src/server/kernel/causal/neg-control.ts'
import type { DimensionBoundedEffect } from '../src/server/kernel/causal/evaluator-helpers.ts'
import { armOrderOf } from '../src/server/kernel/causal/evaluator-stage-kit.ts'
import {
  createKernel,
  type CausalProofRequest,
  type CausalRejectCode,
} from '../src/server/kernel/index.ts'
import type { CustodyArm } from '../src/server/kernel/support/typed-outcome.ts'

const probe = { fact: { exchangeId: 'probe' } } as unknown as CustodyArm
const effectOf = (kind: string, rest: object = {}): DimensionBoundedEffect =>
  ({ kind, ...rest }) as unknown as DimensionBoundedEffect
const DIMENSIONS: readonly BoundaryDimension[] = ['authn', 'cross_tenant', 'intra_tenant_role']

describe('Gap 4a: armOrderOf fails closed to pre-probe ordering', () => {
  for (const kind of ['count_dose', 'twin_delete', 'read_disclosure', 'future_unknown_effect'])
    for (const dimension of DIMENSIONS)
      for (const arms of ['host_controls', 'role_arms'] as const)
        test(`${kind} / ${dimension} / ${arms} -> control_first (no re-read anchor)`, () => {
          assert.deepEqual(armOrderOf(effectOf(kind), dimension, probe, arms), {
            kind: 'control_first',
            reRead: null,
          })
        })

  test('the cross-tenant typed delta (tenancy_canary) is the sole either_side order', () => {
    const delta = effectOf('typed_state_delta', { rounds: [] })
    assert.deepEqual(armOrderOf(delta, 'cross_tenant', probe, 'host_controls'), {
      kind: 'either_side',
    })
    for (const dimension of ['authn', 'intra_tenant_role'] as const)
      assert.deepEqual(armOrderOf(delta, dimension, probe, 'host_controls'), {
        kind: 'control_first',
        reRead: null,
      })
  })
})

const CASE = 'r305-gap4a-count-dose-control-after-probe-fp'
const corpus = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${CASE}.json`, import.meta.url), 'utf8'),
) as {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly causalSealerPins: readonly {
    readonly id: string
    readonly side: 'tp' | 'fp'
    readonly request: CausalProofRequest
    readonly expected: {
      readonly confirmed: boolean
      readonly rejectCode?: CausalRejectCode
      readonly reason?: string
    }
  }[]
}

describe(`Gap 4a: count_dose control order corpus pins (${CASE})`, () => {
  const kernel = createKernel()
  test('the case is a rejecting FP pin with a confirming clean twin', () => {
    assert.equal(corpus.id, CASE)
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.ok(corpus.causalSealerPins.some(p => p.side === 'tp' && p.expected.confirmed))
    assert.ok(corpus.causalSealerPins.some(p => p.side === 'fp' && !p.expected.confirmed))
  })
  for (const pin of corpus.causalSealerPins)
    test(`${pin.side} ${pin.id}`, () => {
      const r = kernel.evaluateCausalProof(pin.request)
      assert.equal(r.ok, pin.expected.confirmed, JSON.stringify(r))
      if (r.ok || pin.expected.confirmed) return
      assert.equal(r.rejectCode, pin.expected.rejectCode)
      const u = r.unsat
      const why =
        'kind' in u && (u.kind === 'adapter' || u.kind === 'primitive') ? u.reason : String(u.code)
      assert.equal(why, pin.expected.reason, JSON.stringify(u))
    })
})
