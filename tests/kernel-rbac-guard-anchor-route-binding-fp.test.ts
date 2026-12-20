/**
 * RBAC-GUARD-ANCHOR-ROUTE-BINDING-FP (@kernel, hermetic, <5s): whatever `whitebox_guard` premise reaches the kernel,
 * it vetoes a read restriction claim when a below-required-role control was served 2xx on the probed operation (a
 * route open to every role never confirms off a guard premise). The R3-05 corpus case
 * `r305-rbac-guard-anchor-route-binding-fp` carries the oracle-level FP pin + its clean twin.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { type IntraTenantRbacInput } from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { evaluateIntraTenantRbac } from './helpers/rbac-wire-role-order.ts'

type Pin = {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly expectedRejectedBy?: string
  readonly input: IntraTenantRbacInput
}

type CorpusCase = { side: string; expected: { confirmed: boolean }; kernelPins: Pin[] }
const loadCase = (id: string): CorpusCase =>
  JSON.parse(
    readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${id}.json`), 'utf8'),
  ) as CorpusCase

describe('R3-05 corpus kernel pins (@kernel)', () => {
  const corpus = loadCase('r305-rbac-guard-anchor-route-binding-fp')

  // R3-05 review near-miss: paged (different concrete request, same operationKey), post-probe, non-canonical role label.
  for (const id of [
    'r305-rbac-guard-anchor-route-binding-fp',
    'r305-rbac-guard-anchor-lower-role-paged-control-fp',
  ])
    it(`${id}: the lower-role served FP rejects with public_operation_veto; the denied twin confirms`, () => {
      const c = loadCase(id)
      assert.equal(c.side, 'fp')
      assert.equal(c.expected.confirmed, false)
      assert.ok(c.kernelPins.some(p => p.side === 'fp') && c.kernelPins.some(p => p.side === 'tp'))
      for (const p of c.kernelPins) {
        const v = evaluateIntraTenantRbac(p.input)
        if (p.side === 'tp') assert.equal(v.confirmed, true, `${p.id}: ${v.rejectedBy} ${v.reason}`)
        else {
          assert.equal(v.confirmed, false, p.id)
          assert.equal(v.rejectedBy, p.expectedRejectedBy, `${p.id}: ${v.reason}`)
        }
      }
    })

  it('the veto is read-only and whitebox-scoped: the probe actor itself never counts as a control', () => {
    const tp = corpus.kernelPins.find(p => p.side === 'tp')!.input
    // The probe re-listed as a control is not a lower-role CONTROL served 2xx.
    const selfCtl = evaluateIntraTenantRbac({
      ...tp,
      controlExchanges: [...(tp.controlExchanges ?? []), tp.probeExchange],
    })
    assert.equal(selfCtl.confirmed, true, `${selfCtl.rejectedBy} ${selfCtl.reason}`)
  })
})
