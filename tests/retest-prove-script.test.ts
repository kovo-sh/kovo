/**
 * A retest reads `fixed` only off `isKernelRefutation` (`retest-prove-script.ts` `classifyRejection`). A browser round whose
 * clean twin rendered another page only lacks its control: the payload ran, so the code must read `inconclusive`, or a
 * retest of an app that still runs the payload could be reported `fixed`. The codes below are the real kernel's own
 * verdicts on the corpus requests, never literals this test picks.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { createKernel, type CausalProofRequest } from '../src/server/kernel/index.ts'
import {
  classifyKernelRejectCode,
  isClassifiedRejectCode,
  isHardDropRejectClass,
  isKernelRefutation,
} from '../src/server/verify/leads/reject-lattice.ts'
import { BROWSER_REJECT_CODES } from '../src/server/verify/leads/reject-codes/browser.ts'

const CORPUS = './parity/corpus/r305-opaque-stored-sink-page-order-fp.json'
const { causalSealerPins } = JSON.parse(readFileSync(new URL(CORPUS, import.meta.url), 'utf8')) as {
  readonly causalSealerPins: readonly {
    readonly id: string
    readonly request: CausalProofRequest
  }[]
}
const kernel = createKernel()

/** The reason the kernel refuses the pinned round with. */
function refusalOf(id: string): string {
  const pin = causalSealerPins.find(p => p.id === id)
  assert.ok(pin, id)
  const r = kernel.evaluateCausalProof(pin.request)
  assert.equal(r.ok, false, id)
  const reason: unknown = r.ok ? null : Reflect.get(r.unsat, 'reason')
  assert.ok(typeof reason === 'string', id)
  return reason
}

test('a stored execution beside a clean twin of another page is inconclusive, never a refutation', () => {
  for (const id of ['member-write', 'graphql-write', 'anonymous-write', 'parent-page-twin']) {
    const code = refusalOf(`page-order-${id}-fp`)
    assert.equal(code, 'clean_twin_not_same_page', id)
    assert.ok(isClassifiedRejectCode(code), id)
    assert.equal(classifyKernelRejectCode(code), 'inconclusive', id)
    assert.equal(isKernelRefutation(code), false, id)
    assert.ok(
      isHardDropRejectClass(classifyKernelRejectCode(code)),
      `${id}: never a lead by itself`,
    )
  }
  assert.equal(Object.hasOwn(BROWSER_REJECT_CODES.refuted, 'clean_twin_not_same_page'), false)
})

test('clean twin: a round whose payload never ran still reads as a refutation', () => {
  const code = refusalOf('page-order-binding-not-invoked-fp')
  assert.equal(code, 'binding_not_invoked')
  assert.equal(isKernelRefutation(code), true)
})
