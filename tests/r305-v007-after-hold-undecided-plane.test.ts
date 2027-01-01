/**
 * @kernel
 * Independent review of `c60-9b94ed87dd`, Rung 1 (<1s, $0), defensive QA verification only: sealed fixtures through
 * `kernel.evaluateCausalProof`, no network, no mocks. On another header plane than the readback's, a later owner read
 * breaks the after state only when it serves the state from before the probe again; an answer that decides no state
 * (`304`, `406`, an app shell, another media type) must not lose the real catch.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'

import { createKernel, type CausalProofRequest } from '../src/server/kernel/index.ts'

type Pin = { readonly id: string; readonly side: 'tp' | 'fp'; readonly request: CausalProofRequest }

for (const side of ['fp', 'tp'] as const) {
  const id = `r305-v007-after-hold-undecided-plane-${side}`
  const url = new URL(`./parity/corpus/${id}.json`, import.meta.url)
  const { causalSealerPins } = JSON.parse(readFileSync(url, 'utf8')) as {
    readonly causalSealerPins: readonly Pin[]
  }
  describe(`${id} (@kernel)`, () => {
    for (const pin of causalSealerPins)
      test(pin.id, () => {
        const r = createKernel().evaluateCausalProof(pin.request)
        if (pin.side === 'tp') return assert.equal(r.ok, true, JSON.stringify(r))
        assert.ok(!r.ok && !('cause' in r.unsat))
        assert.equal(r.unsat.reason, 'readback_unstable')
      })
  })
}
