/**
 * @kernel
 * Independent review of `c60-eb9abcbda0`: sealed fixtures through `kernel.evaluateCausalProof`, no network, no mocks. A
 * dependent child filed after a cited denial may be the grant that denial never saw, so the cascade rejects; filed
 * before every denial it keeps confirming beside ordinary traffic.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'

import { createKernel, type CausalProofRequest } from '../src/server/kernel/index.ts'

interface Pin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly request: CausalProofRequest
  readonly expected: { readonly confirmed: boolean; readonly reason?: string }
}

for (const side of ['fp', 'tp'] as const) {
  const id = `r305-c60-eb9abcbda0-linked-child-after-denial-${side}`
  const url = new URL(`./parity/corpus/${id}.json`, import.meta.url)
  const { causalSealerPins } = JSON.parse(readFileSync(url, 'utf8')) as {
    readonly causalSealerPins: readonly Pin[]
  }
  describe(`${id} (@kernel)`, () => {
    for (const pin of causalSealerPins)
      test(pin.id, () => {
        const r = createKernel().evaluateCausalProof(pin.request)
        assert.equal(r.ok, pin.side === 'tp', JSON.stringify(r))
        if (r.ok) return
        assert.ok(!('cause' in r.unsat) || 'code' in r.unsat)
        assert.equal('code' in r.unsat ? r.unsat.code : r.unsat.reason, pin.expected.reason)
      })
  })
}
