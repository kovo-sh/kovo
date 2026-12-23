/**
 * R3-05 independent review of P0 `9354c35004` (`smallDomainStage`, rehome prober-side denial freshness): the corpus pin
 * `r305-review-prober-denial-post-create-regrant-fp` carries the near-miss class the fix must keep rejecting (a prober
 * denial before the entity's create, or before a host-declared owner grant naming the prober) beside the confirming
 * seizure and removal clean twins. Every pin replays through `kernel.evaluateCausalProof` and asserts its exact verdict.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'

import { createKernel, type CausalProofRequest } from '../src/server/kernel/index.ts'

type Pin = {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly expected: { readonly confirmed: boolean; readonly reason?: string }
  readonly request: CausalProofRequest
}

const PINNED = new URL(
  './parity/corpus/r305-review-prober-denial-post-create-regrant-fp.json',
  import.meta.url,
)
const pins = (JSON.parse(readFileSync(PINNED, 'utf8')) as { causalSealerPins: Pin[] })
  .causalSealerPins

const verdictOf = (req: CausalProofRequest): string => {
  const r = createKernel().evaluateCausalProof(req)
  if (r.ok) return 'confirmed'
  const u = r.unsat
  return `${r.rejectCode}:${'cause' in u ? `obligation:${u.code}` : u.reason}`
}

describe('R3-05 review 9354c35004: a stale rehome prober denial never confirms (@kernel)', () => {
  test('the pin carries rejecting near-misses and confirming clean twins', () => {
    assert.deepEqual([...new Set(pins.map(p => p.side))].sort(), ['fp', 'tp'])
  })
  for (const pin of pins)
    test(`${pin.side}: ${pin.id}`, () => {
      assert.equal(
        verdictOf(pin.request),
        pin.expected.confirmed ? 'confirmed' : pin.expected.reason,
      )
    })
})
