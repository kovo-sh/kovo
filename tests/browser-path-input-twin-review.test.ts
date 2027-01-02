/**
 * @kernel
 * Independent kernel review boundary pins of the path-segment clean twin (`browser-path-input-twin.ts`): replays every
 * `causalSealerPins` entry of `r305-browser-path-input-twin-review-fp` through `kernel.evaluateCausalProof`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import {
  createKernel,
  type CausalProofRequest,
  type CausalRejectCode,
} from '../src/server/kernel/index.ts'

const CASE = 'r305-browser-path-input-twin-review-fp'
const kernel = createKernel()

interface SealerPin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly request: CausalProofRequest
  readonly expected:
    | { readonly confirmed: true }
    | { readonly confirmed: false; readonly rejectCode: CausalRejectCode; readonly reason: string }
}

const { causalSealerPins: pins } = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${CASE}.json`, import.meta.url), 'utf8'),
) as { readonly causalSealerPins: readonly SealerPin[] }

describe(`browser_sink path-segment twin review pins (${CASE})`, () => {
  test('both sides of the boundary are pinned', () => {
    assert.deepEqual([...new Set(pins.map(p => p.side))].sort(), ['fp', 'tp'])
  })

  for (const pin of pins)
    test(`${pin.side.toUpperCase()} ${pin.id}`, () => {
      const r = kernel.evaluateCausalProof(pin.request)
      assert.equal(r.ok, pin.side === 'tp', JSON.stringify(r))
      if (r.ok || pin.expected.confirmed) return
      const { reason } = r.unsat as { readonly reason?: string }
      assert.deepEqual([r.rejectCode, reason], [pin.expected.rejectCode, pin.expected.reason])
    })
})
