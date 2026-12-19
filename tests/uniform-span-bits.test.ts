/**
 * c111 W1-A (Rung 1, <1s, $0): `uniformSpanBits` is the one honest-entropy formula of a uniform host draw,
 * `floor(log2(alphabetSize ** length - 1))`, bounds-checked before the exponentiation.
 *
 * Pins: 32 hex = 127 (< the 128-bit bar), a UUID v4's 122 random bits = 121 (< 128), 34 hex = 135 (>= 128); the typed
 * state delta credits exactly that span (a 32-hex string mint is `entropy_below_bar`, a 34-hex one clears it).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'

import {
  evaluateTypedStateDelta,
  type TypedStateDeltaInput,
} from '../src/server/kernel/causal/delta-witness.ts'
import type { CodecDocument } from '../src/server/kernel/causal/entity-binding.ts'
import { uniformSpanBits } from '../src/server/kernel/support/uniform-span-bits.ts'

const HEX = '0123456789abcdef'

describe('uniformSpanBits', () => {
  it('pins the hex / UUID v4 spans against the 128-bit bar', () => {
    assert.equal(uniformSpanBits(16, 32), 127)
    assert.equal(uniformSpanBits(2, 122), 121)
    assert.ok(uniformSpanBits(2, 122)! < 128)
    assert.equal(uniformSpanBits(16, 34), 135)
    assert.equal(uniformSpanBits(2, 1), 0)
    assert.equal(uniformSpanBits(10, 3), 9) // 999 -> floor(log2(999)) = 9
  })

  it('refuses out-of-bounds inputs before exponentiating', () => {
    for (const [a, l] of [
      [1, 40],
      [0, 4],
      [16, 0],
      [16, -1],
      [16.5, 3],
      [16, Number.NaN],
      [16, Number.MAX_SAFE_INTEGER],
      [0x110001, 2],
      [16, (1 << 20) + 1],
    ] as const)
      assert.equal(uniformSpanBits(a, l), null, `${a}^${l}`)
  })
})

describe('typed state delta credits the uniform span', () => {
  const key = (k: string) => ({ kind: 'key', key: k }) as const
  const doc = (v: string): CodecDocument => ({ kind: 'json', root: { data: { id: 7, v } } })
  /** One alternation round writing `value` (a host string mint over the hex alphabet, `length` as declared). */
  const oneRound = (value: string, length = value.length) =>
    evaluateTypedStateDelta({
      createResponse: doc('seed'),
      entityPath: [key('data'), key('id')],
      fieldPath: [key('data'), key('v')],
      hostMints: [{ kind: 'string', mintId: 'm0', alphabet: HEX, length, value }],
      rounds: [{ mintId: 'm0', baseline: doc('seed'), readback: doc(value) }],
    })

  it('a 32-hex draw earns 127 bits (below the bar); a 34-hex draw earns 135 and clears it', () => {
    assert.deepEqual(oneRound('9f3c1a7e5b0d42c8e6a1f07b3d9c5e24'), {
      ok: false,
      reject: 'entropy_below_bar',
      round: null,
      bits: 127,
    })
    assert.deepEqual(oneRound('9f3c1a7e5b0d42c8e6a1f07b3d9c5e24a1'), {
      ok: true,
      bits: 135,
      rounds: 1,
    })
  })

  it('a forged declared length is refused before any span is computed', () => {
    const r = oneRound('9f3c1a7e5b0d42c8e6a1f07b3d9c5e24a1', Number.MAX_SAFE_INTEGER)
    assert.equal(r.ok, false)
    if (!r.ok) assert.equal(r.reject, 'mint_outside_domain')
  })
})

describe('R3-05: r305-c111-uuid-and-flash-fp typed-delta pins', () => {
  const corpus = JSON.parse(
    readFileSync(
      new URL('./parity/corpus/r305-c111-uuid-and-flash-fp.json', import.meta.url),
      'utf8',
    ),
  ) as {
    readonly side: string
    readonly expected: { readonly confirmed: boolean }
    readonly typedStateDeltaPins: readonly {
      readonly id: string
      readonly input: TypedStateDeltaInput
      readonly expected: { readonly confirmed: false }
    }[]
  }
  it('is a rejecting FP case with four typed-delta pins', () => {
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.equal(corpus.typedStateDeltaPins.length, 4)
  })
  for (const pin of corpus.typedStateDeltaPins)
    it(`fp ${pin.id} rejects`, () => {
      const r = evaluateTypedStateDelta(pin.input)
      assert.equal(r.ok, false, JSON.stringify(r))
    })
  it('the flash readback is exactly what toCodecDocument projects a 303 / HTML page to', () => {
    const flash = corpus.typedStateDeltaPins.find(p => p.id === 'c111-prg-flash-slot0-fp')!
    assert.deepEqual(flash.input.rounds[0]!.readback, { kind: 'unobserved' })
  })
})
