// @kernel
/**
 * C84-W3 (M5): the `oob-custody` oracle reads the unified k2 custody leaves instead of private matchers.
 * Readback-secret and redirect-sentinel isolation go through `custodyWitness` (absence polarity) and the sentinel
 * floor through `isOpaqueCustodyValue`. Rejecting FP pin: `tests/parity/corpus/r305-c84-w3-custody-oob-flow-fp.json`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  evaluateOobCustody,
  type OobCustodyInput,
} from '../src/server/kernel/oracles/oob-custody.ts'
import { custodyWitness } from '../src/server/kernel/support/custody-token.ts'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const CASE_ID = 'r305-c84-w3-custody-oob-flow-fp'
interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly oracle: 'oob_custody'
  readonly input: OobCustodyInput
  readonly expected: { readonly confirmed: boolean; readonly reasonCode: string }
}
const readJson = (rel: string): unknown => JSON.parse(readFileSync(join(ROOT, rel), 'utf8'))
const corpus = readJson(`tests/parity/corpus/${CASE_ID}.json`) as {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly oobBoundaryPins: readonly Pin[]
}
const signature = readJson(`tests/parity/pin-signatures/${CASE_ID}.json`) as {
  readonly id: string
  readonly signature: string
}
const manifest = readJson('scripts/kernel-manifest.json') as { readonly files: readonly unknown[] }

/** Every plane the oracle requires free of the readback secret / sentinel token. */
const isolationPlanes = (i: OobCustodyInput): string[] => {
  const b = i.boundary!
  return [
    b.probeRequestText,
    b.controlRequestText,
    b.controlResponseBody,
    b.probeReadback?.requestText ?? '',
  ]
}
/** The secret / sentinel whose isolation a pin tests. */
const heldValue = (i: OobCustodyInput): string => {
  const b = i.boundary!
  const secret = b.readback?.responseSecret
  if (typeof secret === 'string') return secret
  const hit = (b.imdsReceipts ?? []).find(r => r.receiptKind === 'internal_hit')
  assert.ok(hit, 'pin names a readback secret or an internal sentinel hit')
  return hit.token
}

describe('oob custody on the unified k2 custody leaves (@kernel)', () => {
  it('readback isolation is exactly the shared custody absence witness', () => {
    let readbacks = 0
    for (const p of corpus.oobBoundaryPins) {
      const secret = p.input.boundary?.readback?.responseSecret
      if (typeof secret !== 'string') continue
      readbacks++
      const isolated = custodyWitness(isolationPlanes(p.input), secret, 'absence')
      const v = evaluateOobCustody(structuredClone(p.input))
      assert.equal(v.reasonCode === 'oob_readback_echo_not_isolated', !isolated, p.id)
    }
    assert.equal(readbacks, 4)
  })

  it('the corpus case is a rejecting FP pin over kernel manifest files with TP twins', () => {
    assert.equal(corpus.id, CASE_ID)
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.equal(signature.id, CASE_ID)
    const files = new Set(
      manifest.files.map(f => (typeof f === 'string' ? f : (f as { path: string }).path)),
    )
    for (const f of corpus.covers.files) assert.ok(files.has(f), `${f} is a kernel manifest file`)
    const pins = corpus.oobBoundaryPins
    assert.equal(new Set(pins.map(p => p.id)).size, pins.length, 'pin ids are unique')
    assert.equal(pins.filter(p => p.side === 'tp').length, 2)
    assert.ok(pins.filter(p => p.side === 'tp').every(p => p.expected.confirmed))
    assert.equal(pins.filter(p => p.side === 'fp').length, 6)
    assert.ok(pins.filter(p => p.side === 'fp').every(p => !p.expected.confirmed))
  })

  it('FP pins hold only decoded bytes: no text or raw-hex form of the value sits in any plane', () => {
    for (const p of corpus.oobBoundaryPins.filter(x => x.side === 'fp')) {
      const v = heldValue(p.input).toLowerCase()
      for (const plane of isolationPlanes(p.input)) {
        assert.equal(plane.toLowerCase().includes(v), false, p.id)
        assert.equal(Buffer.from(plane, 'latin1').toString('hex').includes(v), false, p.id)
      }
    }
  })

  for (const p of corpus.oobBoundaryPins) {
    it(`${p.side} ${p.id} -> ${p.expected.reasonCode}`, () => {
      const v = evaluateOobCustody(structuredClone(p.input))
      assert.equal(v.reasonCode, p.expected.reasonCode, `${p.id}: ${v.reason}`)
      assert.equal(v.confirmed, p.expected.confirmed, p.id)
      assert.deepEqual(evaluateOobCustody(structuredClone(p.input)), v, `${p.id}: deterministic`)
    })
  }
})

/** R3-05 independent-review pin: base64url sentinel + afterRead-plane isolation near-misses. */
const REVIEW_CASE_ID = 'r305-c84-w3-review-sentinel-base64url-afterread-fp'
const review = readJson(`tests/parity/corpus/${REVIEW_CASE_ID}.json`) as {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly oobBoundaryPins: readonly Pin[]
}

describe('oob custody unified matcher: R3-05 review pin (@kernel)', () => {
  it('is a rejecting FP case whose FP planes hold no text / raw-hex form of the value', () => {
    assert.equal(review.id, REVIEW_CASE_ID)
    assert.equal(review.side, 'fp')
    assert.equal(review.expected.confirmed, false)
    assert.equal(review.oobBoundaryPins.filter(p => p.side === 'tp').length, 2)
    const fps = review.oobBoundaryPins.filter(p => p.side === 'fp')
    assert.equal(fps.length, 4)
    for (const p of fps) {
      assert.equal(p.expected.confirmed, false, p.id)
      const v = heldValue(p.input).toLowerCase()
      for (const plane of isolationPlanes(p.input)) {
        assert.equal(plane.toLowerCase().includes(v), false, p.id)
        assert.equal(Buffer.from(plane, 'latin1').toString('hex').includes(v), false, p.id)
      }
      assert.equal(
        custodyWitness(isolationPlanes(p.input), heldValue(p.input), 'absence'),
        false,
        p.id,
      )
    }
  })

  for (const p of review.oobBoundaryPins) {
    it(`${p.side} ${p.id} -> ${p.expected.reasonCode}`, () => {
      const v = evaluateOobCustody(structuredClone(p.input))
      assert.equal(v.reasonCode, p.expected.reasonCode, `${p.id}: ${v.reason}`)
      assert.equal(v.confirmed, p.expected.confirmed, p.id)
    })
  }
})
