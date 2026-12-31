// @kernel
/**
 * C84-W3 (M5): the `oob-custody` oracle reads the unified k2 custody leaves instead of private matchers.
 * Readback-secret and redirect-sentinel isolation go through `custodyWitness` (absence polarity) and the sentinel
 * floor through `isOpaqueCustodyValue`. Rejecting FP pin: `tests/parity/corpus/r305-c84-w3-custody-oob-flow-fp.json`.
 * P2-2B-5: the retired oracle's pins settle on the causal kernel's readback tier (`causalOobVerdict`), replayed
 * control-first where a pin's reason is compared (the recorded rounds send the inert control after the probe).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { custodyWitness } from '../src/server/kernel/support/custody-token.ts'
import type { OobCustodyInput } from '../src/server/verify/coding-prove/oob/causal-assembly.ts'
import {
  assertOobBoundaryPinCausal,
  causalOobVerdict,
  memberWritten,
} from './helpers/oob-boundary-causal-replay.ts'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const CASE_ID = 'r305-c84-w3-custody-oob-flow-fp'
/** The retired oracle the corpus `covers.files` still names, and the causal readback tier that replaced it. */
const ORACLE_FILE = 'src/server/kernel/oracles/oob-custody.ts'
const TIER_FILE = 'src/server/kernel/causal/adapters/oob-boundary-tier.ts'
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
/**
 * The recorded round replayed control-first (`TWIN_FIRST`): the probe arm, its callbacks, its readback receipt and its
 * afterRead span shift later as one block, to 100 ms after the inert control ended (every token stays as recorded).
 */
const controlFirst = (recorded: OobCustodyInput): OobCustodyInput => {
  const input = memberWritten(recorded)
  const ctrl = input.inertControl
  if (!ctrl || ctrl.startedAtMs < input.probe.startedAtMs) return input
  const at = (ms: number) => ms + ctrl.endedAtMs + 100 - input.probe.startedAtMs
  const { probe, boundary: b } = input
  const rb = b?.readback
  const after = b?.probeReadback
  return {
    ...input,
    probe: {
      ...probe,
      startedAtMs: at(probe.startedAtMs),
      endedAtMs: at(probe.endedAtMs),
      observedUntilMs: at(probe.observedUntilMs),
      oobHits: probe.oobHits.map(h => ({ ...h, receivedAtMs: at(h.receivedAtMs) })),
    },
    boundary: b && {
      ...b,
      readback: rb && {
        ...rb,
        receipt: { ...rb.receipt, receivedAtMs: at(rb.receipt.receivedAtMs) },
      },
      probeReadback: after && {
        ...after,
        startedAtMs: at(after.startedAtMs),
        endedAtMs: at(after.endedAtMs),
      },
    },
  }
}
/** Control-first reject of each readback pin whose secret is not isolated (a control request echo unserves the twin). */
const NOT_ISOLATED: Readonly<Record<string, string>> = {
  'c84w3-fp-readback-secret-decoded-bytes-probeRequestText-align-0':
    'oob_readback_echo_not_isolated',
  'c84w3-fp-readback-secret-decoded-bytes-controlRequestText-align-1': 'control_twin_unserved',
  'c84w3-fp-readback-secret-decoded-bytes-controlResponseBody-align-2':
    'oob_readback_echo_not_isolated',
}

describe('oob custody on the unified k2 custody leaves (@kernel)', () => {
  it('readback isolation is exactly the shared custody absence witness', () => {
    let readbacks = 0
    for (const p of corpus.oobBoundaryPins) {
      const secret = p.input.boundary?.readback?.responseSecret
      if (typeof secret !== 'string') continue
      readbacks++
      const isolated = custodyWitness(isolationPlanes(p.input), secret, 'absence')
      const v = causalOobVerdict(controlFirst(structuredClone(p.input)))
      assert.equal(v.reasonCode, isolated ? 'confirmed' : NOT_ISOLATED[p.id], p.id)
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
    for (const f of corpus.covers.files) {
      const live = f === ORACLE_FILE ? TIER_FILE : f
      assert.ok(files.has(live), `${live} is a kernel manifest file`)
    }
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
    it(`${p.side} ${p.id} settles on the causal oob_custody kernel`, () => {
      assertOobBoundaryPinCausal(p)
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
    it(`${p.side} ${p.id} settles on the causal oob_custody kernel`, () => {
      assertOobBoundaryPinCausal(p)
    })
  }
})
