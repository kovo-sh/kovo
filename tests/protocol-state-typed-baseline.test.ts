// @kernel
/**
 * FIX-QA-03AAD72E4-PROTOCOL-STATE-TYPED-BASELINE (<1s, $0): `protocol-state.ts` `sealArms.response` returns the typed
 * `ObservedOrAbsentBaseline<SealedResponse>` (`src/server/kernel/support/typed-baseline.ts`). A response body the
 * host never recorded (seal `envelope_absent`), a cut / lossy / contradicted body, or an unsealable arm is `absent`.
 * It is never the observed empty body `{ text: '' }` that a canary / freshness check reads as "carries nothing".
 *   - csrf_bypass: an unrecorded before-readback body is no canary-free baseline (`readback_failed`).
 *   - step_up_bypass secret_rotation: an unrecorded prior control response vetoes freshness (`rotation_not_fresh`),
 *     and an unrecorded probe response never mints.
 *   - A recorded empty body (`''`) stays an observed baseline; the observed clean twins still confirm.
 * The rejecting corpus case `r305-qa-03aad72e4-ps-absent-baseline-fp` (its `evPins`) is run here.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { evaluateProtocolStateOracle } from '../src/server/kernel/oracles/protocol-state.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CASE_ID = 'r305-qa-03aad72e4-ps-absent-baseline-fp'
const REVIEW_CASE_ID = 'r305-qa-03aad72e4-ps-review-raw-wire-failure-fp'

type Input = Record<string, any>
interface Pin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly oracle: string
  readonly expectedRejectedBy?: string
  readonly input: Input
}
const corpusOf = <T>(id: string): T =>
  JSON.parse(readFileSync(join(ROOT, 'tests/parity/corpus', `${id}.json`), 'utf8')) as T
const corpus = corpusOf<{
  side: string
  expected: { confirmed: boolean }
  covers: { files: string[] }
  evPins: Pin[]
}>(CASE_ID)

/** A mutable deep clone of the named pin. */
const pin = (id: string): { oracle: string; input: Input } => {
  const p = corpus.evPins.find(x => x.id === id)
  assert.ok(p, `missing pin ${id}`)
  return { oracle: p.oracle, input: structuredClone(p.input) }
}
const run = (t: { oracle: string; input: Input }) => evaluateProtocolStateOracle(t as never)
/** The host recorded status and headers but no response body (seal `envelope_absent`). */
const unrecorded = (arm: Input): Input => {
  for (const k of ['responseJson', 'responseBody', 'rawResponseBody']) delete arm[k]
  return arm
}

describe('protocol-state absent response baseline corpus pins (@kernel)', () => {
  it('ships rejecting FP pins with confirming observed clean twins over manifest kernel files only', () => {
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.deepEqual(corpus.covers.files, ['src/server/kernel/oracles/protocol-state.ts'])
    assert.deepEqual([...new Set(corpus.evPins.map(p => p.side))].sort(), ['fp', 'tp'])
    for (const p of corpus.evPins) {
      const v = run(p)
      if (p.side === 'tp') assert.equal(v.confirmed, true, `${p.id}: ${v.rejectedBy} ${v.reason}`)
      else {
        assert.equal(v.confirmed, false, p.id)
        assert.equal(v.rejectedBy, p.expectedRejectedBy, `${p.id}: ${v.reason}`)
      }
    }
  })

  it('R3-05 review pins: raw-wire 2xx structured failures and wire-accepted controls fail closed', () => {
    const review = corpusOf<{
      side: string
      expected: { confirmed: boolean }
      covers: { files: string[] }
      evPins: Pin[]
    }>(REVIEW_CASE_ID)
    assert.equal(review.side, 'fp')
    assert.equal(review.expected.confirmed, false)
    assert.deepEqual(review.covers.files, ['src/server/kernel/oracles/protocol-state.ts'])
    assert.deepEqual([...new Set(review.evPins.map(p => p.side))].sort(), ['fp', 'tp'])
    for (const p of review.evPins) {
      const v = run(p)
      if (p.side === 'tp') assert.equal(v.confirmed, true, `${p.id}: ${v.rejectedBy} ${v.reason}`)
      else {
        assert.equal(v.confirmed, false, p.id)
        assert.equal(v.rejectedBy, p.expectedRejectedBy, `${p.id}: ${v.reason}`)
      }
    }
  })
})

describe('csrf_bypass: an unrecorded readback body is an absent baseline (@kernel)', () => {
  it('an unrecorded before-readback body fails closed (never a canary-free empty baseline)', () => {
    const t = pin('csrf-observed-before-baseline-clean-twin')
    unrecorded(t.input.beforeReadback)
    const v = run(t)
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'csrf_bypass_readback_failed')
  })

  it('an unrecorded after-readback body still fails closed', () => {
    const t = pin('csrf-observed-before-baseline-clean-twin')
    unrecorded(t.input.afterReadback)
    assert.equal(run(t).rejectedBy, 'csrf_bypass_readback_failed')
  })

  it('an observed baseline, and a recorded empty before body, still confirm', () => {
    const observed = run(pin('csrf-observed-before-baseline-clean-twin'))
    assert.equal(observed.confirmed, true, `${observed.rejectedBy}: ${observed.reason}`)
    const t = pin('csrf-observed-before-baseline-clean-twin')
    unrecorded(t.input.beforeReadback).responseBody = ''
    const empty = run(t)
    assert.equal(empty.confirmed, true, `${empty.rejectedBy}: ${empty.reason}`)
  })

  it('an observed before baseline that already holds the canary still rejects as pre-existing', () => {
    const t = pin('csrf-observed-before-baseline-clean-twin')
    const canary = t.input.canary as string
    t.input.beforeReadback.responseJson = { ...t.input.beforeReadback.responseJson, bio: canary }
    assert.equal(run(t).rejectedBy, 'csrf_bypass_canary_preexisting')
  })
})

describe('step_up_bypass secret_rotation: an unrecorded response never credits freshness (@kernel)', () => {
  for (const arm of ['unauthControl', 'wrongFactorControl'] as const) {
    it(`an unrecorded ${arm} response vetoes rotation freshness`, () => {
      const s = pin('stepup-rotation-observed-priors-clean-twin')
      unrecorded(s.input[arm])
      const v = run(s)
      assert.equal(v.confirmed, false)
      assert.equal(v.rejectedBy, 'step_up_bypass_rotation_not_fresh')
    })
  }

  it('an unrecorded probe response never mints the rotated value', () => {
    const s = pin('stepup-rotation-observed-priors-clean-twin')
    unrecorded(s.input.factorlessProbe)
    assert.equal(run(s).rejectedBy, 'step_up_bypass_rotation_not_fresh')
  })

  it('the observed clean twin still confirms', () => {
    const v = run(pin('stepup-rotation-observed-priors-clean-twin'))
    assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
  })
})

describe('step_up_bypass resource_deletion: same-session 401 after-read (QA :602)', () => {
  it(
    'a same-credential 401 after-read is an absent observation, never a persisted deletion',
    {
      todo:
        'QA-03AAD72E4 :602 follow-on: failing closed flips the c21 same-session-401 TP pins in ' +
        'tests/kernel-context-swap-stepup-tenant-admin.test.ts (out of this lease); see the plan',
    },
    () => {
      const c21 = corpusOf<{ c21Pins: Pin[] }>(
        'c21-r305-cbind2e-stepup-persisted-sentinel-control-fp',
      )
      const twin = c21.c21Pins.find(p => p.side === 'tp')
      assert.ok(twin, 'c21 same-session 401 clean twin')
      assert.equal(twin.input.effect, 'resource_deletion')
      assert.equal(twin.input.afterStateReadback.status, 401)
      assert.equal(run(twin).confirmed, false)
    },
  )
})
