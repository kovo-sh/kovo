// @kernel
/**
 * C55 M4 async `kovo.settle` readbacks in the confirmation kernel (`file_boundary` `out_of_root_read`
 * `asyncReadback`): every `kernelPins` entry of `tests/parity/corpus/r305-async-settle-preexisting-witness-fp.json`
 * (settled clean TP twins + rejecting FP variants) runs against the real oracle, plus synchronous-path parity (an absent
 * series leaves the verdict unchanged). Its `compute_expr` pins (recorded by the deleted legacy oracle) replay through
 * the `algebraic_eval` round as rejections (P2-2D-4a1; the host now replays a deferred render series per twin).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  attestFileBoundarySentinel,
  evaluateFileBoundaryOracle,
  type FileBoundaryInput,
} from '../src/server/kernel/oracles/file-boundary.ts'
import {
  createHostVerifiedExchangeWitness,
} from '../src/server/kernel/support/host-exchange-witness.ts'
import { sealWitnessedWireExchange } from '../src/server/kernel/wire-leaves.ts'
import { reasonOf, replayLegacyComputeExprPin } from './helpers/algebraic-eval-round-kit.ts'

const CASE_PATH = join(
  dirname(fileURLToPath(import.meta.url)),
  'parity/corpus/r305-async-settle-preexisting-witness-fp.json',
)
type Rec = Record<string, unknown>
interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly oracle: 'compute_expr' | 'file_boundary'
  readonly input: Rec
  readonly expected: { readonly confirmed: boolean; readonly reasonCode: string }
}
interface AsyncCase {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly kernelPins: readonly Pin[]
}
const corpus = JSON.parse(readFileSync(CASE_PATH, 'utf8')) as AsyncCase

/** JSON fixture -> host objects: `witness` exchanges are sealed, `attested` sentinels are host-attested. */
function hostObjects(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(hostObjects)
  if (!v || typeof v !== 'object') return v
  const { witness, attested, ...rest } = v as Rec
  if (typeof witness === 'string') {
    const hostWitness = createHostVerifiedExchangeWitness(witness)
    return sealWitnessedWireExchange({ ...rest, hostWitness } as never)
  }
  if (attested === true) return attestFileBoundarySentinel(rest as never)
  return Object.fromEntries(Object.entries(v as Rec).map(([k, x]) => [k, hostObjects(x)]))
}
const tpInput = (oracle: Pin['oracle']): Rec => {
  const tp = corpus.kernelPins.find(p => p.side === 'tp' && p.oracle === oracle)
  assert.ok(tp, `clean ${oracle} async twin`)
  return structuredClone(tp.input)
}
const runFile = (raw: Rec) => evaluateFileBoundaryOracle(hostObjects(raw) as FileBoundaryInput)
/** `compute_expr` settles on the `algebraic_eval` round (P2-2D-4a1): a recorded legacy pin replays as a rejection. */
const runCompute = (raw: Rec) => replayLegacyComputeExprPin(raw)

describe('async settle readbacks: corpus pins (@kernel)', () => {
  it('is a rejecting FP case covering the touched kernel files with TP twins for both oracles', () => {
    assert.equal(corpus.id, 'r305-async-settle-preexisting-witness-fp')
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    for (const f of ['file-boundary-async.ts', 'file-boundary.ts', 'compute-expr.ts'])
      assert.ok(corpus.covers.files.includes(`src/server/kernel/oracles/${f}`), f)
    const ids = corpus.kernelPins.map(p => p.id)
    assert.equal(new Set(ids).size, ids.length, 'pin ids are unique')
    const fpCodes = (o: Pin['oracle']) =>
      new Set(
        corpus.kernelPins
          .filter(p => p.side === 'fp' && p.oracle === o)
          .map(p => p.expected.reasonCode),
      )
    for (const need of ['sentinel_in_baseline', 'chronology_mismatch', 'baseline_not_2xx'])
      assert.ok(fpCodes('file_boundary').has(need), `file_boundary FP pin for ${need}`)
    for (const need of [
      'order_violation',
      'answer_in_baseline',
      'stale_answer_cross_talk',
      'route_mismatch',
    ])
      assert.ok(fpCodes('compute_expr').has(need), `compute_expr FP pin for ${need}`)
  })

  for (const p of corpus.kernelPins) {
    it(`${p.side} ${p.oracle} ${p.id} -> ${p.expected.reasonCode}`, () => {
      const raw = structuredClone(p.input)
      if (p.oracle === 'compute_expr') {
        const r = runCompute(raw)
        assert.equal(r.ok, false, `${p.id}: ${reasonOf(r)}`)
        return
      }
      const v = runFile(raw)
      assert.equal(v.reasonCode, p.expected.reasonCode, `${p.id}: ${v.reason}`)
      assert.equal(v.confirmed, p.expected.confirmed, p.id)
      assert.equal(v.rejectedBy, p.side === 'fp' ? p.expected.reasonCode : null)
    })
  }
})

describe('async settle readbacks: witness and synchronous-path parity (@kernel)', () => {
  it('file_boundary: the settled variant readback is the witness and both settled seqs are evidenced', () => {
    const v = runFile(tpInput('file_boundary'))
    assert.equal(v.confirmed, true)
    assert.equal(v.evidence.readbackExchangeId, 'afb-v-read-2')
    assert.equal(v.evidence.controlReadbackExchangeId, 'afb-c-read-1')
    assert.equal(v.evidence.variantExchangeId, 'afb-variant')
  })

  it('file_boundary: without asyncReadback the variant response stays the witness (sync verdict unchanged)', () => {
    const raw = tpInput('file_boundary')
    delete raw.asyncReadback
    const v = runFile(raw)
    assert.equal(v.rejectedBy, 'sentinel_absent_from_variant')
    assert.equal('readbackExchangeId' in v.evidence, false)
  })

  it('file_boundary: a sentinel in the trigger response does not stand in for a clean-of-sentinel readback', () => {
    const raw = tpInput('file_boundary')
    const ar = raw.asyncReadback as { variantSeries: Rec[] }
    const sentinel = (raw.sentinel as Rec).value as string
    ;(raw.variant as Rec).responseBody = `{"job": 102, "preview": "${sentinel}"}`
    for (const r of ar.variantSeries) r.responseBody = 'benign export body'
    assert.equal(runFile(raw).rejectedBy, 'sentinel_absent_from_variant')
  })

  it('file_boundary: a null or series-less asyncReadback fails closed', () => {
    for (const bad of [null, {}, { controlSeries: [], variantSeries: [] }]) {
      const raw = tpInput('file_boundary')
      raw.asyncReadback = bad
      assert.equal(runFile(raw).rejectedBy, 'malformed_input')
    }
  })
})

describe('async settle readbacks: R3-05 foreign-job readback pins (@kernel)', () => {
  const review = JSON.parse(
    readFileSync(
      CASE_PATH.replace('async-settle-preexisting-witness', 'async-readback-foreign-job'),
      'utf8',
    ),
  ) as AsyncCase

  it('is a rejecting FP case covering file-boundary-async.ts with a clean TP twin', () => {
    assert.equal(review.id, 'r305-async-readback-foreign-job-fp')
    assert.equal(review.side, 'fp')
    assert.equal(review.expected.confirmed, false)
    assert.ok(review.covers.files.includes('src/server/kernel/oracles/file-boundary-async.ts'))
    assert.ok(review.kernelPins.some(p => p.side === 'tp' && p.expected.confirmed))
    assert.ok(review.kernelPins.some(p => p.side === 'fp'))
  })

  for (const p of review.kernelPins) {
    it(`${p.side} ${p.oracle} ${p.id} -> ${p.expected.reasonCode}`, () => {
      const v = runFile(structuredClone(p.input))
      assert.equal(v.reasonCode, p.expected.reasonCode, `${p.id}: ${v.reason}`)
      assert.equal(v.confirmed, p.expected.confirmed, p.id)
    })
  }
})

describe('async settle readbacks: R3-05 incidental-token readback id pins (@kernel)', () => {
  const review = JSON.parse(
    readFileSync(
      CASE_PATH.replace('async-settle-preexisting-witness', 'async-readback-incidental-token'),
      'utf8',
    ),
  ) as AsyncCase

  it('is a rejecting FP case covering file-boundary-async.ts with body and Location TP twins', () => {
    assert.equal(review.id, 'r305-async-readback-incidental-token-fp')
    assert.equal(review.side, 'fp')
    assert.equal(review.expected.confirmed, false)
    assert.ok(review.covers.files.includes('src/server/kernel/oracles/file-boundary-async.ts'))
    assert.equal(review.kernelPins.filter(p => p.side === 'tp' && p.expected.confirmed).length, 2)
    assert.ok(review.kernelPins.filter(p => p.side === 'fp').length >= 4)
  })

  for (const p of review.kernelPins) {
    it(`${p.side} ${p.oracle} ${p.id} -> ${p.expected.reasonCode}`, () => {
      const v = runFile(structuredClone(p.input))
      assert.equal(v.reasonCode, p.expected.reasonCode, `${p.id}: ${v.reason}`)
      assert.equal(v.confirmed, p.expected.confirmed, p.id)
      if (p.side === 'fp') assert.equal(v.evidence.detail, 'readback_id_not_from_variant', p.id)
    })
  }
})
