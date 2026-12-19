/**
 * C60-1FILE-OOB-CUSTODY: `OobProbeReadback` carries the readback's served body as plain `responseText` (the host
 * builds it from the readback exchanges in `oobProbeReadbackOf`), never a raw-exchange `responseBody` custody
 * field, so `oob-custody.ts` has zero EvidenceView firewall findings. A secret under the legacy key alone is
 * malformed and never credits. Rejecting FP pin: `tests/parity/corpus/r305-c60-oob-custody-window-fp.json`.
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

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const CASE_ID = 'r305-c60-oob-custody-window-fp'
const ORACLE_FILE = 'src/server/kernel/oracles/oob-custody.ts'
const ASSEMBLY_FILE = 'src/server/verify/coding-prove/support/oob-custody-assembly.ts'
interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly oracle: 'oob_custody'
  readonly input: OobCustodyInput
  readonly expected: { readonly confirmed: boolean; readonly reasonCode: string }
}
const readJson = (rel: string): unknown => JSON.parse(readFileSync(join(ROOT, rel), 'utf8'))
/** Author pin + R3-05 independent-review pin (readback isolation / shape / grace-cap near-misses). */
const CASE_IDS = [CASE_ID, 'r305-c60-oob-custody-v2-readback-isolation-fp'] as const

for (const caseId of CASE_IDS) {
  const corpus = readJson(`tests/parity/corpus/${caseId}.json`) as {
    readonly id: string
    readonly side: string
    readonly expected: { readonly confirmed: boolean }
    readonly covers: { readonly files: readonly string[] }
    readonly oobBoundaryPins: readonly Pin[]
  }
  const signature = readJson(`tests/parity/pin-signatures/${caseId}.json`) as {
    id: string
    signature: string
  }

  describe(`C60 oob_custody readback responseText: ${caseId} corpus pins (@kernel)`, () => {
    it('is a rejecting FP case covering oob-custody.ts with TP twins and a signature pin', () => {
      assert.equal(corpus.id, caseId)
      assert.equal(corpus.side, 'fp')
      assert.equal(corpus.expected.confirmed, false)
      assert.deepEqual(corpus.covers.files, [ORACLE_FILE])
      assert.equal(signature.id, caseId)
      const pins = corpus.oobBoundaryPins
      const ids = pins.map(p => p.id)
      assert.equal(new Set(ids).size, ids.length, 'pin ids are unique')
      assert.ok(pins.filter(p => p.side === 'tp').every(p => p.expected.confirmed))
      assert.ok(pins.filter(p => p.side === 'fp').every(p => !p.expected.confirmed))
      assert.ok(pins.filter(p => p.side === 'fp').length >= 3)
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
}

describe('C60 oob_custody readback responseText: firewall ratchet (@kernel)', () => {
  it('oob-custody.ts is off the EvidenceView pending ratchet', () => {
    const pending = readJson('scripts/evidence-view-pending.json') as { pending: string[] }
    assert.equal(pending.pending.includes(ORACLE_FILE), false)
  })

  it('neither the oracle nor its producer names a responseBody readback field', () => {
    for (const rel of [ORACLE_FILE, ASSEMBLY_FILE]) {
      const src = readFileSync(join(ROOT, rel), 'utf8')
      assert.equal(/\bresponseBody\s*:/.test(src), false, `${rel}: readback plane is responseText`)
      assert.equal(/\.responseBody\b/.test(src), false, `${rel}: no responseBody read`)
    }
  })
})
