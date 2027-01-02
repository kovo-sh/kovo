/**
 * C60-1FILE-OOB-CUSTODY: `OobProbeReadback` carries the readback's served body as plain `responseText` (the host
 * builds it from the readback exchanges in `oobProbeReadbackOf`), never a raw-exchange `responseBody` custody
 * field, so the readback tier has zero EvidenceView firewall findings. A secret under the legacy key alone is
 * malformed and never credits. Rejecting FP pin: `tests/parity/corpus/r305-c60-oob-custody-window-fp.json`.
 * P2-2B-5: the retired `oob-custody.ts` oracle (still the corpus `covers.files` entry) is replaced by the causal
 * kernel's Tier A readback tier (`oob-boundary-tier.ts`), which the source ratchet now reads.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  assertOobBoundaryPinCausal,
  type OobBoundaryPinInput,
} from './helpers/oob-boundary-causal-replay.ts'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const CASE_ID = 'r305-c60-oob-custody-window-fp'
const ORACLE_FILE = 'src/server/kernel/oracles/oob-custody.ts'
const TIER_FILE = 'src/server/kernel/causal/adapters/oob-boundary-tier.ts'
const ASSEMBLY_FILES = [
  'src/server/verify/coding-prove/oob/causal-assembly.ts',
  'src/server/verify/coding-prove/oob/outbound-canary-assembly.ts',
  'src/server/verify/coding-prove/oob/relayed-hex-scrub.ts',
] as const
interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly oracle: 'oob_custody'
  readonly input: OobBoundaryPinInput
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
      it(`${p.side} ${p.id} settles on the causal oob_custody kernel`, () => {
        assertOobBoundaryPinCausal(p)
      })
    }
  })
}

describe('C60 oob_custody readback responseText: firewall ratchet (@kernel)', () => {
  it('the causal readback tier is off the EvidenceView pending ratchet', () => {
    const pending = readJson('scripts/evidence-view-pending.json') as { pending: string[] }
    for (const rel of [ORACLE_FILE, TIER_FILE])
      assert.equal(pending.pending.includes(rel), false, rel)
  })

  it('neither the causal readback tier nor its producer names a responseBody readback field', () => {
    for (const rel of [TIER_FILE, ...ASSEMBLY_FILES]) {
      const src = readFileSync(join(ROOT, rel), 'utf8')
      assert.equal(/\bresponseBody\s*:/.test(src), false, `${rel}: readback plane is responseText`)
      assert.equal(/\.responseBody\b/.test(src), false, `${rel}: no responseBody read`)
    }
  })
})
