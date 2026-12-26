/**
 * Independent R3-05 review pin for `file_boundary` host points on `EvidenceView` (`hostTimeline`): every mint /
 * snapshot vs arm equality boundary stays rejecting (`view.order` is strict; a concurrent point never precedes), and each
 * FP sits one completion position from a confirming twin. Corpus: `tests/parity/corpus/r305-c60-fb-review-point-equality-fp.json`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  attestFileBoundaryDirSnapshot,
  attestFileBoundarySentinel,
  evaluateFileBoundaryOracle,
  type FileBoundaryInput,
} from '../src/server/kernel/oracles/file-boundary.ts'
import {
  createHostVerifiedExchangeWitness,
} from '../src/server/kernel/support/host-exchange-witness.ts'
import { sealWitnessedWireExchange } from '../src/server/kernel/wire-leaves.ts'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const CASE_ID = 'r305-c60-fb-review-point-equality-fp'
type Rec = Record<string, unknown>
interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly input: Rec
  readonly expected: { readonly confirmed: boolean; readonly reasonCode: string }
}
const corpus = JSON.parse(
  readFileSync(join(ROOT, `tests/parity/corpus/${CASE_ID}.json`), 'utf8'),
) as {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly kernelPins: readonly Pin[]
}

/** JSON fixture -> host objects: `witness` exchanges are sealed, `attested` sentinels / canaries / snapshots attested. */
function hostObjects(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(hostObjects)
  if (!v || typeof v !== 'object') return v
  const { witness, attested, ...rest } = v as Rec
  if (typeof witness === 'string') {
    const hostWitness = createHostVerifiedExchangeWitness(witness)
    return sealWitnessedWireExchange({ ...rest, hostWitness } as never)
  }
  if (attested === true) {
    return 'entries' in rest
      ? attestFileBoundaryDirSnapshot(rest as never)
      : attestFileBoundarySentinel(rest as never)
  }
  return Object.fromEntries(Object.entries(v as Rec).map(([k, x]) => [k, hostObjects(x)]))
}

describe('file_boundary host-point equality boundaries (@kernel)', () => {
  it('is a rejecting FP case covering file-boundary.ts with confirming twins', () => {
    assert.equal(corpus.id, CASE_ID)
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.ok(corpus.covers.files.includes('src/server/kernel/oracles/file-boundary.ts'))
    assert.ok(corpus.kernelPins.some(p => p.side === 'tp' && p.expected.confirmed))
    assert.ok(corpus.kernelPins.filter(p => p.side === 'fp').every(p => !p.expected.confirmed))
  })

  for (const p of corpus.kernelPins) {
    it(`${p.side} ${p.id} -> ${p.expected.reasonCode}`, () => {
      const v = evaluateFileBoundaryOracle(
        hostObjects(structuredClone(p.input)) as FileBoundaryInput,
      )
      assert.equal(v.reasonCode, p.expected.reasonCode, `${p.id}: ${v.reason}`)
      assert.equal(v.confirmed, p.expected.confirmed, p.id)
    })
  }
})
