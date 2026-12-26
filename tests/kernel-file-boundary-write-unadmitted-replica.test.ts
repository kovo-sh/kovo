/**
 * C60-S6h R3-05 review: `file_boundary` out_of_root_write replica identity on the sealed round `EvidenceView`. A
 * status-less round exchange is left out of the view, so its view body reads `null`; it must never equal a bodiless read
 * variant's `null` and pass as an exact replica. Rejecting FP pin:
 * `tests/parity/corpus/r305-c60-s6h-write-unadmitted-replica-fp.json`.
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

const CASE_PATH = join(
  dirname(fileURLToPath(import.meta.url)),
  'parity/corpus/r305-c60-s6h-write-unadmitted-replica-fp.json',
)
type Rec = Record<string, unknown>
interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly input: Rec
  readonly expected: { readonly confirmed: boolean; readonly reasonCode: string }
}
const corpus = JSON.parse(readFileSync(CASE_PATH, 'utf8')) as {
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly kernelPins: readonly Pin[]
}

/** JSON fixture -> host objects: `witness` exchanges are sealed, `attested` sentinels / snapshots attested. */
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
const runFile = (raw: Rec) => evaluateFileBoundaryOracle(hostObjects(raw) as FileBoundaryInput)

describe('file_boundary write replica identity on the sealed round view (@kernel)', () => {
  it('is a rejecting FP case with a confirming clean twin', () => {
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.ok(corpus.kernelPins.some(p => p.side === 'fp' && !p.expected.confirmed))
    assert.ok(corpus.kernelPins.some(p => p.side === 'tp' && p.expected.confirmed))
  })

  for (const p of corpus.kernelPins) {
    it(`${p.side} ${p.id} -> ${p.expected.reasonCode}`, () => {
      const v = runFile(structuredClone(p.input))
      assert.equal(v.reasonCode, p.expected.reasonCode, `${p.id}: ${v.reason}`)
      assert.equal(v.confirmed, p.expected.confirmed, p.id)
    })
  }

  it('a pre-mint status-less exchange stays outside the replica window', () => {
    const tp = corpus.kernelPins.find(p => p.side === 'tp')!
    const raw = structuredClone(tp.input)
    const [x] = raw.roundExchanges as Rec[]
    Object.assign(x!, { seq: 19, status: null, requestBody: '{"other":true}' })
    delete x!.responseBody
    delete x!.responseHeaders
    assert.equal(runFile(raw).reasonCode, 'confirmed')
  })
})
