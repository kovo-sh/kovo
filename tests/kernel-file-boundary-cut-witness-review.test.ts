/**
 * C60-S6h R3-05 independent review: `file_boundary` out_of_root_read reads the witness body only through the sealed
 * round `EvidenceView`, which shows complete envelopes only. A witness whose declared Content-Length disagrees with the
 * recorded body (cut / spliced capture) must never credit the sentinel, sync or async (`main` read the raw custody
 * string and confirmed). Rejecting FP pin: `tests/parity/corpus/r305-c60-s6h-review-cut-witness-fp.json`.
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
  'parity/corpus/r305-c60-s6h-review-cut-witness-fp.json',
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
const pinInput = (id: string): Rec => {
  const p = corpus.kernelPins.find(x => x.id === id)
  assert.ok(p, `missing pin ${id}`)
  return structuredClone(p.input)
}

describe('file_boundary cut witness on the sealed round view (@kernel)', () => {
  it('is a rejecting FP case with confirming clean twins', () => {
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

  it('a cut baseline is a leak veto, never a clean absence', () => {
    const raw = pinInput('s6h-review-read-witness-length-consistent-tp')
    Object.assign((raw.baseline as Rec).responseHeaders as Rec, { 'content-length': '3' })
    const v = runFile(raw)
    assert.equal(v.confirmed, false)
    assert.equal(v.reasonCode, 'sentinel_in_baseline')
  })

  it('a cut control readback may name the variant job id: the async binding vetoes', () => {
    const raw = pinInput('s6h-review-async-witness-length-consistent-tp')
    const [c0] = (raw.asyncReadback as { controlSeries: Rec[] }).controlSeries
    Object.assign(c0!.responseHeaders as Rec, { 'content-length': '3' })
    const v = runFile(raw)
    assert.equal(v.confirmed, false)
    assert.equal(v.reasonCode, 'control_surface_mismatch')
  })
})
