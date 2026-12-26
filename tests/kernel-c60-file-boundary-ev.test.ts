/**
 * C60-1FILE-FILE-BOUNDARY: `file_boundary` fully on `EvidenceView`. Host points (sentinel / canary mint, directory
 * snapshots) order against arms only through the sealed, unstamped host-point timeline (`view.order`, strict): a
 * point concurrent with an arm never precedes it. Snapshot attestation hands its point to the seal whole (a negative,
 * non-integer or missing seq never attests) and the oracle reports cited exchange ids, never raw `seq`. Rejecting FP
 * pin: `tests/parity/corpus/r305-c60-file-boundary-ev-straddle-fp.json`.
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
const CASE_ID = 'r305-c60-file-boundary-ev-straddle-fp'
const ORACLE_FILE = 'src/server/kernel/oracles/file-boundary.ts'
type Rec = Record<string, unknown>
interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly input: Rec
  readonly expected: { readonly confirmed: boolean; readonly reasonCode: string }
}
const readJson = (rel: string): unknown => JSON.parse(readFileSync(join(ROOT, rel), 'utf8'))
const corpus = readJson(`tests/parity/corpus/${CASE_ID}.json`) as {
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
const run = (input: unknown) => evaluateFileBoundaryOracle(input as FileBoundaryInput)
const pinInput = (id: string): Rec => {
  const p = corpus.kernelPins.find(x => x.id === id)
  assert.ok(p, `missing pin ${id}`)
  return structuredClone(p.input)
}
const snapshotSpec = (seq: unknown, extra: Rec = {}) => ({
  runId: 'run-c60fb',
  dir: '/var/lib/kovo-sentinel/w-9e4a',
  seq,
  entries: [],
  ...extra,
})

describe('C60 file_boundary on EvidenceView: corpus pins (@kernel)', () => {
  it('is a rejecting FP case covering file-boundary.ts with stamped TP twins per mode', () => {
    assert.equal(corpus.id, CASE_ID)
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.ok(corpus.covers.files.includes(ORACLE_FILE))
    const ids = corpus.kernelPins.map(p => p.id)
    assert.equal(new Set(ids).size, ids.length, 'pin ids are unique')
    const tps = corpus.kernelPins.filter(p => p.side === 'tp' && p.expected.confirmed)
    assert.equal(new Set(tps.map(p => p.input.mode)).size, 3, 'TP twin per mode')
    assert.ok(corpus.kernelPins.filter(p => p.side === 'fp').every(p => !p.expected.confirmed))
  })

  for (const p of corpus.kernelPins) {
    it(`${p.side} ${p.id} -> ${p.expected.reasonCode}`, () => {
      const v = run(hostObjects(structuredClone(p.input)))
      assert.equal(v.reasonCode, p.expected.reasonCode, `${p.id}: ${v.reason}`)
      assert.equal(v.confirmed, p.expected.confirmed, p.id)
    })
  }
})

describe('C60 file_boundary on EvidenceView: host-point attestation (@kernel)', () => {
  it('attests only a safe non-negative integer point handed whole (seq 0 is a host point)', () => {
    assert.ok(Object.isFrozen(attestFileBoundaryDirSnapshot(snapshotSpec(0) as never)))
    for (const bad of [-1, 1.5, Number.MAX_SAFE_INTEGER + 1, Number.NaN, '3', null, undefined])
      assert.throws(() => attestFileBoundaryDirSnapshot(snapshotSpec(bad) as never), TypeError)
    const { seq: _seq, ...pointless } = snapshotSpec(3)
    assert.throws(() => attestFileBoundaryDirSnapshot(pointless as never), TypeError)
    assert.throws(
      () => attestFileBoundaryDirSnapshot(snapshotSpec(3, { label: 'x' }) as never),
      TypeError,
      'an unknown field rides beside the point: never attested',
    )
  })

  it('a forged snapshot point never orders: rewritten seq, toJSON point, object seq', () => {
    const base = hostObjects(pinInput('c60fb-write-stamped-tp')) as Rec
    const real = base.snapshotAfterControl as Rec
    const forge = (patch: (o: Rec) => void): Rec => {
      const o: Rec = { runId: real.runId, dir: real.dir, seq: real.seq, entries: real.entries }
      patch(o)
      for (const sym of Object.getOwnPropertySymbols(real))
        Object.defineProperty(o, sym, Object.getOwnPropertyDescriptor(real, sym)!)
      return Object.freeze(o)
    }
    const reseq = run({ ...base, snapshotAfterControl: forge(o => (o.seq = 12)) })
    assert.equal(reseq.rejectedBy, 'snapshot_unattested', 'the digest covers the point')
    const asJson = forge(o => {
      delete o.seq
      o.toJSON = () => ({ seq: real.seq })
    })
    assert.equal(run({ ...base, snapshotAfterControl: asJson }).rejectedBy, 'chronology_mismatch')
    const objSeq = forge(o => (o.seq = { toJSON: () => real.seq }))
    assert.equal(run({ ...base, snapshotAfterControl: objSeq }).rejectedBy, 'chronology_mismatch')
  })
})

describe('C60 file_boundary on EvidenceView: wire reads and report (@kernel)', () => {
  it('confirmed evidence cites exchange ids (no raw seq) and is deterministic', () => {
    const raw = pinInput('c60fb-write-stamped-tp')
    const v = run(hostObjects(structuredClone(raw)))
    assert.equal(v.confirmed, true, v.reason)
    assert.equal(v.evidence.controlExchangeId, 'fb-slip-control')
    assert.equal(v.evidence.variantExchangeId, 'fb-slip-variant')
    assert.deepEqual(
      Object.keys(v.evidence).filter(k => k.endsWith('Seq')),
      [],
    )
    assert.deepEqual(run(hostObjects(structuredClone(raw))), v)
  })

  it('reads the raw-wire request body losslessly: a percent-encoded sentinel echo in the control rejects', () => {
    const raw = pinInput('c60fb-read-stamped-tp')
    const value = (raw.sentinel as Rec).value as string
    const encoded = [...value].map(ch => `%${ch.charCodeAt(0).toString(16)}`).join('')
    ;(raw.benignControl as Rec).requestBody = JSON.stringify({ name: encoded })
    assert.equal(run(hostObjects(raw)).rejectedBy, 'sentinel_echoed_in_request')
  })

  it('an unstamped arm in a stamped round never orders (fail closed), the wholly unstamped round does', () => {
    const raw = pinInput('c60fb-write-stamped-tp')
    for (const k of ['sentOrder', 'doneOrder']) delete (raw.benignControl as Rec)[k]
    assert.equal(run(hostObjects(raw)).rejectedBy, 'chronology_mismatch')
    assert.equal(run(hostObjects(pinInput('c60fb-write-unstamped-tp'))).confirmed, true)
  })

  it('file-boundary.ts is off the EvidenceView pending ratchet', () => {
    const pending = readJson('scripts/evidence-view-pending.json') as { pending: string[] }
    assert.equal(pending.pending.includes(ORACLE_FILE), false)
  })
})
