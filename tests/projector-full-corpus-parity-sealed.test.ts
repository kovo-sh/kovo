/**
 * DJBLH W1-A1 projector parity, sealed-custody direct shard: every corpus pin of the direct (no KIS codec yet)
 * families the incumbent gates replay from `tests/parity/corpus/*.json` -- `c13TimingPins`, `fileBoundaryPins` and the
 * `c13-fp-protocol-*` protocol state `c13Pins` -- settles through its `oracles/<family>.projector.ts`
 * to exactly the verdict the incumbent kernel call returns on the same input (confirmed, reject code, every evidence
 * byte, the frozen receipt envelope), with each reference verdict pinned to the pin's recorded expectation and every
 * family holding both a confirming (vulnerable) pin and a rejecting clean-twin / FP pin.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import {
  evaluateFileBoundaryOracle,
  evaluateProtocolStateOracle,
  evaluateTimingDose,
} from '../src/server/kernel/index.ts'
import {
  attestFileBoundaryDirSnapshot,
  attestFileBoundarySentinel,
  type FileBoundaryInput,
} from '../src/server/kernel/oracles/file-boundary.ts'
import { createHostVerifiedExchangeWitness } from '../src/server/kernel/oracles/sca-corroborated-cve.ts'
import { sealWitnessedWireExchange } from '../src/server/kernel/wire-leaves.ts'
import {
  assertBothSides,
  assertDirectParity,
  graphRequest,
  type Family,
} from './helpers/projector-parity-harness.ts'

type Rec = Readonly<Record<string, unknown>>
interface Pin {
  readonly id: string
  readonly side?: 'tp' | 'fp'
  readonly oracle?: string
  readonly input: unknown
  readonly expected?: { readonly confirmed: boolean }
  readonly expectedRejectedBy?: string | null
}

const CORPUS = new URL('./parity/corpus/', import.meta.url)
const files = readdirSync(CORPUS)
  .filter(f => f.endsWith('.json'))
  .sort()
const docs = files.map(f => ({
  file: f,
  doc: JSON.parse(readFileSync(new URL(f, CORPUS), 'utf8')) as Readonly<Record<string, unknown>>,
}))
const pinsOf = (group: string, file: (f: string) => boolean = () => true): Pin[] =>
  docs.filter(d => file(d.file)).flatMap(d => (d.doc[group] as Pin[] | undefined) ?? [])

/** A pin's expected verdict: its `expected`, or (`side` + `expectedRejectedBy` pins) a TP confirms, an FP rejects. */
const expectedOf = (p: Pin): { readonly confirmed: boolean } =>
  p.expected ?? { confirmed: p.side === 'tp' }

/** Run every pin of one family: reference kernel call vs. the projector, both sides present. */
function familyParity(
  family: Family,
  pins: readonly Pin[],
  hydrate: (p: Pin) => unknown,
  reference: (input: unknown) => unknown,
): void {
  assert.ok(pins.length > 0, `${family}: no corpus pins`)
  const outcomes = pins.map(p => {
    const input = hydrate(p)
    const ref = reference(input)
    if (p.expectedRejectedBy !== undefined)
      assert.equal((ref as Rec).rejectedBy, p.expectedRejectedBy, `${p.id}: reference drifted`)
    const how = assertDirectParity(p.id, family, graphRequest(family, input), ref, expectedOf(p))
    return { confirmed: (ref as { confirmed: boolean }).confirmed, how }
  })
  // Both sides settle through the kernel itself (a pre-kernel refusal never stands in for a clean twin).
  assertBothSides(outcomes.filter(o => o.how === 'verdict'))
}

/** File-boundary JSON -> host objects (`kernel-file-boundary.test.ts`): sealed witnesses, attested sentinels. */
function hydrateFileBoundary(v: unknown, key = ''): unknown {
  if (Array.isArray(v)) return v.map(x => hydrateFileBoundary(x))
  if (!v || typeof v !== 'object') return v
  const r = v as Rec
  if (typeof r.witness === 'string') {
    const { witness, ...rest } = r
    return sealWitnessedWireExchange({
      ...rest,
      hostWitness: createHostVerifiedExchangeWitness(witness as string),
    } as never)
  }
  if ('attested' in r) {
    const { attested, ...rest } = r
    if (!attested) return rest
    return key === 'sentinel'
      ? attestFileBoundarySentinel(rest as never)
      : attestFileBoundaryDirSnapshot(rest as never)
  }
  return Object.fromEntries(Object.entries(r).map(([k, x]) => [k, hydrateFileBoundary(x, k)]))
}

const verbatim = (p: Pin): unknown => p.input

describe('DJBLH W1-A1 sealed-custody direct projector parity (corpus pins)', () => {
  test('timing_dose', () =>
    familyParity(
      'timing_dose',
      pinsOf('c13TimingPins', f => f.startsWith('c13-fp-timing-')),
      verbatim,
      i => evaluateTimingDose(i as never),
    ))

  test('file_boundary', () =>
    familyParity(
      'file_boundary',
      // The incumbent gate's sentinel matrix (`kernel-file-boundary.test.ts`; other files hydrate per suite).
      pinsOf('fileBoundaryPins', f => f === 'r3-05-file-boundary-sentinel-fp.json'),
      p => hydrateFileBoundary(structuredClone(p.input)),
      i => evaluateFileBoundaryOracle(i as FileBoundaryInput),
    ))

  test('protocol_state (csrf_bypass, serial_twin_race, authority_twin_mass_assign)', () =>
    familyParity(
      'protocol_state',
      pinsOf('c13Pins', f => f.startsWith('c13-fp-protocol-')).filter(
        p => p.oracle !== 'jwt_oauth_bypass',
      ),
      p => ({ oracle: p.oracle, input: p.input }),
      r => evaluateProtocolStateOracle(r as never),
    ))
})
