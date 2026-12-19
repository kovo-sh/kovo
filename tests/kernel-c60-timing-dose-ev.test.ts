/**
 * C60-1FILE-TIMING-DOSE (@kernel): `timing-dose.ts` reads trial send order only through one sealed `EvidenceView`
 * (`outcome_oracle_exchanges`, `legacy_host_window`); only the seal reads a trial's `seq`.
 *
 * The rejecting corpus case `r305-c60-timing-dose-straddle-fp` pins an interleaved array order straddling a
 * dose-blocked host send order (rejects), and its twin: a dose-blocked array whose host seqs interleave (confirms).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

import {
  evaluateTimingDose,
  type TimingDoseInput,
  type TimingDoseReasonCode,
} from '../src/server/kernel/oracles/timing-dose.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CASE_ID = 'r305-c60-timing-dose-straddle-fp'
const ORACLE = 'src/server/kernel/oracles/timing-dose.ts'

interface Pin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly expected: { readonly confirmed: boolean; readonly reasonCode: TimingDoseReasonCode }
  readonly input: TimingDoseInput
}
const doc = JSON.parse(
  readFileSync(join(ROOT, 'tests', 'parity', 'corpus', `${CASE_ID}.json`), 'utf8'),
) as {
  id: string
  side: string
  expected: { confirmed: boolean }
  covers: { files: string[] }
  c13TimingPins: Pin[]
}
const fpPin = doc.c13TimingPins.find(p => p.side === 'fp')!
const twin = doc.c13TimingPins.find(p => p.side === 'tp')!
const withSeqs = (p: Pin, seqOf: (seq: number, i: number) => unknown): TimingDoseInput => ({
  ...p.input,
  trials: p.input.trials.map((t, i) => ({ ...t, seq: seqOf(t.seq, i) as number })),
})

test('c60 timing-dose: corpus pins keep their verdicts', () => {
  assert.equal(doc.id, CASE_ID)
  assert.equal(doc.side, 'fp')
  assert.equal(doc.expected.confirmed, false)
  assert.ok(doc.covers.files.includes(ORACLE))
  for (const p of doc.c13TimingPins) {
    const v = evaluateTimingDose(p.input)
    assert.equal(v.confirmed, p.expected.confirmed, p.id)
    assert.equal(v.reasonCode, p.expected.reasonCode, p.id)
  }
})

test('c60 timing-dose: send order is the sealed seq order, never the array order', () => {
  // Re-sequencing by array position flips both pins: the verdict follows host order alone.
  assert.equal(evaluateTimingDose(withSeqs(fpPin, (_, i) => i)).reasonCode, 'timing_dose_confirmed')
  assert.equal(
    evaluateTimingDose(withSeqs(twin, (_, i) => i)).reasonCode,
    'timing_dose_non_interleaved_order',
  )
  // Seq gaps and a shuffled array leave the order (and the verdict) unchanged.
  const reversed = { ...twin.input, trials: [...twin.input.trials].reverse() }
  assert.equal(evaluateTimingDose(reversed).reasonCode, 'timing_dose_confirmed')
  const gapped = withSeqs(twin, seq => seq * 7 + 1000)
  assert.equal(evaluateTimingDose(gapped).reasonCode, 'timing_dose_confirmed')
  assert.equal(evaluateTimingDose(withSeqs(twin, seq => seq - 1)).confirmed, true, 'seq 0 is sent')
})

test('c60 timing-dose: unsealable, negative or duplicate seqs fail closed', () => {
  const bad: readonly unknown[] = [-1, 1.5, Number.NaN, Infinity, 2 ** 60, '3', null, undefined]
  for (const b of bad) {
    const v = evaluateTimingDose(withSeqs(twin, (seq, i) => (i === 4 ? b : seq)))
    assert.equal(v.reasonCode, 'timing_dose_malformed_input', String(b))
  }
  const dup = evaluateTimingDose(
    withSeqs(twin, (seq, i) => (i === 1 ? twin.input.trials[0]!.seq : seq)),
  )
  assert.equal(dup.reasonCode, 'timing_dose_malformed_input')
})

test('c60 timing-dose: migrated off the EvidenceView pending ratchet', () => {
  const pending = JSON.parse(
    readFileSync(join(ROOT, 'scripts', 'evidence-view-pending.json'), 'utf8'),
  ) as { pending: string[] }
  assert.ok(!pending.pending.includes(ORACLE))
})

test('c60 timing-dose: R3-05 drift straddle rejects only through sealed send order', () => {
  const drift = JSON.parse(
    readFileSync(
      join(ROOT, 'tests', 'parity', 'corpus', 'c13-fp-timing-r305-c60-drift-straddle.json'),
      'utf8',
    ),
  ) as { c13TimingPins: Pin[] }
  const fp = drift.c13TimingPins.find(p => p.side === 'fp')!
  assert.equal(evaluateTimingDose(fp.input).reasonCode, 'timing_dose_baseline_drift')
  // Read in array order the zero-dose baseline declines: an array-order oracle would confirm.
  assert.equal(evaluateTimingDose(withSeqs(fp, (_, i) => i)).reasonCode, 'timing_dose_confirmed')
  const shuffled = { ...fp.input, trials: [...fp.input.trials].reverse() }
  assert.equal(evaluateTimingDose(shuffled).reasonCode, 'timing_dose_baseline_drift')
})
