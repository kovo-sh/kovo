/**
 * R3-05 closed loop for P0 kernel-r305-da-k-wcc04-fligh-b9fc99d144c4-p0-b030bb2ee0: clean-twin mutator Family BB
 * (`scripts/lib/clean-twin-mutators-r305-bb-flight-denial-reference.mts`) answers the probe of every confirming
 * proof-receipt corpus TP served by a 2xx Flight stream with an auth-denial row naming only the requested resource. Each
 * mutant replays through the real proof-receipt kernel (`replayCase`) and must reject; the untouched TP still confirms.
 */
import assert from 'node:assert/strict'
import { dirname, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import {
  loadCorpus,
  replayCase,
  replayRoute,
  type CorpusCase,
} from '../scripts/lib/tp-invariance-replay.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const TP = 'r305-wcc04-flight-domain-record-status-failed-tp'
const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
  v => mutatorCategoryOf(v.name) === 'r305_bb_flight_denial_reference',
)
const seeds = loadCorpus(ROOT).filter(c => c.side === 'tp' && replayRoute(c) === 'proof_receipt')

test('Family BB: a Flight denial that names the refused resource rejects, its served-record twin confirms', () => {
  assert.equal(points.length, 4)
  for (const p of points) {
    const applied: string[] = []
    for (const c of seeds) {
      const r = p.mutate({ kind: 'oracle_input', oracle: 'proof_receipt', input: c })
      if (!r.applied) continue
      assert.equal(replayCase(c).confirmed, true, `${c.id} baseline confirms`)
      applied.push(c.id)
      const v = replayCase((r.mutated as { input: CorpusCase }).input)
      assert.equal(v.confirmed, false, `${p.variant} on ${c.id} confirms`)
    }
    assert.ok(applied.includes(TP), `${p.variant} misses ${TP}`)
  }
})

test('Family BB skips a subject that is not a proof-receipt corpus case, with a reason', () => {
  for (const p of points) {
    const r = p.mutate({ kind: 'oracle_input', oracle: 'composite_receipt', input: {} })
    assert.equal(r.applied, false)
    if (!r.applied) assert.ok(r.reason.length > 0)
  }
})
