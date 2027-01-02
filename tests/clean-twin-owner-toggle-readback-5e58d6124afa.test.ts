/**
 * @kernel R3-05 rule 8 closed loop for P0 pmr-5e58d6124afa: a REST `POST` that moves the object itself was credited as a
 * read of an ignored terminal write. Clean-twin Family BV rebuilds that wire from the confirming composite cases; the
 * same `POST` seen to leave the state alone before the terminal still confirms.
 */
import assert from 'node:assert/strict'
import { dirname, resolve } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'

const corpus = loadCorpus(resolve(dirname(fileURLToPath(import.meta.url)), '..'))
const byId = (id: string): CorpusCase => corpus.find(c => c.id === id)!
const PIN = byId('pmr-owner-toggle-post-readback-5e58d6124afa-fp')
const SEED = byId('cbind2c-composite-post-mutation-readback-object-tp')
const REJECTED = { confirmed: false, reason: 'terminal_impact/terminal_impact_unproven' }

test('@kernel FP pin: an owner toggle sent once on each side of a no-op write is no readback', () => {
  assert.deepEqual(replayCase(PIN), REJECTED)
})

test('@kernel TP twin: the same POST answering alike twice before the write confirms', () => {
  const base = PIN.exchanges.find(e => e.id === 'base')!
  const twin = { ...PIN, exchanges: [{ ...base, id: 'first' }, ...PIN.exchanges] }
  const r = replayCase(twin)
  assert.equal(r.confirmed, true, r.reason)
})

test('@kernel clean twin Family BV: every variant applies to the readback TP and rejects', () => {
  assert.equal(replayCase(SEED).confirmed, true)
  const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
    v => mutatorCategoryOf(v.name) === 'r305_bv_owner_toggle_readback',
  )
  assert.deepEqual(points.map(p => p.variant).sort(), [
    'advance_to_final',
    'cycle',
    'queued',
    'toggle',
  ])
  for (const p of points) {
    const r = p.mutate({ kind: 'oracle_input', oracle: 'composite_receipt', input: SEED })
    assert.ok(r.applied && r.mutated.kind === 'oracle_input', p.variant)
    assert.deepEqual(replayCase(r.mutated.input as CorpusCase), REJECTED, p.variant)
  }
})
