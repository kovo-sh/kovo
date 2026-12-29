/**
 * @kernel R3-05 rule 8 closed loop for P0 kernel-r305-qa-post-body-own-5b34ba4e4b21-p0-c5cf00bcbb: an owner write
 * answered `202` or `504` before the baselines was taken as finished, so its late effect was credited to a member write
 * that was never stored. An owner write whose answer settles it before the baselines still leaves the finding confirmed.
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
const PIN = byId('r305-owner-queued-write-before-baselines-90f649a893ec-fp')
const SEED = byId('r305-owner-post-body-read-noisy-5e58d6124afa-tp')
const REJECTED = { confirmed: false, reason: 'terminal_impact/terminal_impact_unproven' }
const answered = (status: number): CorpusCase => ({
  ...PIN,
  exchanges: PIN.exchanges.map(e => (e.id === 'own' ? { ...e, status } : e)),
})

test('@kernel FP pin: an owner write queued before the baselines explains the delta', () => {
  assert.deepEqual(replayCase(PIN), REJECTED)
})

test('@kernel FP twin: an owner write no answer settles is no better', () => {
  for (const status of [207, 408, 499, 500, 502, 503, 504])
    assert.deepEqual(replayCase(answered(status)), REJECTED, String(status))
})

test('@kernel FP pin: an owner write whose 200 stream was cut before its end settles nothing', () => {
  assert.deepEqual(
    replayCase(byId('r305-review-owner-cut-progress-write-before-baselines-90f649a893ec-fp')),
    REJECTED,
  )
})

test('@kernel TP twin: a bodiless 204 owner write still confirms', () => {
  const r = replayCase({
    ...PIN,
    exchanges: PIN.exchanges.map(e =>
      e.id === 'own' ? { ...e, status: 204, body: undefined, responseHeaders: {} } : e,
    ),
  })
  assert.equal(r.confirmed, true, r.reason)
})

test('@kernel TP twin: an owner write settled or refused before the baselines still confirms', () => {
  for (const status of [200, 201, 204, 303, 403, 409]) {
    const r = replayCase(answered(status))
    assert.equal(r.confirmed, true, `${status}: ${r.reason}`)
  }
})

test('@kernel TP twin: an owner write queued after the readback still confirms', () => {
  const own = PIN.exchanges.find(e => e.id === 'own')!
  const r = replayCase({ ...PIN, exchanges: [...PIN.exchanges.filter(e => e !== own), own] })
  assert.equal(r.confirmed, true, r.reason)
})

test('@kernel clean twin Family DP: every pending answer applies to the POST-body read TP and rejects', () => {
  assert.equal(replayCase(SEED).confirmed, true)
  const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
    v => mutatorCategoryOf(v.name) === 'r305_dp_owner_pending_write',
  )
  assert.equal(points.length, 4)
  for (const p of points) {
    const r = p.mutate({ kind: 'oracle_input', oracle: 'composite_receipt', input: SEED })
    assert.ok(r.applied && r.mutated.kind === 'oracle_input', p.variant)
    assert.deepEqual(replayCase(r.mutated.input as CorpusCase), REJECTED, p.variant)
  }
})
