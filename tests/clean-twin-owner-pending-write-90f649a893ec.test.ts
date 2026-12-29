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
const answered = (status: number, visibility = 'public'): CorpusCase => ({
  ...PIN,
  exchanges: PIN.exchanges.map(e =>
    e.id === 'own' ? { ...e, status, requestJson: { visibility } } : e,
  ),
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

test('@kernel FP twin: a value-free owner write rejects on its unsettled answer alone', () => {
  const valueFree = (id: string, status: number): CorpusCase => {
    const c = byId(id)
    return {
      ...c,
      exchanges: c.exchanges.map(e => (e.id === 'own' ? { ...e, status, requestJson: {} } : e)),
    }
  }
  const cut = 'r305-review-owner-cut-progress-write-before-baselines-90f649a893ec-fp'
  assert.deepEqual(replayCase(valueFree(cut, 200)), REJECTED)
  for (const status of [202, 408, 504])
    assert.deepEqual(replayCase(valueFree(PIN.id, status)), REJECTED, String(status))
  assert.equal(replayCase(valueFree(PIN.id, 200)).confirmed, true)
})

test('@kernel TP twin: a bodiless 204 owner write still confirms', () => {
  const r = replayCase({
    ...PIN,
    exchanges: PIN.exchanges.map(e =>
      e.id === 'own'
        ? {
            ...e,
            status: 204,
            body: undefined,
            responseHeaders: {},
            requestJson: { visibility: 'private' },
          }
        : e,
    ),
  })
  assert.equal(r.confirmed, true, r.reason)
})

test('@kernel TP twin: an owner write settled or refused before the baselines still confirms', () => {
  for (const status of [200, 201, 204, 303, 403, 409]) {
    const r = replayCase(answered(status, 'private'))
    assert.equal(r.confirmed, true, `${status}: ${r.reason}`)
  }
  for (const status of [403, 409]) assert.equal(replayCase(answered(status)).confirmed, true)
})

test('@kernel FP twin: an acknowledged owner write of the delta that no baseline shows is still pending', () => {
  for (const status of [200, 201, 204, 303])
    assert.deepEqual(replayCase(answered(status)), REJECTED, String(status))
  assert.deepEqual(
    replayCase(byId('r305-review2-owner-acked-write-unseen-by-baselines-90f649a893ec-fp')),
    REJECTED,
  )
})

test('@kernel TP twin: an owner write replaced before the baselines, or on another object, still confirms', () => {
  const replaced = replayCase(
    byId('r305-review2-owner-write-replaced-before-baselines-90f649a893ec-tp'),
  )
  assert.equal(replaced.confirmed, true, replaced.reason)
  const elsewhere = replayCase({
    ...PIN,
    exchanges: PIN.exchanges.map(e =>
      e.id === 'own'
        ? { ...e, status: 200, pathAndQuery: '/api/v1/orgs/org_a/projects/prj_90317/settings' }
        : e,
    ),
  })
  assert.equal(elsewhere.confirmed, true, elsewhere.reason)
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
  assert.equal(points.length, 5)
  for (const p of points) {
    const r = p.mutate({ kind: 'oracle_input', oracle: 'composite_receipt', input: SEED })
    assert.ok(r.applied && r.mutated.kind === 'oracle_input', p.variant)
    assert.deepEqual(replayCase(r.mutated.input as CorpusCase), REJECTED, p.variant)
  }
})
