/**
 * P0 kernel-r305-recall-c556ec846-6a09b572fd8d-p0-b290722ecd (Gap 2A W0b H1 `renderSuperseded`, Rung 1, $0): the
 * clean-twin Family AN (`r305_an_unread_request_before_control`) interposes, between a peer's rendered anti-forgery token
 * and the peer denial re-presenting it, one exchange whose request body the view never reads whole (a broker-attested
 * credential-free one, or the prober's own session). Every peer-denied corpus TP so mutated
 * must reject: the unread request may have consumed the token, so the denial never controls the tenant.
 *
 * Defensive QA verification only: in-process sealed fixtures, no network.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import { loadAllCorpusSeeds } from '../scripts/lib/clean-twin-corpus-seeds.mts'
import { evaluateFuzzSubject } from '../scripts/lib/clean-twin-fuzz-shards.mts'
import { CLEAN_TWIN_MUTATORS, mutatorCategoryOf } from '../scripts/lib/clean-twin-mutator.mts'

const FAMILY = 'r305_an_unread_request_before_control'

describe('R3-05 b290722ecd clean-twin family r305_an_unread_request_before_control', () => {
  const family = CLEAN_TWIN_MUTATORS.filter(m => mutatorCategoryOf(m.name) === FAMILY)
  // The seeds the family rewrites: a `peer_denied` control re-presenting a placeholder an earlier exchange served.
  const seeds = loadAllCorpusSeeds().causal.filter(s =>
    family.some(m => m.mutate(s.subject).applied),
  )

  test('registers both variants and seeds from the H1 form-plane corpus TPs', () => {
    assert.deepEqual(family.map(m => m.variant).sort(), ['credential_free', 'prober_session'])
    const ids = seeds.map(s => s.fixture.split('#')[1])
    assert.ok(ids.includes('7323-single-fetch-clean-twin-tp'), ids.join(','))
    assert.ok(ids.includes('4692-credential-free-truncated-response-tp'), ids.join(','))
    for (const s of seeds) assert.equal(evaluateFuzzSubject(s.subject).confirmed, true, s.fixture)
  })

  test('every seed with an unread request interposed before the control rejects', () => {
    const applied: string[] = []
    for (const seed of seeds)
      for (const m of family) {
        const r = m.mutate(seed.subject)
        if (!r.applied) continue
        applied.push(`${seed.fixture} ${m.variant}`)
        assert.equal(
          evaluateFuzzSubject(r.mutated).confirmed,
          false,
          `${seed.fixture} ${m.variant}`,
        )
      }
    assert.ok(
      applied.some(a => a.endsWith('credential_free')),
      'credential_free never applied',
    )
    assert.ok(
      applied.some(a => a.endsWith('prober_session')),
      'prober_session never applied',
    )
  })
})
