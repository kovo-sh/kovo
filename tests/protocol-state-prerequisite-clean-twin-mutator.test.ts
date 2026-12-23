/**
 * R3-05 closed loop for P0 kernel-r305-dj-cw-s1b-kernel-fe4a4f8c03ac-p0-b98d8fec7f (@kernel): clean-twin mutator Family N
 * (`scripts/lib/clean-twin-mutators-r305-n.mts`) rewrites every confirming `prerequisite_omission` corpus seed into the
 * P0's write-side-flag twin (the gated effect unread, a plain edit flipping a flag every write sets, under a
 * cross-actor-gate or cost-bypass boundary). Every variant applies to a corpus seed and every mutant rejects through the
 * real fuzz evaluator with the fail-closed `effect_unattributed` code; non-prerequisite subjects are skipped with a reason.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { loadAllCorpusSeeds } from '../scripts/lib/clean-twin-corpus-seeds.mts'
import { evaluateFuzzSubject } from '../scripts/lib/clean-twin-fuzz-shards.mts'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'

const seeds = loadAllCorpusSeeds().prerequisite
const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
  v => mutatorCategoryOf(v.name) === 'r305_n_unattributed_effect',
)

describe('clean-twin Family N: unattributed prerequisite_omission effect (@kernel)', () => {
  it('registers both boundary variants and finds a confirming corpus seed', () => {
    assert.deepEqual(points.map(p => p.variant).sort(), ['cost_bypass', 'cross_actor_gate'])
    assert.ok(seeds.length > 0, 'no confirming prerequisite_omission corpus seed')
    for (const s of seeds) assert.equal(evaluateFuzzSubject(s.subject).confirmed, true, s.fixture)
  })

  for (const p of points) {
    it(`${p.variant}: every applicable seed's write-side-flag twin rejects effect_unattributed`, () => {
      const mutants = seeds.flatMap(s => {
        const r = p.mutate(s.subject)
        return r.applied ? [[s.fixture, r.mutated] as const] : []
      })
      assert.ok(mutants.length > 0, `${p.variant} applies to no corpus seed`)
      for (const [fixture, mutated] of mutants) {
        assert.notDeepEqual(mutated, seeds.find(s => s.fixture === fixture)!.subject)
        const v = evaluateFuzzSubject(mutated)
        assert.equal(v.confirmed, false, `${p.variant} on ${fixture} confirms`)
        assert.equal(v.rejectedBy, 'prerequisite_omission_effect_unattributed', fixture)
      }
    })
  }

  it('skips a subject that is not a prerequisite_omission oracle input, with a reason', () => {
    for (const p of points) {
      const r = p.mutate({ kind: 'oracle_input', oracle: 'tenancy_canary', input: {} })
      assert.equal(r.applied, false)
      if (!r.applied) assert.ok(r.reason.length > 0)
    }
  })
})
