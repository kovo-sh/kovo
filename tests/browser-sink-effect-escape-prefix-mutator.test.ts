/**
 * @kernel Family AC (`clean-twin-mutators-r305-ac-escape-prefix-nonce.mts`, P0 a748735136): every confirming
 * `browser_exec` corpus seed the fuzzer feeds (`loadAllCorpusSeeds().browserExecMessage`), rewritten so a probe or
 * clean-twin load plants the renamed nonce behind a JS escape introducer with one HTML-referenced character, rejects.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { loadAllCorpusSeeds } from '../scripts/lib/clean-twin-corpus-seeds.mts'
import { evaluateFuzzSubject } from '../scripts/lib/clean-twin-fuzz-shards.mts'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import { R305_AC_VARIANTS } from '../scripts/lib/clean-twin-mutators-r305-ac-escape-prefix-nonce.mts'

describe('clean-twin Family AC: escape-prefixed nonce planting', () => {
  const seeds = loadAllCorpusSeeds().browserExecMessage
  const family = PARAMETERIZED_MUTATOR_VARIANTS.filter(
    v => mutatorCategoryOf(v.name) === 'r305_ac_escape_prefixed_nonce_plant',
  )

  it('registers every load variant over >= 1 confirming browser_exec seed', () => {
    assert.deepEqual(
      family.map(v => v.variant),
      [...R305_AC_VARIANTS.plantEscapePrefixedNonceInLoad],
    )
    assert.ok(seeds.length > 0)
    for (const s of seeds) assert.equal(evaluateFuzzSubject(s.subject).confirmed, true, s.fixture)
  })

  for (const v of family) {
    it(`${v.variant}: applies to every seed and every mutant rejects`, () => {
      for (const seed of seeds) {
        const r = v.mutate(seed.subject)
        assert.equal(r.applied, true, `${seed.fixture} ${v.variant}`)
        if (!r.applied) continue
        assert.equal(
          evaluateFuzzSubject(r.mutated).confirmed,
          false,
          `${seed.fixture} ${v.variant}`,
        )
      }
    })
  }
})
