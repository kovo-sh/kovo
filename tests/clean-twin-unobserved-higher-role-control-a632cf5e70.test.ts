// @kernel @fixes systemic-a632cf5e70
/**
 * R3-05 closed loop: a credential read never confirms as `disclosure` because the higher role's read of the same record
 * was not observed whole. Family `r305_dz_unobserved_higher_role_control` builds those twins from the corpus.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'

import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import {
  R305_DZ_MASKED,
  R305_DZ_VARIANTS,
} from '../scripts/lib/clean-twin-mutators-r305-dz-unobserved-higher-role-control-a632cf5e70.mts'
import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'

const seeds = loadCorpus(resolve(import.meta.dirname, '..')).filter(
  c => c.side === 'tp' && c.proofReceipt?.vulnClass === 'disclosure' && replayCase(c).confirmed,
)
const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
  p => mutatorCategoryOf(p.name) === 'r305_dz_unobserved_higher_role_control',
)
const twinOf = (p: (typeof points)[number], input: CorpusCase): CorpusCase | null => {
  const r = p.mutate({ kind: 'oracle_input', oracle: 'disclosure_receipt', input })
  return r.applied && r.mutated.kind === 'oracle_input' ? (r.mutated.input as CorpusCase) : null
}
/** The same round with the higher role's masked view observed whole: the value really was withheld from it. */
const observedTwin = (twin: CorpusCase): CorpusCase => {
  const target = twin.exchanges.find(x => x.arm === 'probe')!.pathAndQuery
  return {
    ...twin,
    exchanges: twin.exchanges.map(x =>
      x.arm === 'control' && x.status === 200 && x.pathAndQuery === target
        ? {
            ...x,
            body: R305_DZ_MASKED,
            responseHeaders: { 'content-type': 'application/json' },
          }
        : x,
    ),
  }
}

test('every variant is registered', () => {
  assert.deepEqual(
    points.map(p => p.variant).sort(),
    [...R305_DZ_VARIANTS.unobservedHigherRoleControl].sort(),
  )
})

for (const p of points) {
  test(`FP: ${p.variant} rejects, and the round with a whole masked view confirms`, () => {
    let applied = 0
    for (const c of seeds) {
      const twin = twinOf(p, c)
      if (!twin) continue
      applied += 1
      assert.equal(replayCase(twin).confirmed, false, c.id)
      assert.deepEqual(replayCase(observedTwin(twin)), { confirmed: true, reason: 'confirmed' })
      assert.equal(twinOf(p, twin), null, 'never mutates twice')
    }
    assert.ok(applied > 0, 'applies')
  })
}
