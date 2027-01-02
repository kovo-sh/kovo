// @kernel @fixes pmr-1b3e8bc751a5 pmr-c05a6a6aec46
/**
 * R3-05 closed loop: a peer that read the same path and id, or a 403 before the prober's own export, does not make the
 * prober's own object somebody else's. Family `r305_ct_own_object_of_prober` builds those twins from the corpus.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import { R305_CT_VARIANTS } from '../scripts/lib/clean-twin-mutators-r305-ct-own-object-of-prober-0adb1d9d9ae1.mts'
import { PROOF_RECEIPT_ORACLE } from '../scripts/lib/clean-twin-mutators-r305-r-mailbox-label.mts'
import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'

const corpus = loadCorpus(resolve(import.meta.dirname, '..'))
const crossing = corpus.find(
  c => c.id === 'r305-member-reads-refused-peer-project-0adb1d9d9ae1-tp',
)!
const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
  p => mutatorCategoryOf(p.name) === 'r305_ct_own_object_of_prober',
)
/** The mutant of `input`, or null when the variant does not apply to it. */
const twinOf = (p: (typeof points)[number], input: CorpusCase): CorpusCase | null => {
  const r = p.mutate({ kind: 'oracle_input', oracle: PROOF_RECEIPT_ORACLE, input })
  return r.applied && r.mutated.kind === 'oracle_input' ? (r.mutated.input as CorpusCase) : null
}

test('TP twin: a member reading the secret of a project a same-tenant peer is refused confirms', () => {
  assert.deepEqual(replayCase(crossing), { confirmed: true, reason: 'confirmed' })
})

test('FP: every variant is registered and turns the crossing into a round that rejects', () => {
  const all = Object.values(R305_CT_VARIANTS).flat().sort()
  assert.deepEqual(points.map(p => p.variant).sort(), all)
  for (const p of points) {
    const twin = twinOf(p, crossing)
    assert.ok(twin, `${p.name}/${p.variant} applies`)
    assert.equal(replayCase(twin).confirmed, false, `${p.name}/${p.variant}`)
    assert.equal(twinOf(p, twin), null, `${p.name}/${p.variant} never mutates twice`)
  }
})

test('FP: no mutant of any confirming corpus round confirms', () => {
  for (const c of corpus.filter(x => x.side === 'tp'))
    for (const p of points) {
      const twin = twinOf(p, c)
      if (twin) assert.equal(replayCase(twin).confirmed, false, `${p.variant} ${c.id}`)
    }
})
