// @kernel @fixes kernel-r305-qa-write-held-r2-c658ff047e1d-p0-5f8d3b3f8c kernel-r305-qa-write-held-r2-c658ff047e1d-p0-b61805a109
/**
 * R3-05 closed loop: an accepted write that only looks like the reason never excuses an effect the app dropped by itself.
 * Family DO builds both wires from the confirming corpus rounds: slots of equal text, and a setting that holds the voided
 * total. Beside each, the write that restores the page text or
 * states less than one grant fails closed as well (an accepted sound limit): the wire ties neither to the credited object.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import {
  loseGrantsBesideNumber,
  R305_DO_VARIANTS,
  restoreRecordText,
} from '../scripts/lib/clean-twin-mutators-r305-do-write-held-coincidence-faa1790f6917.mts'
import { PROOF_RECEIPT_ORACLE } from '../scripts/lib/clean-twin-mutators-r305-r-mailbox-label.mts'
import type { FuzzSubject, MutationResult } from '../scripts/lib/clean-twin-subject.mts'
import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'

const corpus = loadCorpus(resolve(import.meta.dirname, '..'))
const subjectOf = (input: CorpusCase): FuzzSubject => ({
  ...{ kind: 'oracle_input', oracle: PROOF_RECEIPT_ORACLE, input },
})
const replayed = (r: MutationResult) => {
  assert.ok(r.applied && r.mutated.kind === 'oracle_input')
  return replayCase(r.mutated.input as CorpusCase)
}

for (const id of [
  'r305-write-held-equal-text-slots-faa1790f6917-fp',
  'r305-write-held-voided-grants-setting-faa1790f6917-fp',
])
  test(`FP pin: ${id} rejects`, () => {
    const pin = corpus.find(c => c.id === id)
    assert.ok(pin)
    assert.equal(replayCase(pin).confirmed, false)
  })

const FAMILIES = [
  {
    ...{ family: 'r305_do_equal_text_slots', size: R305_DO_VARIANTS.dropSlotOfEqualText.length },
    ...{ seed: 'abn-missing-auth-prg-formatted-email-mint-tp', twin: restoreRecordText },
  },
  {
    ...{ family: 'r305_do_voided_grants', size: R305_DO_VARIANTS.voidGrantsBesideSetting.length },
    seed: 'r305-qa-c60-write-held-six-judges-6697055f4ccb-tp',
    // The later balance still shows more than one grant.
    twin: (s: FuzzSubject) => loseGrantsBesideNumber(s, 'amount', 0.6),
  },
] as const

for (const { family, size, seed, twin } of FAMILIES)
  test(`FP: family ${family}, every mutant of a confirming round rejects, and so does its look-alike restore`, () => {
    const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(p => mutatorCategoryOf(p.name) === family)
    assert.equal(points.length, size)
    const mutated = new Set<string>()
    for (const c of corpus.filter(x => x.side === 'tp'))
      for (const p of points) {
        const r = p.mutate(subjectOf(c))
        if (!r.applied || !replayCase(c).confirmed) continue
        const label = `${c.id} ${String(p.variant)}`
        assert.equal(replayed(r).confirmed, false, label)
        const v = replayed(twin(subjectOf(c)))
        assert.equal(v.confirmed, false, `sound limit: ${label}`)
        mutated.add(c.id)
      }
    assert.ok(mutated.has(seed), [...mutated].join())
  })
