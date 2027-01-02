/**
 * @kernel R3-05 rule 8 closed loop for P0 kernel-r305-qa-recall-db70f3-bdde51b7fdd1-p0-b45e55cb39: a later write that an
 * idempotency store answered runs nothing, yet it ended the write-held window, so a value the app served once and never
 * stored confirmed. Clean-twin Family CR rebuilds that round for the mass-assignment, CSRF and prerequisite judges; the
 * same later write under no key still explains the change. For the write judges a key no earlier request carried is a request
 * header the round's own requests lack, so that write fails closed (an accepted sound limit).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { loadAllCorpusSeeds } from '../scripts/lib/clean-twin-corpus-seeds.mts'
import { evaluateFuzzSubject } from '../scripts/lib/clean-twin-fuzz-shards.mts'
import { CLEAN_TWIN_MUTATORS, mutatorCategoryOf } from '../scripts/lib/clean-twin-mutator.mts'
import {
  dropAfterKeyedWrite,
  R305_CR_VARIANTS,
  type ReplayShape,
} from '../scripts/lib/clean-twin-mutators-r305-cr-idempotent-replay-restore-a0f4462ecf08.mts'
import type { FuzzSubject } from '../scripts/lib/clean-twin-subject.mts'

interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly oracle: string
  readonly expectedRejectedBy?: string
  readonly input: unknown
}
const pinsOf = (id: string): readonly Pin[] =>
  (
    JSON.parse(readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8')) as {
      readonly r305Pins: readonly Pin[]
    }
  ).r305Pins

const massAssign = pinsOf('r305-qa-g1-w1b-write-held-protocol-judges-532c87ebc048-fp').find(
  p => p.id === 'noisy-later-read-still-shows-tp',
)!
const corpus = loadAllCorpusSeeds()
const SUBJECTS: readonly (readonly [FuzzSubject, string])[] = [
  [
    { kind: 'oracle_input', oracle: massAssign.oracle, input: massAssign.input },
    'authority_twin_mass_assign_restricted_not_persisted',
  ],
  [corpus.multipartCsrf[0]!.subject, 'csrf_bypass_state_not_persisted'],
  [corpus.prerequisite[0]!.subject, 'prerequisite_omission_state_not_persisted'],
]
const FAMILY = CLEAN_TWIN_MUTATORS.filter(
  m => mutatorCategoryOf(m.name) === 'r305_cr_idempotent_replay_restore',
)
const FRESH: ReplayShape = { earlierKey: 'setup-1', laterKey: 'restore-1', answer: {} }
const verdictOf = (s: FuzzSubject, shape: ReplayShape) => {
  const r = dropAfterKeyedWrite(s, shape)
  assert.ok(r.applied, r.applied ? '' : r.reason)
  return evaluateFuzzSubject(r.mutated)
}

test('@kernel Family CR registers every variant', () => {
  assert.equal(FAMILY.length, R305_CR_VARIANTS.excuseDropByIdempotentReplay.length)
})

for (const [subject, dropped] of SUBJECTS) {
  const oracle = subject.kind === 'oracle_input' ? subject.oracle : ''
  // The omission judge takes only setups that repeat one another, so no two of them carry different keys.
  const sameSetups = oracle === 'prerequisite_omission'
  const rejects = (shape: ReplayShape) =>
    assert.deepEqual(
      verdictOf(subject, shape),
      { confirmed: false, rejectedBy: dropped },
      JSON.stringify(shape),
    )
  const confirms = (shape: ReplayShape) =>
    assert.deepEqual(
      verdictOf(subject, shape),
      { confirmed: true, rejectedBy: null },
      JSON.stringify(shape),
    )

  test(`@kernel clean twin (${oracle}): a replayed later write explains no lost value`, () => {
    for (const m of FAMILY) {
      const r = m.mutate(subject)
      assert.ok(r.applied, String(m.variant))
      const v = evaluateFuzzSubject(r.mutated)
      assert.deepEqual(v, { confirmed: false, rejectedBy: dropped }, String(m.variant))
    }
  })
  test(`@kernel clean twin (${oracle}): a key respelled, or a replay named another way, is still one`, () => {
    rejects({ ...FRESH, earlierKey: null, answer: { 'X-Idempotency-Replayed': '1' } })
    if (sameSetups) return
    rejects({ earlierKey: 'k-1', laterKey: '"K-1"', answer: {} })
  })
  test(`@kernel TP twin (${oracle}): the same write as its own execution explains the change`, () => {
    if (sameSetups) {
      confirms({ ...FRESH, earlierKey: null })
      confirms({ ...FRESH, earlierKey: null, answer: { 'Idempotent-Replayed': 'false' } })
      return
    }
    const UNKEYED: ReplayShape = { ...FRESH, laterKey: null }
    confirms(UNKEYED)
    confirms({ ...UNKEYED, earlierKey: null, answer: { 'Idempotent-Replayed': 'false' } })
    rejects(FRESH)
    rejects({ ...FRESH, answer: { 'Idempotency-Key': 'restore-1' } })
  })
}

test('@kernel the recorded rounds of the P0 reach their pinned verdicts', () => {
  const pins = pinsOf('r305-protocol-state-idempotent-replay-restore-a0f4462ecf08-fp')
  assert.deepEqual(pins.map(p => p.side).sort(), ['fp', 'fp', 'fp', 'tp', 'tp'])
  for (const { id, side, oracle, input, expectedRejectedBy } of pins)
    assert.deepEqual(
      evaluateFuzzSubject({ kind: 'oracle_input', oracle, input }),
      { confirmed: side === 'tp', rejectedBy: expectedRejectedBy ?? null },
      id,
    )
})
