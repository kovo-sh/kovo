/**
 * @kernel P0s kernel-r305-qa-05f3-wire-rba-87b8e636b1bb-p0-17124543d0, -p0-ed1298455c and -p0-4b48fffa5f: Family DV
 * (`scripts/lib/clean-twin-mutators-r305-dv-wire-rbac-take-back-5ade9505ea83.mts`) refuses the member the unlocked
 * capability again behind a write that left the role in place. Every mutant of a confirming round must reject.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'

import { loadAllCorpusSeeds } from '../scripts/lib/clean-twin-corpus-seeds.mts'
import { judgeWireRbacRound } from '../scripts/lib/clean-twin-corpus-wire-rbac-seeds.mts'
import { evaluateFuzzSubject, fuzzScopedSeeds } from '../scripts/lib/clean-twin-fuzz-shards.mts'
import { CLEAN_TWIN_MUTATORS, mutatorCategoryOf } from '../scripts/lib/clean-twin-mutator.mts'
import { R305_DV_VARIANTS } from '../scripts/lib/clean-twin-mutators-r305-dv-wire-rbac-take-back-5ade9505ea83.mts'
import { WIRE_RBAC_MEMBER_ID, type WireRbacPin } from './helpers/parity-wire-rbac-round.ts'

const UNPROVEN = 'wire_rbac_capability_unlock_unproven'
const CASE = 'r305-qa-05f3-wire-rbac-take-back-5ade9505ea83-fp'
const corpus = loadAllCorpusSeeds()
const FAMILY = CLEAN_TWIN_MUTATORS.filter(
  m => mutatorCategoryOf(m.name) === 'r305_dv_wire_rbac_take_back',
)

test('@kernel every pinned round of the case keeps its verdict', () => {
  const text = readFileSync(new URL(`./parity/corpus/${CASE}.json`, import.meta.url), 'utf8')
  const { wireRbacPins } = JSON.parse(text) as { wireRbacPins: readonly WireRbacPin[] }
  assert.deepEqual(
    wireRbacPins.map(p => p.side),
    ['fp', 'fp', 'fp', 'tp'],
  )
  for (const { id, claim, expected, hops } of wireRbacPins) {
    const v = judgeWireRbacRound({ claim, memberId: WIRE_RBAC_MEMBER_ID, hops })
    assert.equal(v.rejectedBy ?? 'confirmed', expected, id)
  }
})

test('@kernel every variant applies to a confirming round and is rejected as an unproven unlock', () => {
  assert.equal(FAMILY.length, R305_DV_VARIANTS.leaveRoleInPlace.length)
  for (const m of FAMILY) {
    let applied = 0
    for (const { fixture, subject } of corpus.wireRbac) {
      const r = m.mutate(subject)
      if (!r.applied) continue
      applied += 1
      const label = `${m.name}(${m.variant}) ${fixture}`
      assert.deepEqual(
        evaluateFuzzSubject(r.mutated),
        { confirmed: false, rejectedBy: UNPROVEN },
        label,
      )
      assert.equal(m.mutate(r.mutated).applied, false, `${label}: never mutates twice`)
    }
    assert.ok(applied > 0, `${m.name}(${m.variant}) applied`)
  }
})

test('@kernel the scoped wire-rbac lane replays the family at 0 FP', () => {
  const report = fuzzScopedSeeds(corpus)
  assert.deepEqual(report.counterexamples, [])
  assert.ok(report.applied.some(a => a.mutator === 'leaveRoleInPlace'))
})
