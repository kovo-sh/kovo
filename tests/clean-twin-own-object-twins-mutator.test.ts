/**
 * @kernel R3-05 rule 8 closed loop for P0s kernel-r305-t2na-w0-race-ker-ec839dd64c1f-p0-42bbb337d5 and -p0-b1f9a2c408:
 * race twins on two server-named objects were compared as equal although their setups never created equal ones, or only
 * one object held a value in a temporal cell. Clean-twin Family BV rebuilds those host reads from both confirming
 * own-object corpus cases; the untouched cases, and a temporal value both objects hold, still confirm.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'

import {
  conservationSeedsOf,
  evaluateConservationSubject,
} from '../scripts/lib/clean-twin-corpus-conservation-seeds.mts'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import type { FuzzSubject } from '../scripts/lib/clean-twin-subject.mts'

const CASES = ['conservation-own-object-path-id-tp', 'conservation-own-object-body-id-tp']
const seeds = CASES.map(id => {
  const url = new URL(`parity/corpus/${id}.json`, import.meta.url)
  const found = conservationSeedsOf(`${id}.json`, JSON.parse(readFileSync(url, 'utf8')))
  return { id, subjects: found.map(f => f.subject) }
})
const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
  v => mutatorCategoryOf(v.name) === 'r305_bv_own_object_twins',
)
const NOT_EQUAL = /the setups did not create the twins equal fresh objects/

const verdictOf = (s: FuzzSubject) => {
  assert.equal(s.kind, 'oracle_input')
  return evaluateConservationSubject(s.kind === 'oracle_input' ? s.input : null)
}

describe('clean-twin Family BV: own-object race twins whose setups created no equal objects', () => {
  for (const { id, subjects } of seeds)
    test(`@kernel TP twin: ${id} still confirms unmutated`, () => {
      assert.equal(subjects.length, 1)
      for (const s of subjects) assert.equal(verdictOf(s).confirmed, true)
    })

  test('the family registers every variant', () => assert.equal(points.length, 9))

  for (const p of points)
    test(`@kernel ${p.name} (${p.variant}): rejects both confirming cases for unequal setups`, () => {
      for (const { id, subjects } of seeds)
        for (const s of subjects) {
          const r = p.mutate(s)
          assert.ok(r.applied, `${id} applies`)
          const v = verdictOf(r.mutated)
          assert.equal(v.confirmed, false, id)
          assert.equal(v.rejectedBy, 'twin_state_unbound', id)
          assert.match(JSON.stringify(v), NOT_EQUAL, id)
        }
    })

  test('@kernel TP twin: the same temporal cell held by both objects confirms', () => {
    const holders = points.filter(p => p.name === 'temporalValueBesideNull')
    assert.equal(holders.length, 2)
    for (const p of holders)
      for (const { id, subjects } of seeds)
        for (const s of subjects) {
          const r = p.mutate(s)
          assert.ok(r.applied, id)
          const both = JSON.stringify(r.mutated).replaceAll(
            '"valueClass":"temporal","value":{"kind":"null"}',
            '"valueClass":"temporal","value":{"kind":"text","spelling":"2026-02-04 10:00:00"}',
          )
          assert.notEqual(both, JSON.stringify(r.mutated), id)
          assert.equal(verdictOf(JSON.parse(both) as FuzzSubject).confirmed, true, id)
        }
  })

  test('a subject whose setups created no object of their own is skipped, never counted', () => {
    for (const p of points) {
      const shared = { kind: 'oracle_input', oracle: 'economic_conservation', input: {} } as const
      assert.equal(p.mutate(shared).applied, false)
    }
  })
})
