/**
 * R3-05 closed loop for P0 kernel-r305-c2-w1-kernel-sen-e171bbd3707d-p0-3396669cd1: clean-twin mutator Family AL
 * (`scripts/lib/clean-twin-mutators-r305-al-sql-client-opener.mts`) rewrites every confirming SQL Token-Containment
 * corpus seed so the probe also carries an SQL quote of the canary's kind off the slot's leaf value (path segment, raw /
 * encoded / twice-encoded, query key, header name). The scoped `sql-containment` fuzz lane replays them through the
 * untouched kernel: each must reject `operand_not_host_fresh`, and the lane must never be vacuous.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import { loadAllCorpusSeeds } from '../scripts/lib/clean-twin-corpus-seeds.mts'
import { evaluateFuzzSubject, fuzzScopedSeeds } from '../scripts/lib/clean-twin-fuzz-shards.mts'
import { CLEAN_TWIN_MUTATORS, mutatorCategoryOf } from '../scripts/lib/clean-twin-mutator.mts'

const corpus = loadAllCorpusSeeds()
const familyAL = CLEAN_TWIN_MUTATORS.filter(
  m => mutatorCategoryOf(m.name) === 'r305_al_sql_client_opener',
)

describe('Family AL: an SQL quote the client sent off the slot leaf never confirms', () => {
  test('the seed lane holds every confirming SQL containment TP pin and the family registers 5 variants', () => {
    assert.ok(corpus.sqlContainment.length >= 4, `${corpus.sqlContainment.length} seeds`)
    for (const seed of corpus.sqlContainment)
      assert.equal(evaluateFuzzSubject(seed.subject).confirmed, true, seed.fixture)
    assert.equal(familyAL.length, 5)
  })
  test('every applied mutant rejects operand_not_host_fresh', () => {
    let applied = 0
    for (const seed of corpus.sqlContainment)
      for (const m of familyAL) {
        const r = m.mutate(seed.subject)
        if (!r.applied) continue
        applied += 1
        const v = evaluateFuzzSubject(r.mutated)
        assert.equal(v.confirmed, false, `${seed.fixture} x ${m.name}`)
        assert.equal(v.rejectedBy, 'operand_not_host_fresh', `${seed.fixture} x ${m.name}`)
      }
    assert.ok(applied >= corpus.sqlContainment.length * 4, `${applied} applied mutants`)
  })
  test('the scoped fuzz lanes replay the family with zero counterexamples', () => {
    const report = fuzzScopedSeeds(corpus)
    const sql = report.applied.filter(a => a.fixture.includes('#sql-containment-'))
    assert.ok(sql.length > 0, 'sql-containment lane applied no mutant')
    assert.deepEqual(
      report.counterexamples.filter(c => c.fixture.includes('#sql-containment-')),
      [],
    )
  })
})
