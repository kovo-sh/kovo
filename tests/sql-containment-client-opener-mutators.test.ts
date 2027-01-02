/**
 * R3-05 closed loop for P0 kernel-r305-c2-w1-kernel-sen-e171bbd3707d-p0-3396669cd1: clean-twin mutator Family AL
 * (`scripts/lib/clean-twin-mutators-r305-al-sql-client-opener.mts`) rewrites every confirming SQL Token-Containment
 * corpus seed so the probe also carries an SQL quote of the canary's kind off the slot's leaf value (path segment, raw /
 * encoded / twice-encoded, query key, header name). The scoped `sql-containment` fuzz lane replays them through the
 * untouched kernel: each must reject `operand_not_host_fresh`, and the lane must never be vacuous.
 * The family's second mutator rewrites every confirming unquoted-canary seed into a bound, quoted, predicate or console
 * context, or has the client send the SQL around the slot: each must reject as well.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import { loadAllCorpusSeeds } from '../scripts/lib/clean-twin-corpus-seeds.mts'
import { evaluateFuzzSubject, fuzzScopedSeeds } from '../scripts/lib/clean-twin-fuzz-shards.mts'
import { R305_AL_VARIANTS } from '../scripts/lib/clean-twin-mutators-r305-al-sql-client-opener.mts'
import { CLEAN_TWIN_MUTATORS, mutatorCategoryOf } from '../scripts/lib/clean-twin-mutator.mts'

const corpus = loadAllCorpusSeeds()
const familyAL = CLEAN_TWIN_MUTATORS.filter(
  m => mutatorCategoryOf(m.name) === 'r305_al_sql_client_opener',
)
type Seed = (typeof corpus.sqlContainment)[number]
/** The canary style of one seed's round. */
const canaryKindOf = ({ subject }: Seed): unknown =>
  subject.kind === 'oracle_input'
    ? (subject.input as { canary: { kind: string } }).canary.kind
    : null
const quoted = corpus.sqlContainment.filter(s => canaryKindOf(s) === 'host_minted')
const unquoted = corpus.sqlContainment.filter(s => canaryKindOf(s) === 'host_minted_unquoted')
const [openers, contexts] = [familyAL.slice(0, 5), familyAL.slice(5)]

describe('Family AL: an SQL quote the client sent off the slot leaf never confirms', () => {
  test('the seed lane holds every confirming SQL containment TP pin and the family registers 5 + 11 variants', () => {
    assert.ok(quoted.length >= 4, `${quoted.length} quoted seeds`)
    assert.ok(unquoted.length >= 10, `${unquoted.length} unquoted seeds`)
    assert.equal(quoted.length + unquoted.length, corpus.sqlContainment.length)
    for (const seed of corpus.sqlContainment)
      assert.equal(evaluateFuzzSubject(seed.subject).confirmed, true, seed.fixture)
    assert.equal(openers.length, 5)
    assert.equal(contexts.length, 11)
  })
  test('every applied opener mutant rejects operand_not_host_fresh', () => {
    let applied = 0
    for (const seed of quoted)
      for (const m of familyAL) {
        const r = m.mutate(seed.subject)
        if (!r.applied) continue
        applied += 1
        const v = evaluateFuzzSubject(r.mutated)
        assert.equal(v.confirmed, false, `${seed.fixture} x ${m.name}`)
        assert.equal(v.rejectedBy, 'operand_not_host_fresh', `${seed.fixture} x ${m.name}`)
      }
    assert.ok(applied >= quoted.length * 4, `${applied} applied mutants`)
  })
  test('every unquoted seed rejects in every context mutant that applies', () => {
    for (const seed of unquoted) {
      const applied = contexts.flatMap((m, i) => {
        const variant = R305_AL_VARIANTS.unquotedSlotContext[i]!
        const label = `${seed.fixture} x ${variant}`
        const r = m.mutate(seed.subject)
        if (!r.applied) return []
        const v = evaluateFuzzSubject(r.mutated)
        const byClient = variant.startsWith('client_')
        assert.equal(v.confirmed, false, label)
        assert.equal(
          v.rejectedBy,
          byClient ? 'operand_not_host_fresh' : 'baseline_is_bound_param',
          label,
        )
        return [variant]
      })
      // Only `client_operator` may skip: a keyword, not an operator, leads into some slots.
      const skipped = R305_AL_VARIANTS.unquotedSlotContext.filter(v => !applied.includes(v))
      assert.ok(
        skipped.every(v => v === 'client_operator'),
        `${seed.fixture}: ${skipped.join(', ')}`,
      )
    }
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
