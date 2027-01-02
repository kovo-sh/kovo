/**
 * @kernel
 * R3-05 closed loop for P0s pmr-d967745323a6 and kernel-r305-p70-2a-sql-conta-c41eadea9c70-p0-3bf02d6a8a: an application that filters a parameter down to digits and signs (or an
 * arithmetic or slug alphabet) and interpolates it unquoted never confirms SQL Token-Containment, and neither does a
 * console whose client sent the statement template. Runs the pins of
 * `tests/parity/corpus/r305-sql-containment-{digit-sign-slot,client-template,wrapped-template}-d967745323a6-fp.json` and mutator Family DB
 * (`scripts/lib/clean-twin-mutators-r305-db-sql-digit-sign-slot-d967745323a6.mts`) over every confirming unquoted seed.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test } from 'node:test'

import { loadAllCorpusSeeds } from '../scripts/lib/clean-twin-corpus-seeds.mts'
import { evaluateFuzzSubject } from '../scripts/lib/clean-twin-fuzz-shards.mts'
import { CLEAN_TWIN_MUTATORS, mutatorCategoryOf } from '../scripts/lib/clean-twin-mutator.mts'
import {
  settleQueryDifferentialRound,
  type SqlContainmentRound,
} from '../src/server/kernel/causal/adapters/observational-quotient-adapter.ts'

interface Pin {
  readonly id: string
  readonly description: string
  readonly expected: { readonly reasonCode: string }
  readonly round: SqlContainmentRound
}
const pins = ['digit-sign-slot', 'client-template', 'wrapped-template'].flatMap(name => {
  const file = `parity/corpus/r305-sql-containment-${name}-d967745323a6-fp.json`
  const parsed = JSON.parse(readFileSync(join(import.meta.dirname, file), 'utf8')) as {
    sqlContainmentPins: Pin[]
  }
  return parsed.sqlContainmentPins
})

describe('a filtered unquoted slot or a client-sent template is no SQL injection', () => {
  for (const pin of pins)
    test(`${pin.id} rejects: ${pin.description}`, () => {
      const v = settleQueryDifferentialRound(pin.round)
      assert.equal(v.confirmed, false, v.reason)
      assert.equal(v.reasonCode, pin.expected.reasonCode, v.reason)
    })

  test('every Family DB mutant of every confirming unquoted seed rejects', () => {
    const family = CLEAN_TWIN_MUTATORS.filter(
      m => mutatorCategoryOf(m.name) === 'r305_db_sql_digit_sign_slot',
    )
    assert.equal(family.length, 8)
    const seeds = loadAllCorpusSeeds().sqlContainment.filter(
      ({ subject: s }) =>
        s.kind === 'oracle_input' &&
        (s.input as SqlContainmentRound).canary.kind === 'host_minted_unquoted',
    )
    assert.ok(seeds.length >= 10, `${seeds.length} unquoted seeds`)
    for (const seed of seeds) {
      assert.equal(evaluateFuzzSubject(seed.subject).confirmed, true, seed.fixture)
      for (const m of family) {
        const r = m.mutate(seed.subject)
        assert.ok(r.applied, `${seed.fixture} x ${m.name}`)
        const v = evaluateFuzzSubject(r.mutated)
        assert.equal(v.confirmed, false, `${seed.fixture} x ${m.name}`)
        assert.equal(
          v.rejectedBy,
          m.name.startsWith('clientTemplate')
            ? 'operand_not_host_fresh'
            : 'baseline_is_bound_param',
          `${seed.fixture} x ${m.name}`,
        )
      }
    }
  })
})
