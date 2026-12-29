/**
 * @kernel
 * R3-05 closed loop for P0 kernel-r305-p70-2a-sql-conta-c41eadea9c70-p0-4065c695fb: a console that wraps the client's
 * statement template never confirms SQL Token-Containment, however many SQL tokens a variable's value fills in. Runs the
 * pins of `tests/parity/corpus/r305-sql-containment-filled-value-04110b6e37e6-fp.json`, mutator Family DP
 * (`scripts/lib/clean-twin-mutators-r305-dp-sql-filled-value-04110b6e37e6.mts`) and, for the predecessor P0
 * pmr-d967745323a6, Family DB over every confirming unquoted seed. The application's own multi-token values beside the
 * slot still confirm.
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
const pinsOf = (id: string): Pin[] =>
  (
    JSON.parse(readFileSync(join(import.meta.dirname, `parity/corpus/${id}.json`), 'utf8')) as {
      sqlContainmentPins: Pin[]
    }
  ).sqlContainmentPins
const PINS = pinsOf('r305-sql-containment-filled-value-04110b6e37e6-fp')
/** One list variable that fills in the slot, the items before it and the commas between them. */
const LIST_PINS = pinsOf('r305-sql-containment-list-variable-ab5ae0201eb2-fp')

/** The first pin's round with the application's statement up to the slot and one client text beside the slot. */
function settle(before: string, clientText: string, engine: 'postgres' | 'sqlite' = 'postgres') {
  const { round } = PINS[0]!
  assert.ok(round.canary.kind === 'host_minted_unquoted' && round.journal.kind === 'complete')
  const { value } = round.canary
  const source =
    engine === 'sqlite'
      ? ({ engine, log: 'prepare_uprobe', location: 'client_statement' } as const)
      : ({ engine, log: 'csvlog', location: 'client_statement' } as const)
  return settleQueryDifferentialRound({
    ...round,
    probe: {
      ...round.probe,
      pathAndQuery: `/api/items?id=7${value}&x=${encodeURIComponent(clientText)}`,
    },
    journal: {
      ...round.journal,
      entries: round.journal.entries.map(e => ({
        ...e,
        source,
        text: { kind: 'whole', sql: `${before}7${value}` },
      })),
    },
  })
}

describe('a client template whose variable fills in as several SQL tokens is client context', () => {
  for (const pin of [...PINS, ...LIST_PINS])
    test(`${pin.id} rejects: ${pin.description}`, () => {
      const v = settleQueryDifferentialRound(pin.round)
      assert.equal(v.confirmed, false, v.reason)
      assert.equal(v.reasonCode, pin.expected.reasonCode, v.reason)
    })

  test('every Family DP and Family DB mutant of every confirming unquoted seed rejects', () => {
    const family = (name: string) =>
      CLEAN_TWIN_MUTATORS.filter(m => mutatorCategoryOf(m.name) === name)
    const filled = family('r305_dp_sql_filled_value')
    const predecessor = family('r305_db_sql_digit_sign_slot')
    assert.equal(filled.length, 12)
    assert.equal(predecessor.length, 8)
    const seeds = loadAllCorpusSeeds().sqlContainment.filter(
      ({ subject: s }) =>
        s.kind === 'oracle_input' &&
        (s.input as SqlContainmentRound).canary.kind === 'host_minted_unquoted',
    )
    assert.ok(seeds.length >= 10, `${seeds.length} unquoted seeds`)
    for (const seed of seeds) {
      assert.equal(evaluateFuzzSubject(seed.subject).confirmed, true, seed.fixture)
      for (const m of [...filled, ...predecessor]) {
        const r = m.mutate(seed.subject)
        assert.ok(r.applied, `${seed.fixture} x ${m.name}`)
        const v = evaluateFuzzSubject(r.mutated)
        assert.equal(v.confirmed, false, `${seed.fixture} x ${m.name}`)
        if (filled.includes(m))
          assert.equal(v.rejectedBy, 'operand_not_host_fresh', `${seed.fixture} x ${m.name}`)
      }
    }
  })
  test('a SQLite template with double-quoted names rejects too', () => {
    const template = 'SELECT "id" FROM "items" WHERE "tenant" = $x LIMIT $y'
    const before = 'SELECT count(*) FROM (SELECT "id" FROM "items" WHERE "tenant" = -4 LIMIT '
    assert.equal(settle(before, template, 'sqlite').reasonCode, 'operand_not_host_fresh')
  })
})

describe("the application's own several-token value beside the slot still confirms", () => {
  const LIMIT = 'SELECT id, title, note FROM items WHERE tenant = -4 LIMIT '
  const LIST = 'SELECT id, title, note FROM items WHERE id IN (-4, -5, -6, '
  for (const [name, before, text] of [
    ['a signed value', LIMIT, '-4'],
    ['a column list', LIMIT, 'id,title,note'],
    ['a JSON page object', LIMIT, '{"sort":"title","fields":["id","title"],"limit":4}'],
    ['the keyword before the pair', LIMIT, 'limit of tenant = 4'],
    ['a typed literal', "SELECT id FROM items WHERE day = DATE '2024-01-02' LIMIT ", '2024-01-02'],
    ['a client column list', LIST, 'id, title, note'],
    ['a label with parentheses', LIST, 'title (draft), id'],
  ] as const)
    test(`TP twin: ${name} beside the slot: ${text}`, () => {
      const v = settle(before, text)
      assert.equal(v.confirmed, true, v.reason)
    })
})
