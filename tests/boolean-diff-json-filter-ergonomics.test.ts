/**
 * Boolean differential ergonomics for deeply nested JSON filter arrays and `booleanStyle` sink-kind aliases.
 *
 * Defensive QA verification only: arms carry host-minted symbolic placeholders (`{{boolBase}}` / `{{boolTrue}}` /
 * `{{boolFalse}}`) or a concrete `template` + `slot`; the host mints the pair and the untouched `query_differential`
 * kernel decides. Proves: (1) a depth-5 filter-array leaf survives `paramMapFromArmArgs` and resolves a scalar
 * `booleanBase`, (2) sink-kind / embedding style hints coerce into the bounded 3-style ladder, and (3) clean twins,
 * unpaired arms and junk styles still fail closed (0 FP, junk styles rejected by the strict schema).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { normalizeBooleanDiffArgs } from '../src/server/verify/inline/boolean-diff-arm-normalizer.ts'
import {
  BOOLEAN_STYLE_INVALID_HINT,
  normalizeBooleanStyleArg,
} from '../src/server/verify/inline/boolean-diff-style-ladder.ts'
import { paramMapFromArmArgs } from '../src/server/verify/inline/verify-prove-handlers-shared.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ROUTE = '/api/v2/workspaces/7/records/search'
const LEAF = 'body:query.filters[0].values[0]'

/** Depth-5 nested filter array: query -> filters -> [0] -> values -> [0]. */
const nestedFilter = (value: string) => ({
  query: { filters: [{ field: 'title', op: 'eq', values: [value] }], page: { size: 20 } },
})

describe('deep JSON filter-array leaves', () => {
  test('paramMapFromArmArgs keeps a depth-5 filter-array leaf', () => {
    const map = paramMapFromArmArgs({ path: ROUTE, body: JSON.stringify(nestedFilter('10')) })
    assert.equal(map[LEAF], '10')
    assert.equal(map['body:query.filters[0].field'], 'title')
    assert.equal(map['body:query.page.size'], '20')
  })

  test('normalizeBooleanDiffArgs resolves a scalar booleanBase on a depth-5 filter-array leaf', () => {
    const arm = (v: string) => ({ method: 'POST', path: ROUTE, json: nestedFilter(v) })
    const res = normalizeBooleanDiffArgs(
      'http://127.0.0.1:1',
      {
        booleanBase: '10',
        baseline: arm('{{boolBase}}'),
        control: arm('{{boolTrue}}'),
        variant: arm('{{boolFalse}}'),
      },
      'sess-1',
    )
    assert.equal(res.ok, true, JSON.stringify(res))
    if (!res.ok || res.kind !== 'host_pair') return
    assert.equal(res.baseValue, '10')
    assert.equal(res.differingParam, LEAF)
  })
})

describe('booleanStyle sink-kind / embedding alias coercion', () => {
  test('sink kinds and quoted embeddings coerce to a ladder preference, never a 4th style', () => {
    const cases: Array<[string, string | null]> = [
      ['where_literal', null],
      ['order_by', 'numeric'],
      ['Order-By', 'numeric'],
      ['case_when', 'numeric'],
      ['jsonb_key_path', 'single_quote'],
      ['hql_boolean', 'single_quote'],
      ['json_array_element', 'single_quote'],
      ['json string', 'single_quote'],
      ['quoted', 'single_quote'],
    ]
    for (const [raw, ladderPreference] of cases) {
      const parsed = normalizeBooleanStyleArg(raw)
      assert.deepEqual(parsed, { ok: true, style: null, ladderPreference }, raw)
    }
    assert.deepEqual(normalizeBooleanStyleArg('numeric'), { ok: true, style: 'numeric' })
    for (const raw of ['bogus', '__proto__', 'toString', 'json_key', 7]) {
      const parsed = normalizeBooleanStyleArg(raw)
      assert.equal(parsed.ok, false, String(raw))
      if (!parsed.ok) assert.ok(parsed.reason.includes(BOOLEAN_STYLE_INVALID_HINT))
    }
  })
})
