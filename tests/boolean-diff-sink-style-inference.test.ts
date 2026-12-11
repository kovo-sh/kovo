/**
 * Host-side boolean differential style ladder (`locatePlaceholderLeaf` + bounded 3-style candidate resolution)
 * and non-privileged persona preflight over the real verify RPC seam.
 *
 * Defensive QA verification only: every request arm uses host-minted symbolic placeholders
 * (`{{boolBase}}` / `{{boolTrue}}` / `{{boolFalse}}`) and is evaluated through the untouched
 * `query_differential` confirmation kernel and `verifyReceipt` boolean rule.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  booleanStyleLadderForEmbedding,
  locatePlaceholderLeaf,
  parseExplicitBooleanStyle,
} from '../src/server/verify/inline/differential-arg-shaping.ts'
import {
  BOOLEAN_STYLE_INVALID_HINT,
  normalizeBooleanStyleArg,
} from '../src/server/verify/inline/boolean-diff-style-ladder.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const FILTER_ROUTE = '/api/v1/accounts/1/contacts/filter'
const QUERY_ROUTE = '/api/v1/accounts/1/items'

const filterBody = (value: string) => ({
  payload: [
    { attribute_key: 'name', filter_operator: 'equal_to', values: [value], query_operator: null },
  ],
})

describe('locatePlaceholderLeaf embedding inference (aligned with paramMapFromArmArgs)', () => {
  test('classifies json_array_element, json_string, json_key, path_query, and raw_body consistently', () => {
    assert.deepEqual(
      locatePlaceholderLeaf({
        method: 'POST',
        path: FILTER_ROUTE,
        json: filterBody('{{boolTrue}}'),
      }),
      { path: 'body:payload[0].values[0]', embedding: 'json_array_element' },
    )
    assert.deepEqual(
      locatePlaceholderLeaf({
        method: 'POST',
        path: '/api/search',
        json: { filter: { q: '{{boolTrue}}' } },
      }),
      { path: 'body:filter.q', embedding: 'json_string' },
    )
    assert.deepEqual(
      locatePlaceholderLeaf({ method: 'POST', path: '/api/search', json: { '{{boolTrue}}': 'v' } }),
      { path: 'body:{{boolTrue}}', embedding: 'json_key' },
    )
    assert.deepEqual(locatePlaceholderLeaf(`${QUERY_ROUTE}?id={{boolTrue}}`), {
      path: 'id',
      embedding: 'path_query',
    })
    assert.deepEqual(
      locatePlaceholderLeaf({ method: 'POST', path: '/api/raw', body: 'q={{boolTrue}}' }),
      {
        path: 'body:q',
        embedding: 'raw_body',
      },
    )
    assert.deepEqual(booleanStyleLadderForEmbedding('json_array_element'), [
      'single_quote',
      'double_quote',
      'numeric',
    ])
    assert.deepEqual(booleanStyleLadderForEmbedding('json_string'), [
      'single_quote',
      'double_quote',
      'numeric',
    ])
    assert.deepEqual(booleanStyleLadderForEmbedding('path_query'), [
      'numeric',
      'single_quote',
      'double_quote',
    ])
    assert.deepEqual(booleanStyleLadderForEmbedding('raw_body'), [
      'numeric',
      'single_quote',
      'double_quote',
    ])
  })

  test('walks deeply nested JSON keys and array indexes >= 16 without depth/index clipping', () => {
    let deep: Record<string, unknown> = { '{{boolTrue}}': 'v' }
    for (let i = 0; i < 12; i += 1) deep = { [`n${i}`]: deep }
    const deepLeaf = locatePlaceholderLeaf({ method: 'POST', path: '/api/search', json: deep })
    assert.equal(deepLeaf?.embedding, 'json_key')
    assert.ok(String(deepLeaf?.path).endsWith('.n0.{{boolTrue}}'), String(deepLeaf?.path))
    assert.equal(String(deepLeaf?.path).split('.').length, 13)

    const wide = Array.from({ length: 24 }, (_, i) => (i === 20 ? { '{{boolTrue}}': 1 } : { k: i }))
    assert.deepEqual(
      locatePlaceholderLeaf({ method: 'POST', path: '/api/search', json: { rows: wide } }),
      {
        path: 'body:rows[20].{{boolTrue}}',
        embedding: 'json_key',
      },
    )
  })
})

describe('parseExplicitBooleanStyle strict validation', () => {
  test('accepts exact styles and shorthand aliases; omitted/empty runs the ladder', () => {
    assert.deepEqual(parseExplicitBooleanStyle(undefined), { ok: true, style: null })
    assert.deepEqual(parseExplicitBooleanStyle('  '), { ok: true, style: null })
    assert.deepEqual(parseExplicitBooleanStyle('numeric'), { ok: true, style: 'numeric' })
    assert.deepEqual(parseExplicitBooleanStyle(' Single_Quote '), {
      ok: true,
      style: 'single_quote',
    })
    assert.deepEqual(parseExplicitBooleanStyle('double'), { ok: true, style: 'double_quote' })
  })

  test('unrecognized booleanStyle fails closed naming the valid styles (never coerces to numeric)', () => {
    for (const raw of ['bogus_style', 'toString', 'constructor', 7]) {
      const parsed = parseExplicitBooleanStyle(raw)
      assert.equal(parsed.ok, false, String(raw))
      if (parsed.ok) continue
      for (const valid of ['numeric', 'single_quote', 'double_quote']) {
        assert.ok(parsed.reason.includes(valid), parsed.reason)
      }
    }
  })
})

describe('normalizeBooleanStyleArg LLM synonym folding', () => {
  test('obvious synonyms fold to canonical styles', () => {
    const cases: Array<[unknown, string | null]> = [
      ['string', 'single_quote'],
      [' String ', 'single_quote'],
      ['single', 'single_quote'],
      ['single-quote', 'single_quote'],
      ['Single Quote', 'single_quote'],
      ['double', 'double_quote'],
      ['double-quote', 'double_quote'],
      ['number', 'numeric'],
      ['int', 'numeric'],
      ['INTEGER', 'numeric'],
      ['numeric', 'numeric'],
      [undefined, null],
      [null, null],
    ]
    for (const [raw, style] of cases) {
      assert.deepEqual(normalizeBooleanStyleArg(raw), { ok: true, style }, String(raw))
    }
  })

  test('unrecognized values and non-strings fail closed with the actionable hint', () => {
    for (const raw of ['bogus', 'arbitrary', 'toString', 'constructor', '__proto__', 7, true, {}]) {
      const parsed = normalizeBooleanStyleArg(raw)
      assert.equal(parsed.ok, false, String(raw))
      if (parsed.ok) continue
      assert.ok(parsed.reason.includes(BOOLEAN_STYLE_INVALID_HINT), parsed.reason)
      assert.match(parsed.reason, /Omit booleanStyle/)
    }
  })
})
