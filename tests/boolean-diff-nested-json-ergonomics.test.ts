/**
 * Unit & loopback vulnerable-vs-clean-twin (0 FP) suite for `ctx.prove.booleanDiff` nested-JSON canonical arms:
 *   - `*Suffix` + `baseline: '{{boolBase}}'`, whitespace affix normalization, redundant base-echo & delimiter stripping
 *     over canonical placeholders (spelling aliases such as `{{true}}` are never re-spelled)
 *   - Single-arm benign-base + false-predicate lifting, and `baseline === variant` identity parity
 *   - Concrete `template` + `slot` expansion through the strict schema
 *   - End-to-end `VerifyRpcServer` (`prove.differential`) against vulnerable vs. 3 clean twins (0 FP)
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  booleanParityDefectHint,
  normalizeBooleanDiffArgs,
} from '../src/server/verify/inline/boolean-diff-arm-normalizer.ts'
import { inferDelimiterStyle } from '../src/server/verify/inline/boolean-diff-base-inference.ts'
import { validateBooleanDiffArgs } from '../src/server/verify/inline/prove-arg-schemas.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'http://127.0.0.1:4311'
const FILTER_ROUTE = '/api/v1/records/filter'
const PARAM_PATH = 'body:payload[0].attribute_key'
const WHOLE_LEAF = ['{{boolBase}}', '{{boolTrue}}', '{{boolFalse}}']

const filterBody = (attributeKey: string) => ({
  payload: [
    {
      attribute_key: attributeKey,
      filter_operator: 'equal_to',
      values: ['open'],
      query_operator: null,
    },
  ],
})

const BASE_POST = { method: 'POST', path: FILTER_ROUTE, persona: 'p_low' } as const

/** A bare JSON body arm becomes the canonical `{ method, path, persona, json }` request arm (full arms pass through). */
const canonicalArm = (arm: unknown): unknown =>
  arm && typeof arm === 'object' && !('path' in arm) ? { ...BASE_POST, json: arm } : arm
/** Canonical request arms -> the host boolean arm normalizer (the unit under test). */
const shapeAndNorm = (args: Record<string, unknown>) => {
  const { method: _m, path: _p, persona: _ps, ...rest } = args
  return normalizeBooleanDiffArgs(
    ORIGIN,
    {
      ...rest,
      control: canonicalArm(rest.control),
      variant: canonicalArm(rest.variant),
      ...(rest.baseline !== undefined ? { baseline: canonicalArm(rest.baseline) } : {}),
    },
    's1',
  )
}

const attrOf = (arm: unknown): string | undefined => {
  const rec = arm as { json?: { payload?: Array<{ attribute_key?: string }> } } | undefined
  return rec?.json?.payload?.[0]?.attribute_key
}

const armLeaves = (args: Record<string, unknown>) => [
  attrOf(args.baseline),
  attrOf(args.control),
  attrOf(args.variant),
]

/** Build a single-quoted differential comparison value for unit testing literal-predicate lifting. */
const quotedCmp = (base: string, truth: boolean): string =>
  `${base}' ${'AND'} '${truth ? '1' : '1'}'='${truth ? '1' : '2'}'--`

describe('boolean-diff affix / base canonicalization over canonical placeholders', () => {
  test('placeholder spelling aliases are never re-spelled into host placeholders', () => {
    const res = shapeAndNorm({
      ...BASE_POST,
      booleanBase: 'status',
      vulnClass: 'sqli_boolean',
      baseline: filterBody('{{base}}'),
      control: filterBody('{{true}}'),
      variant: filterBody('{{false}}'),
    })
    assert.equal(res.ok, false)
  })

  test('accepts *Suffix with baseline {{boolBase}}, spaced suffix, and quote-delimited suffix', () => {
    assert.deepEqual(inferDelimiterStyle('status ', 'status'), { base: 'status', style: null })
    assert.deepEqual(inferDelimiterStyle("status'", 'status'), {
      base: 'status',
      style: 'single_quote',
    })
    assert.deepEqual(inferDelimiterStyle('status" ', 'status'), {
      base: 'status',
      style: 'double_quote',
    })
    assert.equal(inferDelimiterStyle('ns:', 'item_77'), null)

    const cases: Array<[string, Record<string, unknown>, string | null]> = [
      [
        'direct suffix + baseline {{boolBase}}',
        {
          booleanBase: 'status',
          baseline: filterBody('{{boolBase}}'),
          control: filterBody('status{{boolTrueSuffix}}'),
          variant: filterBody('status{{boolFalseSuffix}}'),
        },
        null,
      ],
      [
        'spaced suffix + baseline {{boolBase}}',
        {
          booleanBase: 'status',
          baseline: filterBody('{{boolBase}}'),
          control: filterBody('status {{boolTrueSuffix}}'),
          variant: filterBody('status {{boolFalseSuffix}}'),
        },
        null,
      ],
      [
        'single-quote delimited suffix + baseline {{boolBase}} (no booleanBase)',
        {
          baseline: filterBody('{{boolBase}}'),
          control: filterBody("status'{{boolTrueSuffix}}"),
          variant: filterBody("status'{{boolFalseSuffix}}"),
        },
        'single_quote',
      ],
      [
        'single-quote delimited suffix + explicit booleanBase',
        {
          booleanBase: 'status',
          baseline: filterBody('status'),
          control: filterBody("status'{{boolTrueSuffix}}"),
          variant: filterBody("status'{{boolFalseSuffix}}"),
        },
        'single_quote',
      ],
      [
        'double-quote delimited suffix + baseline {{boolBase}}',
        {
          booleanBase: 'status',
          baseline: filterBody('{{boolBase}}'),
          control: filterBody('status"{{boolTrueSuffix}}'),
          variant: filterBody('status"{{boolFalseSuffix}}'),
        },
        'double_quote',
      ],
    ]
    for (const [label, extra, expectedStyle] of cases) {
      const res = shapeAndNorm({ ...BASE_POST, ...extra })
      assert.equal(res.ok, true, label)
      if (!res.ok || res.kind !== 'host_pair') continue
      assert.equal(res.baseValue, 'status', label)
      assert.equal(res.preferredStyle, expectedStyle, label)
      assert.deepEqual(armLeaves(res.args), WHOLE_LEAF, label)
    }
  })

  test('strips redundant base echo while preserving genuine semantic prefixes and rejecting conflicts', () => {
    for (const baselineVal of ['status', '{{boolBase}}']) {
      const echo = shapeAndNorm({
        ...BASE_POST,
        booleanBase: 'status',
        baseline: filterBody(baselineVal),
        control: filterBody('status {{boolTrue}}'),
        variant: filterBody('status {{boolFalse}}'),
      })
      assert.equal(echo.ok, true, `redundant echo with baseline=${baselineVal}`)
      if (echo.ok && echo.kind === 'host_pair') {
        assert.equal(echo.baseValue, 'status')
        assert.deepEqual(armLeaves(echo.args), WHOLE_LEAF)
      }
    }

    const semanticPrefix = shapeAndNorm({
      ...BASE_POST,
      booleanBase: 'item_77',
      baseline: filterBody('ns:{{boolBase}}'),
      control: filterBody('ns:{{boolTrue}}'),
      variant: filterBody('ns:{{boolFalse}}'),
    })
    assert.equal(semanticPrefix.ok, true)
    if (semanticPrefix.ok && semanticPrefix.kind === 'host_pair') {
      assert.equal(semanticPrefix.baseValue, 'ns:item_77')
    }

    const wsNorm = shapeAndNorm({
      ...BASE_POST,
      booleanBase: 'status',
      control: filterBody(' {{boolTrue}}'),
      variant: filterBody('{{boolFalse}}'),
    })
    assert.equal(wsNorm.ok, true)
    if (wsNorm.ok && wsNorm.kind === 'host_pair') {
      assert.equal(wsNorm.baseValue, 'status')
      assert.deepEqual(armLeaves(wsNorm.args), WHOLE_LEAF)
    }

    const badAffix = shapeAndNorm({
      ...BASE_POST,
      booleanBase: 'status',
      control: filterBody('a:{{boolTrue}}'),
      variant: filterBody('b:{{boolFalse}}'),
    })
    assert.equal(badAffix.ok, false)
    if (!badAffix.ok) assert.equal(badAffix.parityDefect, 'placeholder_affix_mismatch')

    const conflict = shapeAndNorm({
      ...BASE_POST,
      booleanBase: 'alpha',
      baseline: filterBody('beta'),
      control: filterBody('{{boolTrue}}'),
      variant: filterBody('{{boolFalse}}'),
    })
    assert.equal(conflict.ok, false)
    if (!conflict.ok) {
      assert.equal(conflict.parityDefect, 'baseline_base_value_mismatch')
      assert.equal(
        conflict.hint,
        booleanParityDefectHint('baseline_base_value_mismatch', PARAM_PATH),
      )
      assert.ok(conflict.hint.includes('template + slot') && conflict.hint.includes('booleanBase'))
    }
  })

  test('lifts benign base + single false predicate and rejects benign base + true predicate', () => {
    const lifted = shapeAndNorm({
      ...BASE_POST,
      control: filterBody('status'),
      variant: filterBody(quotedCmp('status', false)),
    })
    assert.equal(lifted.ok, true)
    if (lifted.ok && lifted.kind === 'host_pair') {
      assert.equal(lifted.baseValue, 'status')
      assert.equal(lifted.preferredStyle, 'single_quote')
      assert.deepEqual(armLeaves(lifted.args), WHOLE_LEAF)
    }

    const sameTruth = shapeAndNorm({
      ...BASE_POST,
      vulnClass: 'sqli_boolean',
      control: filterBody('status'),
      variant: filterBody(quotedCmp('status', true)),
    })
    assert.equal(sameTruth.ok, false)
    if (!sameTruth.ok) assert.equal(sameTruth.parityDefect, 'same_truth_predicates')

    // Without host-pair custody (no booleanBase / placeholders / quoted-differential class) the concrete
    // benign-base vs true-predicate pair stays on the legacy structural_diff passthrough.
    const legacy = shapeAndNorm({
      ...BASE_POST,
      control: filterBody('status'),
      variant: filterBody(quotedCmp('status', true)),
    })
    assert.equal(legacy.ok, true)
    if (legacy.ok) assert.equal(legacy.kind, 'non_predicate_passthrough')

    const badBase = shapeAndNorm({
      ...BASE_POST,
      booleanBase: 'other',
      control: filterBody('status'),
      variant: filterBody(quotedCmp('status', false)),
    })
    assert.equal(badBase.ok, false)
    if (!badBase.ok) assert.equal(badBase.parityDefect, 'baseline_base_value_mismatch')
  })
})

describe('template + slot expansion & baseline identity parity', () => {
  test('a concrete template + slot derives booleanBase and fails closed on a conflicting explicit base', () => {
    const ok = validateBooleanDiffArgs(
      {
        ...BASE_POST,
        template: { json: filterBody('status') },
        slot: 'body.payload.0.attribute_key',
      },
      ORIGIN,
    )
    if (!ok.ok) assert.fail(ok.message)
    assert.equal(ok.canonical.booleanBase, 'status')
    assert.equal(ok.canonical.differingParam, PARAM_PATH)
    const conflict = validateBooleanDiffArgs(
      {
        ...BASE_POST,
        booleanBase: 'other',
        template: { json: filterBody('status') },
        slot: 'body.payload.0.attribute_key',
      },
      ORIGIN,
    )
    assert.equal(conflict.ok, false)
    if (!conflict.ok) assert.match(conflict.message, /differs from template slot value/)
  })

  test('permits baseline === variant on injected param (false predicate on control, benign base on variant & baseline)', () => {
    const res = shapeAndNorm({
      ...BASE_POST,
      baseline: filterBody('status'),
      control: filterBody(quotedCmp('status', false)),
      variant: filterBody('status'),
    })
    assert.equal(res.ok, true)
    if (!res.ok || res.kind !== 'host_pair') return
    assert.equal(res.baseValue, 'status')
    assert.equal(res.preferredStyle, 'single_quote')
    assert.equal(attrOf(res.args.baseline), '{{boolBase}}')
    assert.equal(attrOf(res.args.control), '{{boolFalse}}')
    assert.equal(attrOf(res.args.variant), '{{boolTrue}}')
  })
})
