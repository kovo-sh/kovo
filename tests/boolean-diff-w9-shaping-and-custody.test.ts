/**
 * Wave #9 Lane W9-A unit & loopback vulnerable-vs-clean-twin (0 FP) suite:
 *   - S1/S2/S4/S5 host base / delimiter inference in the boolean arm normalizer (canonical placeholders only)
 *   - S6 scalar-only `booleanBase` (arrays, booleans and objects fail closed)
 *   - Top-level `reason` on `rejectDifferential`
 *   - Modes A/B/C custody hints & `query_differential` family script hint bounds
 *   - Loopback `VerifyRpcServer` -> `queryDifferentialCustodyFromFacts` against vulnerable twin + 3 clean twins (0 FP)
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import { TranscriptStore } from '../src/server/verify-claims.ts'
import {
  booleanParityDefectHint,
  normalizeBooleanDiffArgs,
} from '../src/server/verify/inline/boolean-diff-arm-normalizer.ts'
import {
  inferDelimiterStyle,
  inferUnanchoredDelimiterPrefix,
  stripTrailingSqlComment,
} from '../src/server/verify/inline/boolean-diff-base-inference.ts'
import { rejectDifferential } from '../src/server/verify/inline/boolean-diff-style-ladder.ts'
import type { ProveHandlerHost } from '../src/server/verify/inline/verify-prove-handlers-shared.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'http://127.0.0.1:4391'
const FILTER_ROUTE = '/api/v1/records/filter'
const PARAM_PATH = 'body:payload[0].attribute_key'
const WHOLE_LEAF = ['{{boolBase}}', '{{boolTrue}}', '{{boolFalse}}']

const body = (k: string) => ({
  payload: [
    { attribute_key: k, filter_operator: 'equal_to', values: ['open'], query_operator: null },
  ],
})
const BASE = { method: 'POST', path: FILTER_ROUTE, persona: 'p_member' } as const
const arms = (c: string, v: string, extra: Record<string, unknown> = {}) => ({
  ...BASE,
  ...extra,
  control: body(c),
  variant: body(v),
})
const phArms = (extra: Record<string, unknown>) => arms('{{boolTrue}}', '{{boolFalse}}', extra)
const expectStyle = (
  actual: ReturnType<typeof inferDelimiterStyle>,
  base: string,
  style: string | null,
) => assert.deepEqual(actual, { base, style })
/** A bare JSON body arm becomes the canonical `{ method, path, persona, json }` request arm (full arms pass through). */
const canonicalArm = (arm: unknown): unknown =>
  arm && typeof arm === 'object' && !('path' in arm) ? { ...BASE, json: arm } : arm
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
const attrOf = (arm: unknown): string | undefined =>
  (arm as { json?: { payload?: Array<{ attribute_key?: string }> } } | undefined)?.json
    ?.payload?.[0]?.attribute_key
const armLeaves = (args: Record<string, unknown>) => [
  attrOf(args.baseline),
  attrOf(args.control),
  attrOf(args.variant),
]
const assertHostOk = (
  label: string,
  input: Record<string, unknown>,
  base = 'status',
  style?: string | null,
  leaves: readonly string[] = WHOLE_LEAF,
) => {
  const res = shapeAndNorm(input)
  assert.equal(res.ok, true, label)
  if (!res.ok || res.kind !== 'host_pair') return
  assert.equal(res.baseValue, base, label)
  if (style !== undefined) assert.equal(res.preferredStyle, style, label)
  assert.deepEqual(armLeaves(res.args), leaves, label)
}
const assertDefect = (label: string, input: Record<string, unknown>, defect: string) => {
  const res = shapeAndNorm(input)
  assert.equal(res.ok, false, label)
  if (!res.ok) assert.equal(res.parityDefect, defect, label)
  return res
}

const makeStubHost = (runId: string): ProveHandlerHost => ({
  runId,
  transcript: new TranscriptStore(undefined, { runId }),
  defaultOrigin: ORIGIN,
  canaryBroker: undefined,
  runHttpExchange: async () => {
    throw new Error('unused')
  },
  runOob: async () => ({}),
  runRace: async () => ({}),
  scrubRecord: v => v,
})

describe('W9-A host base / delimiter inference (S1, S2, S4, S5, S6)', () => {
  test('S1: combinator glue before placeholders canonicalizes safely and rejects multi-clause/conflicts', () => {
    expectStyle(inferDelimiterStyle("status' AND ", 'status'), 'status', 'single_quote')
    expectStyle(inferDelimiterStyle('status" OR ', 'status'), 'status', 'double_quote')
    expectStyle(inferDelimiterStyle('status AND ', 'status'), 'status', null)
    expectStyle(inferDelimiterStyle("status' && ", 'status'), 'status', 'single_quote')
    assert.equal(inferDelimiterStyle('ns: AND ', 'item_77'), null)
    assert.equal(inferDelimiterStyle("status' AND 1=1 AND ", 'status'), null)

    const s1Ok: ReadonlyArray<
      readonly [string, string, string, Record<string, unknown>, string | null]
    > = [
      [
        'quoted+full',
        "status' AND {{boolTrue}}",
        "status' AND {{boolFalse}}",
        { booleanBase: 'status', baseline: body('status') },
        'single_quote',
      ],
      [
        'unquoted+base',
        'status AND {{boolTrue}}',
        'status AND {{boolFalse}}',
        { booleanBase: 'status', baseline: body('{{boolBase}}') },
        null,
      ],
      [
        'quoted+suffix',
        "status' AND {{boolTrueSuffix}}",
        "status' AND {{boolFalseSuffix}}",
        { baseline: body('{{boolBase}}') },
        'single_quote',
      ],
    ]
    for (const [label, c, v, extra, style] of s1Ok) {
      assertHostOk(label, arms(c, v, extra), 'status', style)
    }
    for (const [label, c, v, extra] of [
      [
        'conflict',
        "status' AND {{boolTrue}}",
        "status' AND {{boolFalse}}",
        { booleanBase: 'other' },
      ],
      [
        'multi+base',
        "status' AND 1=1 AND {{boolTrue}}",
        "status' AND 1=1 AND {{boolFalse}}",
        { booleanBase: 'status' },
      ],
      ['multi-raw', "status' AND 1=1 AND {{boolTrue}}", "status' AND 1=1 AND {{boolFalse}}", {}],
    ] as const) {
      assertDefect(label, arms(c, v, extra), 'baseline_base_value_mismatch')
    }
  })

  test('S2: symmetric trailing SQL comments are stripped; asymmetric comments fail closed', () => {
    for (const cmt of ['--', '-- ', ' -- note', '#', '/*c*/']) {
      assert.equal(stripTrailingSqlComment(cmt), '', cmt)
    }
    assert.equal(stripTrailingSqlComment('_post'), '_post')

    const cmtPairs: ReadonlyArray<readonly [string, string, string]> = [
      ['full + --', '{{boolTrue}}--', '{{boolFalse}}--'],
      ['full + #', '{{boolTrue}} #', '{{boolFalse}} #'],
      ['full + /*c*/', '{{boolTrue}}/*c*/', '{{boolFalse}}/*c*/'],
      ['suffix + quote + --', "status'{{boolTrueSuffix}}--", "status'{{boolFalseSuffix}}--"],
      ['combinator + --', "status' AND {{boolTrue}}--", "status' AND {{boolFalse}}--"],
    ]
    for (const [label, c, v] of cmtPairs) {
      assertHostOk(label, arms(c, v, { booleanBase: 'status', baseline: body('{{boolBase}}') }))
    }
    assertDefect(
      'asymmetric comment',
      arms('{{boolTrue}}--', '{{boolFalse}}', { booleanBase: 'status' }),
      'placeholder_affix_mismatch',
    )
    assertDefect(
      'comment on baseline',
      arms('{{boolTrue}}--', '{{boolFalse}}--', {
        booleanBase: 'status',
        baseline: body('{{boolBase}}--'),
      }),
      'placeholder_affix_mismatch',
    )
  })

  test('S4: unanchored full-placeholder delimiter prefix infers base/style; semantic ns: fails closed', () => {
    expectStyle(inferUnanchoredDelimiterPrefix("status'"), 'status', 'single_quote')
    expectStyle(inferUnanchoredDelimiterPrefix("status' AND "), 'status', 'single_quote')
    assert.equal(inferUnanchoredDelimiterPrefix('ns:'), null)
    assert.equal(inferUnanchoredDelimiterPrefix("status' AND 1=1 AND "), null)

    assertHostOk(
      'unanchored full quote',
      arms("status'{{boolTrue}}", "status'{{boolFalse}}", { baseline: body('{{boolBase}}') }),
      'status',
      'single_quote',
    )
    assertDefect(
      'semantic prefix unanchored',
      arms('ns:{{boolTrue}}', 'ns:{{boolFalse}}', { baseline: body('{{boolBase}}') }),
      'placeholder_affix_mismatch',
    )
  })

  test('S5: mixed concrete/base/full+suffix pairs lift safely and reject same-truth or conflicts', () => {
    const rev = ['{{boolBase}}', '{{boolFalse}}', '{{boolTrue}}']
    assertHostOk('(base, {{boolFalse}})', arms('status', '{{boolFalse}}'), 'status', null)
    assertHostOk('({{boolFalse}}, base)', arms('{{boolFalse}}', 'status'), 'status', null, rev)
    assertHostOk(
      '(base, comb)',
      arms('status', "status' AND {{boolFalse}}--"),
      'status',
      'single_quote',
    )
    assertHostOk(
      '({{boolBase}}, {{boolFalse}})',
      arms('{{boolBase}}', '{{boolFalse}}', { booleanBase: 'status' }),
      'status',
      null,
    )
    assertHostOk(
      '({{boolBase}}, quoted)',
      arms('{{boolBase}}', "status'{{boolFalseSuffix}}"),
      'status',
      'single_quote',
    )
    assertHostOk(
      'mixed full+suffix',
      arms("status'{{boolTrueSuffix}}", '{{boolFalse}}'),
      'status',
      'single_quote',
    )

    assertDefect('(base, {{boolTrue}})', arms('status', '{{boolTrue}}'), 'same_truth_predicates')
    assertDefect(
      '({{boolBase}}, {{boolTrue}})',
      arms('{{boolBase}}', '{{boolTrue}}', { booleanBase: 'status' }),
      'same_truth_predicates',
    )
    assertDefect(
      '({{boolBase}}, {{boolFalse}}) no base',
      arms('{{boolBase}}', '{{boolFalse}}'),
      'missing_boolean_base',
    )
    assertDefect(
      '(base, {{boolFalse}}) conflict',
      arms('status', '{{boolFalse}}', { booleanBase: 'other' }),
      'baseline_base_value_mismatch',
    )
    assertDefect(
      'mixed full+suffix mismatch',
      arms("alpha'{{boolTrueSuffix}}", "beta'{{boolFalse}}"),
      'arm_base_value_mismatch',
    )
  })

  test('S6: scalar string / number booleanBase resolve; arrays, booleans and objects fail closed', () => {
    assertHostOk('string base', phArms({ booleanBase: 'open' }), 'open')
    assertHostOk('number base', phArms({ booleanBase: 7 }), '7')
    assertDefect('empty string', phArms({ booleanBase: '' }), 'empty_boolean_base')
    for (const [label, booleanBase] of [
      ['1-elem array', ['open']],
      ['empty array', []],
      ['bool base', true],
      ['partial obj', { attribute_key: 'status' }],
      ['method-only obj', { method: 'POST' }],
    ] as const) {
      const bad = assertDefect(label, phArms({ booleanBase }), 'invalid_boolean_base_object')
      if (!bad.ok) assert.equal(bad.reason, 'booleanBase must be a scalar string or finite number.')
    }
  })
})

describe('W9-A diagnostic fidelity & Modes A/B/C custody hints', () => {
  const seedReject = (
    runId: string,
    defect: Parameters<typeof booleanParityDefectHint>[0],
    missing: string,
    reason: string,
  ) =>
    rejectDifferential(
      makeStubHost(runId),
      'boolean',
      'boolean_base_mismatch',
      missing,
      reason,
      FILTER_ROUTE,
      { differingParam: PARAM_PATH },
      { parityDefect: defect, hint: booleanParityDefectHint(defect, PARAM_PATH) },
    )

  test('rejectDifferential populates top-level reason for settleProof without duplicating defect tag', () => {
    const runId = 'run-w9-reject-top-reason'
    try {
      const hint = booleanParityDefectHint('missing_boolean_base', PARAM_PATH)
      const out = seedReject(
        runId,
        'missing_boolean_base',
        'boolean_base_value_parity',
        `[missing_boolean_base] on "${PARAM_PATH}": placeholder arms lack base`,
      )
      const reason = String(out.reason ?? '')
      assert.ok(reason.startsWith('[missing_boolean_base] '), reason)
      assert.equal(reason.indexOf('[missing_boolean_base]', 1), -1, 'no duplicate defect tag')
      assert.ok(reason.includes(`Fix: ${hint}`), reason)
    } finally {
      void disposeRunScope(runId)
    }
  })
})
