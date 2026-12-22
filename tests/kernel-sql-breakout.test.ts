import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import {
  settleQueryDiffFixture,
  withHostCanaries,
  type QueryDiffExchange,
} from './helpers/query-diff-canaries.ts'
import {
  mintHostBooleanPair,
  verifyBooleanArmBaseParity,
  type BooleanPairStyle,
  type SqlBooleanBreakout,
} from '../src/server/kernel/support/boolean-pair.ts'
import {
  assessBooleanDifferential,
  canonicalPredicateSkeleton,
  verifyBooleanTriangleBinding,
  hasEqualLengthAndCharMultiset,
  verifyHostBooleanPairShape,
  type BooleanDifferentialArm,
} from '../src/server/proof-kernel/boolean-differential.ts'
import {
  HostMintedOracle,
  defaultHostMintedOracle,
  verifyReceipt,
  type HostMintedBooleanPairChallenge,
  type ProofReceipt,
  type ReceiptTranscript,
  type ReceiptTranscriptEntry,
} from '../src/server/proof-receipt.ts'
import { deriveBooleanRemediationCode } from '../src/server/retry-governor.ts'

type BodyKind = 'rows' | 'empty' | 'error' | 'alternate' | 'echo'

interface BreakoutPin {
  id: string
  side: 'fp'
  oracle: 'query_differential'
  vulnClass: 'sqli_boolean' | 'sqli_error'
  trueStatus: number
  falseStatus: number
  trueBody: BodyKind
  falseBody: BodyKind
  expected: {
    confirmed: false
    failureCode: 'oracle_disagreement' | 'remediation_boolean_no_delta'
    queryDiffReasonCode?: string
    evidenceFlag:
      | 'serverErrors'
      | 'statusClassMismatch'
      | 'noDelta'
      | 'trueBaselineMismatch'
      | 'echoedOnly'
  }
}

const corpus = JSON.parse(
  readFileSync(join(process.cwd(), 'tests/parity/corpus/c53-k4b-sql-breakout-fp.json'), 'utf8'),
) as { clean_twin_negative_control: BreakoutPin[] }

const ORIGIN = 'http://127.0.0.1:4410'
const RUN_ID = 'c53-k4b-sql-breakout'
const BASE_DATE = '2026-12-10'

const makeOracle = (host: HostMintedOracle = defaultHostMintedOracle) => ({
  mintBooleanPair: (
    base: string,
    options?: {
      style?: BooleanPairStyle
      sqlBreakout?: SqlBooleanBreakout
      param?: string | null
    },
  ) =>
    host.mintBooleanPair(base, {
      ...options,
      binding: { runId: RUN_ID, origin: ORIGIN, method: 'GET', route: '/records' },
    }),
})

const payloadFor = (kind: BodyKind, value: string): unknown => {
  if (kind === 'rows') return { records: ['sample'] }
  if (kind === 'empty') return { records: [] }
  if (kind === 'alternate') return { records: [], filtered: true }
  if (kind === 'echo') return { records: ['sample'], date: value }
  return { message: 'invalid input' }
}

const makeArm = (value: string, status: number, bodyKind: BodyKind): BooleanDifferentialArm => ({
  status,
  method: 'GET',
  origin: ORIGIN,
  pathAndQuery: `/records?date=${encodeURIComponent(value)}`,
  json: payloadFor(bodyKind, value),
})

function buildStampedTranscript(
  host: HostMintedOracle,
  pairs: readonly HostMintedBooleanPairChallenge[],
  opts: {
    vulnClass?: 'sqli_boolean' | 'sqli_error'
    baselineBody?: BodyKind
    trueStatus: number
    falseStatus: number
    trueBody: BodyKind
    falseBody: BodyKind
  },
): { receipt: ProofReceipt; transcript: ReceiptTranscript } {
  const entries: ReceiptTranscriptEntry[] = []
  const exchangeIds: string[] = []
  const baseBody = opts.baselineBody ?? 'rows'

  for (let i = 0; i < pairs.length; i += 1) {
    const pair = pairs[i]!
    const round = i + 1
    const pushArm = (
      id: string,
      armRole: 'baseline' | 'true' | 'false',
      stepArm: 'control' | 'probe',
      value: string,
      status: number,
      bodyKind: BodyKind,
    ) => {
      const pathAndQuery = `/records?date=${encodeURIComponent(value)}`
      const stamp = host.stampBooleanPairArm(pair, armRole, {
        origin: ORIGIN,
        method: 'GET',
        route: '/records',
        param: 'date',
        exchangeId: id,
      })
      entries.push({
        exchangeId: id,
        origin: ORIGIN,
        ...(armRole === 'baseline' ? { evidenceRole: 'benign_baseline' } : {}),
        hostBooleanPair: stamp,
        step: {
          id,
          arm: stepArm,
          actor: {
            handle: 'attacker',
            role: 'member',
            tenant: null,
            auth: 'unknown',
            sameSite: 'unknown',
          },
          method: 'GET',
          route: '/records',
          pathAndQuery,
          status,
          json: payloadFor(bodyKind, value),
        },
      })
      exchangeIds.push(id)
    }
    pushArm(`b${round}`, 'baseline', 'control', pair.baseValue, 200, baseBody)
    pushArm(`t${round}`, 'true', 'control', pair.trueValue, opts.trueStatus, opts.trueBody)
    pushArm(`f${round}`, 'false', 'probe', pair.falseValue, opts.falseStatus, opts.falseBody)
  }

  const receipt: ProofReceipt = {
    vulnClass: opts.vulnClass === 'sqli_error' ? 'sqli_error' : 'boolean_differential',
    target: {
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery: `/records?date=${encodeURIComponent(pairs[0]!.baseValue)}`,
      param: 'date',
    },
    exchangeIds,
    oobEventIds: [],
    browserTraceIds: [],
    claimedDelta: 'Balanced SQL cast breakout boolean differential across two rounds.',
  }
  return { receipt, transcript: { runId: RUN_ID, entries } }
}

describe('host-minted SQL delimiter/cast breakout pairs (C53-W1-K4B)', () => {
  it('confirms typed-cast breakout pairs end-to-end through verifyReceipt under sqli_boolean', () => {
    const host = new HostMintedOracle()
    const cases: Array<{
      label: string
      base: string
      style: BooleanPairStyle
      sqlBreakout: SqlBooleanBreakout
    }> = [
      {
        label: 'single_quote + castType + closeParens + --',
        base: BASE_DATE,
        style: 'single_quote',
        sqlBreakout: { castType: 'date', closeParens: ')', commentTail: '--' },
      },
      {
        label: 'single_quote + schema-qualified cast + default comment',
        base: BASE_DATE,
        style: 'single_quote',
        sqlBreakout: { castType: 'pg_catalog.date' },
      },
      {
        label: 'double_quote + nested parens + -- space',
        base: BASE_DATE,
        style: 'double_quote',
        sqlBreakout: { castType: 'timestamptz', closeParens: '))', commentTail: '-- ' },
      },
      {
        label: 'numeric + castType + closeParens + #',
        base: '42',
        style: 'numeric',
        sqlBreakout: { castType: 'int', closeParens: ')', commentTail: '#' },
      },
      {
        label: 'single_quote + /* block tail',
        base: BASE_DATE,
        style: 'single_quote',
        sqlBreakout: { castType: 'uuid', commentTail: '/*' },
      },
    ]

    for (const tc of cases) {
      const pairs = [0, 1].map(() =>
        host.mintBooleanPair(tc.base, {
          style: tc.style,
          param: 'date',
          sqlBreakout: tc.sqlBreakout,
          binding: { runId: RUN_ID, origin: ORIGIN, method: 'GET', route: '/records' },
        }),
      )
      const [p0] = pairs
      assert.ok(p0!.sqlBreakout, tc.label)

      const parityWithPair = verifyBooleanArmBaseParity({
        baselineValue: p0!.baseValue,
        controlValue: p0!.trueValue,
        variantValue: p0!.falseValue,
        hostPair: p0!,
      })
      assert.equal(parityWithPair.ok, true, `${tc.label}: parity with hostPair`)

      const parityWithoutPair = verifyBooleanArmBaseParity({
        baselineValue: p0!.baseValue,
        controlValue: p0!.trueValue,
        variantValue: p0!.falseValue,
      })
      // Compound `a=a AND b=b` / `a=b AND b=a` arms carry no single worker predicate: without the host pair no truth
      // is derived, so they bind only through the exact host-minted shape.
      assert.ok(
        !parityWithoutPair.ok ||
          (parityWithoutPair.controlTruth === null && parityWithoutPair.variantTruth === null),
        `${tc.label}: parity without hostPair derives no truth`,
      )
      assert.equal(verifyHostBooleanPairShape(p0!).ok, true, `${tc.label}: exact host shape`)
      const ops = (v: string) => v.slice(tc.base.length).match(/\d{4}/g)
      const [a, , b] = ops(p0!.trueValue) ?? []
      assert.deepEqual(ops(p0!.trueValue), [a, a, b, b], `${tc.label}: true operands`)
      assert.deepEqual(ops(p0!.falseValue), [a, b, b, a], `${tc.label}: false operands`)
      assert.ok(p0!.trueValue.startsWith(tc.base) && p0!.falseValue.startsWith(tc.base), tc.label)
      assert.ok(hasEqualLengthAndCharMultiset(p0!.trueValue, p0!.falseValue), tc.label)

      const { receipt, transcript } = buildStampedTranscript(host, pairs, {
        trueStatus: 200,
        falseStatus: 200,
        trueBody: 'rows',
        falseBody: 'empty',
      })
      const verdict = verifyReceipt(receipt, transcript, {
        runId: RUN_ID,
        hostMintedOracle: host,
      })
      assert.equal(verdict.confirmed, true, `${tc.label}: ${verdict.reason}`)
      assert.equal(verdict.rule, 'boolean', tc.label)

      const qEx = (
        exchangeId: string,
        seq: number,
        value: string,
        bodyKind: BodyKind,
      ): QueryDiffExchange => ({
        exchangeId,
        seq,
        method: 'GET',
        pathAndQuery: `/records?date=${encodeURIComponent(value)}`,
        status: 200,
        responseJson: payloadFor(bodyKind, value),
      })
      const qVerdict = settleQueryDiffFixture(
        withHostCanaries({
          vulnClass: 'sqli_boolean',
          baseline: qEx('b0', 0, pairs[0]!.baseValue, 'rows'),
          pair1: {
            trueStep: qEx('t1', 1, pairs[0]!.trueValue, 'rows'),
            falseStep: qEx('f1', 2, pairs[0]!.falseValue, 'empty'),
          },
          pair2: {
            trueStep: qEx('t2', 4, pairs[1]!.trueValue, 'rows'),
            falseStep: qEx('f2', 3, pairs[1]!.falseValue, 'empty'),
          },
        }),
      )
      assert.equal(
        qVerdict.confirmed,
        true,
        `${tc.label}: query_differential sqli_boolean ${qVerdict.reason}`,
      )
    }
  })

  it('preserves deterministicKey compatibility and key-order invariance for sqlBreakout', () => {
    const host = new HostMintedOracle()
    const binding = { runId: RUN_ID, origin: ORIGIN, method: 'GET', route: '/records' }
    const plainA = host.mintBooleanPair('42', {
      style: 'numeric',
      param: 'id',
      deterministicKey: 'k1',
      binding,
    })
    const plainB = host.mintBooleanPair('42', {
      style: 'numeric',
      param: 'id',
      deterministicKey: 'k1',
      binding,
    })
    assert.equal(plainA.challengeId, plainB.challengeId)
    assert.equal(plainA.sqlBreakout, undefined)

    const brA = host.mintBooleanPair(BASE_DATE, {
      style: 'single_quote',
      param: 'date',
      sqlBreakout: { castType: 'date', closeParens: ')', commentTail: '--' },
      deterministicKey: 'k1',
      binding,
    })
    const brB = host.mintBooleanPair(BASE_DATE, {
      style: 'single_quote',
      param: 'date',
      sqlBreakout: { commentTail: '--', closeParens: ')', castType: 'date' },
      deterministicKey: 'k1',
      binding,
    })
    assert.equal(brA.challengeId, brB.challengeId)
    assert.equal(brA.trueValue, brB.trueValue)
    assert.equal(brA.falseValue, brB.falseValue)
  })

  it('rejects every clean_twin_negative_control pin with existing classified codes (0% FP)', () => {
    const host = new HostMintedOracle()
    const oracle = makeOracle(host)

    for (const pin of corpus.clean_twin_negative_control) {
      const pair1 = host.mintBooleanPair(BASE_DATE, {
        style: 'single_quote',
        param: 'date',
        sqlBreakout: { castType: 'date', closeParens: ')', commentTail: '--' },
        binding: { runId: RUN_ID, origin: ORIGIN, method: 'GET', route: '/records' },
      })
      const pair2 = host.mintBooleanPair(BASE_DATE, {
        style: 'single_quote',
        param: 'date',
        sqlBreakout: { castType: 'date', closeParens: ')', commentTail: '--' },
        binding: { runId: RUN_ID, origin: ORIGIN, method: 'GET', route: '/records' },
      })

      const baselineBody: BodyKind = pin.trueBody === 'echo' ? 'echo' : 'rows'
      const assessment = assessBooleanDifferential({
        param: 'date',
        rounds: [pair1, pair2].map(pair => ({
          baseline: makeArm(pair.baseValue, 200, baselineBody),
          control: makeArm(pair.trueValue, pin.trueStatus, pin.trueBody),
          probe: makeArm(pair.falseValue, pin.falseStatus, pin.falseBody),
          hostPair: pair,
        })),
      })
      assert.equal(assessment.satisfied, false, `${pin.id}: assessBooleanDifferential must reject`)
      assert.equal(
        deriveBooleanRemediationCode(assessment.evidence),
        pin.expected.failureCode,
        `${pin.id}: classified failureCode`,
      )

      if (pin.expected.evidenceFlag === 'serverErrors') {
        assert.equal(assessment.evidence.serverErrors, true, pin.id)
      } else if (pin.expected.evidenceFlag === 'statusClassMismatch') {
        assert.equal(assessment.evidence.statusClassMismatch, true, pin.id)
      } else if (pin.expected.evidenceFlag === 'noDelta') {
        assert.equal(assessment.evidence.trueMatchesBaseline, true, pin.id)
        assert.deepEqual(assessment.evidence.changedPaths, [], pin.id)
      } else if (pin.expected.evidenceFlag === 'trueBaselineMismatch') {
        assert.equal(assessment.evidence.trueMatchesBaseline, false, pin.id)
      } else if (pin.expected.evidenceFlag === 'echoedOnly') {
        assert.equal(assessment.evidence.echoedOnly, true, pin.id)
      }

      const { receipt, transcript } = buildStampedTranscript(host, [pair1, pair2], {
        vulnClass: pin.vulnClass,
        baselineBody,
        trueStatus: pin.trueStatus,
        falseStatus: pin.falseStatus,
        trueBody: pin.trueBody,
        falseBody: pin.falseBody,
      })
      const verdict = verifyReceipt(receipt, transcript, {
        runId: RUN_ID,
        hostMintedOracle: host,
      })
      assert.equal(verdict.confirmed, false, `${pin.id}: verifyReceipt must reject`)
      assert.equal(verdict.failureCode, pin.expected.failureCode, `${pin.id}: receipt failureCode`)

      if (pin.vulnClass === 'sqli_error' && pin.expected.queryDiffReasonCode) {
        const pairA = mintHostBooleanPair(BASE_DATE, {
          style: 'single_quote',
          param: 'date',
          sqlBreakout: { castType: 'date', closeParens: ')', commentTail: '--' },
          oracle,
        })
        const pairB = mintHostBooleanPair(BASE_DATE, {
          style: 'single_quote',
          param: 'date',
          sqlBreakout: { castType: 'date', closeParens: ')', commentTail: '--' },
          oracle,
        })
        const ex = (
          exchangeId: string,
          seq: number,
          value: string,
          status: number,
          bodyKind: BodyKind,
        ): QueryDiffExchange => ({
          exchangeId,
          seq,
          method: 'GET',
          pathAndQuery: `/records?date=${encodeURIComponent(value)}`,
          status,
          responseJson: payloadFor(bodyKind, value),
        })
        const qVerdict = settleQueryDiffFixture(
          withHostCanaries({
            vulnClass: 'sqli_error',
            baseline: ex('b0', 0, pairA.baseValue, 200, 'rows'),
            pair1: {
              trueStep: ex('t1', 1, pairA.trueValue, pin.trueStatus, pin.trueBody),
              falseStep: ex('f1', 2, pairA.falseValue, pin.falseStatus, pin.falseBody),
            },
            pair2: {
              trueStep: ex('t2', 4, pairB.trueValue, pin.trueStatus, pin.trueBody),
              falseStep: ex('f2', 3, pairB.falseValue, pin.falseStatus, pin.falseBody),
            },
          }),
        )
        assert.equal(qVerdict.confirmed, false, `${pin.id}: sqli_error stays fail-closed`)
        // P2-2D-4a2: the six-arm round reads a non-2xx false arm as no predicate result (`false_arm_error`) before the
        // `sqli_error` class veto the deleted five-read oracle named `error_only_evidence`.
        const sixArm =
          pin.expected.queryDiffReasonCode === 'error_only_evidence' ? 'false_arm_error' : null
        assert.equal(qVerdict.reasonCode, sixArm ?? pin.expected.queryDiffReasonCode, pin.id)
      }
    }
  })

  it('fails closed on invalid breakout framing, query-DSL bases, and forged host pairs', () => {
    const host = new HostMintedOracle()
    const oracle = makeOracle(host)

    const invalidBreakouts: SqlBooleanBreakout[] = [
      { castType: 'date;invalid' },
      { castType: '123bad' },
      { castType: 'date with space' },
      { closeParens: ')(' },
      { closeParens: 'abc' },
      { commentTail: '--\n' },
      { commentTail: '-- extra' },
      { commentTail: '*/' },
      { castType: 42 as unknown as string },
    ]
    for (const bad of invalidBreakouts) {
      assert.throws(
        () =>
          mintHostBooleanPair(BASE_DATE, {
            style: 'single_quote',
            sqlBreakout: bad,
            oracle,
          }),
        /valid SQL breakout framing/,
        JSON.stringify(bad),
      )
    }

    assert.throws(
      () =>
        mintHostBooleanPair('status<>closed', {
          style: 'single_quote',
          sqlBreakout: { castType: 'date' },
          oracle,
        }),
      /boolean_base_query_clause/,
    )

    const forgedNoStyle = {
      baseValue: BASE_DATE,
      trueValue: `${BASE_DATE}'::date) AND 123=123--`,
      falseValue: `${BASE_DATE}'::date) AND 123=213--`,
      sqlBreakout: { castType: 'date', closeParens: ')', commentTail: '--' },
    }
    assert.equal(
      verifyBooleanArmBaseParity({
        baselineValue: BASE_DATE,
        controlValue: forgedNoStyle.trueValue,
        variantValue: forgedNoStyle.falseValue,
        hostPair: forgedNoStyle as never,
      }).ok,
      false,
    )

    const forgedSameTruth = {
      baseValue: BASE_DATE,
      style: 'single_quote' as const,
      trueValue: `${BASE_DATE}'::date) AND 123=123--`,
      falseValue: `${BASE_DATE}'::date) AND 213=213--`,
      sqlBreakout: { castType: 'date', closeParens: ')', commentTail: '--' },
    }
    const forgedBind = verifyBooleanTriangleBinding({
      baseline: makeArm(BASE_DATE, 200, 'rows'),
      armA: makeArm(forgedSameTruth.trueValue, 200, 'rows'),
      armB: makeArm(forgedSameTruth.falseValue, 200, 'empty'),
      param: 'date',
      hostPair: forgedSameTruth,
    })
    assert.equal(forgedBind.ok, false)
    assert.equal(forgedBind.code, 'predicate')

    const mismatchedCasts = verifyBooleanTriangleBinding({
      baseline: makeArm(BASE_DATE, 200, 'rows'),
      armA: makeArm(`${BASE_DATE}'::date) AND 123=123--`, 200, 'rows'),
      armB: makeArm(`${BASE_DATE}'::text) AND 123=213--`, 200, 'empty'),
      param: 'date',
    })
    assert.equal(mismatchedCasts.ok, false)
    assert.equal(mismatchedCasts.code, 'skeleton')

    const pair = host.mintBooleanPair(BASE_DATE, {
      style: 'single_quote',
      param: 'date',
      sqlBreakout: { castType: 'date', closeParens: ')', commentTail: '--' },
      binding: { runId: RUN_ID, origin: ORIGIN, method: 'GET', route: '/records' },
    })
    const stamped = host.stampBooleanPairArm(pair, 'true', {
      origin: ORIGIN,
      method: 'GET',
      route: '/records',
      param: 'date',
      exchangeId: 't1',
    })
    assert.equal(
      host.verifyBooleanPair(
        { ...stamped, mintedValue: `${BASE_DATE}'::text) AND 123=123--` },
        {
          runId: RUN_ID,
          origin: ORIGIN,
          method: 'GET',
          route: '/records',
          param: 'date',
          armRole: 'true',
          exchangeId: 't1',
        },
      ),
      null,
    )
  })

  it('R3-05 review: rejects a cast type name glued onto the word combinator (non-host path)', () => {
    for (const glued of ['5::intAND 123=123', "5'::textAND 123=123--", '5::intAND (123=123)'])
      assert.equal(canonicalPredicateSkeleton(glued), null, glued)
    for (const spaced of ['5::int AND 123=123', "5'::text) AND 123=123--", '5::int)AND 123=123'])
      assert.ok(canonicalPredicateSkeleton(spaced), spaced)
    const arm = (v: string): BooleanDifferentialArm => ({
      status: 200,
      method: 'GET',
      pathAndQuery: `/api/tags?id=${encodeURIComponent(v)}`,
    })
    const bind = verifyBooleanTriangleBinding({
      baseline: arm('5'),
      armA: arm('5::intAND 123=123'),
      armB: arm('5::intAND 123=213'),
      param: 'id',
    })
    assert.equal(bind.ok, false)
  })

  it('R3-05 review: a stripped cast only binds a word combinator (non-host path)', () => {
    for (const v of [
      '5::int && 123=123',
      '5::int&& 123=123',
      "5'::text || '1'='1'--",
      '5::int) || 123=123',
    ])
      assert.equal(canonicalPredicateSkeleton(v), null, v)
    for (const v of ['5 && 123=123', '5::int OR 123=123', "5'::text) AND 123=123--"])
      assert.ok(canonicalPredicateSkeleton(v), v)
    const arm = (v: string): BooleanDifferentialArm => ({
      status: 200,
      method: 'GET',
      pathAndQuery: `/api/tags?id=${encodeURIComponent(v)}`,
    })
    const bind = verifyBooleanTriangleBinding({
      baseline: arm('5'),
      armA: arm('5::int && 123=123'),
      armB: arm('5::int && 123=213'),
      param: 'id',
    })
    assert.equal(bind.ok, false)
  })
})
