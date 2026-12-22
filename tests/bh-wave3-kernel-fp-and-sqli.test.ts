// @kernel
/**
 * BH6-02 / BH6-04 kernel hardening pins (pure, hermetic, no I/O).
 *
 * BH6-02: the `compute_expr` round (`algebraic_eval`, P2-2D-4a1) treats request headers as request plane: a
 * header-echo clean twin that smuggles the answer is rejected with `answer_in_request`, and an operand riding a
 * header beside the slot is app arithmetic (`operand_outside_expr`).
 * BH6-04: `sqli_error` stays error-class through the dispatcher, and `query-differential` distinguishes
 * header-carried true / false / baseline arms while per-request nonce headers never make arms look distinct.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { dispatchNonAuthzCustody } from '../src/server/verify/inline/non-authz-dispatch.ts'
import { nestedArmSeq } from './helpers/query-diff-send-order.ts'
import {
  MODEL_SUPPLIED_CANARIES,
  settleQueryDiffFixture,
  sixArmRound,
  withHostCanaries,
  type QueryDiffExchange,
  type QueryDiffInput,
} from './helpers/query-diff-canaries.ts'
import { buildAlgebraicRound, reasonOf, settleBuilt } from './helpers/algebraic-eval-round-kit.ts'

// ===== compute-expr (BH6-02, on the P2-2D-4a1 `algebraic_eval` round) =====

describe('BH6-02 compute-expr request-header plane', () => {
  it('rejects a clean twin that smuggles the answer in a request header plane (answer_in_request)', () => {
    const b = buildAlgebraicRound()
    const probe = b.arm(b.round.probe)
    assert.equal(probe.request.kind, 'decoded')
    if (probe.request.kind === 'decoded')
      probe.request.planes = [...probe.request.planes, `x-echo: ${b.answers[1]}`]
    assert.equal(reasonOf(settleBuilt(b)), 'answer_in_request')
  })

  it('an operand riding a request header beside its slot is app arithmetic (operand_outside_expr)', () => {
    const b = buildAlgebraicRound()
    const probe = b.arm(b.round.probe)
    if (probe.request.kind === 'decoded')
      probe.request.planes = [...probe.request.planes, `x-left: ${b.operands[1]![0]}`]
    assert.equal(reasonOf(settleBuilt(b)), 'operand_outside_expr')
  })
})

// ===== query-differential (BH6-04) =====

let traceSeq = 0
function qx(
  id: string,
  headers: Record<string, string>,
  body: unknown,
  status = 200,
  pathAndQuery = '/api/items',
): QueryDiffExchange {
  traceSeq += 1
  return {
    exchangeId: id,
    // Nested (ABBA) host send order by arm id; the trace-id header still rotates per request.
    seq: nestedArmSeq(id),
    origin: 'http://127.0.0.1:1',
    method: 'GET',
    pathAndQuery,
    status,
    // A per-request nonce header (broker trace id) rides on every arm and must never distinguish arms.
    requestHeaders: { 'X-Kovo-Trace-Id': `trace-${traceSeq}-${id}`, ...headers },
    requestBody: null,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(body),
  }
}

const ROWS = { items: [{ name: 'alpha' }, { name: 'beta' }] }
const EMPTY = { items: [] }

function headerCarriedInput(
  vulnClass: QueryDiffInput['vulnClass'] = 'sqli_boolean',
): QueryDiffInput {
  const base = qx('b', { 'X-Filter': 'alpha' }, ROWS)
  return {
    vulnClass,
    baseline: base,
    pair1: {
      trueStep: qx('t1', { 'X-Filter': 'alpha pred-true' }, ROWS),
      falseStep: qx('f1', { 'X-Filter': 'alpha pred-false' }, EMPTY),
    },
    pair2: {
      trueStep: qx('t2', { 'X-Filter': 'alpha pred-true' }, ROWS),
      falseStep: qx('f2', { 'X-Filter': 'alpha pred-false' }, EMPTY),
    },
    roundCanaries: MODEL_SUPPLIED_CANARIES,
  }
}

/**
 * Freshly minted operands per round (as the host now sends them): the query-carried predicate differs on every arm,
 * the per-request trace-id nonce header still rides along. `falseBody` / `falseStatus` shape the false arm.
 */
function freshOperandArms(falseBody: unknown = EMPTY, falseStatus = 200) {
  const q = (v: string) => `/api/items?filter=${encodeURIComponent(v)}`
  return {
    baseline: qx('b', {}, ROWS, 200, q('alpha')),
    trueArms: [
      qx('t1', {}, ROWS, 200, q('alpha pred-t1-f1')),
      qx('t2', {}, ROWS, 200, q('alpha pred-t2-f2')),
    ],
    falseArms: [
      qx('f1', {}, falseBody, falseStatus, q('alpha pred-f1-t1')),
      qx('f2', {}, falseBody, falseStatus, q('alpha pred-f2-t2')),
    ],
  }
}

function freshOperandInput(
  vulnClass: QueryDiffInput['vulnClass'],
  falseBody: unknown = EMPTY,
  falseStatus = 200,
): QueryDiffInput {
  const { baseline, trueArms, falseArms } = freshOperandArms(falseBody, falseStatus)
  return withHostCanaries({
    vulnClass,
    baseline,
    pair1: { trueStep: trueArms[0]!, falseStep: falseArms[0]! },
    pair2: { trueStep: trueArms[1]!, falseStep: falseArms[1]! },
  })
}

/** Host-minted canaries custody accepts, so the round is judged on its request / response planes alone. */
const FORGED_MINTS = {
  round_1: { kind: 'host_minted', value: 'kq7 zv3', entropyBits: 64 },
  round_2: { kind: 'host_minted', value: 'mx9 pw2', entropyBits: 64 },
} as const

/**
 * P2-2D-4a2: an FP fixture rejects on its own defect, never only on canary custody: it rejects as given
 * (`model_supplied` canaries) and again under canaries custody accepts. Returns the latter verdict.
 */
function rejectsMintedOrNot(input: QueryDiffInput) {
  assert.equal(settleQueryDiffFixture(input).confirmed, false)
  const minted = settleQueryDiffFixture({ ...input, roundCanaries: FORGED_MINTS })
  assert.equal(minted.confirmed, false, minted.reason)
  return minted
}

describe('BH6-04 query-differential header-carried arms and sqli_error routing', () => {
  it('confirms a fresh-operand boolean SQLi / NoSQLi differential beside a per-request nonce header', () => {
    for (const vc of ['sqli_boolean', 'nosqli'] as const) {
      const v = settleQueryDiffFixture(freshOperandInput(vc))
      assert.equal(v.reasonCode, 'confirmed', vc)
      assert.equal(v.confirmed, true)
      // QA-C60-D6BF58B14D: the same arms without the host's round canaries are unminted operands (fail closed).
      const unminted = { ...freshOperandInput(vc), roundCanaries: MODEL_SUPPLIED_CANARIES }
      assert.equal(settleQueryDiffFixture(unminted).reasonCode, 'operand_not_host_fresh', vc)
    }
  })

  it('rejects a header-carried predicate that repeats one value per polarity (same_request_repeats)', () => {
    // Carrier headers are one value per polarity by definition, so the repeat reads are identical requests: a
    // response frozen per distinct request would replay bytes and fake a stable delta (C51 R3-05 review round 2).
    for (const vc of ['sqli_boolean', 'nosqli'] as const) {
      const v = rejectsMintedOrNot(headerCarriedInput(vc))
      assert.equal(v.confirmed, false, vc)
      assert.equal(v.reasonCode, 'same_request_repeats', vc)
    }
  })

  it('rejects an error-only sqli_error differential through the dispatcher', () => {
    const err = { error: 'query failed' }
    const input = freshOperandInput('sqli_error', err, 500)
    const out = dispatchNonAuthzCustody({ family: 'query_differential', input: sixArmRound(input) })
    assert.equal(out.confirmed, false)
    // The same arms under the old boolean mapping are (correctly) a server-error false arm, not a predicate flip.
    const asBoolean = settleQueryDiffFixture({ ...input, vulnClass: 'sqli_boolean' })
    assert.equal(asBoolean.reasonCode, 'false_arm_error')
  })

  it('rejects arms that differ only by per-request nonce headers (same_request_arms)', () => {
    const base = qx('b', { 'X-Filter': 'alpha' }, ROWS)
    const v = rejectsMintedOrNot({
      vulnClass: 'sqli_boolean',
      baseline: base,
      pair1: {
        trueStep: qx('t1', { 'X-Filter': 'beta' }, ROWS),
        falseStep: qx('f1', { 'X-Filter': 'beta' }, EMPTY),
      },
      pair2: {
        trueStep: qx('t2', { 'X-Filter': 'beta' }, ROWS),
        falseStep: qx('f2', { 'X-Filter': 'beta' }, EMPTY),
      },
      roundCanaries: MODEL_SUPPLIED_CANARIES,
    })
    assert.equal(v.confirmed, false)
    assert.equal(v.reasonCode, 'slot_unresolved')
  })

  it('rejects a baseline-replay true arm that differs only by nonce / rotated-cookie headers', () => {
    const base = qx('b', { 'X-Filter': 'alpha', Cookie: 'sid=one' }, ROWS)
    const t = (id: string) => qx(id, { 'X-Filter': 'alpha', Cookie: 'sid=two' }, ROWS)
    const f = (id: string) => qx(id, { 'X-Filter': 'alpha pred-false', Cookie: 'sid=two' }, EMPTY)
    const v = rejectsMintedOrNot({
      vulnClass: 'sqli_boolean',
      baseline: base,
      pair1: { trueStep: t('t1'), falseStep: f('f1') },
      pair2: { trueStep: t('t2'), falseStep: f('f2') },
      roundCanaries: MODEL_SUPPLIED_CANARIES,
    })
    // X-Filter splits the true arms from the false arms beside a cookie that switched off the baseline's: two
    // varying leaves, never one slot.
    assert.equal(v.confirmed, false)
    assert.equal(v.reasonCode, 'slot_variance')
  })

  it('rejects identical true/false requests that differ only by a session-switch or coarse-clock header (R3-05)', () => {
    const P = '/api/items?q=alpha%20pred-same'
    // Values per arm in [baseline, t1, f1, t2, f2] order; the path predicate is identical on both polarities.
    const patterns: Record<string, readonly string[]> = {
      'session switch (true arm reuses the baseline session)': ['A', 'A', 'B', 'A', 'B'],
      'coarse clock with repeats': ['1', '2', '3', '3', '4'],
      'per-pair rotation': ['A', 'B', 'C', 'C', 'D'],
    }
    for (const [label, vals] of Object.entries(patterns)) {
      const at = (i: number, id: string, body: unknown) =>
        qx(id, { Cookie: `sid=${vals[i]}` }, body, 200, i === 0 ? '/api/items?q=alpha' : P)
      const v = rejectsMintedOrNot({
        vulnClass: 'sqli_boolean',
        baseline: at(0, 'b', ROWS),
        pair1: { trueStep: at(1, 't1', ROWS), falseStep: at(2, 'f1', EMPTY) },
        pair2: { trueStep: at(3, 't2', ROWS), falseStep: at(4, 'f2', EMPTY) },
        roundCanaries: MODEL_SUPPLIED_CANARIES,
      })
      assert.equal(v.confirmed, false, label)
      assert.equal(v.reasonCode, 'slot_variance', label)
    }
  })

  it('rejects sqli_error clean twins whose false arm is a generic 400 / 422 validation refusal', () => {
    for (const status of [400, 422]) {
      const v = settleQueryDiffFixture(
        freshOperandInput('sqli_error', { error: 'invalid filter' }, status),
      )
      assert.equal(v.confirmed, false, String(status))
      assert.equal(v.reasonCode, 'false_arm_error', String(status))
    }
  })
})
