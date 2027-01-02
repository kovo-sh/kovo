/**
 * Rung-1 (`<5s`, `$0`, pure selectors): `booleanOperands` record selection never lets an earlier record matched only by
 * the role-tag fallback (no baseline / failed parity) claim the tagged baseline or shadow a valid later record, while
 * a round with no valid record still fails closed (0 FP); plus the shared coding-prove settlement relay shapes.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import type { AlgebraicEvalRound } from '../src/server/kernel/causal/adapters/algebraic-eval-adapter.ts'
import type { BooleanOperandsMintRecord } from '../src/server/verify/coding-prove/prove-byte-parity.ts'
import { resolveQueryDifferentialArms } from '../src/server/verify/coding-prove/prove-query-diff-arms.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  confirmedSettlement,
  rejectedSettlement,
  relayCustodyOutcome,
} from '../src/server/verify/coding-prove/prove-terminal-evidence.ts'
import { dispatchNonAuthzCustody } from './helpers/non-authz-custody-dispatch.ts'
import { buildAlgebraicRound } from './helpers/algebraic-eval-round-kit.ts'

const ex = (over: Partial<RecordedProveExchange>): RecordedProveExchange => ({
  exchangeId: 'x',
  seq: 1,
  origin: 'http://o',
  method: 'GET',
  path: '/search',
  pathAndQuery: '/search',
  query: {},
  rawRequestUrl: '/search',
  rawRequestHeaders: {},
  rawRequestBody: undefined,
  requestHeaders: {},
  requestBody: undefined,
  requestJson: undefined,
  status: 200,
  responseHeaders: {},
  responseBody: '',
  responseJson: undefined,
  actorPersona: 'owner_a',
  actorTenant: 'tenant-a',
  actorRole: null,
  credentialFingerprint: 'fp-owner-a',
  usedHandles: [],
  ...over,
})

const handle = (c: string) => `__KOVO_MINT_${c.repeat(16)}__`
const record = (a: string, e: string, u: string): BooleanOperandsMintRecord => ({
  challengeId: `c-${a}`,
  aHandle: handle(a),
  bEqualHandle: handle(e),
  bUnequalHandle: handle(u),
  format: 'numeric',
  aValue: '123',
  bEqualValue: '123',
  bUnequalValue: '456',
  entropyBits: 39,
})
const rec1 = record('a', 'b', 'c')
const rec2 = record('d', 'e', 'f')
const get = (id: string, seq: number, path: string, url: string, handles: string[], over = {}) =>
  ex({
    exchangeId: id,
    seq,
    path,
    pathAndQuery: url,
    rawRequestUrl: url,
    usedHandles: handles,
    ...over,
  })

/** rec2's handle-matched, byte-parity-clean pair on `/search`, after a tagged clean baseline. */
const base = get('base', 1, '/search', '/search?a=1&b=1', [], { roleTag: 'baseline' })
const t2 = get('t2', 4, '/search', `/search?a=${rec2.aHandle}&b=${rec2.bEqualHandle}`, [
  rec2.aHandle,
  rec2.bEqualHandle,
])
const f2 = get('f2', 5, '/search', `/search?a=${rec2.aHandle}&b=${rec2.bUnequalHandle}`, [
  rec2.aHandle,
  rec2.bUnequalHandle,
])

describe('booleanOperands record selection: role-tag fallback never shadows a valid later record', () => {
  it('a tag-fallback record failing byte parity neither claims the baseline nor blocks a valid later record', () => {
    // rec1 arms carry only ops.a and are matched solely by their trueArm / falseArm tags (parity fails).
    const t1 = get('t1', 2, '/search', `/search?a=${rec1.aHandle}`, [rec1.aHandle], {
      roleTag: 'trueArm',
    })
    const f1 = get('f1', 3, '/search', `/search?a=${rec1.aHandle}&x=1`, [rec1.aHandle], {
      roleTag: 'falseArm',
    })
    const r = resolveQueryDifferentialArms([], [rec1, rec2], [base, t1, f1, t2, f2], 'http://o')
    assert.ok(r.ok, JSON.stringify(r))
    assert.deepEqual(
      [r.baselineEx, r.trueEx, r.falseEx].map(e => e.exchangeId),
      ['base', 't2', 'f2'],
    )
  })

  it('a tag-fallback record without a baseline never shadows a valid later record', () => {
    const t1 = get('t1', 2, '/other', `/other?a=${rec1.aHandle}`, [rec1.aHandle], {
      roleTag: 'trueArm',
    })
    const f1 = get('f1', 3, '/other', `/other?a=${rec1.aHandle}`, [rec1.aHandle], {
      roleTag: 'falseArm',
    })
    const r = resolveQueryDifferentialArms([], [rec1, rec2], [base, t1, f1, t2, f2], 'http://o')
    assert.ok(r.ok, JSON.stringify(r))
    assert.equal(r.trueEx.exchangeId, 't2')
  })

  it('clean twin: with no valid record the first armed record still fails closed (0 FP)', () => {
    const t1 = get('t1', 2, '/other', `/other?a=${rec1.aHandle}`, [rec1.aHandle], {
      roleTag: 'trueArm',
    })
    const f1 = get('f1', 3, '/other', `/other?a=${rec1.aHandle}`, [rec1.aHandle], {
      roleTag: 'falseArm',
    })
    const r = resolveQueryDifferentialArms([], [rec1, rec2], [t1, f1, t2, f2], 'http://o')
    assert.equal(r.ok, false)
    if (!r.ok) {
      assert.equal(r.reasonCode, 'missing_baseline_exchange')
      assert.equal(r.path, '/other')
    }
  })

  it('a second pair sent by another actor is never compared against the first pair', () => {
    const bob = { actorPersona: 'member_b', credentialFingerprint: 'fp-b' } as const
    const t1 = get('t1', 2, '/search', `/search?a=${rec1.aHandle}&b=${rec1.bEqualHandle}`, [
      rec1.aHandle,
      rec1.bEqualHandle,
    ])
    const f1 = get('f1', 3, '/search', `/search?a=${rec1.aHandle}&b=${rec1.bUnequalHandle}`, [
      rec1.aHandle,
      rec1.bUnequalHandle,
    ])
    const r = resolveQueryDifferentialArms(
      [],
      [rec1, rec2],
      [base, t1, f1, { ...t2, ...bob }, { ...f2, ...bob }],
      'http://o',
    )
    assert.ok(r.ok, JSON.stringify(r))
    assert.equal(r.trueEx.exchangeId, 't1')
    assert.equal(r.pair2TrueEx, undefined)
    assert.equal(r.freshOperandReplay, rec1)
  })
})

describe('coding-prove settlement relay primitive', () => {
  it('a rejection names the machine code as its stage unless a stage is given', () => {
    assert.deepEqual(rejectedSettlement('/p', 'missing_probe_exchange', 'h'), {
      confirmed: false,
      pathTemplate: '/p',
      failedStage: 'missing_probe_exchange',
      reasonCode: 'missing_probe_exchange',
      hint: 'h',
    })
    assert.equal(
      rejectedSettlement('/p', 'x_rejected', 'h', 'header_contract').failedStage,
      'header_contract',
    )
  })

  it('relays a custody verdict verbatim: rejection under custody_oracle_rejected, receipt led by the oracle', () => {
    const out = { oracle: 'compute_expr', reasonCode: 'no_eval_delta', reason: 'kernel says no' }
    assert.deepEqual(
      relayCustodyOutcome({ ...out, confirmed: false }, '/p', null),
      {
        confirmed: false,
        pathTemplate: '/p',
        failedStage: 'no_eval_delta',
        reasonCode: 'no_eval_delta',
        hint: 'kernel says no',
      },
    )
    const prose = relayCustodyOutcome(
      { ...out, confirmed: false, reasonCode: 'Not a code' },
      '/p',
      null,
      'fix',
    )
    assert.equal(prose.reasonCode, 'custody_oracle_rejected')
    assert.equal(prose.confirmed === false && prose.hint, 'fix')
    const confirmed = dispatchNonAuthzCustody({
      family: 'compute_expr',
      input: buildAlgebraicRound().round as AlgebraicEvalRound,
    })
    assert.ok(confirmed.confirmed, confirmed.reason)
    const ok = relayCustodyOutcome(confirmed, '/p', {
      vulnClass: 'ssti',
      decidingExchangeId: 'x1',
    })
    assert.deepEqual(
      ok,
      confirmedSettlement(confirmed.witness, '/p', 'confirmed', {
        oracle: 'algebraic_eval',
        vulnClass: 'ssti',
        decidingExchangeId: 'x1',
      }),
    )
    assert.equal(
      confirmedSettlement(confirmed.witness, undefined, 'Prose reason.', { decidingExchangeId: 'x1' })
        .reasonCode,
      'kernel_confirmed',
    )
  })
})
