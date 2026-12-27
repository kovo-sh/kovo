// @kernel @fixes c60-fd60c21356
/**
 * The denied boundary control of `assessAuthorizationImpact` binds the probe's exact action. An anonymous 403 on another
 * verb or another `?action=` of the same route is that action's gate, so it never makes an intentionally public write an
 * access-control crossing. A denial of the exact action, bypassed by a routing or identity header, still confirms.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { assessAuthorizationImpact, type ImpactStep } from '../src/server/oracle-invariants.ts'

const ANON: ImpactStep['actor'] = {
  handle: null,
  role: null,
  tenant: null,
  auth: 'unknown',
  sameSite: null,
}
/** One named reader takes both sides of the readback pair, so the write itself is proven persisted. */
const READER: ImpactStep['actor'] = {
  handle: 'member_r',
  role: 'member',
  tenant: null,
  auth: 'bearer',
  sameSite: null,
}
const ROUTE = '/api/surveys/s1'
const WRITE = { visibility: 'shared' }

function step(
  id: string,
  seq: number,
  arm: ImpactStep['arm'],
  method: string,
  status: number,
  json: unknown,
  over: Partial<ImpactStep> = {},
): ImpactStep {
  const body = method === 'PATCH' ? { requestJson: WRITE, requestBody: JSON.stringify(WRITE) } : {}
  return {
    id,
    seq,
    arm,
    method,
    status,
    json,
    body: JSON.stringify(json),
    actor: ANON,
    route: ROUTE,
    pathAndQuery: ROUTE,
    startedAt: seq * 100,
    endedAt: seq * 100 + 10,
    ...body,
    ...over,
  }
}

function assess(control: ImpactStep, probeHeaders?: Record<string, string>) {
  const steps = [
    control,
    step(
      'before',
      2,
      'control',
      'GET',
      200,
      { id: 's1', visibility: 'private' },
      { actor: READER },
    ),
    step('prb', 3, 'probe', 'PATCH', 200, { ok: true }, { requestHeaders: probeHeaders ?? null }),
    step('after', 4, 'control', 'GET', 200, { id: 's1', visibility: 'shared' }, { actor: READER }),
  ]
  return assessAuthorizationImpact({
    impactClass: 'authorization',
    steps,
    allTranscriptSteps: steps,
  })
}
const denied = (method: string, status: number, over: Partial<ImpactStep> = {}) =>
  step('ctl', 1, 'control', method, status, { error: 'denied' }, over)

describe('c60-fd60c21356: an anonymous denial binds only its own action', () => {
  for (const status of [401, 403]) {
    test(`a DELETE ${status} is no gate on the public PATCH`, () => {
      const r = assess(denied('DELETE', status))
      assert.equal(r.evidence.boundaryControlDenied, false, r.reason)
      assert.equal(r.satisfied, false, r.reason)
    })
  }

  test('a PATCH 403 on another query action is no gate on the plain PATCH', () => {
    const r = assess(denied('PATCH', 403, { pathAndQuery: `${ROUTE}?action=archive` }))
    assert.equal(r.evidence.boundaryControlDenied, false, r.reason)
    assert.equal(r.satisfied, false, r.reason)
  })

  test('a PATCH 403 on another body is no gate on this write', () => {
    const other = { archived: true }
    const r = assess(
      denied('PATCH', 403, { requestJson: other, requestBody: JSON.stringify(other) }),
    )
    assert.equal(r.satisfied, false, r.reason)
  })

  for (const [name, value] of [
    ['x-original-url', ROUTE],
    ['x-forwarded-user', 'admin'],
  ] as const) {
    test(`TP twin: the exact action denied, then served behind ${name}, still confirms`, () => {
      const r = assess(denied('PATCH', 403), { [name]: value })
      assert.equal(r.evidence.boundaryControlDenied, true, r.reason)
      assert.equal(r.satisfied, true, r.reason)
    })
  }
})
