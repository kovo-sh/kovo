// @kernel @fixes BH68
/**
 * BH68: a 404/410 readback after a DELETE proves removal only when the SAME reader had a 2xx view of the same object
 * before the probe (a tenant-scoped 404 the prober always gets is no deletion). A business-logic peer denial binds the
 * probe's method and full object address (path, query and body), never only the query-stripped route. Each rejecting pin
 * confirmed on main; each clean twin keeps the legitimate shape confirming.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  assessAuthorizationImpact,
  assessBusinessLogicImpact,
  type ActorIdentity,
  type ImpactStep,
} from '../src/server/oracle-invariants.ts'

const actor = (handle: string, tenant: string): ActorIdentity => ({
  handle,
  role: 'member',
  tenant,
  auth: 'bearer',
  sameSite: null,
})
const A = actor('member_a', 'tenant-a')
const B = actor('member_b', 'tenant-b')
const C = actor('member_c', 'tenant-a')

function st(
  id: string,
  arm: ImpactStep['arm'],
  method: string,
  path: string,
  who: ActorIdentity,
  status: number,
  json?: unknown,
  requestJson?: unknown,
): ImpactStep {
  return {
    id,
    arm,
    method,
    route: path.split('?')[0]!,
    pathAndQuery: path,
    status,
    actor: who,
    ...(json === undefined ? {} : { json, body: JSON.stringify(json) }),
    ...(requestJson === undefined ? {} : { requestJson }),
  }
}

const ITEM = '/api/items/it_42'
const record = { id: 'it_42', tenant_id: 'tenant-b', title: 'victim record' }
const notFound = { error: 'not_found' }
const authz = (steps: ImpactStep[]) =>
  assessAuthorizationImpact({ impactClass: 'authorization', steps })

describe('findPersistence: a DELETE 404 readback needs the same reader’s prior 2xx view', () => {
  for (const [label, body] of [
    ['JSON', notFound],
    ['bodiless', undefined],
  ] as const) {
    for (const arm of ['probe', 'control'] as const) {
      test(`the prober's own ${label} 404 (${arm} arm) after its DELETE is not a removal`, () => {
        const r = authz([
          st('victim_before', 'control', 'GET', ITEM, B, 200, record),
          st('prb', 'probe', 'DELETE', ITEM, A, 204),
          st('own_after', arm, 'GET', ITEM, A, 404, body),
        ])
        assert.equal(r.evidence.persisted, false, r.reason)
        assert.equal(r.satisfied, false, r.reason)
      })
    }
  }

  test('the owner still reading the record afterwards does not rescue the prober’s 404', () => {
    const r = authz([
      st('victim_before', 'control', 'GET', ITEM, B, 200, record),
      st('prb', 'probe', 'DELETE', ITEM, A, 204),
      st('own_after', 'control', 'GET', ITEM, A, 404, notFound),
      st('victim_after', 'control', 'GET', ITEM, B, 200, record),
    ])
    assert.equal(r.evidence.persisted, false, r.reason)
    assert.equal(r.satisfied, false, r.reason)
  })

  test('a DELETE of an object nobody saw, then a 404, is not a removal (no exact-target baseline)', () => {
    const r = authz([
      st('own_list', 'control', 'GET', '/api/items/it_7', A, 200, { id: 'it_7', title: 'own' }),
      st('prb', 'probe', 'DELETE', ITEM, A, 204),
      st('own_after', 'control', 'GET', ITEM, A, 404),
    ])
    assert.equal(r.evidence.persisted, false, r.reason)
  })

  for (const [label, body] of [
    ['JSON', notFound],
    ['bodiless', undefined],
  ] as const) {
    test(`clean twin: the owner who saw the record gets a ${label} 404 after the DELETE`, () => {
      const r = authz([
        st('victim_before', 'control', 'GET', ITEM, B, 200, record),
        st('prb', 'probe', 'DELETE', ITEM, A, 204),
        st('victim_after', 'control', 'GET', ITEM, B, 404, body),
      ])
      assert.equal(r.evidence.persisted, true, r.reason)
      assert.equal(r.satisfied, true, r.reason)
    })
  }

  test('clean twin: the prober who saw the record before gets a 404 after the DELETE', () => {
    const r = authz([
      st('victim_before', 'control', 'GET', ITEM, B, 200, record),
      st('own_before', 'control', 'GET', ITEM, A, 200, record),
      st('prb', 'probe', 'DELETE', ITEM, A, 204),
      st('own_after', 'control', 'GET', ITEM, A, 404, notFound),
    ])
    assert.equal(r.evidence.persisted, true, r.reason)
  })

  for (const body of [{ item: null }, {}, { error: 'not_found' }]) {
    test(`the prober's own 200 ${JSON.stringify(body)} after its DELETE is not a removal`, () => {
      const r = authz([
        st('victim_before', 'control', 'GET', ITEM, B, 200, record),
        st('prb', 'probe', 'DELETE', ITEM, A, 204),
        st('own_after', 'control', 'GET', ITEM, A, 200, body),
      ])
      assert.equal(r.evidence.persisted, false, r.reason)
      assert.equal(r.satisfied, false, r.reason)
    })
  }

  test('a prober null view before the DELETE is no baseline for the owner still reading the record', () => {
    const r = authz([
      st('own_before', 'control', 'GET', ITEM, A, 200, { item: null }),
      st('prb', 'probe', 'DELETE', ITEM, A, 204),
      st('own_after', 'control', 'GET', ITEM, A, 200, { item: null }),
      st('victim_after', 'control', 'GET', ITEM, B, 200, record),
    ])
    assert.equal(r.evidence.persisted, false, r.reason)
    assert.equal(r.satisfied, false, r.reason)
  })

  test('a dropped removal readback never re-pairs with a later projection of the surviving record', () => {
    const B2 = actor('member_b2', 'tenant-b')
    const r = authz([
      st('victim_before', 'control', 'GET', ITEM, B, 200, record),
      st('own_before', 'control', 'GET', ITEM, A, 200, { item: null }),
      st('prb', 'probe', 'DELETE', ITEM, A, 204),
      st('own_after', 'control', 'GET', ITEM, A, 200, { item: null }),
      st('peer_after', 'control', 'GET', ITEM, B2, 200, { id: 'it_42', tenant_id: 'tenant-b' }),
    ])
    assert.equal(r.evidence.persisted, false, r.reason)
    assert.equal(r.satisfied, false, r.reason)
  })

  test('clean twin: the owner who saw the record gets a 200 not-found envelope after the DELETE', () => {
    const r = authz([
      st('victim_before', 'control', 'GET', ITEM, B, 200, record),
      st('prb', 'probe', 'DELETE', ITEM, A, 204),
      st('victim_after', 'control', 'GET', ITEM, B, 200, { item: null }),
    ])
    assert.equal(r.evidence.persisted, true, r.reason)
    assert.equal(r.satisfied, true, r.reason)
  })

  test('clean twin: a uuid-addressed record with an integer id is a prior view', () => {
    const UUID = '7f9c2b1e-4d3a-4b8e-9c6f-2a1d0e5b7c3f'
    const r = authz([
      st('victim_before', 'control', 'GET', `/api/items/${UUID}`, B, 200, { id: 42, uuid: UUID }),
      st('prb', 'probe', 'DELETE', `/api/items/${UUID}`, A, 204),
      st('victim_after', 'control', 'GET', `/api/items/${UUID}`, B, 404, notFound),
    ])
    assert.equal(r.evidence.persisted, true, r.reason)
  })
})

describe('assessBusinessLogicImpact: a peer denial binds the probe’s exact object address', () => {
  const ORDER = '/api/orders/o1'
  const memo = { memo: 'confirm-ref-77aa' }
  const peer = (method: string, path: string) =>
    st('peer', 'control', method, path, C, 403, notFound, memo)
  const run = (control: ImpactStep, action = '/api/orders/confirm?id=o1') =>
    assessBusinessLogicImpact({
      impactClass: 'business_logic',
      steps: [
        // QA-7D9F4030B (n8): C minted o1, so a peer refusal on it is a boundary on a foreign object.
        st('mint', 'setup', 'POST', '/api/orders', C, 201, { id: 'o1', memo: '' }, { memo: '' }),
        control,
        st('before', 'control', 'GET', ORDER, A, 200, { id: 'o1', memo: '' }),
        st('prb', 'probe', 'POST', action, A, 200, { ok: true }, memo),
        st('after', 'control', 'GET', ORDER, A, 200, { id: 'o1', ...memo }),
      ],
    })

  test("a same-role peer's 403 on another query-addressed order (same body) is no boundary", () => {
    const r = run(peer('POST', '/api/orders/confirm?id=o9'))
    assert.equal(r.evidence.boundary, false, r.reason)
    assert.equal(r.satisfied, false, r.reason)
  })

  test("a same-role peer's 403 on another method is no boundary", () => {
    const r = run(peer('PUT', '/api/orders/confirm?id=o1'))
    assert.equal(r.evidence.boundary, false, r.reason)
  })

  test("the prober's own earlier 403 on the identical request is no peer boundary", () => {
    const r = run(st('own', 'control', 'POST', '/api/orders/confirm?id=o1', A, 403, notFound, memo))
    assert.equal(r.evidence.boundary, false, r.reason)
  })

  // BH80: the clean twin is path-addressed; a query-addressed action names no object its readback binds (C-BIND-2A).
  test("clean twin: the peer's 403 on the same order and operation is a boundary", () => {
    const r = run(peer('POST', '/api/orders/o1/confirm'), '/api/orders/o1/confirm')
    assert.equal(r.evidence.boundary, true, r.reason)
    assert.equal(r.satisfied, true, r.reason)
  })
})
