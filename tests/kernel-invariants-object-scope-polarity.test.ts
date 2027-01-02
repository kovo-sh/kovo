// @kernel @fixes C84-W2-ADDR-INVARIANTS-1236
/**
 * C84-W2 (M4): `oracle-invariants-{2,6}.ts` object scope reads the unified `object-address.ts` surface through one
 * polarity collapse (`objectScopeAdmits`). `undecidable` (plane gap, value collision, unattested handle, embedded
 * value) fails closed in BOTH directions, `parent_ancestor` never masquerades as the target, and a credential header
 * value never reads as `does_not_address`. The business-logic sites (stale-404 midRead, cross-tenant control read)
 * credit only a wire-exhibited record id their request addresses as its sole target.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  readAddressesOwnRecord,
  stepAddressSurface,
  surfaceAddressesObject,
} from '../src/server/kernel/invariants/oracle-invariants-2.ts'
import {
  assessBusinessLogicImpact,
  type ActorIdentity,
  type ImpactStep,
} from '../src/server/oracle-invariants.ts'

type Req = Pick<
  ImpactStep,
  'method' | 'pathAndQuery' | 'requestJson' | 'requestBody' | 'requestHeaders'
>

/** `[credit, veto]` for one request against one object id. */
function admits(req: Req, objectId: string): [boolean, boolean] {
  const surface = stepAddressSurface(req)
  return [
    surfaceAddressesObject(surface, objectId, 'credit'),
    surfaceAddressesObject(surface, objectId, 'veto'),
  ]
}

const get = (pathAndQuery: string, extra: Partial<Req> = {}): Req => ({
  method: 'GET',
  pathAndQuery,
  ...extra,
})

describe('object scope polarity: objectScopeAdmits over an impact step surface', () => {
  test('a sole-target exact leaf earns credit and keeps the veto', () => {
    assert.deepEqual(admits(get('/api/orders/ord_1'), 'ord_1'), [true, true])
    assert.deepEqual(admits(get('/api/orders/ORD_1'), 'ord_1'), [true, true])
  })

  test('a proven does_not_address lifts the veto and never credits (query-filtered listing)', () => {
    assert.deepEqual(admits(get('/api/orders?org=acme'), 'ord_1'), [false, false])
    assert.deepEqual(admits(get('/api/orders'), 'ord_1'), [false, false])
  })

  test('parent_ancestor never masquerades as the target in either polarity', () => {
    assert.deepEqual(admits(get('/api/orders/ord_1/items/7'), 'ord_1'), [false, true])
    const writeRef: Req = {
      method: 'PATCH',
      pathAndQuery: '/api/carts/crt_9',
      requestJson: { orderId: 'ord_1' },
    }
    assert.deepEqual(admits(writeRef, 'ord_1'), [false, true])
  })

  test('undecidable fails closed both ways: collision, duplicate key, untyped or relabelled body', () => {
    assert.deepEqual(admits(get('/api/orders/ord_1?ref=ord_1'), 'ord_1'), [false, true])
    assert.deepEqual(admits(get('/api/orders/ord_1?v=a&v=b'), 'ord_1'), [false, true])
    assert.deepEqual(admits(get('/api/orders/ord_1#frag'), 'ord_1'), [false, true])
    const untyped: Req = { method: 'POST', pathAndQuery: '/api/orders/ord_1', requestBody: 'a=b' }
    assert.deepEqual(admits(untyped, 'ord_1'), [false, true])
    const relabelled: Req = {
      method: 'POST',
      pathAndQuery: '/api/orders/ord_1',
      requestJson: { note: 'x' },
      requestHeaders: { 'Content-Type': 'text/plain' },
    }
    assert.deepEqual(admits(relabelled, 'ord_1'), [false, true])
    assert.deepEqual(
      admits(get('/api/orders/ord_1', { requestHeaders: { a: '1', A: '2' } }), 'ord_1'),
      [false, true],
    )
  })

  test('a blank id is an unattested handle: no credit, veto stands', () => {
    assert.deepEqual(admits(get('/api/orders/ord_1'), ''), [false, true])
    assert.deepEqual(admits(get('/api/orders'), '  '), [false, true])
  })

  test('a credential header value never reads as does_not_address', () => {
    const carriers: Record<string, string>[] = [
      { cookie: 'ord_1' },
      { authorization: 'Bearer ord_1' },
    ]
    for (const requestHeaders of carriers) {
      assert.deepEqual(admits(get('/api/orders', { requestHeaders }), 'ord_1'), [false, true])
    }
  })

  test('an IR JSON body (requestJson only) is read; a body echo keeps the terminal path the target', () => {
    const echo: Req = {
      method: 'PATCH',
      pathAndQuery: '/api/orders/ord_1',
      requestJson: { id: 'ord_1', status: 'paid' },
    }
    assert.deepEqual(admits(echo, 'ord_1'), [true, true])
    const embedded: Req = {
      method: 'PATCH',
      pathAndQuery: '/api/orders/ord_1',
      requestJson: { note: 'see ord_1 later' },
    }
    assert.deepEqual(admits(embedded, 'ord_1'), [false, true])
  })
})

const member: ActorIdentity = {
  handle: 'member_a',
  role: 'member',
  tenant: 'tenant-a',
  auth: 'bearer',
  sameSite: null,
}

describe('readAddressesOwnRecord: a read credited only for the record its request solely addresses', () => {
  const read = (pathAndQuery: string, json: unknown): ImpactStep => ({
    id: 'r',
    arm: 'control',
    method: 'GET',
    pathAndQuery,
    status: 200,
    actor: member,
    json,
  })
  test('own record id at the terminal segment credits; another record, a list or an id-less body never does', () => {
    assert.equal(
      readAddressesOwnRecord(read('/v1/coupons/cpn_9', { id: 'cpn_9', balance: 1 })),
      true,
    )
    assert.equal(
      readAddressesOwnRecord(read('/v1/coupons/cpn_9', { id: 'cpn_8', balance: 1 })),
      false,
    )
    assert.equal(readAddressesOwnRecord(read('/v1/coupons/cpn_9', [{ id: 'cpn_9' }])), false)
    assert.equal(readAddressesOwnRecord(read('/v1/coupons/cpn_9', { balance: 1 })), false)
    assert.equal(readAddressesOwnRecord(read('/v1/shops/cpn_9/coupons', { id: 'cpn_9' })), false)
    assert.equal(readAddressesOwnRecord(read('/v1/coupons/cpn_9?a=1&a=2', { id: 'cpn_9' })), false)
  })
})

describe('business-logic stale-404 removal binds the mid readback to the probe object', () => {
  const T = '/v1/coupons/cpn_9'
  const st = (
    id: string,
    arm: ImpactStep['arm'],
    method: string,
    status: number,
    pathAndQuery: string,
    json?: unknown,
  ): ImpactStep => ({
    id,
    arm,
    method,
    route: T,
    pathAndQuery,
    status,
    actor: member,
    ...(json === undefined ? {} : { json, body: JSON.stringify(json) }),
    ...(method === 'PATCH' ? { requestJson: { amount: 5 } } : {}),
  })
  const run = (midPath: string, midId: string) =>
    assessBusinessLogicImpact({
      impactClass: 'business_logic',
      steps: [
        st('before', 'control', 'GET', 200, T, { id: 'cpn_9', balance: 10 }),
        st('prb1', 'probe', 'PATCH', 200, T, { ok: true }),
        st('mid', 'control', 'GET', 200, midPath, { id: midId, balance: 15 }),
        st('prb2', 'probe', 'PATCH', 200, T, { ok: true }),
        st('after', 'control', 'GET', 404, T),
        st('ctl', 'control', 'PATCH', 409, T, { ok: true }),
      ],
    })

  test('clean twin: the mid readback returned the probe object, then the probe object 404s', () => {
    const r = run(T, 'cpn_9')
    assert.equal(r.evidence.repeatedTransition, true, r.reason)
    assert.equal(r.satisfied, true, r.reason)
  })

  test('a mid readback that returned another record never proves the removal (does_not_address)', () => {
    const r = run(T, 'cpn_8')
    assert.equal(r.evidence.repeatedTransition, false, r.reason)
    assert.equal(r.satisfied, false, r.reason)
  })

  test('a mid readback with an undecidable request plane never proves the removal', () => {
    const r = run(`${T}?view=full&view=lite`, 'cpn_9')
    assert.equal(r.evidence.repeatedTransition, false, r.reason)
    assert.equal(r.satisfied, false, r.reason)
  })
})

describe('business-logic cross-tenant control read credits only the probe-addressed victim record', () => {
  const viewer: ActorIdentity = { ...member, handle: 'viewer', role: 'viewer', tenant: 'acme' }
  const foreignOwner: ActorIdentity = {
    ...member,
    handle: 'foreign-owner',
    role: 'owner',
    tenant: 'globex',
  }
  const step = (o: Partial<ImpactStep> & Pick<ImpactStep, 'id'>): ImpactStep => ({
    arm: 'probe',
    method: 'POST',
    route: '/api/orders/1',
    pathAndQuery: o.route ?? '/api/orders/1', // c60-dcb4c49ebf: production steps always carry their recorded target (`HostFactLog.toImpactStep`).
    status: 200,
    actor: viewer,
    ...o,
  })
  const run = (entitledJson: unknown, write: Partial<ImpactStep> = {}, afterId: unknown = 1) =>
    assessBusinessLogicImpact({
      impactClass: 'business_logic',
      resourceTenant: 'globex',
      steps: [
        step({
          id: 'mint', // c60-63b26b0a8b: the victim tenant owns the record by a host-recorded create
          arm: 'setup',
          route: '/api/orders',
          status: 201,
          actor: foreignOwner,
          requestJson: { item: 'book' },
          json: entitledJson,
        }),
        step({
          id: 'entitled',
          arm: 'control',
          method: 'GET',
          actor: foreignOwner,
          json: entitledJson,
        }),
        step({ id: 'write', requestJson: { status: 'paid' }, json: { ok: true }, ...write }),
        step({
          id: 'victim-after',
          arm: 'control',
          method: 'GET',
          actor: foreignOwner,
          json: { id: afterId, status: 'paid' },
        }),
      ],
    })

  test('clean twin: the victim read returned the record the probe solely addresses', () => {
    const r = run({ id: 1, status: 'draft' })
    assert.equal(r.evidence.boundary, true, r.reason)
    assert.equal(r.satisfied, true, r.reason)
  })

  test('a victim read of another record, an id-less read or an undecidable probe plane never supplies the boundary', () => {
    // Every same-route victim read is a candidate entitled read, so both return the other record here.
    assert.equal(run({ id: 2, status: 'draft' }, {}, 2).evidence.boundary, false)
    assert.equal(run({ status: 'draft' }, {}, null).evidence.boundary, false)
    const untyped = run(
      { id: 1, status: 'draft' },
      { requestJson: undefined, requestBody: 'status=paid' },
    )
    assert.equal(untyped.evidence.boundary, false)
  })
})
