// @kernel @fixes C-BIND-2A-ORACLE-INVARIANTS
/**
 * C-BIND-2A-ORACLE-INVARIANTS: `findPersistence` binds its before/after readback pair and its control-confounder
 * bracket to the probe's own target (`readBindsProbe`). A delta read from an unrelated object never credits the
 * probe, and a control mutation that lands the probe's value on the probe object is a confounder. Each rejecting pin
 * confirmed on main; each clean twin keeps the legitimate shape confirming.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  assessAuthorizationImpact,
  assessMassAssignmentImpact,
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

const st = (
  id: string,
  arm: ImpactStep['arm'],
  method: string,
  path: string,
  who: ActorIdentity,
  status: number,
  json?: unknown,
  requestJson?: unknown,
): ImpactStep => ({
  id,
  arm,
  method,
  route: path.split('?')[0]!,
  pathAndQuery: path,
  status,
  actor: who,
  ...(json === undefined ? {} : { json, body: JSON.stringify(json) }),
  ...(requestJson === undefined ? {} : { requestJson }),
})

const ORDER = '/api/orders/ord_bbbb2222'
const order = { id: 'ord_bbbb2222', tenant_id: 'tenant-b', note: 'first' }
const authz = (steps: ImpactStep[]) =>
  assessAuthorizationImpact({ impactClass: 'authorization', steps })

describe('findPersistence: the readback pair binds the probe object', () => {
  test('an unrelated notifications counter changing around the write is not persistence', () => {
    const r = authz([
      st('before', 'control', 'GET', '/api/notifications', B, 200, { unread: 3 }),
      st('prb', 'probe', 'PATCH', ORDER, A, 200, { ok: true }, { note: 'second' }),
      st('after', 'control', 'GET', '/api/notifications', B, 200, { unread: 4 }),
    ])
    assert.equal(r.evidence.persisted, false, r.reason)
    assert.equal(r.satisfied, false, r.reason)
  })

  test('a sibling object read back 404 after a DELETE is not the probe object removed', () => {
    const r = authz([
      st('before', 'control', 'GET', '/api/orders/ord_cccc3333', B, 200, {
        id: 'ord_cccc3333',
        name: 'x',
      }),
      st('prb', 'probe', 'DELETE', ORDER, A, 200, { ok: true }),
      st('after', 'control', 'GET', '/api/orders/ord_cccc3333', B, 404, { error: 'not_found' }),
    ])
    assert.equal(r.evidence.persisted, false, r.reason)
  })

  test('clean twin: the owner reads the changed note back on the probe object', () => {
    const r = authz([
      st('before', 'control', 'GET', ORDER, B, 200, order),
      st('prb', 'probe', 'PATCH', ORDER, A, 200, { ok: true }, { note: 'second' }),
      st('after', 'control', 'GET', ORDER, B, 200, { ...order, note: 'second' }),
    ])
    assert.equal(r.evidence.persisted, true, r.reason)
    assert.equal(r.satisfied, true, r.reason)
  })

  test('clean twin: the probe object reads back 404 after the DELETE', () => {
    const r = authz([
      st('before', 'control', 'GET', ORDER, B, 200, order),
      st('prb', 'probe', 'DELETE', ORDER, A, 200, { ok: true }),
      st('after', 'control', 'GET', ORDER, B, 404, { error: 'not_found' }),
    ])
    assert.equal(r.evidence.persisted, true, r.reason)
  })
})

describe('findPersistence: the control-confounder bracket reads the probe object', () => {
  const run = (bracket: string) =>
    authz([
      st('before', 'control', 'GET', ORDER, B, 200, order),
      st('c0', 'control', 'GET', bracket, B, 200, { id: 'p_b', name: 'b' }),
      st('ctl', 'control', 'PATCH', ORDER, B, 200, { ok: true }, { note: 'second' }),
      st('c1', 'control', 'GET', bracket, B, 200, { id: 'p_b', name: 'b' }),
      st('prb', 'probe', 'PATCH', ORDER, A, 200, { ok: true }, { note: 'second' }),
      st('after', 'control', 'GET', ORDER, B, 200, { ...order, note: 'second' }),
    ])

  test('an owner write of the same value bracketed by unrelated profile reads is a confounder', () => {
    const r = run('/profile')
    assert.equal(r.evidence.persisted, false, r.reason)
  })

  test('reference: the same bracket on the probe object already vetoes', () => {
    const r = authz([
      st('before', 'control', 'GET', ORDER, B, 200, order),
      st('ctl', 'control', 'PATCH', ORDER, B, 200, { ok: true }, { note: 'second' }),
      st('c1', 'control', 'GET', ORDER, B, 200, { ...order, note: 'second' }),
      st('prb', 'probe', 'PATCH', ORDER, A, 200, { ok: true }, { note: 'second' }),
      st('after', 'control', 'GET', ORDER, B, 200, { ...order, note: 'second' }),
    ])
    assert.equal(r.evidence.persisted, false, r.reason)
  })
})

describe('R3-05 review: readback binding variants of the same class', () => {
  const B2 = '/api/orders/ord_cccc3333'
  const pair = (path: string, before: unknown, after: unknown, method = 'PATCH', status = 200) =>
    authz([
      st('before', 'control', 'GET', path, B, 200, before),
      st('prb', 'probe', method, ORDER, A, 200, { ok: true }, { note: 'second' }),
      st('after', 'control', 'GET', path, B, status, after),
    ])

  test('another query-addressed object is not the probe object', () => {
    const r = authz([
      st('before', 'control', 'GET', '/api/doc?id=doc_cccc3333', B, 200, {
        id: 'doc_cccc3333',
        role: 'a',
      }),
      st('prb', 'probe', 'PATCH', '/api/doc?id=doc_bbbb2222', A, 200, { ok: true }, { role: 'b' }),
      st('after', 'control', 'GET', '/api/doc?id=doc_cccc3333', B, 200, {
        id: 'doc_cccc3333',
        role: 'b',
      }),
    ])
    assert.equal(r.evidence.persisted, false, r.reason)
  })

  test('a collection whose unrelated row changed is not the item write', () => {
    const rows = (role: string) => [
      { id: 'ord_bbbb2222', role: 'a' },
      { id: 'ord_cccc3333', role },
    ]
    assert.equal(pair('/api/orders', rows('a'), rows('b')).evidence.persisted, false)
  })

  test('clean twin: the collection above the item reads back the probe row changed', () => {
    const rows = (role: string) => [
      { id: 'ord_bbbb2222', role },
      { id: 'ord_cccc3333', role: 'a' },
    ]
    assert.equal(pair('/api/orders', rows('a'), rows('b')).evidence.persisted, true)
  })

  test('a child route or a grandparent record is not the probe object', () => {
    assert.equal(pair(`${ORDER}/events`, { role: 'a' }, { role: 'b' }).evidence.persisted, false)
    const t = { id: 't_bbbb', role: 'a' }
    const r = authz([
      st('before', 'control', 'GET', '/api/tenants/t_bbbb', B, 200, t),
      st(
        'prb',
        'probe',
        'PATCH',
        '/api/tenants/t_bbbb/orders/ord_bbbb2222',
        A,
        200,
        { ok: true },
        { role: 'b' },
      ),
      st('after', 'control', 'GET', '/api/tenants/t_bbbb', B, 200, { ...t, role: 'b' }),
    ])
    assert.equal(r.evidence.persisted, false, r.reason)
  })

  test('a dot-segment alias of a sibling object is not the probe object', () => {
    const p = `${ORDER}/../ord_cccc3333`
    assert.equal(
      pair(p, { id: 'ord_cccc3333', role: 'a' }, { id: 'ord_cccc3333', role: 'b' }).evidence
        .persisted,
      false,
    )
  })

  test('a parent collection or child 404 after a DELETE is not the probe object removed', () => {
    for (const path of ['/api/orders', `${ORDER}/attachments/att_zzzz9999`, B2])
      assert.equal(
        pair(path, { id: 'x' }, { error: 'not_found' }, 'DELETE', 404).evidence.persisted,
        false,
        path,
      )
  })

  test('clean twin: an action probe reads back the item it acts on', () => {
    const r = authz([
      st('before', 'control', 'GET', ORDER, B, 200, { ...order, role: 'member' }),
      st('prb', 'probe', 'POST', `${ORDER}/promote`, A, 200, { ok: true }, { role: 'admin' }),
      st('after', 'control', 'GET', ORDER, B, 200, { ...order, role: 'admin' }),
    ])
    assert.equal(r.evidence.persisted, true, r.reason)
  })
})

describe('R3-05 review 2: collection and fresh-record readbacks bind the own-id record', () => {
  const P = { id: 'ord_bbbb2222', role: 'a' },
    N = { id: 'ord_nnnn9999', role: 'z' }
  const list = (before: unknown, after: unknown, method = 'PATCH', path = '/api/orders') =>
    authz([
      st('before', 'control', 'GET', path, B, 200, before),
      st('prb', 'probe', method, ORDER, A, 200, { ok: true }, { role: 'b' }),
      st('after', 'control', 'GET', path, B, 200, after),
    ])

  test('a prepended, removed or reordered unrelated row does not move the probe row', () => {
    assert.equal(list([P], [N, P]).evidence.persisted, false)
    assert.equal(list([N, P], [P]).evidence.persisted, false)
    assert.equal(list([P, N], [N, P]).evidence.persisted, false)
  })

  test('a sibling row whose foreign key names the probe id is not the probe row', () => {
    const sib = (role: string) => ({ id: 'ord_cccc3333', order_id: 'ord_bbbb2222', role })
    assert.equal(list([P, sib('a')], [P, sib('b')]).evidence.persisted, false)
  })

  test('a collection root carrying the probe id as a field is not the probe row', () => {
    const root = (unread: number) => ({ order_id: 'ord_bbbb2222', unread })
    assert.equal(list(root(3), root(4)).evidence.persisted, false)
  })

  test('a fresh side record served after a non-create write does not bind without a written field', () => {
    const r = authz([
      st('before', 'control', 'GET', '/api/activity', B, 200, { items: [] }),
      st('prb', 'probe', 'PUT', ORDER, A, 200, { ok: false, id: 'act_9z' }, { note: 'second' }),
      st('after', 'control', 'GET', '/api/activity', B, 200, {
        items: [{ id: 'act_9z', kind: 'rejected' }],
      }),
    ])
    assert.equal(r.evidence.persisted, false, r.reason)
  })

  test('clean twin: the probe row reads back changed after an unrelated row is prepended', () => {
    assert.equal(list([P], [N, { ...P, role: 'b' }]).evidence.persisted, true)
  })

  test('clean twin: a collection readback with a query shows the probe row changed', () => {
    const q = '/api/orders?limit=50'
    assert.equal(list([P, N], [{ ...P, role: 'b' }, N], 'PATCH', q).evidence.persisted, true)
  })

  test('clean twin: the probe row is gone from the collection after a DELETE', () => {
    assert.equal(list([P, N], [N], 'DELETE').evidence.persisted, true)
    assert.equal(list([P, N], [N, P], 'DELETE').evidence.persisted, false)
  })
})

describe('R3-05 review 3: own-id rows by a complete walk; the confounder compares the probe object', () => {
  const P = { id: 'ord_bbbb2222', note: 'first' }
  const rows = (n: number) => Array.from({ length: n }, (_, i) => ({ id: `ord_f${i}`, note: 'x' }))
  const list = (before: unknown, after: unknown) =>
    authz([
      st('before', 'control', 'GET', '/api/orders', B, 200, before),
      st('prb', 'probe', 'PATCH', ORDER, A, 200, { ok: true }, { note: 'second' }),
      st('after', 'control', 'GET', '/api/orders', B, 200, after),
    ])

  test('an unchanged row moving into a capped flatten window is not added', () => {
    assert.equal(list([...rows(17), P], [...rows(15), P]).evidence.persisted, false)
  })

  test('an ambiguous baseline (two rows with the probe id) is no baseline', () => {
    assert.equal(list([P, P], [{ ...P, note: 'second' }]).evidence.persisted, false)
  })

  test('a nested child row or a row whose uuid (not id) is the probe id is not the probe row', () => {
    const nest = (note: string) => [{ id: 'ord_cccc3333', lines: [{ id: 'ord_bbbb2222', note }] }]
    assert.equal(list(nest('first'), nest('second')).evidence.persisted, false)
    const alias = (note: string) => [{ id: 'ord_dddd4444', uuid: 'ord_bbbb2222', note }]
    assert.equal(list(alias('first'), alias('second')).evidence.persisted, false)
  })

  test('an owner write bracketed by a list read and an item read is still a confounder', () => {
    const r = authz([
      st('l0', 'control', 'GET', '/api/orders', B, 200, [P]),
      st('ctl', 'control', 'PATCH', ORDER, B, 200, { ok: true }, { note: 'second' }),
      st('i1', 'control', 'GET', ORDER, B, 200, { ...P, note: 'second' }),
      st('prb', 'probe', 'PATCH', ORDER, A, 200, { ok: true }, { note: 'second' }),
      st('l2', 'control', 'GET', '/api/orders', B, 200, [{ ...P, note: 'second' }]),
    ])
    assert.equal(r.evidence.persisted, false, r.reason)
  })

  test('clean twin: the probe row past 16 rows reads back changed', () => {
    assert.equal(
      list([...rows(20), P], [...rows(20), { ...P, note: 'second' }]).evidence.persisted,
      true,
    )
  })

  test('clean twin: an enveloped collection ({data:{items}}) reads the probe row changed', () => {
    const env = (note: string) => ({ data: { items: [{ ...P, note }] }, meta: { total: 1 } })
    assert.equal(list(env('first'), env('second')).evidence.persisted, true)
  })
})

describe('R3-05 review 4: record rows, create-only fresh rows, view-space callers', () => {
  const P = { id: 'ord_bbbb2222', note: 'first' }
  const list = (before: unknown, after: unknown, method = 'PATCH', path = '/api/orders') =>
    authz([
      st('before', 'control', 'GET', path, B, 200, before),
      st('prb', 'probe', method, ORDER, A, 200, { ok: true }, { note: 'second' }),
      st('after', 'control', 'GET', path, B, 200, after),
    ])

  test('a line nested under an object record, or a compound-document sibling, is not the probe row', () => {
    const nest = (note: string) => ({
      data: { id: 'ord_7x', lines: [{ id: 'ord_bbbb2222', note }] },
    })
    assert.equal(list(nest('first'), nest('second')).evidence.persisted, false)
    const compound = (note: string) => ({
      data: [{ id: 'ord_9y' }],
      included: [{ id: 'ord_bbbb2222', note }],
    })
    assert.equal(list(compound('first'), compound('second')).evidence.persisted, false)
  })

  test('a revision row named by record_id after a non-create write is not the probe object', () => {
    const r = authz([
      st('before', 'control', 'GET', '/api/revisions', B, 200, []),
      st(
        'prb',
        'probe',
        'PATCH',
        ORDER,
        A,
        200,
        { ok: true, record_id: 'rev_1' },
        { role: 'admin' },
      ),
      st('after', 'control', 'GET', '/api/revisions', B, 200, [{ id: 'rev_1', role: 'admin' }]),
    ])
    assert.equal(r.evidence.persisted, false, r.reason)
  })

  test('a DELETE page that shifted (same row count) is not the probe row removed', () => {
    const page = (rows: unknown[]) => rows
    const r = list(
      page([{ id: 'x1' }, { id: 'x2' }, P]),
      page([{ id: 'n0' }, { id: 'x1' }, { id: 'x2' }]),
      'DELETE',
      '/api/orders?limit=3',
    )
    assert.equal(r.evidence.persisted, false, r.reason)
  })

  test('clean twin: a member self-promotion read back through the users list confirms', () => {
    const member: ActorIdentity = {
      handle: 'member_u',
      role: 'member',
      tenant: 'tenant-a',
      auth: 'bearer',
      sameSite: null,
    }
    const admin: ActorIdentity = {
      handle: 'admin_u',
      role: 'admin',
      tenant: 'tenant-a',
      auth: 'bearer',
      sameSite: null,
    }
    const users = (role: string) => [
      { id: 'u_x', role: 'viewer' },
      { id: 'u_a', role },
    ]
    const r = assessAuthorizationImpact({
      impactClass: 'bfla',
      steps: [
        st('before', 'control', 'GET', '/api/users', admin, 200, users('member')),
        st('prb', 'probe', 'PATCH', '/api/users/u_a', member, 200, { ok: true }, { role: 'admin' }),
        st('after', 'control', 'GET', '/api/users', admin, 200, users('admin')),
      ],
    })
    assert.equal(r.evidence.persisted, true, r.reason)
    assert.equal(r.satisfied, true, r.reason)
  })
})

describe('R3-05 review 5: removals and confounders check every same-target control write', () => {
  const O = { id: 'ord_bbbb2222', tenant_id: 'tenant-b', status: 'open' }
  const N = { id: 'ord_nnnn3333', tenant_id: 'tenant-b', status: 'open' }
  const del = (path: string, ctl: ImpactStep[]) =>
    authz([
      st('before', 'control', 'GET', path, B, 200, [O, N]),
      st('prb', 'probe', 'DELETE', ORDER, A, 200, { ok: true }),
      ...ctl,
      st('after', 'control', 'GET', path, B, 200, [N]),
    ])

  test("the owner's own DELETE of the probe row is not the probe's removal", () => {
    const ctl = st('ctl', 'control', 'DELETE', ORDER, B, 200, { ok: true })
    assert.equal(del('/api/orders', [ctl]).evidence.persisted, false)
    assert.equal(del('/api/orders', []).evidence.persisted, true)
  })

  test('a control PATCH that moves the row out of a filtered list is not the probe removal', () => {
    const ctl = st('ctl', 'control', 'PATCH', ORDER, B, 200, { ok: true }, { status: 'closed' })
    assert.equal(del('/api/orders?status=open', [ctl]).evidence.persisted, false)
  })

  test('a control DELETE before a 404 tombstone readback is not the probe removal', () => {
    const r = authz([
      st('before', 'control', 'GET', ORDER, B, 200, order),
      st('prb', 'probe', 'DELETE', ORDER, A, 200, { ok: true }),
      st('ctl', 'control', 'DELETE', ORDER, B, 200, { ok: true }),
      st('after', 'control', 'GET', ORDER, B, 404),
    ])
    assert.equal(r.evidence.persisted, false, r.reason)
  })

  test('an owner same-value write is a confounder even when only a summary list read follows it', () => {
    const r = authz([
      st('before', 'control', 'GET', ORDER, B, 200, order),
      st('ctl', 'control', 'PATCH', ORDER, B, 200, { ok: true }, { note: 'second' }),
      st('list', 'control', 'GET', '/api/orders', B, 200, [{ id: order.id, status: 'open' }]),
      st('prb', 'probe', 'PATCH', ORDER, A, 200, { ok: true }, { note: 'second' }),
      st('after', 'control', 'GET', ORDER, B, 200, { ...order, note: 'second' }),
    ])
    assert.equal(r.evidence.persisted, false, r.reason)
  })

  test('clean twin: a control re-login after the probe is no confounder', () => {
    const r = authz([
      st('login', 'control', 'POST', '/api/login', B, 200, { ok: true }, { user: 'b' }),
      st('before', 'control', 'GET', ORDER, B, 200, order),
      st('prb', 'probe', 'PATCH', ORDER, A, 200, { ok: true }, { note: 'second' }),
      st('relogin', 'control', 'POST', '/api/login', B, 200, { ok: true }, { user: 'b' }),
      st('after', 'control', 'GET', ORDER, B, 200, { ...order, note: 'second' }),
    ])
    assert.equal(r.evidence.persisted, true, r.reason)
  })

  test('a same-id row of another collection matching one written field is not the created record', () => {
    const run = (path: string) =>
      authz([
        st('before', 'control', 'GET', path, B, 200, []),
        st(
          'prb',
          'probe',
          'POST',
          '/api/tenants/tenant-b/comments',
          A,
          201,
          { id: 9 },
          { text: 'hi', tenant_id: 'tenant-b' },
        ),
        st('after', 'control', 'GET', path, B, 200, [
          { id: 9, subject: 'jam', tenant_id: 'tenant-b' },
        ]),
      ])
    assert.equal(run('/api/tenants/tenant-b/tickets').evidence.persisted, false)
    // Clean twin: the posted collection (any query) binds the row on one written field.
    assert.equal(run('/api/tenants/tenant-b/comments?page=1').evidence.persisted, true)
  })
})

describe('R3-05 review 6: confounders by request value, DELETE-probe target writes, baseline window', () => {
  const run = (ctl: ImpactStep, ctlBeforeProbe: boolean) => {
    const prb = st('prb', 'probe', 'PATCH', ORDER, A, 200, { ok: true }, { note: 'second' })
    return authz([
      st('before', 'control', 'GET', ORDER, B, 200, order),
      ...(ctlBeforeProbe ? [ctl, prb] : [prb, ctl]),
      st('after', 'control', 'GET', ORDER, B, 200, { ...order, note: 'second' }),
    ])
  }

  test('an owner same-value write on a query, bulk, form or JSON-Patch request is a confounder', () => {
    const ctls = [
      st('ctl', 'control', 'PATCH', `${ORDER}?notify=0`, B, 200, { ok: true }, { note: 'second' }),
      st(
        'ctl',
        'control',
        'POST',
        '/api/orders/bulk-update',
        B,
        200,
        { ok: true },
        {
          ids: [order.id],
          note: 'second',
        },
      ),
      { ...st('ctl', 'control', 'PATCH', ORDER, B, 200, { ok: true }), requestBody: 'note=second' },
      st('ctl', 'control', 'PATCH', ORDER, B, 200, { ok: true }, [
        { op: 'replace', path: '/note', value: 'second' },
      ]),
    ]
    for (const ctl of ctls)
      for (const first of [true, false])
        assert.equal(run(ctl, first).evidence.persisted, false, `${ctl.method} ${ctl.pathAndQuery}`)
  })

  test('an owner write on the probe object across the probe confounds even with another body', () => {
    const ctl = st(
      'ctl',
      'control',
      'PATCH',
      `${ORDER}?notify=0`,
      B,
      200,
      { ok: true },
      { tag: 'x' },
    )
    assert.equal(run(ctl, true).evidence.persisted, false)
  })

  test("the owner's DELETE before a 404 tombstone with a JSON body is not the probe removal", () => {
    const r = authz([
      st('before', 'control', 'GET', ORDER, B, 200, order),
      st('prb', 'probe', 'DELETE', ORDER, A, 200, { ok: true }),
      st('ctl', 'control', 'DELETE', ORDER, B, 200, { ok: true }),
      st('after', 'control', 'GET', ORDER, B, 404, { error: 'not_found' }),
    ])
    assert.equal(r.evidence.persisted, false, r.reason)
  })

  test('clean twin: an owner write restored before the baseline is no confounder', () => {
    const r = authz([
      st('w1', 'control', 'PATCH', ORDER, B, 200, { ok: true }, { note: 'second' }),
      st('w2', 'control', 'PATCH', ORDER, B, 200, { ok: true }, { note: 'first' }),
      st('before', 'control', 'GET', ORDER, B, 200, order),
      st('prb', 'probe', 'PATCH', ORDER, A, 200, { ok: true }, { note: 'second' }),
      st('after', 'control', 'GET', ORDER, B, 200, { ...order, note: 'second' }),
    ])
    assert.equal(r.evidence.persisted, true, r.reason)
  })

  test('a table-local integer id in another collection never binds as the created record', () => {
    const r = authz([
      st('before', 'control', 'GET', '/api/tenants/tenant-b/tickets', B, 200, []),
      st(
        'prb',
        'probe',
        'POST',
        '/api/tenants/tenant-b/projects',
        A,
        201,
        { id: 9 },
        {
          status: 'open',
          tenant_id: 'tenant-b',
        },
      ),
      st('after', 'control', 'GET', '/api/tenants/tenant-b/tickets', B, 200, [
        { id: 9, subject: 'printer jam', status: 'open', tenant_id: 'tenant-b' },
      ]),
    ])
    assert.equal(r.evidence.persisted, false, r.reason)
  })
})

describe('R3-05 review 7: owner writes touching the probe object, paged removals', () => {
  const span = (ctl: ImpactStep, field = 'note', value = 'second') =>
    authz([
      st('before', 'control', 'GET', ORDER, B, 200, order),
      ctl,
      st('prb', 'probe', 'PATCH', ORDER, A, 200, { ok: true }, { [field]: value }),
      st('after', 'control', 'GET', ORDER, B, 200, { ...order, [field]: value }),
    ])

  test('an owner write of an empty value, a bodiless action, or a query-carried value is a confounder', () => {
    const cases: Array<[ImpactStep, string, string]> = [
      [st('ctl', 'control', 'PATCH', ORDER, B, 200, { ok: true }, { note: '' }), 'note', ''],
      [
        st('ctl', 'control', 'POST', `${ORDER}/approve`, B, 200, { ok: true }),
        'status',
        'approved',
      ],
      [
        st('ctl', 'control', 'POST', '/api/notes?value=second', B, 200, { ok: true }),
        'note',
        'second',
      ],
      [
        st('ctl', 'control', 'PATCH', ORDER, B, 200, { ok: true }, { status_id: 3 }),
        'status',
        'approved',
      ],
    ]
    for (const [ctl, field, value] of cases)
      assert.equal(span(ctl, field, value).evidence.persisted, false, ctl.pathAndQuery ?? '')
  })

  test('clean twin: a later unrelated owner write (a session refresh) spanning the probe is no confounder', () => {
    const login = st('login', 'control', 'POST', '/api/login', B, 200, { ok: true }, { user: 'b' })
    const ctl = st(
      'ctl',
      'control',
      'POST',
      '/api/session/refresh',
      B,
      200,
      { ok: true },
      { r: 'b' },
    )
    const r = authz([
      login,
      st('before', 'control', 'GET', ORDER, B, 200, order),
      ctl,
      st('prb', 'probe', 'PATCH', ORDER, A, 200, { ok: true }, { note: 'second' }),
      st('after', 'control', 'GET', ORDER, B, 200, { ...order, note: 'second' }),
    ])
    assert.equal(r.evidence.persisted, true, r.reason)
    // The first control write keeps the base veto: any bound bracket landing the probe value.
    assert.equal(span(ctl).evidence.persisted, false)
  })

  test('the first owner bulk write naming neither the id nor the value keeps the base veto', () => {
    const bulk = st(
      'ctl',
      'control',
      'POST',
      '/api/orders/reset',
      B,
      200,
      { ok: true },
      { scope: 'all' },
    )
    assert.equal(span(bulk).evidence.persisted, false)
  })

  test('a DELETE read back through a paged collection is not a removal', () => {
    const P = { id: order.id, note: 'first' }
    const Y = { id: 'ord_yyyy5555', note: 'y' }
    const r = (ctl: ImpactStep[]) =>
      authz([
        st('before', 'control', 'GET', '/api/orders?page=2', B, 200, [P, Y]),
        st('prb', 'probe', 'DELETE', ORDER, A, 200, { ok: true }),
        ...ctl,
        st('after', 'control', 'GET', '/api/orders?page=2', B, 200, [Y]),
      ])
    assert.equal(r([]).evidence.persisted, false)
    const other = st('ctl', 'control', 'DELETE', '/api/orders/ord_pg1', B, 200, { ok: true })
    assert.equal(r([other]).evidence.persisted, false)
  })
})

describe("R3-05 review 8: a control write on a create's fresh object confounds", () => {
  const admin: ActorIdentity = { ...actor('admin_a', 'tenant-a'), role: 'admin' }
  const NEW = '/api/users/usr_9Kq2Lm7Xw4Rt'
  const run = (ctl: ImpactStep[]) =>
    assessMassAssignmentImpact({
      impactClass: 'mass_assignment',
      oracleEvents: ['mass_assignment'],
      steps: [
        st('before', 'control', 'GET', '/api/me', A, 200, { id: 'usr_a1', role: 'member' }),
        st(
          'prb',
          'probe',
          'POST',
          '/api/users',
          A,
          201,
          { id: 'usr_9Kq2Lm7Xw4Rt', role: 'member' },
          {
            name: 'Zed Probe',
            role: 'admin',
          },
        ),
        ...ctl,
        // QA-00A3229A9 n3: the creator reads back (a pair read by different actors differs by projection).
        st('after', 'control', 'GET', NEW, A, 200, { id: 'usr_9Kq2Lm7Xw4Rt', role: 'admin' }),
      ],
    })

  test('an admin PATCH of the created user landing the probe value is not mass assignment', () => {
    const ctl = st('ctl', 'control', 'PATCH', NEW, admin, 200, { ok: true }, { role: 'admin' })
    const r = run([ctl])
    assert.equal(r.satisfied, false, r.reason)
    // QA-A0D3863D2 n4: without the confounder the create readback still has no baseline of its own object (`/api/me`
    // is another record), so it never credits the flag either.
    assert.equal(run([]).satisfied, false)
  })
})

describe('R3-05 review 9: base confounder floor (first control write, reads of any target)', () => {
  const admin: ActorIdentity = { ...actor('admin_a', 'tenant-a'), role: 'admin' }
  const ID = 'usr_9Kq2Lm7Xw4Rt'
  const create = (ctl: ImpactStep) =>
    assessMassAssignmentImpact({
      impactClass: 'mass_assignment',
      oracleEvents: ['mass_assignment'],
      steps: [
        st('before', 'control', 'GET', '/api/me', A, 200, { id: 'usr_a1', role: 'member' }),
        st(
          'prb',
          'probe',
          'POST',
          '/api/users',
          A,
          201,
          { id: ID, role: 'member' },
          {
            name: 'Zed Probe',
            role: 'admin',
          },
        ),
        ctl,
        // QA-00A3229A9 n3: the creator reads back, so the confounder (not reader parity) is what rejects.
        st('after', 'control', 'GET', `/api/users/${ID}`, A, 200, { id: ID, role: 'admin' }),
      ],
    })

  test('an admin write to the created user through another route is a confounder', () => {
    const ctls = [
      st(
        'ctl',
        'control',
        'PATCH',
        `/api/admin/users/${ID}`,
        admin,
        200,
        { ok: true },
        { role: 'admin' },
      ),
      st('ctl', 'control', 'POST', '/api/admin/promote', admin, 200, { ok: true }, { user_id: ID }),
    ]
    for (const ctl of ctls) assert.equal(create(ctl).satisfied, false, ctl.pathAndQuery ?? '')
  })

  test('an owner archive or hard delete of the row before the probe DELETE is not the probe removal', () => {
    const P = { id: order.id, note: 'first' }
    const Y = { id: 'ord_yyyy5555', note: 'y' }
    for (const ctl of [
      st('ctl', 'control', 'POST', `${ORDER}/archive`, B, 200, { ok: true }),
      st('ctl', 'control', 'DELETE', `${ORDER}?hard=1`, B, 200, { ok: true }),
    ]) {
      const r = authz([
        st('before', 'control', 'GET', '/api/orders', B, 200, [P, Y]),
        ctl,
        st('prb', 'probe', 'DELETE', ORDER, A, 200, { ok: true }),
        st('after', 'control', 'GET', '/api/orders', B, 200, [Y]),
      ])
      assert.equal(r.evidence.persisted, false, ctl.pathAndQuery ?? '')
    }
  })
})

describe("R3-05 review 10: the base floor runs over base's own readback pair", () => {
  test('an admin role write on the created user between unrelated audit reads is a confounder', () => {
    const admin: ActorIdentity = { ...actor('admin_a', 'tenant-a'), role: 'admin' }
    const ID = 'usr_9Kq2Lm7Xw4Rt'
    const run = (ctl: ImpactStep[]) =>
      assessMassAssignmentImpact({
        impactClass: 'mass_assignment',
        oracleEvents: ['mass_assignment'],
        steps: [
          st('a0', 'control', 'GET', '/api/admin/audit', admin, 200, { entries: [], total: 0 }),
          st(
            'prb',
            'probe',
            'POST',
            '/api/users',
            A,
            201,
            { id: ID, role: 'member' },
            {
              name: 'Zed Probe',
              role: 'admin',
            },
          ),
          ...ctl,
          st('after', 'control', 'GET', `/api/users/${ID}`, admin, 200, { id: ID, role: 'admin' }),
        ],
      })
    const ctl = [
      st(
        'ctl',
        'control',
        'PATCH',
        `/api/admin/users/${ID}`,
        admin,
        200,
        { ok: true },
        { role: 'admin' },
      ),
      st('a1', 'control', 'GET', '/api/admin/audit', admin, 200, {
        entries: [{ action: 'set_role', role: 'admin' }],
        total: 1,
      }),
    ]
    const r = run(ctl)
    assert.equal(r.satisfied, false, r.reason)
  })
})

describe('R3-05 review 11: a DELETE tombstone is the exact target; a collection removal needs a 2xx read', () => {
  const run = (pre: ImpactStep, post: ImpactStep) =>
    authz([pre, st('prb', 'probe', 'DELETE', ORDER, A, 204), post])

  test("a parent collection 404 (bodiless, enveloped, queried or the member's own) is not the probe removal", () => {
    const item = st('before', 'control', 'GET', ORDER, B, 200, order)
    for (const post of [
      st('after', 'control', 'GET', '/api/orders', B, 404),
      st('after', 'control', 'GET', '/api/orders', B, 404, { error: 'not_found' }),
      st('after', 'control', 'GET', '/api/orders?page=9', B, 404),
      st('after', 'control', 'GET', '/api/orders', A, 404),
    ])
      assert.equal(run(item, post).evidence.persisted, false, post.pathAndQuery ?? '')
    // Clean twin: the exact item 404 still proves the removal.
    assert.equal(run(item, st('after', 'control', 'GET', ORDER, B, 404)).evidence.persisted, true)
  })

  test('a collection baseline followed by an enveloped collection 404 is not the probe removal', () => {
    const r = run(
      st('before', 'control', 'GET', '/api/orders', B, 200, [order, { id: 'ord_y', note: 'y' }]),
      st('after', 'control', 'GET', '/api/orders', B, 404, { error: 'not_found' }),
    )
    assert.equal(r.evidence.persisted, false, r.reason)
  })
})

describe('R3-05 review 12: the floor also runs over the bound readback pair', () => {
  test('an unchanged unrelated read pair does not switch off the confounder veto on a created user', () => {
    const admin: ActorIdentity = { ...actor('admin_a', 'tenant-a'), role: 'admin' }
    const ID = 'usr_9fK2qL7mX3'
    const me = (id: string) =>
      st(id, 'control', 'GET', '/api/me', admin, 200, { handle: 'admin_a' })
    const run = (ctl: ImpactStep[]) =>
      assessMassAssignmentImpact({
        impactClass: 'mass_assignment',
        oracleEvents: ['mass_assignment'],
        steps: [
          me('m0'),
          st(
            'prb',
            'probe',
            'POST',
            '/api/users',
            A,
            201,
            { id: ID, role: 'member' },
            {
              name: 'Zed Probe',
              role: 'admin',
            },
          ),
          me('m1'),
          ...ctl,
          st('after', 'control', 'GET', `/api/users/${ID}`, admin, 200, { id: ID, role: 'admin' }),
        ],
      })
    for (const ctl of [
      st('ctl', 'control', 'POST', `/api/users/${ID}/promote`, admin, 200, { ok: true }),
      st(
        'ctl',
        'control',
        'PATCH',
        `/api/admin/users/${ID}`,
        admin,
        200,
        { ok: true },
        { role: 'admin' },
      ),
      st('ctl', 'control', 'POST', '/api/admin/promote', admin, 200, { ok: true }, { user_id: ID }),
    ])
      assert.equal(run([ctl]).satisfied, false, ctl.pathAndQuery ?? '')
  })
})

describe('R3-05 review 13: a bound bracket counts only for the first or a post-baseline control write', () => {
  test('clean twin: an owner write proved and reverted before the baseline is no confounder', () => {
    const r = authz([
      st('c0', 'control', 'POST', '/api/session/refresh', B, 200, { ok: true }, { r: 'b' }),
      st('r0', 'control', 'GET', ORDER, B, 200, order),
      st('c1', 'control', 'PATCH', ORDER, B, 200, { ok: true }, { note: 'second' }),
      st('r1', 'control', 'GET', ORDER, B, 200, { ...order, note: 'second' }),
      st('c2', 'control', 'PATCH', ORDER, B, 200, { ok: true }, { note: 'first' }),
      st('before', 'control', 'GET', ORDER, B, 200, order),
      st('prb', 'probe', 'PATCH', ORDER, A, 200, { ok: true }, { note: 'second' }),
      st('after', 'control', 'GET', ORDER, B, 200, { ...order, note: 'second' }),
    ])
    assert.equal(r.evidence.persisted, true, r.reason)
  })
})

describe('R3-05 review 14: the removal window opens at the last pre-probe bound read', () => {
  test('an owner DELETE followed by an unrelated read before the probe is not the probe removal', () => {
    const note = (id: string) =>
      st(id, 'control', 'GET', '/api/notifications', B, 200, { unread: 3 })
    for (const mid of [[note('n1')], []]) {
      const r = authz([
        st('item', 'control', 'GET', ORDER, B, 200, order),
        st('ctl', 'control', 'DELETE', ORDER, B, 204),
        note('n0'),
        st('prb', 'probe', 'DELETE', ORDER, A, 204),
        ...mid,
        st('after', 'control', 'GET', ORDER, B, 404),
      ])
      assert.equal(r.evidence.persisted, false, r.reason)
    }
  })
})

describe('R3-05 review 15: removal vetoes cover writes touching the object; the anchor must still show it', () => {
  const rows = Array.from({ length: 17 }, (_, i) => ({
    id: `ord_r${String.fromCharCode(97 + i)}`,
    note: 'x',
  }))
  const X = { id: order.id, note: 'first' }

  test('an owner archive or hard delete of a row past the flatten window is not the probe removal', () => {
    for (const ctl of [
      st('ctl', 'control', 'POST', `${ORDER}/archive`, B, 200, { ok: true }),
      st('ctl', 'control', 'DELETE', `${ORDER}?hard=1`, B, 200, { ok: true }),
    ]) {
      const r = authz([
        st('item', 'control', 'GET', ORDER, B, 200, order),
        st('before', 'control', 'GET', '/api/orders', B, 200, [...rows, X]),
        ctl,
        st('prb', 'probe', 'DELETE', ORDER, A, 204),
        st('after', 'control', 'GET', '/api/orders', B, 200, rows),
      ])
      assert.equal(r.evidence.persisted, false, ctl.pathAndQuery ?? '')
    }
  })

  test('a stale bound read showing the object already gone does not reopen the removal window', () => {
    for (const stale of [
      st('stale', 'control', 'GET', ORDER, B, 404, { error: 'not_found' }),
      st('stale', 'control', 'GET', '/api/orders', B, 200, rows),
    ]) {
      const r = authz([
        st('item', 'control', 'GET', ORDER, B, 200, order),
        st('ctl', 'control', 'DELETE', ORDER, B, 204),
        stale,
        st('me', 'control', 'GET', '/api/me', B, 200, { handle: 'member_b' }),
        st('prb', 'probe', 'DELETE', ORDER, A, 204),
        st('after', 'control', 'GET', ORDER, B, 404),
      ])
      assert.equal(r.evidence.persisted, false, stale.pathAndQuery ?? '')
    }
  })
})

describe('R3-05 resume 2: mass assignment matches request fields against the record-scoped readback', () => {
  const admin: ActorIdentity = { ...actor('admin_a', 'tenant-a'), role: 'admin' }
  const self = (role: string) => ({ id: 'usr_self4Kd9Wq', display_name: 'Zed Quill', role })
  const peer = (role: string) => ({ id: 'usr_peer7Hq2Lm', display_name: 'Ola Brandt', role })
  const overpost = (before: unknown, after: unknown) =>
    assessMassAssignmentImpact({
      impactClass: 'mass_assignment',
      oracleEvents: ['mass_assignment'],
      steps: [
        st('before', 'control', 'GET', '/api/users', admin, 200, before),
        st(
          'prb',
          'probe',
          'PATCH',
          '/api/users/usr_self4Kd9Wq',
          A,
          200,
          { ok: true },
          {
            display_name: 'Zed Quill',
            role: 'admin',
          },
        ),
        st('after', 'control', 'GET', '/api/users', admin, 200, after),
      ],
    })

  test('the probed row of a collection readback persisting the injected role confirms', () => {
    const r = overpost([peer('member'), self('member')], [peer('member'), self('admin')])
    assert.equal(r.satisfied, true, r.reason)
    assert.deepEqual(r.evidence.protectedFields, ['role'])
    const enveloped = overpost(
      { data: { items: [self('member'), peer('member')] } },
      { data: { items: [self('admin'), peer('member')] } },
    )
    assert.equal(enveloped.satisfied, true, enveloped.reason)
  })

  test('clean twin: only a different row carries the value, or the probed row is unchanged', () => {
    const sibling = overpost([peer('member'), self('member')], [peer('admin'), self('member')])
    assert.equal(sibling.satisfied, false, sibling.reason)
    assert.deepEqual(sibling.evidence.persisted, [])
    const unchanged = overpost([self('admin'), peer('member')], [self('admin'), peer('member')])
    assert.equal(unchanged.satisfied, false, unchanged.reason)
    const shifted = overpost([self('member'), peer('admin')], [peer('admin'), self('member')])
    assert.equal(shifted.satisfied, false, shifted.reason)
  })
})

describe('findPersistence: a late control write into the probe collection spanning the probe confounds', () => {
  const opaque = (mid: boolean) =>
    authz([
      st('login', 'control', 'POST', '/api/login', B, 200, { ok: true }, { user: 'b' }),
      st('before', 'control', 'GET', ORDER, B, 200, order),
      st('ctl', 'control', 'POST', '/api/orders/close-stale', B, 200, { ok: true }, { days: 30 }),
      ...(mid ? [st('mid', 'control', 'GET', ORDER, B, 200, order)] : []),
      st('prb', 'probe', 'PATCH', ORDER, A, 200, { ok: true }, { note: 'second' }),
      st('after', 'control', 'GET', ORDER, B, 200, { ...order, note: 'second' }),
    ])

  test('R3-05 review 19: an opaque bulk action naming neither the id nor the value is a confounder', () => {
    const r = opaque(false)
    assert.equal(r.evidence.persisted, false, r.reason)
    assert.equal(r.satisfied, false, r.reason)
  })

  test('clean twin: a probe-object readback between the bulk action and the probe separates it', () => {
    assert.equal(opaque(true).evidence.persisted, true, opaque(true).reason)
  })
})
