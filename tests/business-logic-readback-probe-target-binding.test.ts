// @kernel @fixes BH80
/**
 * BH80: the business-logic before/after pair goes through findPersistence's probe-target-bound selection
 * (`probeReadbackPair`), and a removal readback is chosen by reader as well as object. A pair of reads of a sibling
 * object, changed by a cited non-probe write, is not the probe's persisted impact even when an equal-rank peer control
 * was denied the probe's exact request; an unrelated target's unchanged pair never hides the probe object's delta; a
 * removal readback by a reader who never saw the object never displaces a later same-reader removal witness.
 * Clean twins keep the probe object's own readback confirming.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  assessAuthorizationImpact,
  assessBusinessLogicImpact,
  type ActorIdentity,
  type ImpactStep,
} from '../src/server/oracle-invariants.ts'

const actor = (handle: string, tenant = 'tenant-a'): ActorIdentity => ({
  handle,
  role: 'member',
  tenant,
  auth: 'bearer',
  sameSite: null,
})
const PROBER = actor('member_a')
const PEER = actor('member_a2')
const VICTIM = actor('member_b', 'tenant-b')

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
    route: path,
    pathAndQuery: path,
    status,
    actor: who,
    ...(json === undefined ? {} : { json, body: JSON.stringify(json) }),
    ...(requestJson === undefined ? {} : { requestJson }),
  }
}

const ONE = '/api/orders/ord_11111111'
const TWO = '/api/orders/ord_22222222'
const body = { status: 'shipped' }
const peerDenied = st('peer', 'control', 'PATCH', ONE, PEER, 403, { error: 'forbidden' }, body)
const probe = st('prb', 'probe', 'PATCH', ONE, PROBER, 200, { ok: true }, body)
const order = (id: string, status: string) => ({ id, status })
// QA-7D9F4030B (n8): the peer denial is a boundary only on an object another principal minted.
const peerMint = st(
  'mint',
  'setup',
  'POST',
  '/api/orders',
  PEER,
  201,
  order('ord_11111111', 'pending'),
)

describe('assessBusinessLogicImpact: boundary exit binds the readback pair to the probe target', () => {
  test('sibling-object reads changed by a cited non-probe write are not the probe impact', () => {
    const r = assessBusinessLogicImpact({
      impactClass: 'business_logic',
      steps: [
        peerDenied,
        st('before2', 'control', 'GET', TWO, PROBER, 200, order('ord_22222222', 'pending')),
        probe,
        st('other', 'control', 'PATCH', TWO, PEER, 200, { ok: true }, body),
        st('after2', 'control', 'GET', TWO, PROBER, 200, order('ord_22222222', 'shipped')),
      ],
    })
    assert.equal(r.satisfied, false, `ord_11111111 was never read back: ${r.reason}`)
  })

  test('a cited non-probe write inside the probe-object window confounds the boundary exit', () => {
    const r = assessBusinessLogicImpact({
      impactClass: 'business_logic',
      steps: [
        peerDenied,
        st('before1', 'control', 'GET', ONE, PROBER, 200, order('ord_11111111', 'pending')),
        probe,
        st('other', 'control', 'PATCH', TWO, PEER, 200, { ok: true }, body),
        st('after1', 'control', 'GET', ONE, PROBER, 200, order('ord_11111111', 'shipped')),
      ],
    })
    assert.equal(r.satisfied, false, r.reason)
  })

  test('clean twin: the probe object is read before and after and shows the sent value', () => {
    const r = assessBusinessLogicImpact({
      impactClass: 'business_logic',
      steps: [
        peerMint,
        peerDenied,
        st('before1', 'control', 'GET', ONE, PROBER, 200, order('ord_11111111', 'pending')),
        probe,
        st('after1', 'control', 'GET', ONE, PROBER, 200, order('ord_11111111', 'shipped')),
      ],
    })
    assert.equal(r.evidence.boundary, true, r.reason)
    assert.equal(r.satisfied, true, r.reason)
  })
})

describe('assessBusinessLogicImpact: a bound collection pair diffs only the probe row (R3-05 review 5)', () => {
  const list = (a: string, b: string) => [order('ord_11111111', a), order('ord_22222222', b)]
  const run = (after: unknown) =>
    assessBusinessLogicImpact({
      impactClass: 'business_logic',
      steps: [
        peerMint,
        peerDenied,
        st('before', 'control', 'GET', '/api/orders', PROBER, 200, list('pending', 'pending')),
        probe,
        st('after', 'control', 'GET', '/api/orders', PROBER, 200, after),
      ],
    })

  test('a sibling row moving to the sent value is not the probe impact', () => {
    const r = run(list('pending', 'shipped'))
    assert.equal(r.evidence.persisted, false, r.reason)
    assert.equal(r.satisfied, false, r.reason)
  })

  test('clean twin: the probe row itself moving to the sent value confirms', () => {
    const r = run(list('shipped', 'pending'))
    assert.deepEqual(r.evidence.changedFields, ['status'], r.reason)
    assert.equal(r.satisfied, true, r.reason)
  })

  // R3-05 review 6: the row view's body-token text is the row's values, never its flattened `a.b` key paths.
  test('a sent value naming the moved field key path never attributes the probe row delta', () => {
    const req = { note: 'ship.addr' },
      row = (addr: string) => [
        { id: 'ord_11111111', status: 'pending', ship: { addr } },
        { id: 'ord_22222222', status: 'pending', ship: { addr: 'Pine Rd 4' } },
      ],
      steps = (path: string, view: (addr: string) => unknown) => [
        st('peer', 'control', 'PATCH', ONE, PEER, 403, { error: 'forbidden' }, req),
        st('before', 'control', 'GET', path, PROBER, 200, view('Elm St 1')),
        st('prb', 'probe', 'PATCH', ONE, PROBER, 200, { ok: true }, req),
        st('after', 'control', 'GET', path, PROBER, 200, view('Oak Ave 9')),
      ]
    for (const [path, view] of [
      ['/api/orders', row],
      [ONE, (addr: string) => row(addr)[0]],
    ] as const) {
      const r = assessBusinessLogicImpact({
        impactClass: 'business_logic',
        steps: steps(path, view),
      })
      assert.deepEqual(r.evidence.changedFields, ['ship.addr'], `${path}: ${r.reason}`)
      assert.equal(r.satisfied, false, `${path}: no field carries a sent value: ${r.reason}`)
    }
  })
})

describe('assessBusinessLogicImpact: an unrelated target pair never hides the probe object delta', () => {
  test('the probe object read pair is chosen over an unchanged /me pair', () => {
    const me = { id: 'usr_aaaaaaaa', name: 'member a' }
    const r = assessBusinessLogicImpact({
      impactClass: 'business_logic',
      oracleEvents: ['invariant_violation'],
      steps: [
        st('before1', 'control', 'GET', ONE, PROBER, 200, order('ord_11111111', 'pending')),
        st('me1', 'control', 'GET', '/api/me', PROBER, 200, me),
        probe,
        st('me2', 'control', 'GET', '/api/me', PROBER, 200, me),
        st('after1', 'control', 'GET', ONE, PROBER, 200, order('ord_11111111', 'shipped')),
      ],
    })
    assert.deepEqual(r.evidence.changedFields, ['status'], r.reason)
    assert.equal(r.evidence.persisted, true, r.reason)
    assert.equal(r.satisfied, true, r.reason)
  })
})

describe('findPersistence: the removal readback is chosen by reader as well as object', () => {
  const ITEM = '/api/items/it_5'
  // c60-9cadf70954: the record names its owner (host provenance); a removal readback pair alone binds none.
  const record = { id: 'it_5', title: 'victim record', owner: 'member_b' }
  const notFound = { error: 'not_found' }
  const authz = (steps: ImpactStep[]) =>
    assessAuthorizationImpact({ impactClass: 'authorization', steps })

  test('an unseen-reader 404 first does not displace the victim’s own 200-then-404 witness', () => {
    const r = authz([
      st('victim_before', 'control', 'GET', ITEM, VICTIM, 200, record),
      st('prb', 'probe', 'DELETE', ITEM, PROBER, 204),
      st('own_after', 'control', 'GET', ITEM, PROBER, 404, notFound),
      st('victim_after', 'control', 'GET', ITEM, VICTIM, 404, notFound),
    ])
    assert.equal(r.evidence.persisted, true, r.reason)
    assert.equal(r.satisfied, true, r.reason)
  })

  test('an unseen-reader 404 never brackets a confounder: an access-loss write before the owner 404 vetoes', () => {
    const r = authz([
      st('victim_before', 'control', 'GET', ITEM, VICTIM, 200, record),
      st('prb', 'probe', 'DELETE', ITEM, PROBER, 204),
      st('own_after', 'control', 'GET', ITEM, PROBER, 404, notFound),
      st('leave', 'control', 'POST', '/api/memberships/leave', VICTIM, 200, { ok: true }),
      st('victim_after', 'control', 'GET', ITEM, VICTIM, 404, notFound),
    ])
    assert.equal(r.satisfied, false, r.reason)
  })

  test('rejecting twin: only the unseen reader reads back, so no removal is witnessed', () => {
    const r = authz([
      st('victim_before', 'control', 'GET', ITEM, VICTIM, 200, record),
      st('prb', 'probe', 'DELETE', ITEM, PROBER, 204),
      st('own_after', 'control', 'GET', ITEM, PROBER, 404, notFound),
    ])
    assert.equal(r.evidence.persisted, false, r.reason)
  })

  test('rejecting twin: a later read still serving the object vetoes the witnessed 404', () => {
    const r = authz([
      st('victim_before', 'control', 'GET', ITEM, VICTIM, 200, record),
      st('prb', 'probe', 'DELETE', ITEM, PROBER, 204),
      st('own_after', 'control', 'GET', ITEM, PROBER, 404, notFound),
      st('victim_after', 'control', 'GET', ITEM, VICTIM, 404, notFound),
      st('victim_again', 'control', 'GET', ITEM, VICTIM, 200, record),
    ])
    assert.equal(r.evidence.persisted, false, r.reason)
  })
})

describe('readBindsProbe: only a path-addressed action names the object it acts on (R3-05 review)', () => {
  const A2 = actor('member_a2')
  const OWNER = actor('member_b', 'tenant-b')
  const note = (id: string, archived: boolean, extra: object = {}) => ({ id, archived, ...extra })
  const authz = (steps: ImpactStep[]) =>
    assessAuthorizationImpact({ impactClass: 'authorization', resourceTenant: 'tenant-b', steps })

  test("a second query value naming the prober's own object never binds it", () => {
    const act = '/api/notes/archive?id=nt_V7k2&into=nt_M9q4'
    const r = authz([
      st('peer', 'control', 'POST', act, A2, 403, { error: 'forbidden' }),
      st('v_before', 'control', 'GET', '/api/notes/nt_V7k2', OWNER, 200, note('nt_V7k2', false)),
      st(
        'm_before',
        'control',
        'GET',
        '/api/notes/nt_M9q4',
        PROBER,
        200,
        note('nt_M9q4', false, { count: 0 }),
      ),
      st('prb', 'probe', 'POST', act, PROBER, 200, { ok: true }),
      st(
        'm_after',
        'control',
        'GET',
        '/api/notes/nt_M9q4',
        PROBER,
        200,
        note('nt_M9q4', false, { count: 1 }),
      ),
      st('v_after', 'control', 'GET', '/api/notes/nt_V7k2', OWNER, 200, note('nt_V7k2', false)),
    ])
    assert.equal(r.satisfied, false, r.reason)
  })

  test('a sole query value with a body naming another object never binds the query object', () => {
    const act = '/api/notes/archive?id=nt_M9q4'
    const r = authz([
      st('peer', 'control', 'POST', act, A2, 403, { error: 'forbidden' }, { source: 'nt_V7k2' }),
      st('v_before', 'control', 'GET', '/api/notes/nt_V7k2', OWNER, 200, note('nt_V7k2', false)),
      st(
        'm_before',
        'control',
        'GET',
        '/api/notes/nt_M9q4',
        PROBER,
        200,
        note('nt_M9q4', false, { count: 0 }),
      ),
      st('prb', 'probe', 'POST', act, PROBER, 200, { ok: true }, { source: 'nt_V7k2' }),
      st(
        'm_after',
        'control',
        'GET',
        '/api/notes/nt_M9q4',
        PROBER,
        200,
        note('nt_M9q4', false, { count: 1 }),
      ),
      st('v_after', 'control', 'GET', '/api/notes/nt_V7k2', OWNER, 200, note('nt_V7k2', false)),
    ])
    assert.equal(r.satisfied, false, r.reason)
  })

  test('clean twin: a path-addressed action read back through its collection row confirms', () => {
    const act = '/api/notes/nt_V7k2/archive'
    const list = (a: boolean) => ({ items: [note('nt_V7k2', a), note('nt_S3h8', false)] })
    const r = authz([
      st('peer', 'control', 'POST', act, A2, 403, { error: 'forbidden' }),
      st('v_before', 'control', 'GET', '/api/notes', OWNER, 200, list(false)),
      st('prb', 'probe', 'POST', act, PROBER, 200, { ok: true }),
      st('v_after', 'control', 'GET', '/api/notes', OWNER, 200, list(true)),
    ])
    assert.equal(r.satisfied, true, r.reason)
  })
})
