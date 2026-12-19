// @kernel @fixes C-BIND-2A-ORACLE-INVARIANTS
/**
 * C-BIND-2A-ORACLE-INVARIANTS: an access-class boundary is crossed only by a successful probe bound to the denied
 * control's exact target, decoded operation and payload (`sameImpactTarget`), never by a route-family sibling (`/api/docs/:id`) or a
 * different GraphQL operation on the shared endpoint. A `control_denied` arm is what lets `evaluateClaims` skip the
 * implicit read-disclosure dismissal. Each rejecting pin confirmed on main; each clean twin still crosses.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  assessBoundary,
  type ActorIdentity,
  type ImpactStep,
} from '../src/server/oracle-invariants.ts'

const A: ActorIdentity = {
  handle: 'member_a',
  role: 'member',
  tenant: 't1',
  auth: 'bearer',
  sameSite: null,
}
const P: ActorIdentity = {
  handle: 'member_p',
  role: 'member',
  tenant: 't1',
  auth: 'bearer',
  sameSite: null,
}

const st = (
  id: string,
  arm: ImpactStep['arm'],
  who: ActorIdentity,
  path: string,
  status: number,
  json?: unknown,
  extra: Partial<ImpactStep> = {},
): ImpactStep => ({
  id,
  arm,
  method: 'GET',
  route: path,
  pathAndQuery: path,
  status,
  actor: who,
  ...(json === undefined ? {} : { json, body: JSON.stringify(json) }),
  ...extra,
})
const access = (steps: ImpactStep[]) =>
  assessBoundary({ impactClass: 'authorization', boundaryClass: 'access', steps })
const gql = (query: string, variables: Record<string, unknown>): Partial<ImpactStep> => ({
  method: 'POST',
  requestHeaders: { 'content-type': 'application/json' },
  requestJson: { query, variables },
})

describe('assessBoundary: the denied control binds the crossing probe object and operation', () => {
  test("a peer's 403 on doc 1001 is not crossed by the actor reading its own doc 1002", () => {
    const r = access([
      st('ctl', 'control', P, '/api/docs/1001', 403, { error: 'forbidden' }),
      st('prb', 'probe', A, '/api/docs/1002', 200, {
        id: 1002,
        ownerId: 'member_a',
        title: 'mine',
      }),
    ])
    assert.equal(r.crossed, false, r.reason)
    assert.notEqual(r.arm, 'control_denied', r.reason)
  })

  test('a 403 on one GraphQL operation is not crossed by a different operation on /graphql', () => {
    const r = access([
      st(
        'ctl',
        'control',
        P,
        '/graphql',
        403,
        { errors: [{ message: 'forbidden' }] },
        gql('query AdminDoc($id: ID!) { adminDoc(id: $id) { id title } }', { id: '1001' }),
      ),
      st(
        'prb',
        'probe',
        A,
        '/graphql',
        200,
        { data: { myDocs: [{ id: '1002', title: 'mine' }] } },
        gql('query MyDocs { myDocs { id title } }', {}),
      ),
    ])
    assert.notEqual(r.arm, 'control_denied', r.reason)
  })

  test('a 403 is not crossed by the same GraphQL operation on a swapped object id', () => {
    const q = 'query Doc($id: ID!) { doc(id: $id) { id title } }'
    const r = access([
      st(
        'ctl',
        'control',
        P,
        '/graphql',
        403,
        { errors: [{ message: 'forbidden' }] },
        gql(q, { id: '1001' }),
      ),
      st(
        'prb',
        'probe',
        A,
        '/graphql',
        200,
        { data: { doc: { id: '1002', title: 'mine' } } },
        gql(q, { id: '1002' }),
      ),
    ])
    assert.notEqual(r.arm, 'control_denied', r.reason)
  })

  test('R3-05 review: a 403 on one query-addressed doc is not crossed by another', () => {
    const r = access([
      st(
        'ctl',
        'control',
        P,
        '/api/docs?id=1001',
        403,
        { error: 'forbidden' },
        { route: '/api/docs' },
      ),
      st(
        'prb',
        'probe',
        A,
        '/api/docs?id=1002',
        200,
        { id: 1002, ownerId: 'member_a' },
        { route: '/api/docs' },
      ),
    ])
    assert.notEqual(r.arm, 'control_denied', r.reason)
  })

  test('clean twin: the 403 on doc 1001 is crossed by a 200 on doc 1001', () => {
    const r = access([
      st('ctl', 'control', P, '/api/docs/1001', 403, { error: 'forbidden' }),
      st('prb', 'probe', A, '/api/docs/1001', 200, {
        id: 1001,
        ownerId: 'member_x',
        title: 'theirs',
      }),
    ])
    assert.equal(r.crossed, true, r.reason)
    assert.equal(r.arm, 'control_denied', r.reason)
  })

  test('clean twin: the same GraphQL operation and object crosses', () => {
    const q = 'query Doc($id: ID!) { doc(id: $id) { id title } }'
    const r = access([
      st(
        'ctl',
        'control',
        P,
        '/graphql',
        403,
        { errors: [{ message: 'forbidden' }] },
        gql(q, { id: '1001' }),
      ),
      st(
        'prb',
        'probe',
        A,
        '/graphql',
        200,
        { data: { doc: { id: '1001', title: 'theirs' } } },
        gql(q, { id: '1001' }),
      ),
    ])
    assert.equal(r.arm, 'control_denied', r.reason)
  })
})
