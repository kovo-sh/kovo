/**
 * Same-principal object swap over a query-addressed object id: a persona denied on one query-addressed object and then
 * served another is a sibling read, not a crossed boundary. The swap check must read every wire copy of a repeated id key
 * (a first-wins server acts on the first copy) and the percent-decoded key name (`i%64` is `id` on the server), or
 * `assessAuthorizationImpact` keeps the denied control as a boundary denial. The clean twin (same id on both arms)
 * still counts as a boundary denial. An undecodable or `?`/`;`-ambiguous query fails closed (the veto fires).
 * QA 7d9f4030b n6 (`plans/QA-7D9F4030B-REFLECTION-QUERY-KEYS.md`).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  assessAuthorizationImpact,
  type ActorIdentity,
  type ImpactStep,
} from '../src/server/oracle-invariants.ts'
import {
  hasTraversalOrSeparatorDifferential,
  normalizeRequestCarrier,
  swapsQueryObjectId,
} from '../src/server/proof-kernel/reflection.ts'

const A: ActorIdentity = {
  handle: 'member_a',
  role: 'member',
  tenant: 't1',
  auth: 'bearer',
  sameSite: null,
}

const st = (
  id: string,
  arm: ImpactStep['arm'],
  path: string,
  status: number,
  json: unknown,
): ImpactStep => ({
  id,
  arm,
  method: 'GET',
  route: '/api/keys',
  pathAndQuery: path,
  status,
  actor: A,
  json,
  body: JSON.stringify(json),
})

const served = { id: 'k_bbbb2222', label: 'deploy key', scope: 'read' }
const boundaryDenied = (controlPath: string, probePath: string): boolean =>
  assessAuthorizationImpact({
    impactClass: 'authorization',
    steps: [
      st('ctl', 'control', controlPath, 403, { error: 'forbidden' }),
      st('prb', 'probe', probePath, 200, served),
    ],
  }).evidence.boundaryControlDenied

describe('swapsQueryObjectId reads every wire copy and the decoded key name', () => {
  test('a repeated id key whose first copy differs is a swap', () => {
    assert.equal(
      swapsQueryObjectId('/api/keys?id=k_aaaa1111&id=k_bbbb2222', '/api/keys?id=k_bbbb2222'),
      true,
    )
  })
  test('a percent-encoded id key carrying another object is a swap', () => {
    assert.equal(swapsQueryObjectId('/api/keys?i%64=k_aaaa1111', '/api/keys?id=k_bbbb2222'), true)
  })
  test('clean twin: one id, same value on both requests is no swap', () => {
    assert.equal(swapsQueryObjectId('/api/keys?id=k_bbbb2222', '/api/keys?id=k_bbbb2222'), false)
  })
  test('a repeated id key with one value on both requests is no swap', () => {
    assert.equal(
      swapsQueryObjectId('/api/keys?id=k_bbbb2222&id=k_bbbb2222', '/api/keys?i%64=k_bbbb2222'),
      false,
    )
  })
  test('an undecodable or second-delimiter query fails closed (veto fires)', () => {
    assert.equal(swapsQueryObjectId('/api/keys?id=%E0%A4', '/api/keys?id=k_bbbb2222'), true)
    assert.equal(
      swapsQueryObjectId('/api/keys?id=k_bbbb2222;id=x', '/api/keys?id=k_bbbb2222'),
      true,
    )
  })
  test('a raw plus vs an encoded space is a swap under the literal-plus reading', () => {
    assert.equal(swapsQueryObjectId('/api/keys?id=k+b', '/api/keys?id=k%20b'), true)
    assert.equal(swapsQueryObjectId('/api/keys?id=k+b', '/api/keys?id=k%2Bb'), true)
    assert.equal(swapsQueryObjectId('/api/keys?id=k+b', '/api/keys?id=k+b'), false)
  })
  test('clean twin: non-id keys differing is no swap', () => {
    assert.equal(swapsQueryObjectId('/api/keys?page=1&id=k_b', '/api/keys?page=2&id=k_b'), false)
  })
  test('clean twin: one id, different values is a swap', () => {
    assert.equal(swapsQueryObjectId('/api/keys?id=k_aaaa1111', '/api/keys?id=k_bbbb2222'), true)
  })
})

describe('assessAuthorizationImpact: same-principal sibling swap is not a boundary denial', () => {
  test('control ?id=A&id=B denied, probe ?id=B served: not a boundary denial', () => {
    assert.equal(
      boundaryDenied('/api/keys?id=k_aaaa1111&id=k_bbbb2222', '/api/keys?id=k_bbbb2222'),
      false,
    )
  })
  test('control ?i%64=A denied, probe ?id=B served: not a boundary denial', () => {
    assert.equal(boundaryDenied('/api/keys?i%64=k_aaaa1111', '/api/keys?id=k_bbbb2222'), false)
  })
  test('clean twin: control ?id=A denied, probe ?id=B served: not a boundary denial', () => {
    assert.equal(boundaryDenied('/api/keys?id=k_aaaa1111', '/api/keys?id=k_bbbb2222'), false)
  })
  test('control ?id=k+b denied, probe ?id=k%20b served: not a boundary denial', () => {
    assert.equal(boundaryDenied('/api/keys?id=k+b', '/api/keys?id=k%20b'), false)
  })
  test('clean twin: control ?id=B denied, probe ?id=B served: boundary denial stands', () => {
    assert.equal(boundaryDenied('/api/keys?id=k_bbbb2222', '/api/keys?id=k_bbbb2222'), true)
  })
})

// R3-05 `c60-bb7de2f812`: the carrier's `params` / `wireParams` have a null prototype. A plain `{}` lost a decoded
// `__proto__` query name to the inherited setter (the traversal diff never saw it) and read an unsent `constructor` as
// the inherited `Object` function (`.slice` threw on the absent arm).
describe('normalizeRequestCarrier: Object.prototype-named query keys round-trip', () => {
  const carrier = (pathAndQuery: string) => normalizeRequestCarrier({ pathAndQuery })
  test('a __proto__ query name stays an own key of params and wireParams', () => {
    const c = carrier('/files?__proto__=a.txt')
    assert.deepEqual(Object.keys(c.wireParams), ['__proto__'])
    assert.equal(Object.hasOwn(c.params, '__proto__'), true)
    assert.deepEqual(c.wireParams['__proto__'], ['a.txt'])
  })
  test('a __proto__ traversal differential is seen (clean twin: same value is none)', () => {
    const ctl = carrier('/files?__proto__=a.txt')
    assert.equal(
      hasTraversalOrSeparatorDifferential(ctl, carrier('/files?__proto__=..%2F..%2Fx')),
      true,
    )
    assert.equal(hasTraversalOrSeparatorDifferential(ctl, carrier('/files?__proto__=a.txt')), false)
  })
  test('a constructor key sent on one arm only never throws and reads the absent arm as empty', () => {
    assert.equal(Object.hasOwn(carrier('/files').wireParams, 'constructor'), false)
    assert.equal(carrier('/files').wireParams['constructor'], undefined)
    assert.equal(normalizeRequestCarrier('plain').wireParams['constructor'], undefined)
    assert.equal(
      hasTraversalOrSeparatorDifferential(carrier('/files?constructor=a.txt'), carrier('/files')),
      false,
    )
    assert.equal(
      hasTraversalOrSeparatorDifferential(carrier('/files'), carrier('/files?constructor=..%2Fx')),
      true,
    )
  })
})
