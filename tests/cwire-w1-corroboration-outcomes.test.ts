/**
 * The Tier 2 / Tier 3 corroboration readers classify a recorded exchange through the one canonical outcome fold
 * (`protocol/wire-outcome.ts`), rung 1, unmocked: a write bounced to a login sink or a canonical path landed nothing,
 * its Post-Redirect-Get twin did; an anonymous REST record beside a refusal member is public, a bare refusal is not.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  authorityFlipsOf,
  type AuthorityRow,
} from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { CANONICAL_UNIVERSE } from '../src/server/core/ids/exchange-universe.ts'
import { thinWireEffectOf } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import {
  restrictingPeerDenials,
  servesAnonymously,
} from '../src/server/verify/policy-corroboration/wire-facts.ts'
import type { KisFact } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { exportSnapshotOf } from './fixtures/c111-open-by-design/timestamped-export-twin.ts'
import { WIRE_ONLY } from './helpers/review-offer.ts'

const ORIGIN = 'http://app-a.test'
const fact = (over: Partial<KisFact>): KisFact => ({
  exchangeId: 'probe',
  seq: 1,
  origin: ORIGIN,
  method: 'POST',
  path: '/items',
  requestHeaders: { 'content-type': 'application/json' },
  status: 200,
  actorPersona: 'member_a',
  actorTenant: 't-a',
  actorRole: 'member',
  isAnonymous: false,
  ...over,
})

describe('a redirected write probe', () => {
  const settle = (status: number, location: string | null, over: Partial<KisFact> = {}): string => {
    const responseHeaders: Record<string, string> = location === null ? {} : { location }
    const probe = fact({ status, responseHeaders, requestBody: '{"name":"a"}', ...over })
    const s = thinWireEffectOf(exportSnapshotOf([probe], probe.exchangeId), WIRE_ONLY)
    return s.kind === 'refused' ? s.reason : s.kind
  }

  test('TP: a same-origin Post-Redirect-Get stays reviewable from source', () => {
    for (const status of [302, 303])
      for (const location of ['/items/42', `${ORIGIN}/items/42`, '/items?saved=1'])
        assert.equal(settle(status, location), 'source_only', `${status} ${location}`)
    assert.equal(settle(303, '/items?tab=2', { query: { tab: '1' } }), 'source_only')
    for (const status of [200, 201, 202, 204, 207])
      assert.equal(settle(status, null), 'source_only', `${status}`)
  })

  test('clean twin: a login bounce, a canonical-path move or a cross-origin hop landed nothing', () => {
    for (const location of ['/login?next=/items/42', '/items/', 'http://other.test/items/42', null])
      assert.equal(settle(302, location), 'probe_not_served', String(location))
    assert.equal(settle(302, '/items/?tab=1', { query: { tab: '1' } }), 'probe_not_served')
    assert.equal(settle(307, '/items/42'), 'probe_not_served')
  })
})

describe('an anonymous REST answer carrying a refusal member', () => {
  const anon = (body: unknown): boolean =>
    servesAnonymously(
      fact({
        method: 'GET',
        path: '/items/7',
        actorPersona: null,
        isAnonymous: true,
        responseHeaders: { 'content-type': 'application/json' },
        responseBody: JSON.stringify(body),
      }),
    )

  test('clean twin: a record served beside the refusal is public', () => {
    assert.equal(anon({ id: 7, title: 'roadmap', error: { code: 'FORBIDDEN' } }), true)
    assert.equal(anon({ id: 7, title: 'roadmap' }), true)
  })

  test('TP: a refusal alone serves nothing, so it vetoes no lead', () => {
    assert.equal(anon({ error: { code: 'FORBIDDEN' } }), false)
  })
})

test('a peer login redirect is an authentication guard, a wire 401 / 403 restricts', () => {
  const read = { method: 'GET', path: '/items/7', responseBody: '{"id":7}' }
  const denials = (status: number, responseHeaders: Record<string, string> = {}): number => {
    const peer = fact({ ...read, exchangeId: 'peer', seq: 0, actorPersona: 'member_b', status })
    const probe = fact(read)
    const facts = [{ ...peer, responseHeaders }, probe]
    return restrictingPeerDenials(exportSnapshotOf(facts, 'probe'), probe).length
  }
  assert.deepEqual(
    [401, 403].map(status => denials(status)),
    [1, 1],
  )
  assert.equal(denials(302, { location: '/login' }), 0)
  assert.deepEqual(
    [404, 409, 422].map(status => denials(status)),
    [0, 0, 0],
  )
})

test('authority flips: 403 / 2xx moves the policy line, 404 -> 2xx one target; 401 and 410 speak for neither', () => {
  const row = (method: string, status: number, personaHandle: string): AuthorityRow => ({
    origin: ORIGIN,
    method,
    pathAndQuery: method === 'GET' ? '/items/7' : '/members',
    personaHandle,
    status,
    forkId: CANONICAL_UNIVERSE,
  })
  const reach = (before: number, write: number, after: number): string | undefined =>
    authorityFlipsOf([
      row('GET', before, 'member_a'),
      row('POST', write, 'admin_a'),
      row('GET', after, 'member_a'),
    ])[0]?.reach
  // A status-only write row keeps every redirect as one that may have landed.
  for (const write of [200, 207, 302]) assert.equal(reach(403, write, 200), 'resource_family')
  assert.equal(reach(200, 200, 403), 'resource_family')
  assert.equal(reach(404, 200, 200), 'exact_target')
  assert.equal(reach(200, 200, 404), undefined)
  for (const before of [401, 410]) assert.equal(reach(before, 200, 200), undefined, `${before}`)
  for (const write of [403, 500]) assert.equal(reach(403, write, 200), undefined, `${write}`)
})
