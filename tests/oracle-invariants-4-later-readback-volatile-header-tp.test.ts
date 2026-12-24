/**
 * @kernel Proof (P1 candidate 9, `over-veto`): `laterReadbackReverts` searches each removed `before` scalar as a raw
 * substring over a later owner read's body AND every response header. A short removed value (`25`) collides with
 * volatile metadata (the `Date` seconds) on a later read that still holds the mutation, vetoing a genuine
 * cross-tenant PATCH. Clean twin: the later read serves the old value again at the changed path and must reject.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  assessAuthorizationImpact,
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
const OWNER = actor('owner_a', 'tenant-a')
const PEER = actor('member_b', 'tenant-b')
const ITEM = '/api/items/it_5'
const rec = (quantity: number) => ({ id: 'it_5', sku: 'widget', quantity, owner: 'owner_a' })
const st = (
  id: string,
  arm: ImpactStep['arm'],
  method: string,
  who: ActorIdentity,
  date: string,
  json: unknown,
  requestJson?: unknown,
): ImpactStep => ({
  id,
  arm,
  method,
  route: ITEM,
  pathAndQuery: ITEM,
  status: 200,
  actor: who,
  responseHeaders: {
    'content-type': 'application/json',
    date: `Thu, 24 Dec 2026 12:47:${date} GMT`,
  },
  json,
  body: JSON.stringify(json),
  ...(requestJson === undefined ? {} : { requestJson }),
})
const authz = (steps: ImpactStep[]) =>
  assessAuthorizationImpact({ impactClass: 'authorization', steps })
const chain = [
  st('before', 'control', 'GET', OWNER, '03', rec(25)),
  st('prb', 'probe', 'PATCH', PEER, '07', { ok: true }, { quantity: 99 }),
  st('after', 'control', 'GET', OWNER, '11', rec(99)),
]

describe('findPersistence: a later held readback whose Date header carries the removed scalar', () => {
  test('baseline: the PATCH chain with no later read confirms', () => {
    assert.equal(authz(chain).evidence?.persisted, true)
  })

  test('control: the same held later read with Date seconds :26 keeps the mutation', () => {
    const r = authz([...chain, st('later', 'control', 'GET', OWNER, '26', rec(99))])
    assert.equal(r.evidence?.persisted, true, r.reason)
  })

  test('TP twin: a later owner read still serving quantity 99 (Date seconds :25) keeps the mutation', () => {
    const r = authz([...chain, st('later', 'control', 'GET', OWNER, '25', rec(99))])
    assert.equal(r.evidence?.persisted, true, r.reason)
  })

  test('clean twin: a later owner read serving quantity 25 again rejects', () => {
    const r = authz([...chain, st('later', 'control', 'GET', OWNER, '26', rec(25))])
    assert.equal(r.evidence?.persisted, false, r.reason)
  })
})

describe('findPersistence: a whole response header value still carries a removed scalar', () => {
  test('clean twin: a later held read whose own header value is exactly the removed 25 rejects', () => {
    const later = st('later', 'control', 'GET', OWNER, '26', rec(99))
    const r = authz([
      ...chain,
      { ...later, responseHeaders: { ...later.responseHeaders, 'x-quantity': '25' } },
    ])
    assert.equal(r.evidence?.persisted, false, r.reason)
  })
})
