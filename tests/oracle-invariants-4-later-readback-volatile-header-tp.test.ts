/**
 * @kernel R3-05 (`recall-18b505debe`, bug-hunt d73a69b18): `laterReadbackReverts` vetoes a held mutation when a later
 * owner readback carries a removed `before` value. The header-plane check must not collide with volatile response
 * metadata (`Date`, `ETag`, request ids, rate-limit counters) that every response carries and that changes between
 * reads anyway: a short removed value (`41`) matching the later read's `Date` seconds is not the value reappearing.
 * A header counts only when the credited readback did not carry it at all, or when it reverted to the exact value the
 * `before` read carried. FP twins: a header newly carrying the removed value, or a state-reflecting header reverting to
 * its `before` value, still reject.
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
const rec = (title: string) => ({ id: 'it_5', title, owner: 'owner_a' })
const date = (sec: string) => `Thu, 24 Dec 2026 10:00:${sec} GMT`
const st = (
  id: string,
  arm: ImpactStep['arm'],
  method: string,
  who: ActorIdentity,
  headers: Record<string, string>,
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
  responseHeaders: { 'content-type': 'application/json', ...headers },
  json,
  body: JSON.stringify(json),
  ...(requestJson === undefined ? {} : { requestJson }),
})
const persisted = (steps: ImpactStep[]) => {
  const r = assessAuthorizationImpact({ impactClass: 'authorization', steps })
  return [r.evidence?.persisted, r.reason] as const
}
/** Owner before-read titled `41`, peer PATCH to `pwned`, credited owner readback; `h` sets per-step headers. */
const chain = (h: (id: 'before' | 'after' | 'later') => Record<string, string>) => [
  st('before', 'control', 'GET', OWNER, h('before'), rec('41')),
  st('prb', 'probe', 'PATCH', PEER, { date: date('40') }, { ok: true }, { title: 'pwned' }),
  st('after', 'control', 'GET', OWNER, h('after'), rec('pwned')),
  st('later', 'control', 'GET', OWNER, h('later'), rec('pwned')),
]
const SEC = { before: '39', after: '40', later: '41' } as const

describe('laterReadbackReverts: volatile response metadata never vetoes a held mutation', () => {
  test('TP: a later Date header whose seconds equal the removed value keeps confirming', () => {
    const [ok, why] = persisted(chain(k => ({ date: date(SEC[k]) })))
    assert.equal(ok, true, why)
  })

  test('TP: a rotating ETag, request id and rate-limit counter carrying the value keep confirming', () => {
    const meta = {
      before: ['"a1"', 'r-39', '43'],
      after: ['"b2"', 'r-40', '42'],
      later: ['"c41"', 'r-41', '41'],
    }
    const [ok, why] = persisted(
      chain(k => {
        const [etag, rid, left] = meta[k]
        return { etag, 'x-request-id': rid, 'x-ratelimit-remaining': left, date: date(SEC[k]) }
      }),
    )
    assert.equal(ok, true, why)
  })

  test('FP: a header the credited readback never carried newly carrying the removed value rejects', () => {
    const [ok] = persisted(
      chain(k => ({ date: date(SEC[k]), ...(k === 'later' ? { 'x-item-title': '41' } : {}) })),
    )
    assert.equal(ok, false)
  })

  test('FP: a state-reflecting header reverting to its exact before value rejects', () => {
    const title = { before: '41', after: 'pwned', later: '41' } as const
    const [ok] = persisted(chain(k => ({ date: date(SEC[k]), 'X-Item-Title': title[k] })))
    assert.equal(ok, false)
  })

  test('FP: an unrecorded later header plane still fails closed', () => {
    const steps = chain(k => ({ date: date(SEC[k]) }))
    steps[3] = { ...steps[3]!, responseHeaders: null }
    assert.equal(persisted(steps)[0], false)
  })
})

/**
 * Proof 9 (P1 candidate, `over-veto`): a short removed scalar (`25`) collides with the later read's `Date` seconds on a
 * read that still holds the mutation. Clean twins: the later read serves the old value again at the changed path, or a
 * header the credited readback never carried newly carries exactly the removed value.
 */
describe('findPersistence: a later held readback whose Date header carries the removed scalar', () => {
  const qty = (quantity: number) => ({ id: 'it_5', sku: 'widget', quantity, owner: 'owner_a' })
  const at = (sec: string) => ({ date: `Thu, 24 Dec 2026 12:47:${sec} GMT` })
  const qtyChain = [
    st('before', 'control', 'GET', OWNER, at('03'), qty(25)),
    st('prb', 'probe', 'PATCH', PEER, at('07'), { ok: true }, { quantity: 99 }),
    st('after', 'control', 'GET', OWNER, at('11'), qty(99)),
  ]

  test('baseline: the PATCH chain with no later read confirms', () => {
    assert.equal(persisted(qtyChain)[0], true)
  })

  test('control: the same held later read with Date seconds :26 keeps the mutation', () => {
    const [ok, why] = persisted([
      ...qtyChain,
      st('later', 'control', 'GET', OWNER, at('26'), qty(99)),
    ])
    assert.equal(ok, true, why)
  })

  test('TP twin: a later owner read still serving quantity 99 (Date seconds :25) keeps the mutation', () => {
    const [ok, why] = persisted([
      ...qtyChain,
      st('later', 'control', 'GET', OWNER, at('25'), qty(99)),
    ])
    assert.equal(ok, true, why)
  })

  test('clean twin: a later owner read serving quantity 25 again rejects', () => {
    const [ok, why] = persisted([
      ...qtyChain,
      st('later', 'control', 'GET', OWNER, at('26'), qty(25)),
    ])
    assert.equal(ok, false, why)
  })

  test('clean twin: a later held read whose new header value is exactly the removed 25 rejects', () => {
    const later = st('later', 'control', 'GET', OWNER, { ...at('26'), 'x-quantity': '25' }, qty(99))
    assert.equal(persisted([...qtyChain, later])[0], false)
  })
})
