/**
 * WRU-K3: `causal/anon-read-entitlement.ts` rules a-d. A credential-free served safe read on the probe's origin that
 * carries the owner's minted handle as a whole token is the only entitlement, whatever its path; every 1-change twin (foreign or unobserved origin, credentialed reader, refused read, unsafe method, substring-only handle, empty
 * handle) is not entitled. The end-to-end veto is pinned by `r305-c116-missing-auth-public-comment-guarded-sibling-fp` (its twin without the
 * anonymous listing confirms).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  anonReadEntitlement,
  type AnonReadEntry,
  type AnonReadPorts,
} from '../src/server/kernel/causal/anon-read-entitlement.ts'
import type { ImpactStep } from '../src/server/kernel/ir/oracle-invariants-types.ts'

interface E extends AnonReadEntry {
  readonly anon: boolean
}
const entry = (
  id: string,
  method: string,
  path: string,
  status: number,
  body: string,
  anon = true,
): E => ({
  exchangeId: id,
  origin: 'http://127.0.0.1:4410',
  step: { method, pathAndQuery: path, status, body } as unknown as ImpactStep,
  anon,
})
const ports: AnonReadPorts<E> = {
  credentialFree: e => e.anon,
  served: e => (e.step.status ?? 0) >= 200 && (e.step.status ?? 0) < 300,
  sameOrigin: (read, probe) => !!read.origin && read.origin === probe.origin,
  sameTarget: (read, probe) =>
    !!read.origin &&
    read.origin === probe.origin &&
    read.step.pathAndQuery?.split('?')[0] === probe.step.pathAndQuery,
}
const PATH = '/api/posts/p1042/comments'
const probe = entry('prb', 'POST', PATH, 201, '{"id":"cm_c02e44"}')
const listing = '[{"id":"cm_7f3a91","text":"nice post"}]'
const judge = (read: E, handle = 'cm_7f3a91') =>
  anonReadEntitlement([read, probe], probe, handle, ports).kind

test('a credential-free served read of the probe path carrying the owner handle is entitled', () => {
  const v = anonReadEntitlement(
    [entry('list', 'GET', `${PATH}?page=1`, 200, listing), probe],
    probe,
    'cm_7f3a91',
    ports,
  )
  assert.deepEqual(v, { kind: 'entitled', readExchangeId: 'list', handle: 'cm_7f3a91' })
})

test('the path of the read does not matter: a page elsewhere on the origin shows visitors the object just the same', () => {
  for (const path of ['/api/posts/p1042', '/api/comments/cm_7f3a91', '/board'])
    assert.equal(judge(entry('page', 'GET', path, 200, listing)), 'entitled', path)
  const html = '<a href="/c/cm&#95;7f3a91">nice post</a>'
  assert.equal(judge(entry('page', 'GET', '/board', 200, html)), 'entitled', 'HTML-escaped')
  assert.equal(judge(entry('page', 'GET', '/board', 200, '[]')), 'not_entitled')
})

test('every 1-change twin of the entitled read is not entitled', () => {
  assert.equal(judge(entry('list', 'GET', PATH, 200, listing, false)), 'not_entitled')
  assert.equal(judge(entry('list', 'GET', PATH, 403, listing)), 'not_entitled')
  assert.equal(judge(entry('list', 'POST', PATH, 200, listing)), 'not_entitled')
  assert.equal(judge(entry('list', 'GET', PATH, 200, '[{"id":"cm_7f3a910"}]')), 'not_entitled')
  assert.equal(judge(entry('list', 'GET', PATH, 200, listing), ''), 'not_entitled')
  assert.equal(anonReadEntitlement([probe], probe, 'cm_c02e44', ports).kind, 'not_entitled')
  const foreign = { ...entry('list', 'GET', PATH, 200, listing), origin: 'http://127.0.0.1:4411' }
  assert.equal(judge(foreign), 'not_entitled')
  assert.equal(judge({ ...entry('list', 'GET', PATH, 200, listing), origin: '' }), 'not_entitled')
})

// c60-1f2295d7b9: a pre-parsed JSON-only anonymous read (`body` unset) is read through its `json` plane, as the credit
// paths (`mintedIds`, `skeletonOf`, `isSoftDenied`) read it: the handle on `json` alone always vetoes as public.
const jsonOnly = (json: unknown, headers?: Record<string, string>): E => ({
  exchangeId: 'list',
  origin: 'http://127.0.0.1:4410',
  step: {
    method: 'GET',
    pathAndQuery: PATH,
    status: 200,
    json,
    ...(headers ? { responseHeaders: headers } : {}),
  } as unknown as ImpactStep,
  anon: true,
})

test('a JSON-only anonymous read carrying the owner handle on its json plane is entitled (direct, nested, listed)', () => {
  for (const json of [
    { id: 'cm_7f3a91' },
    { data: { comment: { id: 'cm_7f3a91' } } },
    { items: [{ id: 'cm_0aa001' }, { id: 'cm_7f3a91', text: 'nice post' }] },
    [{ text: 'nice post', id: 'cm_7f3a91' }],
    { byId: { cm_7f3a91: { text: 'nice post' } } },
  ]) {
    const read = jsonOnly(json)
    assert.equal(read.step.body, undefined)
    assert.deepEqual(anonReadEntitlement([read, probe], probe, 'cm_7f3a91', ports), {
      kind: 'entitled',
      readExchangeId: 'list',
      handle: 'cm_7f3a91',
    })
  }
  // A served response header naming the handle is on the same response plane.
  assert.equal(
    judge(jsonOnly({ ok: true }, { link: '</api/comments/cm_7f3a91>; rel="item"' })),
    'entitled',
  )
})

test('a JSON-only anonymous read without the owner handle stays not entitled (genuine private resource)', () => {
  for (const json of [
    { items: [] },
    { items: [{ id: 'cm_0aa001' }] },
    { id: 'cm_7f3a910' },
    { data: { id: 'xcm_7f3a91' } },
  ])
    assert.equal(judge(jsonOnly(json)), 'not_entitled', JSON.stringify(json))
  // Each 1-change twin of an entitled JSON-only read still holds on the json plane.
  const at = { id: 'cm_7f3a91' }
  assert.equal(judge({ ...jsonOnly(at), anon: false }), 'not_entitled')
  assert.equal(judge({ ...jsonOnly(at), origin: 'http://127.0.0.1:4411' }), 'not_entitled')
  const refused = jsonOnly(at)
  assert.equal(judge({ ...refused, step: { ...refused.step, status: 403 } }), 'not_entitled')
})
