/**
 * WRU-K3: `causal/anon-read-entitlement.ts` rules a-d. A credential-free served safe read of the probe's own path that
 * carries the owner's minted handle as a whole token is the only entitlement; every 1-change twin (sibling path,
 * foreign or unobserved origin, credentialed reader, refused read, unsafe method, substring-only handle, empty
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

test('every 1-change twin of the entitled read is not entitled', () => {
  assert.equal(judge(entry('list', 'GET', '/api/posts/p1042', 200, listing)), 'not_entitled')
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
