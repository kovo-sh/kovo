// @kernel
/**
 * c60-8b0e09c90d (QA fdafcba4b): `requestJsonOf` read `ScopeCustody.request().json`, the sealed custody view's
 * last-wins `JSON.parse` fold. A grant body repeating a key (`visibility` public, then private) folded to the private
 * reading, so the DELETE exemption treated a possibly-public grant as a plain revocation and the window did not veto.
 * `opaqueRequest` now reads a sealed JSON body that repeats a key as opaque (two readings): public intent, veto.
 * - FP (fail closed): either key order, nested too, vetoes.
 * - TP (clean twin): the same DELETE with one private `visibility` key stays scoped (no veto).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { windowGrantVetoes } from '../src/server/kernel/support/tenancy-prior-grant-scope.ts'
import {
  buildOracleFactGraph,
  isEffectiveGrant,
} from '../src/server/kernel/support/share-grant-visibility.ts'
import {
  oracleFactId,
  type OracleExchangeLike,
} from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import { opaqueRequest } from '../src/server/kernel/support/tenancy-grant-scope-helpers.ts'

const ORIGIN = 'http://127.0.0.1:49433'
const JSON_HDR = { 'content-type': 'application/json' }
const ownerA = { actorPersona: 'org_a_owner', actorTenant: 'org-a', actorRole: 'owner' } as const
const ownerB = { actorPersona: 'org_b_owner', actorTenant: 'org-b', actorRole: 'owner' } as const
type Ex = OracleExchangeLike

function ex(id: string, seq: number, stamps: readonly [number, number], over: Partial<Ex>): Ex {
  return {
    exchangeId: id,
    seq,
    sentOrder: stamps[0],
    doneOrder: stamps[1],
    origin: ORIGIN,
    method: 'GET',
    path: '/',
    status: 200,
    actorPersona: null,
    actorTenant: null,
    responseHeaders: JSON_HDR,
    ...over,
  }
}
const factOf = (x: Ex) => buildOracleFactGraph([x]).exchangesById.get(oracleFactId(x))!

const setup = ex('setup', 20, [3, 4], {
  ...ownerA,
  method: 'POST',
  path: '/api/teams',
  requestHeaders: JSON_HDR,
  requestBody: { name: 'Team twenty' },
  status: 201,
  responseJson: { id: 20, name: 'Team twenty' },
})
const probe = ex('prb', 30, [5, 8], {
  ...ownerB,
  method: 'PUT',
  path: '/api/teams/20',
  requestHeaders: JSON_HDR,
  requestBody: { name: 'renamed' },
  responseJson: { message: 'Team updated' },
})
const grant = (body: string): Ex =>
  ex('g', 5, [1, 2], {
    ...ownerA,
    method: 'DELETE',
    path: '/api/teams/20/members/77',
    requestHeaders: JSON_HDR,
    requestBody: body,
    status: 200,
    responseJson: { ok: true },
  })

function vetoes(g: Ex): boolean {
  const f = factOf(g)
  assert.ok(isEffectiveGrant(f, g.isShareOrGrantMutation), 'precondition: an effective grant')
  return windowGrantVetoes(
    { probeExchange: probe, victimSetupExchange: setup, priorRunGrants: [] },
    g,
    f,
    { anchor: setup, end: probe },
    'org-a',
    false,
  )
}

describe('c60-8b0e09c90d: prior-grant scope fails closed on a repeated JSON key', () => {
  it('TP clean twin: one private visibility key is a scoped DELETE revocation (no veto)', () => {
    assert.equal(vetoes(grant('{"visibility":"private"}')), false)
  })
  it('FP: public shadowed by a later private key still vetoes (last-wins fold is two readings)', () => {
    assert.equal(vetoes(grant('{"visibility":"public","visibility":"private"}')), true)
  })
  it('FP: the reverse order and a nested repeat veto too', () => {
    assert.equal(vetoes(grant('{"visibility":"private","visibility":"public"}')), true)
    assert.equal(vetoes(grant('{"team":{"visibility":"public","visibility":"private"}}')), true)
  })
  it('opaqueRequest: a sealed wire body repeating a JSON key is opaque; a single-key or form body is not', () => {
    assert.equal(opaqueRequest({ kind: 'wire', text: '{"a":1,"a":2}', json: { a: 2 } }), true)
    assert.equal(
      opaqueRequest({ kind: 'wire', text: '{"a":1,"b":2}', json: { a: 1, b: 2 } }),
      false,
    )
    assert.equal(opaqueRequest({ kind: 'wire', text: 'a=1&a=2', json: undefined }), false)
    assert.equal(opaqueRequest({ kind: 'none' }), false)
  })
})
