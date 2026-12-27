// @kernel
/**
 * P0 fix-forward (post-merge review of EP-W1 M5): `thirdPartyReachOf` clears a third-tenant grant hop only on a POSITIVE
 * grant-object read route: the probe's own mount prefix, then whole grant collection segments each followed by at most
 * one whole decimal item id. A route carrying any other segment (an action verb no wordlist lists, a fused or non-grant
 * collection, a verb before the grant noun) keeps the run-wide intervening-grant veto. Defensive control-vs-variant QA
 * (Rung-1, < 5s); every variant shares no identity value with the prober, so only the route shape decides.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { OracleExchangeLike } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import { priorRunGrantVeto } from '../src/server/kernel/support/tenancy-prior-grant-scope.ts'
import {
  buildOracleFactGraph,
  isEffectiveGrant,
} from '../src/server/kernel/support/share-grant-visibility.ts'

const JSON_HDR = { 'content-type': 'application/json' }
const CANARY = 'kovo_tc_5d2b8f4a7c4e9d0b3a6f2c8e5d7b4a90'
const DOC = 'doc_Hx5QwLpJd'
const auth = (who: string) => ({ ...JSON_HDR, authorization: `Bearer parity-shape-${who}` })

function ex(
  id: string,
  seq: number,
  span: readonly [number, number],
  over: Partial<OracleExchangeLike>,
) {
  return {
    exchangeId: id,
    seq,
    sentOrder: span[0],
    doneOrder: span[1],
    origin: 'http://127.0.0.1:49431',
    method: 'GET',
    path: '/',
    status: 200,
    actorPersona: null,
    actorTenant: null,
    responseHeaders: JSON_HDR,
    ...over,
  } satisfies OracleExchangeLike
}
const setup = ex('setup', 10, [20, 21], {
  actorPersona: 'org_a_owner',
  actorTenant: 'org-a',
  method: 'POST',
  path: '/api/docs',
  requestHeaders: auth('owner-a'),
  requestBody: { title: CANARY },
  status: 201,
  responseJson: { id: DOC, title: CANARY },
})
const probe = ex('prb', 12, [24, 25], {
  actorPersona: 'org_b_owner',
  actorTenant: 'org-b',
  path: `/api/docs/${DOC}`,
  requestHeaders: auth('owner-b'),
  responseJson: { id: DOC, title: CANARY },
})
function thirdGet(path: string): OracleExchangeLike {
  const body = { id: 42, status: 'active' }
  return ex('c_read', 5, [10, 11], {
    actorPersona: 'org_c_member',
    actorTenant: 'org-c',
    path,
    requestHeaders: auth('member-c'),
    responseJson: body,
    responseBody: JSON.stringify(body),
  })
}
const vetoed = (path: string): boolean =>
  !priorRunGrantVeto(
    { probeExchange: probe, victimSetupExchange: setup, priorRunGrants: [thirdGet(path)] },
    { confirmed: true, evidence: {} },
    'org-a',
  ).confirmed

describe('thirdPartyReachOf positive grant-object route shape', () => {
  it('clean twins: plain grant collection / item reads under the probe mount still clear', () => {
    for (const path of ['/api/roles/1/permissions', '/api/memberships/42', '/api/roles/1/members'])
      assert.equal(vetoed(path), false, path)
  })
  it('FP: an action verb no wordlist lists keeps the veto (trailing, mid-route, fused, before the noun)', () => {
    for (const path of [
      '/api/memberships/42/approve',
      '/api/memberships/42/confirm',
      '/api/roles/1/permissions/elevate',
      '/api/memberships/approve/42',
      '/api/memberships/42/membership-approve',
      '/api/approve/memberships/42',
      '/approve/memberships/42',
      '/api/memberships/42/43',
      '/api/memberships/approve-42',
      '/api/memberships/42-approve',
      '/api/memberships/approve42',
      '/api/roles/1/permissions/elevate-7',
    ]) {
      const x = thirdGet(path)
      const fact = buildOracleFactGraph([x]).exchangesById.get(oracleFactId(x))
      assert.ok(
        fact && isEffectiveGrant(fact, undefined),
        `precondition: ${path} is a candidate grant`,
      )
      assert.equal(vetoed(path), true, path)
    }
  })
})
