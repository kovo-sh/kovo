// @kernel
/**
 * FIX-P0-PMR-2F22D80B2010 / pmr-5df94f2a802a: `thirdPartyReachOf` decides whether a third tenant's plain `GET` may have
 * redeemed an out-of-band link from TARGET PROVENANCE, never from a redemption route wordlist. A capability-shaped target
 * segment (the shared `isWireCapabilityToken` floor, a long decimal code included) that no complete response served to
 * the same persona surely before the read carried keeps the run-wide intervening-grant veto on ANY grant collection
 * (`/access`, `/memberships`, `/invitations` alike); a sub-floor enumerable id (`/roles/1`) never decides. Defensive
 * control-vs-variant QA (Rung-1, < 5s); every variant shares no identity value with the prober.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { OracleExchangeLike } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import { priorRunGrantVeto } from '../src/server/kernel/oracles/tenancy-prior-grant-scope.ts'
import {
  buildOracleFactGraph,
  isEffectiveGrant,
} from '../src/server/kernel/oracles/tenancy-visibility.ts'

type Ex = OracleExchangeLike
type Span = readonly [sent: number, done: number] | null
const JSON_HDR = { 'content-type': 'application/json' }
const CANARY = 'kovo_tc_5d2b8f4a7c4e9d0b3a6f2c8e5d7b4a90'
const DOC = 'doc_Hx5QwLpJd'
/** A long decimal redemption code: above the shared issued-capability floor (`isWireCapabilityToken`). */
const CODE = '48291375'
const auth = (who: string) => ({ ...JSON_HDR, authorization: `Bearer parity-prov-${who}` })
const thirdC = { actorPersona: 'org_c_member', actorTenant: 'org-c' } as const

function ex(id: string, seq: number, span: Span, over: Partial<Ex>): Ex {
  return {
    exchangeId: id,
    seq,
    ...(span === null ? {} : { sentOrder: span[0], doneOrder: span[1] }),
    origin: 'http://127.0.0.1:49431',
    method: 'GET',
    path: '/',
    status: 200,
    actorPersona: null,
    actorTenant: null,
    responseHeaders: JSON_HDR,
    ...over,
  }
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
function third(id: string, seq: number, span: Span, path: string, body: unknown): Ex {
  return ex(id, seq, span, {
    ...thirdC,
    path,
    requestHeaders: auth('member-c'),
    responseJson: body,
    responseBody: JSON.stringify(body),
  })
}
const read = (path: string): Ex => third('c_read', 5, [10, 11], path, { status: 'accepted' })
const vetoed = (run: readonly Ex[]): boolean =>
  !priorRunGrantVeto(
    { probeExchange: probe, victimSetupExchange: setup, priorRunGrants: run },
    { confirmed: true, evidence: {} },
    'org-a',
  ).confirmed
const effective = (x: Ex): boolean =>
  isEffectiveGrant(
    buildOracleFactGraph([x]).exchangesById.get(oracleFactId(x))!,
    x.isShareOrGrantMutation,
  )

describe('thirdPartyReachOf target provenance (pmr-2f22d80b2010 / pmr-5df94f2a802a)', () => {
  it('FP: an unattested long decimal link code vetoes on every grant collection, no redemption word needed', () => {
    for (const path of [
      `/api/access/${CODE}`,
      `/api/memberships/${CODE}`,
      `/api/invitations/${CODE}`,
      `/api/roles/${CODE}/permissions`,
    ]) {
      const x = read(path)
      assert.equal(effective(x), true, `precondition: ${path} is a candidate grant`)
      assert.equal(vetoed([x]), true, path)
    }
  })
  it('an access-link route vetoes like an invitation route for every capability-shaped item', () => {
    for (const item of [CODE, 'inv_Wq7Lm3Zp9XcV', 'QwErTyUiOp'])
      for (const base of ['/api/access', '/api/invitations'])
        assert.equal(vetoed([read(`${base}/${item}`)]), true, `${base}/${item}`)
  })
  it('R3-05 review: an invitation redemption keeps vetoing, sub-floor or attested (route word, not provenance)', () => {
    for (const p of ['/api/invitations/7', '/api/invitation/42', '/api/team-invitations/1'])
      assert.equal(vetoed([read(p)]), true, p)
    const list = third('c_list', 4, [6, 7], '/api/invitations', [{ code: Number(CODE) }])
    assert.equal(vetoed([list, read(`/api/invitations/${CODE}`)]), true, 'attested code')
  })
  it('clean twins: a sub-floor enumerable id is no capability and still clears', () => {
    for (const path of ['/api/roles/1/permissions', '/api/memberships/42'])
      assert.equal(vetoed([read(path)]), false, path)
  })
  it('TP: a code its own persona was served earlier (sealed host order) is attested and clears', () => {
    const list = (span: Span) => third('c_list', 4, span, '/api/roles', [{ id: Number(CODE) }])
    const target = read(`/api/roles/${CODE}/permissions`)
    assert.equal(vetoed([list([6, 7]), target]), false)
    assert.equal(vetoed([list([10, 12]), target]), true, 'FP twin: listing straddles the read')
    assert.equal(vetoed([list(null), target]), true, 'FP twin: unstamped listing never attests')
    const other = { ...list([6, 7]), actorPersona: 'org_c_admin' }
    assert.equal(vetoed([other, target]), true, 'FP twin: another persona was served the value')
    const cut = { ...list([6, 7]), responseBody: `[{"id":${CODE.slice(0, 4)}` }
    assert.equal(vetoed([cut, target]), true, 'FP twin: a cut listing never attests')
  })
})
