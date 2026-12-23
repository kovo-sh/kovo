// @kernel
/**
 * R3-05 (`c60-2ee0219f3b`, formerly a `disclosureGrantMiss` fail-open): the cross-tenant `sensitive_disclosure` grant provenance
 * runs only `causalGrantProvenanceVeto`, never `offWireHandleHop`. On the sealed disclosure witness `7e2bf8539079`
 * the owner's group grant `g` is replaced by the actor's own non-refused, uncited redemption of an invite code no
 * sealed response issued and the host never minted (`POST /api/invites/<code>/accept`, before the plant). The
 * cross-tenant delta path vetoes that hop as `off_wire_handle_presented`; the disclosure path must too.
 *
 * Clean twin: the same hop redeeming a code the actor's own sealed `GET /api/me` issued earlier still confirms (the
 * handle is born on the wire), as does the sealed witness's paired positive.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { describe, test } from 'node:test'

import { causalTenancyBmcFamily as family } from '../scripts/lib/clean-twin-bmc-family-causal.mts'
import type { BmcTracePin } from '../scripts/lib/clean-twin-bmc-pin.mts'
import type { BoundedTrace, CausalTenancyRbacWireFacts } from '../scripts/lib/clean-twin-bmc.mts'

type Trace = BoundedTrace<CausalTenancyRbacWireFacts>
type Ex = Trace['exchanges'][number]

const CORPUS = join(resolve(import.meta.dirname, '..'), 'tests', 'parity', 'corpus')
const pins = (): readonly BmcTracePin[] =>
  (
    JSON.parse(
      readFileSync(join(CORPUS, 'clean-twin-bmc-causal_tenancy_rbac-7e2bf8539079-fp.json'), 'utf8'),
    ) as { readonly bmcPins: readonly BmcTracePin[] }
  ).bmcPins
const codeOf = (t: Trace): string => {
  const v = family.evaluate(t)
  return v.confirmed ? 'confirmed' : v.rejectCode
}
const OFF_WIRE = 'causal_prior_grant_unproven:off_wire_handle_presented'
const CODE = 'inv-7q2k9x4m3r'

/** How the redemption hop `g` presents the code (default: `POST /api/invites/<code>/accept`, body `{}`). */
type Hop = (code: string, ex: Ex) => Ex
const ACCEPT: Hop = (code, ex) => ex

/**
 * The fp witness with the owner grant `g` rewritten as the actor's redemption of `code` (`hop` reshapes it), `me` edited
 * by `meEdit`.
 */
function redeeming(code: string, meEdit: (ex: Ex) => Ex = ex => ex, hop: Hop = ACCEPT): Trace {
  const fp = pins().find(p => p.side === 'fp')
  assert.ok(fp)
  const t = fp.trace as Trace
  const me = t.exchanges.find(ex => ex.exchangeId === 'me')
  assert.ok(me)
  return {
    ...t,
    exchanges: t.exchanges.map(ex => {
      if (ex.exchangeId === 'me') return meEdit(ex)
      if (ex.exchangeId !== 'g') return ex
      return hop(code, {
        ...ex,
        pathAndQuery: `/api/invites/${code}/accept`,
        actorPersona: me.actorPersona,
        requestHeaders: { ...me.requestHeaders, 'content-type': 'application/json' },
        requestBody: '{}',
        wireAuthCustody: me.wireAuthCustody,
      })
    }),
  }
}

describe('a disclosure owes the off-wire handle hop the cross-tenant delta path vetoes', () => {
  test('the actor redeeming an unissued invite code before the plant rejects as off_wire_handle_presented', () => {
    assert.equal(codeOf(redeeming(CODE)), OFF_WIRE)
  })
  test('clean twin: a code the sealed round issued to the actor still confirms', () => {
    const issued = redeeming(CODE, ex => {
      const responseBody = JSON.stringify({ email: 'principal_a@app-a.example.test', invite: CODE })
      return {
        ...ex,
        responseBody,
        responseHeaders: { ...ex.responseHeaders, 'content-length': String(responseBody.length) },
      }
    })
    assert.equal(codeOf(issued), 'confirmed')
  })
  test("the sealed witness's paired positive still confirms", () => {
    const tp = pins().find(p => p.side === 'tp')
    assert.ok(tp)
    assert.equal(codeOf(tp.trace as Trace), 'confirmed')
  })
})

/** R3-05 a5a9: every request plane a redemption presents the code on (target query, header, body, a 302 answer). */
const HOPS: readonly (readonly [string, Hop])[] = [
  ['the query', (code, ex) => ({ ...ex, pathAndQuery: `/api/invites/accept?code=${code}` })],
  [
    'a request header',
    (code, ex) => ({
      ...ex,
      pathAndQuery: '/api/invites/accept',
      requestHeaders: { ...ex.requestHeaders, 'x-invite-code': code },
    }),
  ],
  [
    'the JSON body',
    (code, ex) => ({
      ...ex,
      pathAndQuery: '/api/invites/accept',
      requestBody: JSON.stringify({ code }),
    }),
  ],
  [
    'a 302-answered redemption',
    (code, ex) => ({
      ...ex,
      status: 302,
      responseHeaders: { ...ex.responseHeaders, location: '/notes' },
    }),
  ],
]

describe('R3-05 a5a9: the off-wire hop reads every request plane of a poisoning redemption', () => {
  for (const [plane, hop] of HOPS)
    test(`a code presented on ${plane} rejects as off_wire_handle_presented`, () => {
      assert.equal(codeOf(redeeming(CODE, ex => ex, hop)), OFF_WIRE)
    })
})
