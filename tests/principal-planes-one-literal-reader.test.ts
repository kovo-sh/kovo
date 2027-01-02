/**
 * pmr-1f8aa17ad3d5 (R3-05 kernel lane) @kernel: ONE "request carries literal token" reader and ONE sealed request reader.
 * Before the fix, `requestContainsLiteral` (tenancy-visibility-helpers, 30+ kernel veto / attribution callers) read only
 * the raw target, raw body, parsed JSON and headers, while `requestCarriesLiteral` (principal-planes, the four migrated
 * vetoes) also read the host-decoded argument planes: a token only a host decode shows (a percent-encoded query or form
 * value) was "carried" for four vetoes and "absent" for every other caller. Both now answer from one plane set.
 * Rung-1 (<5s, zero LLM).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import type { FactExchange } from '../src/server/kernel/fact-graph/types.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
import * as planes from '../src/server/kernel/support/principal-planes.ts'
import * as helpers from '../src/server/kernel/support/tenancy-visibility-helpers.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'

const MARK = 'mk_7Qz2Wp9Lx4'
/** `MARK` with its first byte percent-encoded: the raw wire never spells the literal, the host decode does. */
const ENCODED = `%6D${MARK.slice(1)}`

function factOf(o: Partial<TenancyCanaryExchange>): FactExchange {
  const e: TenancyCanaryExchange = {
    exchangeId: 'x',
    seq: 1,
    origin: 'http://127.0.0.1:4471',
    method: 'GET',
    path: '/api/items',
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: '{"items":[]}',
    actorPersona: 'principal_a',
    actorTenant: 'tenant-a',
    actorRole: 'member',
    ...o,
    requestHeaders: { authorization: 'Bearer parity-principal-a', ...o.requestHeaders },
  }
  return buildOracleFactGraph([e]).exchangesById.get(oracleFactId(e))!
}
const both = (f: FactExchange, token: string): readonly [boolean, boolean] => [
  helpers.requestContainsLiteral(f, token),
  planes.requestCarriesLiteral(planes.principalPlanesOf(f).request, token),
]

describe('pmr-1f8aa17ad3d5: one request literal reader for every kernel caller', () => {
  it('the helpers module re-exports the primitive readers (no second implementation)', () => {
    assert.equal(helpers.requestContainsLiteral, planes.requestContainsLiteral)
    assert.equal(helpers.sealedRequestOf, planes.sealedRequestOf)
  })

  const cases: readonly (readonly [string, Partial<TenancyCanaryExchange>])[] = [
    ['a percent-encoded query value', { path: `/api/items?q=${ENCODED}` }],
    [
      'a percent-encoded form body value',
      {
        method: 'POST',
        requestHeaders: { 'content-type': 'application/x-www-form-urlencoded' },
        requestBody: `note=${ENCODED}`,
      },
    ],
  ]
  for (const [name, shape] of cases)
    it(`${name}: carried for every caller (veto polarity), clean twin absent for every caller`, () => {
      const f = factOf(shape)
      assert.ok(!f.pathAndQuery.includes(MARK), 'the raw target never spells the literal')
      assert.deepEqual(both(f, MARK), [true, true])
      assert.deepEqual(both(f, 'mk_absentToken9'), [false, false])
    })

  it('a raw literal and a sealed JSON body read through the one sealed request reader', () => {
    assert.deepEqual(both(factOf({ path: `/api/items?q=${MARK}` }), MARK), [true, true])
    const wire = factOf({
      method: 'POST',
      requestHeaders: { 'content-type': 'application/json' },
      requestBody: '{"note":"n"}',
    })
    assert.deepEqual(planes.sealedRequestOf(wire), { text: '{"note":"n"}', json: { note: 'n' } })
  })
})
