/**
 * `tenancy_canary` PRG sibling-create custody decodes escapes per grammar context, never one context-free pass @kernel.
 *
 * Post-merge R3-05 P0 on `src/server/kernel/oracles/tenancy-location-id.ts` (`decodePass`): ECMAScript string escapes
 * (`\xHH`, `\u{H}`, JSON `\u00HH`) were decoded in the same pass as HTML numeric references. Inside an HTML `href` the
 * browser URL parser reads that backslash as a path separator, so `&#x2f;lead&#x2f;3\x41` lands on the member `/lead/3/x41`;
 * the single decoded plane `/lead/3A` merged the boundary into the id and dropped a veto the earlier decoder raised. The
 * veto reading scans every escape grammar (it may only add vetoes); the credit reading keeps only what every grammar shows.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import {
  exchangeShowsMention,
  extractPrgRedirectId,
} from '../src/server/kernel/oracles/tenancy-location-id.ts'
import { buildOracleFactGraph } from '../src/server/kernel/oracles/tenancy-visibility.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'

const ORIGIN = 'http://127.0.0.1:4421'
const CANARY = 'kovo_tc_3a7e1c9b5d2f4086a1c7e3b9d5f2a804'

function ex(id: string, seq: number, path: string, html: string): TenancyCanaryExchange {
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method: 'GET',
    path,
    requestHeaders: { cookie: 'sessionid=owner' },
    status: 200,
    responseHeaders: { 'content-type': 'text/html' },
    responseBody: html,
    actorPersona: 'principal_b',
    actorTenant: 'tenant-b',
    actorRole: 'owner',
    credentialFingerprint: 'fp-b0',
  }
}
function prgId(earlierHtml: string): string | null {
  const create: TenancyCanaryExchange = {
    ...ex('setup', 10, '/en/123/lead/add/', ''),
    method: 'POST',
    status: 302,
    requestHeaders: {
      cookie: 'sessionid=owner',
      'content-type': 'application/x-www-form-urlencoded',
    },
    requestBody: `title=${CANARY}`,
    responseHeaders: { 'content-type': 'text/html', location: '/en/123/lead/3/change/' },
  }
  const all = [ex('page', 2, '/en/123/', earlierHtml), create]
  const g = buildOracleFactGraph(all, [])
  return (
    extractPrgRedirectId(g.exchangesById.get(oracleFactId(all.at(-1)!))!, g.exchanges)?.id ?? null
  )
}
const HIDDEN_MEMBER = '&#x2f;en&#x2f;123&#x2f;lead&#x2f;3'

describe('sibling-create custody: escape grammars per context', () => {
  it('vetoes a member href whose backslash the URL parser reads as a path separator', () => {
    for (const tail of ['\\x41', '\\u{41}', '\\u0041', '\\x2f'])
      assert.equal(prgId(`<a href="${HIDDEN_MEMBER}${tail}">Lead</a>`), null, tail)
  })
  it('still binds beside an escaped href naming another id of the collection', () => {
    assert.equal(prgId(`<a href="${HIDDEN_MEMBER}4\\x41">Other</a>`), '3')
    assert.equal(prgId(`<a href="${HIDDEN_MEMBER}4&#x2f;">Other</a>`), '3')
  })
  it('credits only a decoded mention every escape grammar shows', () => {
    const [f, g] = buildOracleFactGraph(
      [
        ex('a', 1, '/x', `<a href="${HIDDEN_MEMBER}\\x41">L</a>`),
        ex('b', 2, '/y', `<a href="${HIDDEN_MEMBER}&#x2f;">L</a>`),
      ],
      [],
    ).exchanges
    assert.equal(exchangeShowsMention(f!, 'lead/3a', 'response'), false)
    assert.equal(exchangeShowsMention(g!, 'lead/3/', 'response'), true)
  })
})
