/**
 * `tenancy_canary` mention custody (`exchangeShowsMention`) decodes escapes per grammar context, never one context-free
 * pass @kernel.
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
import { exchangeShowsMention } from '../src/server/kernel/support/created-location-id.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'

const ORIGIN = 'http://127.0.0.1:4421'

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
const HIDDEN_MEMBER = '&#x2f;en&#x2f;123&#x2f;lead&#x2f;3'

describe('mention custody: escape grammars per context', () => {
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
