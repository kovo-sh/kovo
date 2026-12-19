/**
 * `tenancy_canary` PRG single-mint custody reads the OTHER submit's request under the credit reading @kernel.
 *
 * Post-merge R3-05 P0 on `src/server/kernel/oracles/tenancy-location-id.ts` (`extractPrgRedirectId`, reissued veto): the
 * veto fires when another exchange's `Location` names the id while its request does NOT. That absence rejects, so the
 * request mention must be the credit reading (`exchangeShowsMention`: raw, or every escape grammar shows it). Read under
 * the veto reading (any grammar, an opaque layer counts), a request spelling only the mixed or HTML-attribute grammar
 * decodes to the id (`%39%39\x41`: `99\x41`, while the script grammar reads `99A`) hid the shared-container redirect.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { extractPrgRedirectId } from '../src/server/kernel/oracles/tenancy-location-id.ts'
import { buildOracleFactGraph } from '../src/server/kernel/oracles/tenancy-visibility.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'

const ORIGIN = 'http://127.0.0.1:4421'
const CANARY = 'kovo_tc_7d2e9b4a1c6f43e8a0b5d9c2e7f1a3b6'

function submit(
  id: string,
  seq: number,
  persona: string,
  headers: Record<string, string>,
  body: string,
): TenancyCanaryExchange {
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method: 'POST',
    path: '/boards/open',
    requestHeaders: { 'content-type': 'application/x-www-form-urlencoded', ...headers },
    requestBody: body,
    status: 302,
    responseHeaders: { 'content-type': 'text/html', location: '/boards/99/?tab=overview' },
    responseBody: '',
    actorPersona: persona,
    actorTenant: persona === 'principal_a' ? 'tenant-a' : 'tenant-b',
    actorRole: 'owner',
    credentialFingerprint: `fp-${persona}`,
  }
}
/** The PRG id of the owner's create, with the other principal's submit carrying `otherHeaders` recorded after it. */
function prgId(otherHeaders: Record<string, string> | null): string | null {
  const create = submit('create', 1, 'principal_a', { cookie: 'sessionid=a' }, `title=${CANARY}`)
  const all =
    otherHeaders === null
      ? [create]
      : [
          create,
          submit('other', 2, 'principal_b', { cookie: 'sessionid=b', ...otherHeaders }, 'title=hi'),
        ]
  const g = buildOracleFactGraph(all, [])
  return extractPrgRedirectId(g.exchangesById.get(oracleFactId(create))!, g.exchanges)?.id ?? null
}

describe('PRG single-mint custody: reissued veto reads the request under the credit reading', () => {
  it('binds a server-minted id no other submit is redirected to', () => {
    assert.equal(prgId(null), '99')
  })
  it('vetoes a reissued id whose other request names it under no grammar', () => {
    assert.equal(prgId({ 'x-ref': 'hello' }), null)
  })
  it('vetoes a reissued id whose other request names it only under some escape grammars', () => {
    for (const ref of ['%39%39\\x41', '%39%39\\u{41}', '&#57;&#57;\\x41'])
      assert.equal(prgId({ 'x-ref': ref }), null, ref)
  })
  it('vetoes a reissued id behind a nested escape layer in the other request', () => {
    assert.equal(prgId({ 'x-ref': '%2539%2539' }), null)
  })
  it('keeps the binding when the other request names the id under every reading', () => {
    assert.equal(prgId({ 'x-ref': '/boards/99/' }), '99')
    assert.equal(prgId({ 'x-ref': '%2fboards%2f%39%39%2f' }), '99')
  })
})
