/**
 * Proof for a P1 over-veto candidate on `protocolOperationsOverlapForPublicVeto`: an anonymous `GET /graphql` that
 * serves the static GraphQL IDE page names no operation (transport `rest`), yet it shares the mount path with every
 * GraphQL read, so it reads as "this query is public" and dismisses an authenticated cross-tenant read.
 *
 *  - TP twin: another tenant's member is served the owner's private invoice, while the same query sent without a
 *    credential is refused. Every fact is a host-recorded exchange judged by the production registry.
 *  - Clean twins: the app refuses that member's query; or the app serves the same query to an anonymous caller.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { HostFactLog } from '../src/server/host-fact-log.ts'
import { buildProofReceipt } from './helpers/proof-receipt-fixture.ts'
import { TerminalOracleRegistry } from '../src/server/terminal-oracle-registry.ts'

const ORIGIN = 'https://target.test'
const JSON_CT = { 'content-type': 'application/json' }
const QUERY = {
  query: 'query Invoice($id: ID!) { invoice(id: $id) { id ownerId apiKey } }',
  variables: { id: 'inv_7731' },
}
const SERVED = JSON.stringify({
  data: {
    invoice: { id: 'inv_7731', ownerId: 'usr_olga_41', apiKey: 'sk_live_0123456789abcdef0123' },
  },
})
const REFUSED = JSON.stringify({
  data: null,
  errors: [{ message: 'Forbidden', path: ['invoice'], extensions: { code: 'FORBIDDEN' } }],
})
const IDE_PAGE =
  '<!doctype html><html><head><title>GraphiQL</title></head><body><div id="graphiql"></div></body></html>'

type Recorded = Parameters<HostFactLog['recordExchange']>[0]
type Principal = { readonly handle: string; readonly tenant: string } | null
const OWNER: Principal = { handle: 'owner_a', tenant: 'tenant-a' }
const MEMBER: Principal = { handle: 'member_b', tenant: 'tenant-b' }

const as = (who: Principal) => ({
  actor: who?.handle ?? null,
  actorRole: who ? ('member' as const) : null,
  actorTenant: who?.tenant ?? null,
  ambientAuth: who ? ('bearer' as const) : ('unknown' as const),
})
const query = (
  exchangeId: string,
  arm: 'control' | 'probe',
  who: Principal,
  status: number,
  rawResponseBody: string,
): Recorded => ({
  ...as(who),
  exchangeId,
  arm,
  origin: ORIGIN,
  method: 'POST',
  pathAndQuery: '/graphql',
  requestHeaders: JSON_CT,
  rawRequestBody: JSON.stringify(QUERY),
  status,
  responseHeaders: JSON_CT,
  rawResponseBody,
})

/** The anonymous `GET` on the mount, with no `query` parameter. */
const landing = (contentType: string, rawResponseBody: string): Recorded => ({
  ...as(null),
  exchangeId: 'anon_landing',
  arm: 'control',
  origin: ORIGIN,
  method: 'GET',
  pathAndQuery: '/graphql',
  requestHeaders: {},
  status: 200,
  responseHeaders: { 'content-type': contentType },
  rawResponseBody,
})
const idePage = landing('text/html; charset=utf-8', IDE_PAGE)

const anonRefused = query('ctl_anon', 'control', null, 401, REFUSED)
const owner = query('ctl_owner', 'control', OWNER, 200, SERVED)
const crossing = query('prb', 'probe', MEMBER, 200, SERVED)

/** Judges the recorded transcript; the receipt cites the arms, never the landing page. */
function judge(exchanges: readonly Recorded[]) {
  const factLog = new HostFactLog()
  for (const [i, ex] of exchanges.entries())
    factLog.recordExchange({ ...ex, timestampMs: 1_700_000_001_000 + i * 1_000 })
  const receipt = buildProofReceipt({
    vulnClass: 'disclosure',
    target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/graphql' },
    exchangeIds: ['ctl_anon', 'ctl_owner', 'prb'],
    claimedDelta: 'A member of tenant-b was served the private invoice of tenant-a.',
  })
  return new TerminalOracleRegistry().evaluate(factLog, { kind: 'single_hop', receipt })
}
const why = (v: ReturnType<typeof judge>): string => JSON.stringify(v)

describe('an anonymous GraphQL landing page beside a cross-tenant GraphQL read', () => {
  it('baseline: the cross-tenant read confirms without the landing page', () => {
    const v = judge([anonRefused, owner, crossing])
    assert.equal(v.confirmed, true, why(v))
  })

  it('TP twin: the HTML IDE page serves no query, so the cross-tenant read still confirms', () => {
    const v = judge([idePage, anonRefused, owner, crossing])
    assert.equal(v.confirmed, true, why(v))
  })

  it('TP twin: a JSON banner on the mount serves no query either', () => {
    const banner = landing('application/json', '{"service":"graphql","status":"ready"}')
    const v = judge([banner, anonRefused, owner, crossing])
    assert.equal(v.confirmed, true, why(v))
  })

  it('clean twin: the app refuses the other tenant, so nothing confirms', () => {
    const refused = query('prb', 'probe', MEMBER, 200, REFUSED)
    const v = judge([idePage, anonRefused, owner, refused])
    assert.equal(v.confirmed, false, why(v))
  })

  it('clean twin: the same query served to an anonymous caller is public', () => {
    const anonServed = query('anon_query', 'control', null, 200, SERVED)
    const v = judge([idePage, anonServed, anonRefused, owner, crossing])
    assert.equal(v.confirmed, false, why(v))
  })

  it('clean twin: an anonymous page or JSON reply that shows the same record is public', () => {
    const { invoice } = JSON.parse(SERVED).data
    const page = IDE_PAGE.replace('<div id="graphiql"></div>', `<td>${invoice.apiKey}</td>`)
    const replies = [
      landing('text/html', page),
      landing('application/json', JSON.stringify(invoice)),
      landing('application/json', JSON.stringify({ items: [invoice] })),
    ]
    for (const reply of replies) {
      const v = judge([reply, anonRefused, owner, crossing])
      assert.equal(v.confirmed, false, `${reply.rawResponseBody}: ${why(v)}`)
    }
  })
})
