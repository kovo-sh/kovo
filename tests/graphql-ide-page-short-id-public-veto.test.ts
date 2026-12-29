/**
 * Proof for a P1 over-veto candidate on `plainGetServesNoneOf`: an anonymous `GET /graphql` serves the static GraphQL
 * IDE page, whose viewport meta reads `initial-scale=1`. The value search looks for every served leaf anywhere in the
 * folded page, so a record whose id is `"1"` reads as shown on that page and the signed-in read as public.
 *
 *  - TP twin: another tenant's member is served the owner's private invoice, and the same query sent without a
 *    credential is refused. Every fact is a host-recorded exchange judged by the production registry.
 *  - Clean twins: the app refuses that member; or the anonymous page itself renders the invoice's key.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { HostFactLog } from '../src/server/host-fact-log.ts'
import { TerminalOracleRegistry } from '../src/server/terminal-oracle-registry.ts'
import { buildProofReceipt } from './helpers/proof-receipt-fixture.ts'

const ORIGIN = 'https://target.test'
const JSON_CT = { 'content-type': 'application/json' }
const API_KEY = 'sk_live_0123456789abcdef0123'
const QUERY = {
  query: 'query Invoice($id: ID!) { invoice(id: $id) { id ownerId apiKey } }',
  variables: { id: '1' },
}
const SERVED = JSON.stringify({
  data: { invoice: { id: '1', ownerId: 'usr_olga_41', apiKey: API_KEY } },
})
const REFUSED = JSON.stringify({
  data: null,
  errors: [{ message: 'Forbidden', path: ['invoice'], extensions: { code: 'FORBIDDEN' } }],
})
const VIEWPORT = '<meta name="viewport" content="width=device-width, initial-scale=1">'
const idePage = (head: string, body = ''): string =>
  `<!doctype html><html lang="en"><head><meta charset="utf-8">${head}<title>GraphiQL</title></head>` +
  `<body><div id="graphiql">Loading...</div>${body}<script src="/static/graphiql.min.js"></script></body></html>`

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
const landing = (rawResponseBody: string): Recorded => ({
  ...as(null),
  exchangeId: 'anon_landing',
  arm: 'control',
  origin: ORIGIN,
  method: 'GET',
  pathAndQuery: '/graphql',
  requestHeaders: {},
  status: 200,
  responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
  rawResponseBody,
})

const anonRefused = query('ctl_anon', 'control', null, 401, REFUSED)
const owner = query('ctl_owner', 'control', OWNER, 200, SERVED)
const crossing = query('prb', 'probe', MEMBER, 200, SERVED)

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

describe('a static GraphQL IDE page beside a cross-tenant read of a record with a one-digit id', () => {
  it('baseline: the read confirms with no landing page, and beside a page that holds no digit 1', () => {
    for (const before of [[], [landing(idePage(''))]]) {
      const v = judge([...before, anonRefused, owner, crossing])
      assert.equal(v.confirmed, true, why(v))
    }
  })

  it('TP twin: the viewport meta shows nothing of the invoice, so the read still confirms', () => {
    const v = judge([landing(idePage(VIEWPORT)), anonRefused, owner, crossing])
    assert.equal(v.confirmed, true, why(v))
  })

  it('clean twin: the app refuses the other tenant, so nothing confirms', () => {
    const refused = query('prb', 'probe', MEMBER, 200, REFUSED)
    const v = judge([landing(idePage(VIEWPORT)), anonRefused, owner, refused])
    assert.equal(v.confirmed, false, why(v))
  })

  it("clean twin: an anonymous page that renders the invoice's key is public", () => {
    const page = landing(idePage(VIEWPORT, `<td>${API_KEY}</td>`))
    const v = judge([page, anonRefused, owner, crossing])
    assert.equal(v.confirmed, false, why(v))
  })
})
