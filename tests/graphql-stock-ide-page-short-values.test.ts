// @kernel @fixes recall-d865354444
/**
 * The stock GraphQL IDE page is static: its `<style>` sheet and the language of its `<html>` tag say nothing of any record.
 * A cross-tenant read whose reply holds a zero, a hundred or the locale `en` still confirms beside that page.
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
const IDE_PAGE = `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <title>GraphiQL</title>
    <style>
      body { height: 100%; margin: 0; width: 100%; overflow: hidden; }
      #graphiql { height: 100vh; }
    </style>
  </head>
  <body><div id="graphiql">Loading...</div></body>
</html>`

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

const serving = (extra: object): string => {
  const { invoice } = JSON.parse(SERVED).data
  return JSON.stringify({ data: { invoice: { ...invoice, ...extra } } })
}
const crossTenant = (page: string, served: string) =>
  judge([
    landing('text/html; charset=utf-8', page),
    anonRefused,
    query('ctl_owner', 'control', OWNER, 200, served),
    query('prb', 'probe', MEMBER, 200, served),
  ])

describe('a short value of the record beside the stock GraphQL IDE page', () => {
  it('baseline: a record without a short value confirms', () => {
    const v = crossTenant(IDE_PAGE, SERVED)
    assert.equal(v.confirmed, true, why(v))
  })

  for (const extra of [{ balance: 0 }, { total: 100 }, { locale: 'en' }])
    it(`TP twin: ${JSON.stringify(extra)} is shown by no static page`, () => {
      const v = crossTenant(IDE_PAGE, serving(extra))
      assert.equal(v.confirmed, true, why(v))
    })

  it('clean twin: a page that shows the record, in its text or in a script, is public', () => {
    const { apiKey } = JSON.parse(SERVED).data.invoice
    for (const shown of [
      `<td>${apiKey}</td>`,
      `<script>const invoice = {"apiKey":"${apiKey}"}</script>`,
    ]) {
      const v = crossTenant(IDE_PAGE.replace('Loading...', shown), serving({ balance: 0 }))
      assert.equal(v.confirmed, false, why(v))
    }
  })
})
