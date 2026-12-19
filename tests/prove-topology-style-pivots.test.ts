/**
 * Rung-1 (`<5s`, `$0`, real loopback) pins for three prove-host pivots:
 *   (a) a < 2-tenant run with no equal-rank peer pair refuses tenancy write / delete / secondary_fk_write /
 *       derived_copy at preflight
 *       (`topology_incompatible_oracle`, no request sent) while `cross_tenant_read` stays open
 *       (`c49_fp_single_tenant_unauth_vs_same_tenant`: anonymous single-tenant disclosure still reaches the kernel);
 *   (b) a `query_differential` round whose minted quote style trips `identical_error_envelopes` on a 2xx baseline is
 *       replayed with the untried `numeric` host pair through the untouched kernel: a numeric-slot target confirms,
 *       its typed-parameter clean twin never does (0 FP);
 *   (c) `visibilityLeafOf` reads XML-typed request / response bodies (element text leaves) and renders the
 *       `wrong_oracle_pivot` guidance line.
 */
import assert from 'node:assert/strict'
import { createServer, type Server } from 'node:http'
import { after, before, describe, test } from 'node:test'

import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import {
  lintProofScriptBeforeRun,
  tenantCountOf,
} from '../src/server/verify/coding-prove/prove-script-preflight.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  visibilityLeafOf,
  wrongOraclePivotOf,
} from '../src/server/verify/coding-prove/prove-wire-diff.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const ROUTES = {
  routesOracle: () => true,
  oracleCapabilityStatus: () => ({ available: true as const }),
  peerPairTenantCount: 0,
}
const lint = (oracle: string, tenantCount: number, mode?: string) =>
  lintProofScriptBeforeRun(
    {
      oracle,
      script: `await kovo.diff({ probe: () => kovo.http('anonymous', '/api/items/1') })`,
      ...(mode ? { mode } : {}),
    },
    { ...ROUTES, tenantCount },
  )

describe('(a) 1-tenant topology preflight refusal', () => {
  test('tenantCountOf counts distinct non-null tenants only', () => {
    const personas = [
      { tenant: 'tenant-a' },
      { tenant: 'tenant-a' },
      { tenant: null },
      { tenant: 'tenant-b' },
    ]
    assert.equal(tenantCountOf(personas), 2)
    assert.equal(tenantCountOf(personas.slice(0, 3)), 1)
    assert.equal(tenantCountOf([]), 0)
  })

  test('write / delete / secondary_fk_write / derived_copy are refused below 2 tenants with a pivot', () => {
    for (const [oracle, mode] of [
      ['cross_tenant_write', undefined],
      ['cross_tenant_write', 'delete'],
      ['singleton_subresource_write', undefined],
      ['cross_tenant_read', 'secondary_fk_write'],
      ['tenancy_canary', 'derived_copy'],
    ] as const) {
      for (const tenants of [0, 1]) {
        const out = lint(oracle, tenants, mode)
        assert.ok(out, `${oracle}/${mode} at ${tenants} tenants`)
        assert.equal(out.scriptError, false)
        assert.equal(out.diagnostic.code, 'topology_incompatible_oracle')
        assert.match(out.diagnostic.observed, /no request sent/)
        const fix = out.diagnostic.fix.join('\n')
        assert.match(fix, /^wrong_oracle_pivot: /m)
        assert.match(fix, /intra_tenant_rbac \| resource_scoped_rbac \| missing_authentication/)
        assert.match(fix, /--prove cross_tenant_read \(anonymous probe\)/)
      }
    }
  })

  test('c49_fp_single_tenant_unauth_vs_same_tenant: cross_tenant_read stays open on 1 tenant', () => {
    assert.equal(lint('cross_tenant_read', 1), null)
    assert.equal(lint('tenancy_canary', 1, 'read'), null)
    assert.equal(lint('cross_tenant_read', 0), null)
  })

  test('2 tenants (and non-tenancy oracles) are never refused on topology', () => {
    assert.equal(lint('cross_tenant_write', 2), null)
    assert.equal(lint('cross_tenant_write', 2, 'delete'), null)
    assert.equal(lint('tenancy_canary', 2, 'derived_copy'), null) // pmr-bc7858561b15: a registered mode
    assert.equal(lint('intra_tenant_rbac', 1), null)
    assert.equal(lint('missing_authentication', 1), null)
  })

  test('the host refuses a 1-tenant cross_tenant_write before any send', async () => {
    let sends = 0
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      runId: 'test-topology-preflight',
      targetOrigin: 'http://127.0.0.1:9',
      personas: [
        // No equal-rank peer pair (admin + member): a same-tenant member pair is a peer topology (S-N1).
        { id: 'alice', tenant: 'tenant-a', role: 'admin', authenticated: true, routingHeaders: {} },
        { id: 'bob', tenant: 'tenant-a', role: 'member', authenticated: true, routingHeaders: {} },
      ],
      send: async () => {
        sends += 1
        return { status: 200, headers: {}, body: '{}' }
      },
    })
    const out = await host.runProofScript({
      oracle: 'cross_tenant_write',
      script: `await kovo.diff({ probe: () => kovo.http('bob', '/api/items/1', { method: 'PATCH', json: { n: 1 } }) })`,
    })
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'topology_incompatible_oracle')
    assert.match(
      out.hint ?? '',
      /wrong_oracle_pivot: a 1-tenant run cannot host a cross-tenant write/,
    )
    assert.equal(sends, 0)
  })
})

/** A `GET /items?id=` route over an emulated numeric SQL slot (`vulnerable`) or a typed integer param (clean twin). */
function itemsServer(vulnerable: boolean): Server {
  const ROWS = '{"items":[{"id":42,"name":"widget"}]}'
  const server = createServer((req, res) => {
    const id = new URL(req.url ?? '/', 'http://x').searchParams.get('id') ?? ''
    const reply = (status: number, body: string) => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(body)
    }
    if (/^\d+$/.test(id)) return reply(200, ROWS)
    if (!vulnerable) return reply(400, '{"error":"invalid id"}')
    if (/['"]/.test(id)) return reply(500, '{"error":"query failed"}')
    const m = /^(\d+)((?: AND \d+=\d+)+)$/.exec(id)
    if (!m) return reply(500, '{"error":"query failed"}')
    const holds = [...m[2]!.matchAll(/(\d+)=(\d+)/g)].every(c => c[1] === c[2])
    return reply(200, holds ? ROWS : '{"items":[]}')
  })
  return server
}

const QUOTE_SCRIPT = `
  const m = kovo.mint('booleanPair', { baseValue: '42', style: 'single_quote' })
  for (const [role, v] of [['baseline', m.base], ['trueArm', m.trueArm], ['falseArm', m.falseArm]])
    kovo.bind({ [role]: await kovo.http('anonymous', '/items', { query: { id: v } }) })
`

describe('(b) query_differential untried boolean style auto-replay', () => {
  const servers: Record<'vulnerable' | 'clean', { server: Server; origin: string }> = {} as never
  before(async () => {
    for (const kind of ['vulnerable', 'clean'] as const) {
      const server = itemsServer(kind === 'vulnerable')
      await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
      const addr = server.address()
      assert.ok(addr && typeof addr !== 'string')
      servers[kind] = { server, origin: `http://127.0.0.1:${addr.port}` }
    }
  })
  after(async () => {
    for (const { server } of Object.values(servers))
      await new Promise<void>(resolve => {
        server.closeAllConnections()
        server.close(() => resolve())
      })
  })

  const prove = (kind: 'vulnerable' | 'clean') => {
    const counters: string[] = []
    const urls: string[] = []
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      runId: `test-style-replay-${kind}`,
      targetOrigin: servers[kind].origin,
      personas: [],
      onCounter: name => void counters.push(name),
      send: async (_persona, r, signal) => {
        urls.push(r.url)
        const res = await fetch(r.url, {
          method: r.method,
          headers: r.headers,
          body: r.body,
          signal,
        })
        return {
          status: res.status,
          headers: { 'content-type': res.headers.get('content-type') ?? '' },
          body: await res.text(),
        }
      },
    })
    return host
      .runProofScript({ oracle: 'query_differential', mode: 'sqli_boolean', script: QUOTE_SCRIPT })
      .then(out => ({ out, counters, urls }))
  }

  test('a numeric slot confirms through the numeric replay after identical quote-style errors', async () => {
    const { out, counters, urls } = await prove('vulnerable')
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.ok(counters.includes('coding_prove.query_diff.style_replay'))
    // Pair-2 and style replays mint a fresh pair per replayed pair: no arm request recurs (`same_request_repeats`).
    const arms = urls.filter(u => new URL(u).searchParams.get('id') !== '42')
    assert.ok(arms.length >= 8)
    assert.equal(new Set(arms).size, arms.length, 'every boolean arm operand is fresh')
  })

  test('clean twin: every replayed style still rejects (0 FP) and the hint names them', async () => {
    const { out, counters } = await prove('clean')
    assert.equal(out.confirmed, false)
    assert.match(out.reasonCode ?? '', /identical_error_envelopes/)
    assert.match(
      out.hint ?? '',
      /host replayed untried boolean styles: numeric -> identical_error_envelopes, double_quote -> identical_error_envelopes/,
    )
    assert.ok(counters.includes('coding_prove.query_diff.style_replay'))
  })
})

const XWAPP_PAGE =
  '<?xml version="1.0" encoding="UTF-8"?><page xmlns="http://www.xwapp.org">' +
  '<link href="http://o/rest/wikis/xwapp/spaces/Sandbox" rel="http://www.xwapp.org/rel/space"/>' +
  '<id>xwapp:Sandbox.P1</id><name>P1</name><title>kovo_tc_1</title><hidden>false</hidden></page>'

const xmlExchange = (
  seq: number,
  roleTag: string,
  side: { request?: string; response?: string; responseType?: string },
): RecordedProveExchange => ({
  exchangeId: `ex${seq}`,
  seq,
  origin: 'http://o',
  method: 'PUT',
  path: '/rest/wikis/xwapp/spaces/Sandbox/pages/P1',
  pathAndQuery: '/rest/wikis/xwapp/spaces/Sandbox/pages/P1',
  query: {},
  rawRequestUrl: '/rest/wikis/xwapp/spaces/Sandbox/pages/P1',
  rawRequestHeaders: { 'content-type': 'application/xml' },
  rawRequestBody: side.request,
  requestHeaders: { 'content-type': 'application/xml' },
  requestBody: side.request,
  requestJson: undefined,
  status: 201,
  responseHeaders: { 'content-type': side.responseType ?? 'application/xml' },
  responseBody: side.response ?? '',
  responseJson: undefined,
  actorPersona: 'alice',
  actorTenant: 'tenant-a',
  actorRole: null,
  credentialFingerprint: 'fp-alice',
  roleTag,
  usedHandles: [],
})

describe('(c) XML-aware visibilityLeafOf + wrong_oracle_pivot guidance', () => {
  const round = (exchanges: RecordedProveExchange[]) => ({ exchanges, scrub: (t: string) => t })

  test('an XML response anchor names the exact element text leaf', () => {
    const leaf = visibilityLeafOf(
      round([xmlExchange(1, 'victimSetup', { response: XWAPP_PAGE })]),
      ['victimSetup'],
    )
    assert.deepEqual(leaf, {
      step: 1,
      roleTag: 'victimSetup',
      side: 'response',
      path: 'page.hidden',
      rendered: '"hidden": "false"',
    })
  })

  test('an XML request body is read when the response carries no structure', () => {
    const leaf = visibilityLeafOf(
      round([xmlExchange(1, 'victimSetup', { request: XWAPP_PAGE, response: '' })]),
      ['victimSetup'],
    )
    assert.equal(leaf?.side, 'request')
    assert.equal(leaf?.path, 'page.hidden')
  })

  test('HTML / malformed bodies never gain structure', () => {
    const html = xmlExchange(1, 'victimSetup', {
      response: XWAPP_PAGE,
      responseType: 'text/html',
    })
    const broken = xmlExchange(2, 'victimSetup', { response: XWAPP_PAGE.slice(0, -8) })
    assert.equal(visibilityLeafOf(round([html, broken]), ['victimSetup']), null)
  })

  test('wrongOraclePivotOf names the tenant-free pivot oracles', () => {
    assert.equal(
      wrongOraclePivotOf('why'),
      'wrong_oracle_pivot: why; pivot to kovo-run --prove intra_tenant_rbac | resource_scoped_rbac | ' +
        'missing_authentication or a non-AuthZ oracle',
    )
  })
})
