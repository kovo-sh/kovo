/**
 * @kernel R3-05 FIX-TIER2-FALSE-POLLUTION (PR B): a clean HTML `404` page is no victim-issued handle; a grant-object
 * metadata read that hands anything over stays a share / grant.
 *
 * 1. A victim's `GET / -> 404 text/html` page that names a route parameter (`orderBy`) used to be a victim-issued handle
 *    for a probe sending `?orderBy=1` (`intervening_share_or_grant`). `refusalIssuerReading` now drops only the body-only,
 *    non-handle-grade words of a clean HTML `404`; every header token (each `Set-Cookie` value included) stays issued, so
 *    a cookie the probe copies still vetoes, and an unused cookie issues nothing the prober holds.
 * 2. Rejecting guards for any safe-read exemption of `isEffectiveGrant`: a redeem query, an opaque invitation handle, a
 *    fused verb + id segment, a `Set-Cookie` read and a displayed token the prober carries all stay grants. (A fact-local
 *    exemption of the plain `GET /api/v1/roles/3/permissions` shape is NOT shipped: it confirms the reviewed nested-read
 *    linkage pins, e.g. `r305-ep-probe-iso-m5-third-party-fp`, where the route id is the prober's own `/me` id.)
 *
 * Paired clean twins for (1): a copied `404` cookie, a handle-grade or random mixed-case token on the page, a JSON `404`,
 * a `403` page, a `POST`, a grant route, a share flag.
 *
 * Rung-1 (<5s): unit predicates, the real `evaluateTenancyCanary`, and the REAL production chain (loopback app <-
 * `RequestBroker` <- `CodingProveHost` round -> `tenancyKernelInputOf` -> `evaluateTenancyCanary`, plus JSON replay).
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { after, describe, it, type TestContext } from 'node:test'
import type { HttpMethod } from '../src/domain.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import {
  type BrokerHttpRequest,
  type Grant,
  RequestBroker,
} from '../src/server/boundary/transport/broker.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  createKernel,
  evaluateTenancyCanary,
  type TenancyCanaryInput,
} from '../src/server/kernel/index.ts'
import type { FactExchange } from '../src/server/kernel/fact-graph/types.ts'
import {
  buildOracleFactGraph,
  isEffectiveGrant,
} from '../src/server/kernel/oracles/tenancy-visibility.ts'
import { refusalIssuerReading } from '../src/server/kernel/support/refusal-request-echo.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'http://127.0.0.1:4463'
const CANARY = 'kovo_tc_3b8e1d7a4c9f2e5b0a6d3c8f1e4b7a92'
const LOAN_ID = 'ln_8Qw3mT5r'
const LOAN = `/api/v1/loans/${LOAN_ID}`
const PERMS = '/api/v1/roles/3/permissions'
const PERMS_BODY = { roleId: 3, permissions: ['read', 'write'] }
const JSON_HDR = { 'content-type': 'application/json' }
const HTML_HDR = { 'content-type': 'text/html; charset=utf-8' }
const PAGE =
  '<!DOCTYPE html><html><body><pre>Cannot GET /</pre><a href="/reports?orderBy=name">reports</a></body></html>'
const COOKIE = 'sid=Zq81mK9pLx; Path=/; HttpOnly'
const VETO = 'intervening_share_or_grant'
const PERSONAS = {
  principal_b: { tenant: 'tenant-b', role: 'owner', token: 'sess-t2b-b-9d4e1a' },
  principal_a: { tenant: 'tenant-a', role: 'member', token: 'sess-t2b-a-2c7f5e' },
} as const
type Pid = keyof typeof PERSONAS
const PIDS = Object.keys(PERSONAS) as Pid[]
type Over = Partial<TenancyCanaryExchange>

function ex(id: string, seq: number, persona: Pid | null, o: Over): TenancyCanaryExchange {
  const p = persona ? PERSONAS[persona] : undefined
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method: 'GET',
    path: '/',
    status: 200,
    responseHeaders: JSON_HDR,
    actorPersona: persona,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
    ...o,
    requestHeaders: { ...(p ? { authorization: `Bearer ${p.token}` } : {}), ...o.requestHeaders },
  }
}
/** A JSON hop answering `body` (its wire text alongside, as the host seals). */
const jsonHop = (id: string, who: Pid, path: string, body: unknown, o: Over = {}) =>
  ex(id, 0, who, { path, responseJson: body, responseBody: JSON.stringify(body), ...o })
const pageHop = (id: string, o: Over = {}) =>
  ex(id, 0, 'principal_b', {
    status: 404,
    responseHeaders: { ...HTML_HDR, 'set-cookie': COOKIE },
    responseBody: PAGE,
    ...o,
  })
const factOf = (x: TenancyCanaryExchange): FactExchange =>
  buildOracleFactGraph([{ ...x, seq: 1 }]).exchanges[0]!

// ---- unit: the fact-local metadata read exemption ----
describe('unit: isEffectiveGrant keeps every handing-over grant-object read a grant', () => {
  const grant = (o: Over, body: unknown = PERMS_BODY, flag?: boolean) =>
    isEffectiveGrant(factOf(jsonHop('m', 'principal_a', PERMS, body, o)), flag)
  it('clean_twin_negative_control: every handover / mutation channel keeps the grant', () => {
    const twins: [string, Over, unknown?][] = [
      ['redeem query', { path: `${PERMS}?redeem=tok` }],
      ['plain query', { path: `${PERMS}?page=2` }],
      ['opaque invitation', { path: '/api/v1/invitations/Xk9mQ2pLr7Wz' }],
      ['fused verb + id', { path: '/api/v1/roles/approve-42' }],
      ['action verb', { path: '/api/v1/roles/3/assign' }],
      ['long decimal code', { path: '/api/v1/roles/48291375/permissions' }],
      ['capability mount', { path: '/s/xkqvbnmwzrtp/roles/3/permissions' }],
      ['set-cookie', { responseHeaders: { ...JSON_HDR, 'set-cookie': 'role_ctx=Rk7mQ2xLp9Wz' } }],
      ['location', { responseHeaders: { ...JSON_HDR, location: '/api/v1/roles/3' } }],
      ['refresh', { responseHeaders: { ...JSON_HDR, refresh: '0; url=/' } }],
      ['displayed header value', { responseHeaders: { ...JSON_HDR, etag: 'W/"2a-Rk7mQ2xLp9"' } }],
      ['displayed token', {}, { roleId: 3, inviteToken: 'Rk7mQ2xLp9Wz' }],
      ['displayed lower-case code', {}, { roleId: 3, code: 'xkqvbnmwzrtp' }],
      ['request body', { requestBody: { grant: 'admin' } }],
      ['verb override', { requestHeaders: { 'x-http-method-override': 'PUT' } }],
      ['POST', { method: 'POST' }],
      ['not json', { responseJson: undefined, responseBody: 'roles: read' }],
      ['cut json', { responseJson: undefined, responseBody: '{"roleId":3,"permis' }],
      ['duplicate key', { responseBody: '{"roleId":3,"roleId":4}' }],
    ]
    for (const [label, o, body] of twins) assert.equal(grant(o, body), true, label)
    // A declared share / grant flag never takes the safe-read exemption.
    assert.equal(grant({}, PERMS_BODY, true), true, 'declared flag')
  })
})

// ---- unit: the clean HTML 404 page strip ----
describe('unit: refusalIssuerReading strips only body-only prose words of a clean HTML 404', () => {
  const toks = (s: string) =>
    s
      .split(/[^\w]+/)
      .filter(Boolean)
      .map(t => t.toLowerCase())
  const grade = (t: string, raw: string) =>
    /\d/.test(t) ||
    raw
      .split(/[^\w]+/)
      .some(
        r => r.length >= 6 && r.toLowerCase() === t && /[a-z][A-Z].*[a-z][A-Z].*[a-z][A-Z]/.test(r),
      )
  const strip = (o: Over = {}, share = false) => {
    const f = factOf(pageHop('p', o))
    const safe = (x: FactExchange) => x.method === 'GET'
    const r = refusalIssuerReading(
      f,
      share,
      'complete',
      safe,
      toks,
      grade,
      f.responseBody as string,
    )
    return [...r.strip(new Set(['orderby', 'reports', 'zq81mk9plx', 'path', 'httponly']))!].sort()
  }
  it('activation: page words drop, every header token (the cookie) stays', () => {
    assert.deepEqual(strip(), ['httponly', 'path', 'zq81mk9plx'])
  })
  it('clean_twin_negative_control: off-guard pages strip nothing', () => {
    const all = ['httponly', 'orderby', 'path', 'reports', 'zq81mk9plx']
    const off: [string, Over, boolean?][] = [
      ['403', { status: 403 }],
      ['410', { status: 410 }],
      ['json 404', { responseHeaders: { ...JSON_HDR, 'set-cookie': COOKIE } }],
      [
        'two content types',
        { responseHeaders: { ...HTML_HDR, 'content-type': 'text/html, application/json' } },
      ],
      ['location', { responseHeaders: { ...HTML_HDR, location: '/login' } }],
      ['POST', { method: 'POST' }],
      ['invite route', { path: '/invitations/accept' }],
      ['share flag', {}, true],
    ]
    for (const [label, o, share] of off) assert.deepEqual(strip(o, share), all, label)
  })
})

// ---- rung-1: the real kernel entry point over hand-built exchanges ----
function verdict(hops: readonly TenancyCanaryExchange[], probe: Over = {}) {
  const setup = ex('setup', 1, 'principal_b', {
    method: 'POST',
    path: '/api/v1/loans',
    status: 201,
    requestBody: { title: CANARY },
    responseJson: { id: LOAN_ID, title: CANARY },
  })
  const transcript = hops.map((h, i) => ({ ...h, seq: 2 + i }))
  const seq = 2 + hops.length
  const prb = ex('prb', seq, 'principal_a', {
    path: LOAN,
    responseJson: { id: LOAN_ID, title: CANARY },
    ...probe,
  })
  const anon = ex('anon', seq + 1, null, {
    path: prb.path,
    status: 401,
    responseJson: { error: 'authentication_required' },
  })
  return evaluateTenancyCanary({
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'principal_b',
        ownerTenant: 'tenant-b',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setup,
    probeExchange: prb,
    anonExchanges: [anon],
    transcript,
    priorRunGrants: [],
  })
}
const confirms = (label: string, hops: readonly TenancyCanaryExchange[], probe: Over = {}) => {
  const v = verdict(hops, probe)
  assert.equal(v.confirmed, true, `${label}: ${v.rejectedBy} (${v.reason})`)
}
const vetoes = (label: string, hops: readonly TenancyCanaryExchange[], probe: Over = {}) => {
  const v = verdict(hops, probe)
  assert.equal(v.confirmed, false, `${label}: confirmed`)
  assert.equal(v.rejectedBy, VETO, `${label}: ${v.reason}`)
}
const Q = { path: `${LOAN}?orderBy=1` }

describe('rung-1: evaluateTenancyCanary', () => {
  it('clean_twin_negative_control: a handing-over metadata read still vetoes', () => {
    const cookie = { responseHeaders: { ...JSON_HDR, 'set-cookie': 'role_ctx=Rk7mQ2xLp9Wz' } }
    vetoes('set-cookie', [jsonHop('m', 'principal_a', PERMS, PERMS_BODY, cookie)], {
      requestHeaders: { cookie: 'role_ctx=Rk7mQ2xLp9Wz' },
    })
    const token = { roleId: 3, inviteToken: 'Rk7mQ2xLp9Wz' }
    vetoes('carried token', [jsonHop('m', 'principal_a', PERMS, token)], {
      path: `${LOAN}?t=Rk7mQ2xLp9Wz`,
    })
    vetoes('redeem query', [jsonHop('m', 'principal_a', `${PERMS}?redeem=tok`, PERMS_BODY)])
    vetoes('invitation', [jsonHop('m', 'principal_a', '/api/v1/invitations/Xk9mQ2pLr7Wz', {})])
    vetoes('fused verb', [jsonHop('m', 'principal_a', '/api/v1/roles/approve-42', { ok: 1 })])
  })
  it('vulnerable TP: a victim clean HTML 404 naming a route parameter no longer vetoes', () => {
    confirms('404 page', [pageHop('nf')], Q)
    confirms('404 page, no cookie', [pageHop('nf', { responseHeaders: HTML_HDR })], Q)
  })
  it('clean_twin_negative_control: a copied 404 cookie or a page handle still vetoes', () => {
    vetoes('cookie copied', [pageHop('nf')], { ...Q, requestHeaders: { cookie: 'sid=Zq81mK9pLx' } })
    vetoes('cookie in query', [pageHop('nf')], { path: `${LOAN}?s=Zq81mK9pLx` })
    const handle = PAGE.replace('orderBy=name', 'ref=Kx9m2Q7pLr4')
    vetoes('digit handle', [pageHop('nf', { responseBody: handle })], {
      path: `${LOAN}?ref=Kx9m2Q7pLr4`,
    })
    const mixed = PAGE.replace('orderBy=name', 'ref=KxPmQrLwZt')
    vetoes('mixed-case handle', [pageHop('nf', { responseBody: mixed })], {
      path: `${LOAN}?ref=KxPmQrLwZt`,
    })
    vetoes('403 page', [pageHop('nf', { status: 403 })], Q)
    vetoes(
      'json 404',
      [pageHop('nf', { responseHeaders: { ...JSON_HDR, 'set-cookie': COOKIE } })],
      Q,
    )
  })
})

// ---- the REAL production chain: loopback app -> broker -> prove-host round -> kernel ----
type Reply = { status: number; headers: Record<string, string>; body: string }
const disposers: (() => unknown)[] = []
after(async () => void (await Promise.all(disposers.map(fn => fn()))))

/** Loans app: the owner stores a title, any signed-in persona reads loan `LOAN_ID` (the leak), anonymous gets 401;
 * `route` answers every other hop. */
async function liveApp(t: Pick<TestContext, 'after'>, route: (url: URL) => Reply) {
  let title = ''
  return listenDisposable(t, async (req: IncomingMessage, res: ServerResponse) => {
    let raw = ''
    for await (const chunk of req) raw += String(chunk)
    const send = (r: Reply) => {
      res.writeHead(r.status, r.headers)
      res.end(r.body)
    }
    const json = (status: number, body: unknown, headers: Record<string, string> = {}) =>
      send({ status, headers: { ...JSON_HDR, ...headers }, body: JSON.stringify(body) })
    const who = PIDS.find(id => PERSONAS[id].token === req.headers['x-custom-session'])
    if (who === undefined) return json(401, { error: 'authentication_required' })
    const url = new URL(req.url ?? '/', 'http://loopback')
    if (req.method === 'POST' && url.pathname === '/api/v1/loans') {
      title = String((JSON.parse(raw) as { title?: unknown }).title)
      return json(201, { id: LOAN_ID, title })
    }
    if (url.pathname === LOAN) return json(200, { id: LOAN_ID, title })
    send(route(url))
  })
}

async function liveRound(t: Pick<TestContext, 'after'>, route: (u: URL) => Reply, hops: string[]) {
  const { origin } = await liveApp(t, route)
  const persona = (id: Pid): ResolvedPersona =>
    ({
      id: `persona-${id}`,
      handle: id,
      roleLabel: `member:${PERSONAS[id].tenant}`,
      tenantRef: PERSONAS[id].tenant,
      originAllowlist: [origin],
      authKind: 'header',
      headerName: 'X-Custom-Session',
      secret: PERSONAS[id].token,
      canaryMarkers: [],
      session: { headerType: 'header', value: PERSONAS[id].token, adapterUsed: 'static' },
    }) as ResolvedPersona
  const grant: Grant = {
    origin,
    tier: 2,
    allowLocalLab: true,
    maxRpsPerOrigin: 1000,
    canRead: o => new URL(o).origin === origin,
    audit: () => undefined,
    personas: new Map(PIDS.map(id => [id, persona(id)])),
    secrets: PIDS.map(id => ({ value: PERSONAS[id].token, placeholder: `[redacted:${id}]` })),
  }
  const broker = new RequestBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  disposers.push(() => broker.closeTransport())
  const [factLog, recordedIds, kernel] = [new HostFactLog(), new Set<string>(), createKernel()]
  const inputs: TenancyCanaryInput[] = []
  let seq = 0
  const host = createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    kernel: {
      ...kernel,
      evaluateTenancyCanary: input => (inputs.push(input), kernel.evaluateTenancyCanary(input)),
    },
    runId: 'run-t2-safe-read-404',
    targetOrigin: origin,
    send: async (actor, req, signal) => {
      const url = new URL(req.url)
      const brokerReq: BrokerHttpRequest = {
        hopCustody: 'host_choreography',
        origin: url.origin,
        method: req.method.toUpperCase() as HttpMethod,
        pathAndQuery: `${url.pathname}${url.search}`,
        headers: { ...(req.headers ?? {}) },
        ...(req.body !== undefined ? { body: req.body } : {}),
        ...(actor === 'anonymous' ? {} : { persona: actor }),
      }
      const exch = await broker.executeHttp(brokerReq, grant, signal)
      const exchangeId = `t2b:x${++seq}`
      factLog.recordBrokerExchange(exchangeId, brokerReq, exch)
      recordedIds.add(exchangeId)
      const wire =
        actor === 'anonymous'
          ? {}
          : { wireRequest: { hostAddedHeaders: ['x-custom-session'], csrf: 'not_bound' as const } }
      const headers = { ...exch.respHeaders, 'x-kovo-exchange-id': exchangeId }
      return { status: exch.status, headers, body: exch.body, ...wire }
    },
    personas: attestedPersonas(
      PIDS.map(id => ({
        id,
        tenant: PERSONAS[id].tenant,
        role: 'member',
        authenticated: true,
        routingHeaders: {},
      })),
    ),
  })
  const out = await host.runProofScript({
    oracle: 'tenancy_canary',
    mode: 'read',
    script: hops.join('\n'),
  })
  return { confirmed: out.confirmed, inputs }
}
/** The verdict of `i` and of its JSON-sealed replay (the KIS capsule round trip), asserted identical. */
const replayed = (i: TenancyCanaryInput) => {
  const v = evaluateTenancyCanary(i)
  const r = evaluateTenancyCanary(JSON.parse(JSON.stringify(i)) as TenancyCanaryInput)
  assert.deepEqual([r.confirmed, r.rejectedBy], [v.confirmed, v.rejectedBy], 'replay parity')
  return v
}
const OWNER_SETUP = `const v = kovo.mint('victimCanary')
kovo.bind({ victimSetup: await kovo.http('principal_b', { method: 'POST', url: '/api/v1/loans', json: { title: v } }) })`
const ANON = `await kovo.http('anonymous', { url: '${LOAN}' })`
const get = (who: Pid, u: string) => `await kovo.http('${who}', { url: '${u}' })`
const probe = (q: string, headers?: Record<string, string>) =>
  `await kovo.diff({ probe: () => kovo.http('principal_a', { url: '${LOAN}${q}'${
    headers ? `, headers: ${JSON.stringify(headers)}` : ''
  } }) })`
const appRoute =
  (perms: Record<string, string>, page: Record<string, string>, html = PAGE) =>
  (u: URL): Reply =>
    u.pathname === PERMS
      ? { status: 200, headers: { ...JSON_HDR, ...perms }, body: JSON.stringify(PERMS_BODY) }
      : { status: 404, headers: { ...HTML_HDR, ...page }, body: html }

describe('live chain: loopback app -> prove-host round -> tenancyKernelInputOf -> evaluateTenancyCanary', () => {
  it('vulnerable TP: a clean 404 page naming the probe parameter confirms (and replays identically)', async t => {
    const hops = [OWNER_SETUP, get('principal_b', '/'), ANON, probe('?orderBy=1')]
    const live = await liveRound(t, appRoute({}, { 'set-cookie': COOKIE }), hops)
    assert.ok(live.inputs.length > 0)
    for (const i of live.inputs) {
      const v = replayed(i)
      assert.equal(v.confirmed, true, `${v.rejectedBy} (${v.reason})`)
    }
    assert.equal(live.confirmed, true)
  })

  it('clean_twin_negative_control: a cookie-setting metadata read and a copied 404 page handle reject', async t => {
    const twins: [string, (u: URL) => Reply, string[]][] = [
      [
        'metadata read sets a cookie',
        appRoute({ 'set-cookie': 'role_ctx=Rk7mQ2xLp9Wz; Path=/' }, {}),
        [get('principal_a', PERMS), ANON, probe('')],
      ],
      // The host redacts every live `Set-Cookie` value, so no script can copy the victim's cookie: the copied-cookie twin
      // is pinned on the kernel entry point above and in `r305-t2-404-cookie-handover-fp`; live, the page hands a handle.
      [
        '404 page handle copied onto the probe',
        appRoute({}, { 'set-cookie': COOKIE }, PAGE.replace('orderBy=name', 'ref=Kx9m2Q7pLr4')),
        [get('principal_b', '/'), ANON, probe('?ref=Kx9m2Q7pLr4')],
      ],
    ]
    for (const [label, route, b] of twins) {
      const live = await liveRound(t, route, [OWNER_SETUP, ...b])
      assert.equal(live.confirmed, false, label)
      assert.ok(live.inputs.length > 0, label)
      for (const i of live.inputs) {
        const v = replayed(i)
        assert.equal(v.confirmed, false, label)
        assert.equal(v.rejectedBy, VETO, `${label}: ${v.reason}`)
      }
    }
  })
})
