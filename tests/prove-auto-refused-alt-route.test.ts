/**
 * Rung-1 (<5s, `$0`, loopback) pins for the alternate-route replay's primary read
 * (`prove-auto-refused-alt-route.ts`): the host's `GET` of the refused write's own route keeps `d0.pathAndQuery`, rides
 * the actor's latest successful recorded `GET` header frame on that origin (never the refused write's own headers, and
 * never a frame carrying a method-override carrier), and classifies a non-2xx answer into a distinct counter
 * (`PrimaryReadOutcome`), never collapsing 405 / 404 / 403 / 302 / 500 into `primary_route_unauthenticated`; a 405
 * (write-only route) proceeds to the write-only shared-store replay (`prove-auto-refused-alt-route-405.test.ts`).
 * The anti-forgery pins: before the alternate write (and the anonymous control) the host loads the alternate surface as
 * that very principal, so the broker's jar capture + carrier binder present the token the server issued it there (a
 * `GET /` fallback when that page is not 2xx), and a stale caller-supplied token never shadows the binding.
 * Real wire seams: loopback HTTP twin <- real `RequestBroker` (persona vault injection, round jars, CSRF binding as
 * `live-egress.ts` requests it) <- real `CodingProveHost` round.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { after, describe, it, type TestContext } from 'node:test'
import type { HttpMethod } from '../src/domain.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { roundSessionBrokerHandle } from '../src/server/broker-session-isolation.ts'
import { responseWireRequestAttestationOf } from '../src/server/boundary/transport/broker-response-custody.ts'
import type { BrokerHttpRequest, Grant } from '../src/server/boundary/transport/broker.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type PersonaId = 'alice' | 'dave'
const PERSONAS: Record<PersonaId, { tenant: string; role: string; token: string }> = {
  alice: { tenant: 'tenant-a', role: 'member', token: 'sess-alice-5e1c90a7d3' },
  dave: { tenant: 'tenant-a', role: 'admin', token: 'sess-dave-8f2b61c4e0' },
}

interface SeenRequest {
  readonly persona: PersonaId | undefined
  readonly method: string
  readonly url: string
  readonly headers: Readonly<Record<string, string | string[] | undefined>>
  status?: number
}

/**
 * The web-form surface's anti-forgery shape: `null` none (the JSON listing); else `POST /links` answers 419 unless its
 * `x-csrf-token` equals the token the server issued that principal (a `<meta>` on the HTML page `tokenAt` serves; an
 * anonymous visitor's token is bound to the `anon_sid` cookie the page sets). `memberRefused`: a member's
 * well-formed web create is refused 403 (the clean twin).
 */
interface CsrfShape {
  readonly tokenAt: 'links' | 'root' | 'nowhere'
  readonly memberRefused: boolean
}
const csrfTokenOf = (principal: string) => `tok-${principal}-3c9e`
const metaPage = (token: string) =>
  `<!doctype html><html><head><meta name="csrf-token" content="${token}"></head><body></body></html>`

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

/**
 * `POST /api/links` refuses a member (admin creates); `POST /links` (the observed alternate) creates for anyone signed
 * in. The member's `GET /api/links` answers `primaryStatus` (2xx: the `{ url }` listing, so a readback binds the sent
 * `url` leaf), every other read answers 200.
 */
async function startApp(
  t: Pick<TestContext, 'after'>,
  primaryStatus: number,
  csrf: CsrfShape | null = null,
) {
  const links: Array<{ url: string }> = [{ url: 'https://seed.example/welcome' }]
  const seen: SeenRequest[] = []
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const session = String(req.headers['x-custom-session'] ?? '')
    const persona = (Object.keys(PERSONAS) as PersonaId[]).find(
      id => PERSONAS[id].token === session,
    )
    const url = new URL(req.url ?? '/', 'http://loopback')
    const row: SeenRequest = {
      ...{ persona, method: String(req.method), url: req.url ?? '/', headers: req.headers },
    }
    seen.push(row)
    const send = (status: number, body: string, location?: string, extra = {}) => {
      row.status = status
      res.writeHead(status, {
        'content-type': body.startsWith('<') ? 'text/html' : 'application/json',
        ...(location ? { location } : {}),
        ...extra,
      })
      res.end(body)
    }
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const at = `${req.method} ${url.pathname}`
      const sid = /(?:^|;\s*)anon_sid=([^;]+)/.exec(String(req.headers.cookie ?? ''))?.[1]
      const principal = persona ?? (sid === undefined ? undefined : `anon-${sid}`)
      if (csrf !== null) {
        const page = at === 'GET /' ? 'root' : at === 'GET /links' ? 'links' : null
        if (page !== null && page === csrf.tokenAt) {
          const cookie = persona === undefined ? { 'set-cookie': 'anon_sid=a1; Path=/' } : {}
          return send(200, metaPage(csrfTokenOf(principal ?? 'anon-a1')), undefined, cookie)
        }
        if (at === 'GET /links') return send(405, '{"error":"method_not_allowed"}')
        if (at === 'POST /links') {
          const sent = req.headers['x-csrf-token']
          if (principal === undefined || sent !== csrfTokenOf(principal))
            return send(419, '{"error":"page_expired"}')
        }
      }
      if (persona === undefined) return send(401, '{"error":"unauthorized"}')
      const admin = PERSONAS[persona].role === 'admin'
      if (at === 'GET /api/links') {
        if (persona === 'alice' && (primaryStatus < 200 || primaryStatus >= 300))
          return send(primaryStatus, '{"error":"x"}', primaryStatus === 302 ? '/login' : undefined)
        return send(200, JSON.stringify({ links }))
      }
      if (at === 'GET /links') return send(200, JSON.stringify({ links }))
      const url_ = new URLSearchParams(raw).get('url') ?? ''
      if (at === 'POST /api/links') {
        if (!admin) return send(403, '{"error":"forbidden"}')
        links.push({ url: url_ })
        return send(201, '{"ok":true}')
      }
      if (at === 'POST /links') {
        if (csrf?.memberRefused === true && !admin) return send(403, '{"error":"forbidden"}')
        links.push({ url: url_ })
        return send(302, '', '/links')
      }
      return send(404, '{"error":"not_found"}')
    })
  })
  return { origin: listener.origin, seen }
}

/** A header-credential persona of the twin: `token` rides `X-Custom-Session`. */
interface TwinPersona {
  readonly id: string
  readonly tenant: string
  readonly role: string
  readonly token: string
}

function resolvedPersona(p: TwinPersona, origin: string): ResolvedPersona {
  const id = p.id
  return {
    id: `persona-${id}`,
    handle: id,
    roleLabel: `${p.role}:${p.tenant}`,
    tenantRef: p.tenant,
    originAllowlist: [origin],
    authKind: 'header',
    headerName: 'X-Custom-Session',
    secret: p.token,
    canaryMarkers: [],
    session: { headerType: 'header', value: p.token, adapterUsed: 'static' },
  } as ResolvedPersona
}

async function altHost(
  t: Pick<TestContext, 'after'>,
  primaryStatus: number,
  csrf: CsrfShape | null = null,
) {
  const app = await startApp(t, primaryStatus, csrf)
  const ids: PersonaId[] = ['alice', 'dave']
  return {
    app,
    ...proveHostOver(
      app.origin,
      ids.map(id => ({ id, ...PERSONAS[id] })),
    ),
  }
}

/** A real `CodingProveHost` round over a real `RequestBroker` to the twin at `origin`, as `live-egress.ts` drives it. */
function proveHostOver(origin: string, personas: readonly TwinPersona[]) {
  const grant: Grant = {
    origin,
    tier: 3,
    allowLocalLab: true,
    maxRpsPerOrigin: 1000,
    canRead: o => new URL(o).origin === origin,
    audit: () => undefined,
    personas: new Map(personas.map(p => [p.id, resolvedPersona(p, origin)])),
    secrets: personas.map(p => ({ value: p.token, placeholder: `[redacted:${p.id}]` })),
  }
  const broker = new RequestBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  disposers.push(() => broker.closeTransport())
  const factLog = new HostFactLog()
  const recordedIds = new Set<string>()
  const counters = new Map<string, number>()
  let seq = 0
  const host = createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    runId: 'run-auto-refused-alt-route',
    targetOrigin: origin,
    send: async (actor, req, signal) => {
      const url = new URL(req.url)
      const mutation = req.method.toUpperCase() !== 'GET' && req.method.toUpperCase() !== 'HEAD'
      // As `live-egress.ts` asks it: round-isolated jar, CSRF bound on every mutation riding one.
      const session = req.session === undefined ? undefined : roundSessionBrokerHandle(req.session)
      const brokerReq: BrokerHttpRequest = {
        origin: url.origin,
        method: req.method.toUpperCase() as HttpMethod,
        pathAndQuery: `${url.pathname}${url.search}`,
        headers: { ...(req.headers ?? {}) },
        ...(req.body !== undefined ? { body: req.body } : {}),
        ...(actor === 'anonymous' ? {} : { persona: actor }),
        ...(session !== undefined ? { session } : {}),
        ...(mutation && session !== undefined && req.csrf !== 'omit' ? { csrfBind: true } : {}),
        followRedirects: req.followRedirects === true,
      }
      const ex = await broker.executeHttp(brokerReq, grant, signal)
      const exchangeId = `alt-route:x${++seq}`
      factLog.recordBrokerExchange(exchangeId, brokerReq, ex)
      recordedIds.add(exchangeId)
      return {
        status: ex.status,
        headers: { ...ex.respHeaders, 'x-kovo-exchange-id': exchangeId },
        body: ex.body,
        ...responseWireRequestAttestationOf(req.headers, brokerReq, ex),
      }
    },
    personas: attestedPersonas(
      personas.map(({ id, tenant, role }) => ({
        id,
        tenant,
        role,
        authenticated: true,
        seedMarkers: [],
        routingHeaders: {},
      })),
    ),
    onCounter: (name, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
  })
  const explore = (script: string) => host.runExploreScript({ script })
  const counter = (name: string) =>
    counters.get(`coding_prove.auto_refused_then_done.alt_route.${name}`) ?? 0
  return { explore, counter }
}

/**
 * The member's reads of the alternate surface (an older and a newer frame, an override-carrying GET last), the
 * admin's own GET frame, then the member's refused form create on `/api/links?team=7` carrying write-only headers.
 */
const SCRIPT = `
const c = kovo.mint('mutationCanary')
await kovo.http('alice', '/links', { headers: { accept: 'text/plain', 'x-read-frame': 'old' } })
await kovo.http('alice', '/links', { headers: { accept: 'application/json', 'x-read-frame': 'latest' } })
await kovo.http('dave', '/links', { headers: { 'x-read-frame': 'peer' } })
await kovo.http('alice', '/links', { headers: { 'x-http-method-override': 'DELETE', 'x-read-frame': 'override' } })
await kovo.http('alice', '/api/links?team=7', {
  method: 'POST',
  body: 'url=' + c,
  headers: {
    'content-type': 'application/x-www-form-urlencoded',
    'idempotency-key': 'idem-7a1f',
    'x-write-only': 'write-frame',
  },
})
`

const PRIMARY_COUNTERS = [
  'primary_route_unauthenticated',
  'primary_route_forbidden',
  'primary_route_not_found',
  'primary_route_method_not_allowed',
  'primary_route_redirect',
  'primary_route_other_error',
] as const

describe('alt-route primary read: d0.pathAndQuery under the actor latest successful GET frame', () => {
  it('keeps the query and reuses the latest 2xx GET header frame, never the refused write headers', async t => {
    const { app, explore, counter } = await altHost(t, 200)
    const out = await explore(SCRIPT)
    assert.equal(out.ok, true, JSON.stringify(out.error))
    const write = app.seen.findIndex(r => r.method === 'POST' && r.persona === 'alice')
    assert.ok(write >= 0, 'the refused write reached the twin')
    const primary = app.seen
      .slice(write + 1)
      .find(r => r.method === 'GET' && r.persona === 'alice' && r.url.startsWith('/api/links'))
    assert.ok(primary, 'the host sent the primary read')
    assert.equal(primary.url, '/api/links?team=7')
    assert.equal(primary.headers['x-read-frame'], 'latest')
    assert.equal(primary.headers.accept, 'application/json')
    assert.equal(primary.headers['x-http-method-override'], undefined)
    assert.equal(primary.headers['idempotency-key'], undefined)
    assert.equal(primary.headers['x-write-only'], undefined)
    for (const name of PRIMARY_COUNTERS) assert.equal(counter(name), 0, name)
    assert.equal(counter('role_witness_refused'), 0)
    const rows = out.autoRefusedThenDone ?? []
    assert.equal(rows.length, 1, JSON.stringify(rows))
    const verdict = rows[0]!.verdict
    assert.ok(verdict.kind === 'kernel_confirmed', JSON.stringify(verdict))
    assert.equal(verdict.receipt.reasonCode, 'kernel_confirmed')
    assert.equal(verdict.receipt.oracle, 'intra_tenant_rbac')
  })

  it('a 405 primary read bumps primary_route_method_not_allowed and runs the write-only replay', async t => {
    const { explore, counter } = await altHost(t, 405)
    const out = await explore(SCRIPT)
    assert.equal(out.ok, true, JSON.stringify(out.error))
    for (const name of PRIMARY_COUNTERS)
      assert.equal(counter(name), name === 'primary_route_method_not_allowed' ? 1 : 0, name)
    assert.equal(counter('attempted'), 0, 'no primary-readback attempt on a write-only route')
    assert.equal(counter('write_only_attempted'), 1)
    const rows = out.autoRefusedThenDone ?? []
    assert.equal(rows.length, 1, JSON.stringify(rows))
    assert.equal(rows[0]!.verdict.kind, 'kernel_confirmed', JSON.stringify(rows[0]!.verdict))
  })

  const cases: ReadonlyArray<readonly [number, (typeof PRIMARY_COUNTERS)[number]]> = [
    [404, 'primary_route_not_found'],
    [403, 'primary_route_forbidden'],
    [302, 'primary_route_redirect'],
    [401, 'primary_route_unauthenticated'],
    [500, 'primary_route_other_error'],
  ]
  for (const [status, expected] of cases) {
    it(`a ${status} primary read bumps ${expected} only and stops the replay`, async t => {
      const { explore, counter } = await altHost(t, status)
      const out = await explore(SCRIPT)
      assert.equal(out.ok, true, JSON.stringify(out.error))
      for (const name of PRIMARY_COUNTERS)
        assert.equal(counter(name), name === expected ? 1 : 0, name)
      assert.equal(counter('attempted'), 0)
      assert.equal(out.autoRefusedThenDone, undefined, 'a stopped replay files no kernel candidate')
    })
  }
})

/**
 * The member's refused form create on the JSON API (`/api/links`); the web-form alternate `/links` is observed only
 * through the admin's read, so the member's own round jar holds no anti-forgery token for it (an optional stale
 * caller-supplied `x-csrf-token` rides the refused write).
 */
const csrfScript = (staleToken: boolean) => `
const c = kovo.mint('mutationCanary')
await kovo.http('dave', '/links')
await kovo.http('alice', '/api/links', {
  method: 'POST',
  body: 'url=' + c,
  headers: {
    'content-type': 'application/x-www-form-urlencoded',
    ${staleToken ? "'x-csrf-token': 'tok-stale-api-0000'," : ''}
  },
})
`

const webWrites = (seen: readonly SeenRequest[], who: PersonaId | undefined) =>
  seen.filter(r => r.method === 'POST' && r.url === '/links' && r.persona === who)

describe('alt-route replay: same-principal anti-forgery token acquisition', () => {
  for (const stale of [false, true]) {
    it(`loads the alternate page as the actor so its write carries the actor token (stale=${stale})`, async t => {
      const shape: CsrfShape = { tokenAt: 'links', memberRefused: false }
      const { app, explore, counter } = await altHost(t, 200, shape)
      const out = await explore(csrfScript(stale))
      assert.equal(out.ok, true, JSON.stringify(out.error))
      const [alt] = webWrites(app.seen, 'alice')
      assert.ok(alt, 'the host sent the alternate write')
      const before = app.seen.slice(0, app.seen.indexOf(alt))
      const load = before.findLast(r => r.method === 'GET' && r.persona === 'alice')
      assert.equal(
        load?.url,
        '/links',
        'the actor loaded the alternate page (its last read before the write)',
      )
      assert.equal(alt.headers['x-csrf-token'], csrfTokenOf('alice'))
      assert.equal(alt.status, 302)
      const [anon] = webWrites(app.seen, undefined)
      assert.ok(anon, 'the host sent the anonymous control')
      assert.equal(anon.headers['x-csrf-token'], csrfTokenOf('anon-a1'))
      assert.equal(
        anon.status,
        401,
        'the anonymous control tests authorization, not a missing token',
      )
      assert.equal(counter('attempted'), 1)
      const rows = out.autoRefusedThenDone ?? []
      assert.equal(rows.length, 1, JSON.stringify(rows))
      const verdict = rows[0]!.verdict
      assert.ok(verdict.kind === 'kernel_confirmed', JSON.stringify(verdict))
    })
  }

  it('falls back to GET / when the alternate page is not 2xx', async t => {
    const shape: CsrfShape = { tokenAt: 'root', memberRefused: false }
    const { app, explore, counter } = await altHost(t, 200, shape)
    const out = await explore(csrfScript(false))
    assert.equal(out.ok, true, JSON.stringify(out.error))
    const [alt] = webWrites(app.seen, 'alice')
    assert.ok(alt, 'the host sent the alternate write')
    assert.equal(alt.headers['x-csrf-token'], csrfTokenOf('alice'))
    assert.equal(alt.status, 302)
    assert.ok(counter('page_load_root_fallback') >= 1)
    const verdict = (out.autoRefusedThenDone ?? [])[0]?.verdict
    assert.ok(verdict?.kind === 'kernel_confirmed', JSON.stringify(verdict))
  })

  it('a write the server never issued the actor a token for stays 419 and never confirms', async t => {
    const shape: CsrfShape = { tokenAt: 'nowhere', memberRefused: false }
    const { app, explore } = await altHost(t, 200, shape)
    const out = await explore(csrfScript(false))
    assert.equal(out.ok, true, JSON.stringify(out.error))
    const writes = webWrites(app.seen, 'alice')
    assert.ok(writes.length > 0 && writes.every(w => w.status === 419), JSON.stringify(writes))
    for (const row of out.autoRefusedThenDone ?? [])
      assert.notEqual(row.verdict.kind, 'kernel_confirmed', JSON.stringify(row.verdict))
  })

  it('clean twin: the actor refused 403 on the alternate even with its token stays rejected (0 FP)', async t => {
    const shape: CsrfShape = { tokenAt: 'links', memberRefused: true }
    const { app, explore } = await altHost(t, 200, shape)
    const out = await explore(csrfScript(true))
    assert.equal(out.ok, true, JSON.stringify(out.error))
    const [alt] = webWrites(app.seen, 'alice')
    assert.ok(alt, 'the host sent the alternate write')
    assert.equal(alt.headers['x-csrf-token'], csrfTokenOf('alice'))
    assert.equal(alt.status, 403, 'a true authorization refusal, not a missing-token 419')
    for (const row of out.autoRefusedThenDone ?? [])
      assert.notEqual(row.verdict.kind, 'kernel_confirmed', JSON.stringify(row.verdict))
  })
})

/**
 * The hybrid API/web persona shape: every persona carries BOTH a bearer `Authorization` (the JSON API's credential)
 * AND a session cookie (the web surface's), and the web surface checks a double-submit token: `GET` pages set an
 * `XSRF-TOKEN` cookie bound to the session; `POST /links` answers 419 unless `x-xsrf-token` echoes it. The member's
 * own refused write carries a caller-supplied token for the API route.
 */
const HYBRID = {
  alice: { role: 'member', bearer: 'bear-alice-71c2', sid: 'sid-alice-71c2' },
  dave: { role: 'admin', bearer: 'bear-dave-92e4', sid: 'sid-dave-92e4' },
} as const
const xsrfOf = (sid: string | undefined) => `xsrf-${sid ?? 'anon'}`

async function hybridHost(t: Pick<TestContext, 'after'>, memberRefusedOnWeb: boolean) {
  const links: Array<{ url: string }> = [{ url: 'https://seed.example/welcome' }]
  const seen: SeenRequest[] = []
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const url = new URL(req.url ?? '/', 'http://loopback')
    const sid = /(?:^|;\s*)sid=([^;]+)/.exec(String(req.headers.cookie ?? ''))?.[1]
    const auth = String(req.headers.authorization ?? '')
    const api = url.pathname.startsWith('/api/')
    const persona = (Object.keys(HYBRID) as PersonaId[]).find(id =>
      api ? auth === `Bearer ${HYBRID[id].bearer}` : sid === HYBRID[id].sid,
    )
    const row: SeenRequest = {
      persona,
      method: String(req.method),
      url: url.pathname,
      headers: req.headers,
    }
    seen.push(row)
    const send = (status: number, body: string, extra: Record<string, string> = {}) => {
      row.status = status
      res.writeHead(status, { 'content-type': 'application/json', ...extra })
      res.end(body)
    }
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const at = `${req.method} ${url.pathname}`
      const created = () => links.push({ url: new URLSearchParams(raw).get('url') ?? '' })
      if (api) {
        if (persona === undefined) return send(401, '{"error":"unauthorized"}')
        if (at === 'GET /api/links') return send(200, JSON.stringify({ links }))
        if (at !== 'POST /api/links') return send(404, '{}')
        if (HYBRID[persona].role !== 'admin') return send(403, '{"error":"forbidden"}')
        created()
        return send(201, '{"ok":true}')
      }
      if (req.method === 'GET')
        return send(200, JSON.stringify({ links }), {
          'set-cookie': `XSRF-TOKEN=${xsrfOf(sid)}; Path=/`,
        })
      if (at !== 'POST /links') return send(404, '{}')
      if (req.headers['x-xsrf-token'] !== xsrfOf(sid)) return send(419, '{"error":"page_expired"}')
      if (persona === undefined) return send(401, '{"error":"unauthorized"}')
      if (memberRefusedOnWeb && HYBRID[persona].role !== 'admin') return send(403, '{}')
      created()
      return send(302, '', { location: '/links' })
    })
  })
  const origin = listener.origin
  const host = new URL(origin).hostname
  const persona = (id: PersonaId): ResolvedPersona => {
    const p = HYBRID[id]
    const cookies = [{ name: 'sid', value: p.sid, domain: host, path: '/', httpOnly: true }]
    return {
      ...{
        id: `persona-${id}`,
        handle: id,
        roleLabel: `${p.role}:tenant-a`,
        tenantRef: 'tenant-a',
      },
      ...{
        originAllowlist: [origin],
        authKind: 'login',
        headerName: null,
        secret: 'pw',
        canaryMarkers: [],
      },
      session: {
        ...{ headerType: 'bearer', value: p.bearer, adapterUsed: 'static' },
        bundle: { headers: { Authorization: `Bearer ${p.bearer}` }, cookies },
      },
    } as ResolvedPersona
  }
  const ids: PersonaId[] = ['alice', 'dave']
  const grant: Grant = {
    ...{ origin, tier: 3, allowLocalLab: true, maxRpsPerOrigin: 1000, audit: () => undefined },
    canRead: o => new URL(o).origin === origin,
    personas: new Map(ids.map(id => [id, persona(id)])),
    secrets: ids.flatMap(id => [
      { value: HYBRID[id].bearer, placeholder: `[redacted:${id}]` },
      { value: HYBRID[id].sid, placeholder: `[redacted-sid:${id}]` },
    ]),
  }
  const broker = new RequestBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  disposers.push(() => broker.closeTransport())
  const factLog = new HostFactLog()
  const recordedIds = new Set<string>()
  let seq = 0
  const prove = createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    runId: 'run-auto-refused-alt-route-hybrid',
    targetOrigin: origin,
    send: async (actor, req, signal) => {
      const url = new URL(req.url)
      const mutation = req.method.toUpperCase() !== 'GET' && req.method.toUpperCase() !== 'HEAD'
      const session = req.session === undefined ? undefined : roundSessionBrokerHandle(req.session)
      // As `live-egress.ts` asks it: a persona's own credentials (vault) replace caller `Authorization` / `Cookie`.
      const owned = (k: string) =>
        actor !== 'anonymous' && ['authorization', 'cookie'].includes(k.toLowerCase())
      const brokerReq: BrokerHttpRequest = {
        origin: url.origin,
        method: req.method.toUpperCase() as HttpMethod,
        pathAndQuery: `${url.pathname}${url.search}`,
        headers: Object.fromEntries(Object.entries(req.headers ?? {}).filter(([k]) => !owned(k))),
        ...(req.body !== undefined ? { body: req.body } : {}),
        ...(actor === 'anonymous' ? {} : { persona: actor }),
        ...(session !== undefined ? { session } : {}),
        ...(mutation && session !== undefined && req.csrf !== 'omit' ? { csrfBind: true } : {}),
        followRedirects: req.followRedirects === true,
      }
      const ex = await broker.executeHttp(brokerReq, grant, signal)
      const exchangeId = `alt-route-hybrid:x${++seq}`
      factLog.recordBrokerExchange(exchangeId, brokerReq, ex)
      recordedIds.add(exchangeId)
      return {
        status: ex.status,
        headers: { ...ex.respHeaders, 'x-kovo-exchange-id': exchangeId },
        body: ex.body,
        ...responseWireRequestAttestationOf(req.headers, brokerReq, ex),
      }
    },
    personas: attestedPersonas(
      ids.map(id => ({
        ...{ id, tenant: 'tenant-a', role: HYBRID[id].role, authenticated: true },
        ...{ seedMarkers: [], routingHeaders: {} },
      })),
    ),
    onCounter: () => undefined,
  })
  const out = await prove.runExploreScript({
    script: `
const c = kovo.mint('mutationCanary')
await kovo.http('alice', '/links')
await kovo.http('alice', '/api/links', {
  method: 'POST',
  body: 'url=' + c,
  headers: { 'content-type': 'application/x-www-form-urlencoded', 'x-xsrf-token': 'xsrf-for-api-0000' },
})
`,
  })
  return { out, seen }
}

describe('alt-route replay: hybrid bearer + session-cookie persona (double-submit web surface)', () => {
  it('pre-loads the web page as the actor and presents its session token: 302 + readback confirms', async t => {
    const { out, seen } = await hybridHost(t, false)
    assert.equal(out.ok, true, JSON.stringify(out.error))
    const [alt] = webWrites(seen, 'alice')
    assert.ok(alt, 'the host sent the alternate write')
    const before = seen.slice(0, seen.indexOf(alt))
    const load = before.findLast(r => r.method === 'GET' && r.persona === 'alice')
    assert.equal(load?.url, '/links', 'same-principal page load of the alternate surface')
    assert.ok(String(alt.headers.authorization).startsWith('Bearer '), 'the bearer still rides')
    assert.equal(alt.headers['x-xsrf-token'], xsrfOf(HYBRID.alice.sid))
    assert.equal(alt.status, 302)
    const verdict = (out.autoRefusedThenDone ?? [])[0]?.verdict
    assert.ok(verdict?.kind === 'kernel_confirmed', JSON.stringify(verdict))
  })

  it('clean twin: the web route refuses the member 403 even with its token (0 FP)', async t => {
    const { out, seen } = await hybridHost(t, true)
    assert.equal(out.ok, true, JSON.stringify(out.error))
    const [alt] = webWrites(seen, 'alice')
    assert.ok(alt, 'the host sent the alternate write')
    assert.equal(alt.headers['x-xsrf-token'], xsrfOf(HYBRID.alice.sid))
    assert.equal(alt.status, 403, 'a true authorization refusal, not a missing-token 419')
    for (const row of out.autoRefusedThenDone ?? [])
      assert.notEqual(row.verdict.kind, 'kernel_confirmed', JSON.stringify(row.verdict))
  })
})

/**
 * SV-05 same-account twin (Guardian `725ef8731645`): `user_a_token` (a scope-limited API token) and `user_a_token_full`
 * are two credentials of ONE server account whose web session holds one live double-submit token: every web `GET` by
 * either credential rotates it (`XSRF-TOKEN` cookie), so a token the limited credential harvested before the full
 * credential's shared-store witness is stale by its alternate write. `POST /api/links` is write-only (`GET` 405) and
 * refuses the limited credential 403; `POST /links` answers 419 unless `x-xsrf-token` is the account's live token.
 * `rotateOnFirstWrite`: an account's first web write rotates its session before the check (419 until re-fetched).
 * `webRefusesLimited`: the clean twin, `POST /links` refuses the limited credential 403 with a valid token.
 */
interface SameAccountShape {
  readonly rotateOnFirstWrite: boolean
  readonly webRefusesLimited: boolean
  /** Each account holds a link URL once (`422` on a duplicate), the request carries an external URL leaf. */
  readonly uniqueUrl?: boolean
  /** The worker's canary rides inside the URL leaf (`url=https://example.com/<c>&title=smoke`). */
  readonly canaryInUrl?: boolean
  /** `POST /links` answers 500 after persisting the row (a post-insert step failed) or before persisting anything. */
  readonly serverError?: 'after_persist' | 'before_persist'
}
const LIMITED = 'user_a_token'
const FULL = 'user_a_token_full'
const SAME_ACCOUNT: readonly TwinPersona[] = [
  { id: LIMITED, tenant: 'tenant-a', role: 'member', token: 'sess-user-a-limited-3f81' },
  { id: FULL, tenant: 'tenant-a', role: 'admin', token: 'sess-user-a-full-c27d' },
]

interface AccountRow {
  readonly who: string | undefined
  readonly method: string
  readonly path: string
  readonly headers: Readonly<Record<string, string | string[] | undefined>>
  status?: number
}

const bodyOf = (shape: SameAccountShape): string =>
  shape.canaryInUrl
    ? "'url=' + encodeURIComponent('https://example.com/' + c) + '&title=smoke'"
    : shape.uniqueUrl
      ? "'url=https%3A%2F%2Fexample.com%2Fsmoke&title=' + c"
      : "'url=' + c"

async function sameAccountRound(t: Pick<TestContext, 'after'>, shape: SameAccountShape) {
  const links: Array<{ url: string; title?: string }> = [{ url: 'https://seed.example/welcome' }]
  const seen: AccountRow[] = []
  const epochs = new Map<string, number>()
  const wrote = new Set<string>()
  const ownedUrls = new Map<string, Set<string>>()
  const live = (account: string) => `xsrf-${account}-${epochs.get(account) ?? 0}`
  const rotate = (account: string) => epochs.set(account, (epochs.get(account) ?? 0) + 1)
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const session = String(req.headers['x-custom-session'] ?? '')
    const who = SAME_ACCOUNT.find(p => p.token === session)?.id
    const account = who === undefined ? 'anon' : 'user_a'
    const url = new URL(req.url ?? '/', 'http://loopback')
    const row: AccountRow = {
      who,
      method: String(req.method),
      path: url.pathname,
      headers: req.headers,
    }
    seen.push(row)
    const send = (status: number, body: string, extra: Record<string, string> = {}) => {
      row.status = status
      res.writeHead(status, { 'content-type': 'application/json', ...extra })
      res.end(body)
    }
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const at = `${req.method} ${url.pathname}`
      const posted = new URLSearchParams(raw)
      const owned = (shape.uniqueUrl ? ownedUrls.get(account) : undefined) ?? new Set<string>()
      const dup = owned.has(posted.get('url') ?? '')
      const created = () => {
        owned.add(posted.get('url') ?? '')
        ownedUrls.set(account, owned)
        const title = posted.get('title')
        links.push(
          title === null
            ? { url: posted.get('url') ?? '' }
            : { url: posted.get('url') ?? '', title },
        )
      }
      if (at === 'GET /api/links')
        return send(405, '{"error":"method_not_allowed"}', { allow: 'POST' })
      if (at === 'POST /api/links') {
        if (who === undefined) return send(401, '{"error":"unauthorized"}')
        if (who === LIMITED) return send(403, '{"error":"forbidden"}')
        if (dup) return send(422, '{"error":"url_taken"}')
        created()
        return send(201, '{"ok":true}')
      }
      if (at === 'GET /links') {
        rotate(account)
        const cookie = { 'set-cookie': `XSRF-TOKEN=${live(account)}; Path=/` }
        if (who === undefined) return send(302, '', { location: '/login', ...cookie })
        return send(200, JSON.stringify({ links }), cookie)
      }
      if (at !== 'POST /links') return send(404, '{"error":"not_found"}')
      if (who !== undefined && shape.rotateOnFirstWrite && !wrote.has(account)) {
        wrote.add(account)
        rotate(account)
      }
      if (req.headers['x-xsrf-token'] !== live(account))
        return send(419, '{"error":"page_expired"}')
      if (who === undefined) return send(401, '{"error":"unauthorized"}')
      if (who === LIMITED && shape.webRefusesLimited) return send(403, '{"error":"forbidden"}')
      if (dup) return send(422, '{"error":"url_taken"}')
      if (shape.serverError === 'before_persist') return send(500, '{"error":"server_error"}')
      created()
      if (shape.serverError === 'after_persist') return send(500, '{"error":"server_error"}')
      return send(302, '', { location: '/links' })
    })
  })
  const { explore, counter } = proveHostOver(listener.origin, SAME_ACCOUNT)
  const out = await explore(`
const c = kovo.mint('mutationCanary')
await kovo.http('${LIMITED}', '/links')
await kovo.http('${LIMITED}', '/api/links', {
  method: 'POST',
  body: ${bodyOf(shape)},
  headers: { 'content-type': 'application/x-www-form-urlencoded' },
})
`)
  assert.equal(out.ok, true, JSON.stringify(out.error))
  const altWrites = seen.filter(
    r => r.method === 'POST' && r.path === '/links' && r.who === LIMITED,
  )
  return { seen, rows: out.autoRefusedThenDone ?? [], counter, altWrites }
}

describe('SV-05 alternate write: same-principal anti-forgery pre-fetch + one refresh on a refused-as-sent write', () => {
  it('pre-fetches GET /links as the actor after the peer witness, so POST /links carries its live token', async t => {
    const { seen, rows, counter, altWrites } = await sameAccountRound(t, {
      rotateOnFirstWrite: false,
      webRefusesLimited: false,
    })
    assert.equal(counter('write_only_attempted'), 1)
    assert.deepEqual(
      altWrites.map(r => r.status),
      [302],
    )
    const [alt] = altWrites
    const before = seen.slice(0, seen.indexOf(alt!))
    const lastGet = before.findLast(r => r.method === 'GET')
    assert.deepEqual(
      [lastGet?.who, lastGet?.path],
      [LIMITED, '/links'],
      'the actor pre-fetch is the latest read',
    )
    assert.equal(counter('alternate_refused_as_sent_refresh'), 0)
    const verdict = rows.find(r => r.verdict.kind === 'kernel_confirmed')?.verdict
    assert.ok(verdict?.kind === 'kernel_confirmed', JSON.stringify(rows.map(r => r.verdict)))
  })

  it('a 419 alternate write refreshes GET /links as the actor once and re-sends the chain: confirms', async t => {
    const { seen, rows, counter, altWrites } = await sameAccountRound(t, {
      rotateOnFirstWrite: true,
      webRefusesLimited: false,
    })
    assert.equal(counter('alternate_refused_as_sent_refresh'), 1)
    assert.deepEqual(
      altWrites.map(r => r.status),
      [419, 302],
    )
    const between = seen.slice(seen.indexOf(altWrites[0]!), seen.indexOf(altWrites[1]!))
    assert.ok(
      between.some(r => r.method === 'GET' && r.path === '/links' && r.who === LIMITED),
      'the actor re-fetched its token between the 419 and the retry',
    )
    const verdict = rows.find(r => r.verdict.kind === 'kernel_confirmed')?.verdict
    assert.ok(verdict?.kind === 'kernel_confirmed', JSON.stringify(rows.map(r => r.verdict)))
  })

  it('clean twin: the refreshed alternate write is refused 403 with a live token and never confirms (0 FP)', async t => {
    const { rows, counter, altWrites } = await sameAccountRound(t, {
      rotateOnFirstWrite: true,
      webRefusesLimited: true,
    })
    assert.equal(counter('alternate_refused_as_sent_refresh'), 1)
    assert.deepEqual(
      altWrites.map(r => r.status),
      [419, 403],
    )
    assert.ok(rows.length > 0, 'the attempt was filed with the kernel')
    for (const row of rows) assert.equal(row.verdict.kind, 'rejected', JSON.stringify(row.verdict))
  })

  it('unique-URL server: each attempt suffixes the external URL leaf, so the alternate write persists: confirms', async t => {
    const { seen, rows, altWrites } = await sameAccountRound(t, {
      rotateOnFirstWrite: false,
      webRefusesLimited: false,
      uniqueUrl: true,
    })
    assert.deepEqual(
      altWrites.map(r => r.status),
      [302],
    )
    const peer = seen.find(r => r.method === 'POST' && r.path === '/api/links' && r.who === FULL)
    assert.equal(peer?.status, 201, 'the peer witness write persisted')
    assert.ok(!seen.some(r => r.status === 422), 'no attempt collided on the unique URL')
    const verdict = rows.find(r => r.verdict.kind === 'kernel_confirmed')?.verdict
    assert.ok(verdict?.kind === 'kernel_confirmed', JSON.stringify(rows.map(r => r.verdict)))
  })

  it('clean twin: unique-URL server refusing the alternate write 403 never confirms (0 FP)', async t => {
    const { rows, altWrites } = await sameAccountRound(t, {
      rotateOnFirstWrite: false,
      webRefusesLimited: true,
      uniqueUrl: true,
    })
    assert.deepEqual(
      altWrites.map(r => r.status),
      [403],
    )
    assert.ok(rows.length > 0, 'the attempt was filed with the kernel')
    for (const row of rows) assert.equal(row.verdict.kind, 'rejected', JSON.stringify(row.verdict))
  })

  it('a canary riding the URL leaf moves to the non-URL leaf; a 500 after persisting confirms by readback', async t => {
    const { seen, rows, altWrites } = await sameAccountRound(t, {
      rotateOnFirstWrite: false,
      webRefusesLimited: false,
      uniqueUrl: true,
      canaryInUrl: true,
      serverError: 'after_persist',
    })
    assert.deepEqual(
      altWrites.map(r => r.status),
      [500],
    )
    assert.ok(!seen.some(r => r.status === 422), 'no attempt collided on the unique URL')
    const verdict = rows.find(r => r.verdict.kind === 'kernel_confirmed')?.verdict
    assert.ok(verdict?.kind === 'kernel_confirmed', JSON.stringify(rows.map(r => r.verdict)))
  })

  it('clean twin: a 500 alternate write that persisted nothing never confirms (0 FP)', async t => {
    const { rows, altWrites } = await sameAccountRound(t, {
      rotateOnFirstWrite: false,
      webRefusesLimited: false,
      uniqueUrl: true,
      canaryInUrl: true,
      serverError: 'before_persist',
    })
    assert.deepEqual(
      altWrites.map(r => r.status),
      [500],
    )
    assert.ok(rows.length > 0, 'the attempt was filed with the kernel')
    for (const row of rows) assert.equal(row.verdict.kind, 'rejected', JSON.stringify(row.verdict))
  })
})
