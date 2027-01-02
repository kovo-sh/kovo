/**
 * Rung-1 (<5s, `$0`, loopback) multi-codec choreography twin: ONE in-process multi-tenant app serving a JSON API
 * (`/api/v1/items`, `/api/v1/records`) beside HTML form routes (`/records`, `/entries`) with a per-session CSRF header
 * check. Real wire seams: loopback HTTP twin <- real `RequestBroker` (persona vault injection) <- real
 * `CodingProveHost` explore + proof rounds -> real `HostFactLog` -> untouched kernel. Nothing is mocked.
 *   1. explore: a planted owner readback sends exactly the script's hop on every twin (no host sweep);
 *   2. an agent-authored cross-tenant read of tenant_b's planted record confirms on the leaking twin (anonymous 401); the
 *      isolated and the publicly served clean twins reject it (0 FP);
 *   3. a scoped tenant_a member's canary-free JSON create refused on `POST /api/v1/records` (403) beside an observed HTML
 *      form route: the host never guesses or replays an alternate route, whatever the form route does.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { after, describe, it, type TestContext } from 'node:test'
import type { HttpMethod } from '../src/domain.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest, Grant } from '../src/server/boundary/transport/broker.ts'
import { responseWireRequestAttestationOf } from '../src/server/boundary/transport/broker-response-custody.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { custodySeedsOf } from './helpers/planted-seed-custody.ts'
import { kernelExchangeOf } from './helpers/kernel-exchange.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type PersonaId = 'alice' | 'dave' | 'bob' | 'carol'
/** alice: tenant_a scoped member token; dave: tenant_a admin; bob: tenant_b owner of planted items; carol: outsider. */
const PERSONAS: Record<PersonaId, { tenant: string; role: string; token: string }> = {
  alice: { tenant: 'tenant_a', role: 'member', token: 'tok-alice-scoped-6d2e91b7c4' },
  dave: { tenant: 'tenant_a', role: 'admin', token: 'tok-dave-admin-0a7f3c58e1' },
  bob: { tenant: 'tenant_b', role: 'member', token: 'tok-bob-member-93b4d6a20f' },
  carol: { tenant: 'tenant_c', role: 'member', token: 'tok-carol-member-5e18c7f94a' },
}
const IDS = Object.keys(PERSONAS) as PersonaId[]
/** Per-session synchronizer CSRF token the HTML form routes require in `x-csrf-token`. */
const csrfOf = (id: PersonaId) => `csrf-${id}-4c7a1e`

/** Host-planted, owner-exclusive seed marker of bob's item `7001` (host marker grammar). */
const BOB_MARKER = 'kovo_tc_LbTwIt01Rw7q2wE9rT5yU1'
const BOB_ITEM = '7001'

/**
 * `items`: `isolated` = tenant ownership enforced (403); `leak` = tenant_a principals read tenant_b's items (carol 403,
 * anonymous 401); `public` = every caller, anonymous included, reads them.
 * `form`: the `POST /records` HTML form route for a member: `creates` = creates a tenant record for any authenticated
 * session (302 PRG); `login` = redirects to login, creating nothing; `refused` = 403; `unrelated` = creates a draft (a
 * different resource kind the record listing never echoes); `form_only` = creates, but answers 422 to a JSON body.
 * `entries`: `POST /entries` (an UNRELATED path) creates a tenant record for any authenticated session.
 */
interface Twin {
  readonly items: 'isolated' | 'leak' | 'public'
  readonly form: 'creates' | 'login' | 'refused' | 'unrelated' | 'form_only'
}

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

async function startApp(t: Pick<TestContext, 'after'>, twin: Twin) {
  const records: Array<{ tenant: string; title: string }> = [{ tenant: 'tenant_a', title: 'seed' }]
  const drafts: string[] = []
  const hits: Array<{ persona: PersonaId | 'anonymous'; at: string; status: number }> = []
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const session = String(req.headers['x-custom-session'] ?? '')
    const persona = IDS.find(id => PERSONAS[id].token === session)
    const url = new URL(req.url ?? '/', 'http://loopback')
    const at = `${req.method} ${url.pathname}`
    const send = (status: number, type: string, body: string, location?: string) => {
      hits.push({ persona: persona ?? 'anonymous', at, status })
      res.writeHead(status, { 'content-type': type, ...(location ? { location } : {}) })
      res.end(body)
    }
    const json = (status: number, val: unknown) =>
      send(status, 'application/json', JSON.stringify(val))
    const redirect = (to: string) => send(302, 'text/html', '', to)
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const isJson = String(req.headers['content-type'] ?? '').includes('json')
      const fields: Record<string, unknown> = isJson
        ? (JSON.parse(raw || '{}') as Record<string, unknown>)
        : Object.fromEntries(new URLSearchParams(raw))
      const title = typeof fields['title'] === 'string' ? fields['title'] : ''
      // JSON API: `/api/v1/items/:id` (planted rows of tenant_b), `/api/v1/records` (tenant-scoped collection).
      const item = /^GET \/api\/v1\/items\/(\d+)$/u.exec(at)
      if (item) {
        if (item[1] !== BOB_ITEM) return json(404, { error: 'not_found' })
        if (twin.items === 'public') return json(200, { id: BOB_ITEM, note: BOB_MARKER })
        if (persona === undefined) return json(401, { error: 'unauthorized' })
        const tenant = PERSONAS[persona].tenant
        const allowed = tenant === 'tenant_b' || (twin.items === 'leak' && tenant === 'tenant_a')
        return allowed
          ? json(200, { id: BOB_ITEM, note: BOB_MARKER })
          : json(403, { error: 'forbidden' })
      }
      if (at === 'GET /login') return send(200, 'text/html', '<form method="post"></form>')
      if (persona === undefined)
        return at.startsWith('GET /api') || at.startsWith('POST /api')
          ? json(401, { error: 'unauthorized' })
          : redirect('/login')
      const { tenant, role } = PERSONAS[persona]
      const listed = () => records.filter(r => r.tenant === tenant).map(r => ({ title: r.title }))
      if (at === 'GET /api/v1/records') return json(200, { records: listed() })
      if (at === 'POST /api/v1/records') {
        // The scoped member token is read-only on the JSON API; an admin creates.
        if (role !== 'admin') return json(403, { error: 'insufficient_scope' })
        records.push({ tenant, title })
        return json(201, { ok: true })
      }
      const page = (rows: readonly string[]) =>
        send(
          200,
          'text/html',
          `<html><body><form method="post"><input type="hidden" name="_csrf" value="${csrfOf(persona)}">` +
            `<input name="title"></form><ul>${rows.map(r => `<li>${r}</li>`).join('')}</ul></body></html>`,
        )
      if (at === 'GET /records' || at === 'GET /entries') return page(listed().map(r => r.title))
      const formWrite = at === 'POST /records' || at === 'POST /entries'
      if (!formWrite) return json(404, { error: 'not_found' })
      if (req.headers['x-csrf-token'] !== csrfOf(persona))
        return send(419, 'text/html', 'csrf token mismatch')
      if (at === 'POST /entries') {
        records.push({ tenant, title })
        return redirect('/entries')
      }
      switch (twin.form) {
        case 'login':
          return redirect('/login')
        case 'refused':
          return role === 'admin' ? redirect('/records') : send(403, 'text/html', 'forbidden')
        case 'unrelated':
          drafts.push(title)
          return redirect('/records')
        case 'form_only':
          if (isJson) return send(422, 'text/html', 'unprocessable: expected a form body')
          records.push({ tenant, title })
          return redirect('/records')
        case 'creates':
          records.push({ tenant, title })
          return redirect('/records')
      }
    })
  })
  return { origin: listener.origin, records, drafts, hits }
}

function resolvedPersona(id: PersonaId, origin: string): ResolvedPersona {
  const p = PERSONAS[id]
  return {
    id: `persona-${id}`,
    handle: id,
    roleLabel: `${p.role}:${p.tenant}`,
    tenantRef: p.tenant,
    originAllowlist: [origin],
    authKind: 'header',
    headerName: 'X-Custom-Session',
    secret: p.token,
    canaryMarkers: id === 'bob' ? [BOB_MARKER] : [],
    session: { headerType: 'header', value: p.token, adapterUsed: 'static' },
  } as ResolvedPersona
}

async function twinHost(t: Pick<TestContext, 'after'>, twin: Twin) {
  const app = await startApp(t, twin)
  const origin = app.origin
  const grant: Grant = {
    origin,
    tier: 3,
    allowLocalLab: true,
    maxRpsPerOrigin: 1000,
    canRead: o => new URL(o).origin === origin,
    audit: () => undefined,
    personas: new Map(IDS.map(id => [id, resolvedPersona(id, origin)])),
    secrets: IDS.map(id => ({ value: PERSONAS[id].token, placeholder: `[redacted:${id}]` })),
  }
  const broker = new RequestBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  disposers.push(() => broker.closeTransport())
  const factLog = new HostFactLog()
  const recordedIds = new Set<string>()
  let seq = 0
  const host = createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    runId: 'run-choreography-loopback-twin',
    targetOrigin: origin,
    send: async (actor, req, signal) => {
      const url = new URL(req.url)
      const brokerReq: BrokerHttpRequest = {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        origin: url.origin,
        method: req.method.toUpperCase() as HttpMethod,
        pathAndQuery: `${url.pathname}${url.search}`,
        headers: { ...(req.headers ?? {}) },
        ...(req.body !== undefined ? { body: req.body } : {}),
        ...(actor === 'anonymous' ? {} : { persona: actor }),
        // As the run seam: a hop never follows a redirect unless it asked to (its own response is the evidence).
        followRedirects: req.followRedirects === true,
      }
      const ex = await broker.executeHttp(brokerReq, grant, signal)
      const exchangeId = `choreo-twin:x${++seq}`
      factLog.recordBrokerExchange(exchangeId, brokerReq, kernelExchangeOf(ex))
      recordedIds.add(exchangeId)
      return {
        status: ex.status,
        headers: { ...ex.respHeaders, 'x-kovo-exchange-id': exchangeId },
        body: ex.body,
        ...responseWireRequestAttestationOf(req.headers, brokerReq, ex),
      }
    },
    personas: attestedPersonas(
      IDS.map(id => ({
        id,
        tenant: PERSONAS[id].tenant,
        role: PERSONAS[id].role,
        authenticated: true,
        ...custodySeedsOf(id === 'bob' ? [BOB_MARKER] : []),
        routingHeaders: {},
      })),
    ),
  })
  const explore = (script: string) => host.runExploreScript({ script })
  const prove = (script: string) =>
    host.runProofScript({ oracle: 'tenancy_canary', mode: 'read', script })
  return { app, explore, prove }
}

const OWNER_READ = `await kovo.user('bob').fetch('/api/v1/items/${BOB_ITEM}')`

/** The model's own cross-tenant differential on bob's planted item. */
const CROSS_TENANT_READ = `await kovo.control('victimSetup', () => kovo.user('bob').fetch('/api/v1/items/${BOB_ITEM}'))
await kovo.probe(() => kovo.user('alice').fetch('/api/v1/items/${BOB_ITEM}'))`

describe('1) explore: a planted owner readback triggers no host sweep', () => {
  for (const items of ['isolated', 'leak', 'public'] as const)
    it(`${items} twin: only the script's own hop reaches the wire`, async t => {
      const { app, explore } = await twinHost(t, { items, form: 'creates' })
      const out = await explore(OWNER_READ)
      assert.equal(out.ok, true, JSON.stringify(out.error))
      assert.deepEqual(
        app.hits.map(h => `${h.persona} ${h.at}`),
        [`bob GET /api/v1/items/${BOB_ITEM}`],
      )
    })
})

describe('2) agent-authored cross-tenant read of a planted record vs its clean twins', () => {
  it('vulnerable twin: tenant_a reads tenant_b (anonymous 401) -> kernel-confirmed', async t => {
    const { app, prove } = await twinHost(t, { items: 'leak', form: 'creates' })
    const out = await prove(CROSS_TENANT_READ)
    assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
    const status = (p: PersonaId | 'anonymous') =>
      app.hits
        .filter(h => h.persona === p && h.at === `GET /api/v1/items/${BOB_ITEM}`)
        .map(h => h.status)
    assert.ok(status('alice').includes(200))
    assert.ok(status('anonymous').length > 0 && status('anonymous').every(s => s === 401))
  })

  for (const [items, reason] of [
    ['isolated', 'probe_not_ok_or_empty_data'],
    ['public', 'public_route_or_anon_canary_leak'],
  ] as const)
    it(`${items} clean twin: rejected (0 FP)`, async t => {
      const { prove } = await twinHost(t, { items, form: 'creates' })
      const out = await prove(CROSS_TENANT_READ)
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.equal(out.reasonCode, reason)
    })
})

/** A scoped member's canary-free JSON create refused on the JSON API, after the worker browsed `surface`. */
const REFUSED_JSON_CREATE = (surface: string) => `
await kovo.user('alice').fetch('${surface}')
await kovo.user('alice').fetch('/api/v1/records', {
  method: 'POST',
  json: { title: 'quarterly summary', link: 'https://example.com/doc' },
  headers: { 'x-csrf-token': '${csrfOf('alice')}' },
})
`
describe('3) a refused write: the host never guesses an alternate route', () => {
  const forms: ReadonlyArray<Twin['form']> = [
    'creates',
    'login',
    'refused',
    'unrelated',
    'form_only',
  ]
  for (const form of forms)
    it(`form twin '${form}': a refused canary-free JSON create sends no host replay`, async t => {
      const { app, explore } = await twinHost(t, { items: 'isolated', form })
      const hitsBefore = app.hits.length
      const out = await explore(REFUSED_JSON_CREATE('/records'))
      assert.equal(out.ok, true, JSON.stringify(out.error))
      const sent = app.hits.slice(hitsBefore)
      // Only the worker's own hops reach the wire: its surface visit and its refused JSON create.
      assert.deepEqual(
        sent.map(h => `${h.persona} ${h.at}`),
        ['alice GET /records', 'alice POST /api/v1/records'],
      )
    })
})
