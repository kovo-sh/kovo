/**
 * Two ways past the live egress judge, over real loopback servers, the real sign-in proxy and the real broker: a sign-in
 * page's own background writes, and a write to a target origin the run's seal did not name. What reached a target is
 * read off the target. The same sign-in in real Chromium: `tests/ui/sealed-egress-w1bc-r4-p1.test.ts`.
 */
import { ok } from '../src/server/core/fx/result.ts'
import type {
  AuthBrowserContext,
  AuthBrowserPage,
} from '../src/server/boundary/auth/auth-browser-driver.ts'
import assert from 'node:assert/strict'
import { request } from 'node:http'
import { describe, test, type TestContext } from 'node:test'
import type { LabVendorRoutes } from '../src/domain.ts'
import { resolveAuthOriginPolicy } from '../src/server/boundary/auth/auth-origin-policy.ts'
import { createAuthWireObserver } from '../src/server/boundary/auth/auth-wire-observer.ts'
import { installFormLoginRouteGuard } from '../src/server/boundary/auth/persona-auth-browser.ts'
import { createSignInBlockRecorder } from '../src/server/boundary/auth/sign-in-blocked-requests.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { LabVendorSession } from '../src/server/boundary/egress/lab-vendor-route.ts'
import { BrokerDenied, RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import { STATE_CHANGE_APPROVED } from '../src/server/boundary/transport/request-admission.ts'
import { asRawCallerHeaders } from '../src/server/core/http/header-planes.ts'
import { sealRunEgress } from '../src/server/orchestration/run-egress-seal.ts'
import { authProxy, formPolicy } from './helpers/auth-origin-policy-helpers.ts'
import { chattyLoginApp, POLL, PRESENCE, serveWriteLedger } from './helpers/chatty-login-app.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import type { ProxyConfig } from './helpers/persona-loopback-login-lab.ts'
import { blockedSignInReason } from './helpers/sign-in-cause.ts'

// ---- the sign-in proxy -----------------------------------------------------------------------------

/** One absolute-form request through the proxy, as Chromium sends it: the status, or `severed`. */
async function through(proxy: ProxyConfig, method: string, target: string) {
  const { hostname, port } = new URL(proxy.server)
  const credentials = Buffer.from(`${proxy.username}:${proxy.password}`).toString('base64')
  const headers = { host: new URL(target).host, 'proxy-authorization': `Basic ${credentials}` }
  return await new Promise<number | 'severed'>(resolve => {
    const req = request({ hostname, port, method, path: target, headers }, res => {
      res.resume()
      resolve(res.statusCode ?? 0)
    })
    req.on('error', () => resolve('severed'))
    req.end()
  })
}

const NO_VENDOR: LabVendorRoutes = { kind: 'none' }
const VENDOR: LabVendorRoutes = {
  ...{ kind: 'gate', proxy: { host: '127.0.0.1', port: 9 }, caPem: '' },
  hosts: [{ host: 'idp.example.test', vendor: 'idp', label: 'IdP' }],
}

interface Hop {
  readonly method?: string
  readonly url: string
  readonly headers?: Record<string, string>
  readonly body?: string
  readonly type?: 'Document' | 'Fetch'
  readonly redirectedFrom?: string
}

/**
 * The production route guard, CDP gate and proxy of one sign-in, in a browser that may still hold the persona's session.
 * The test is Chromium: it says what CDP says. One that starts empty: `sign-in-page-anonymous-reads.test.ts`.
 */
async function guardedSignIn(t: TestContext, origin: string, routes: LabVendorRoutes = NO_VENDOR) {
  const policy = resolveAuthOriginPolicy({
    ...{ profile: 'form_login', targetUrl: new URL(origin), allowlist: [origin] },
    ...{ allowLocalLab: true, idpOrigins: ['https://sso.example.test'], assetOrigins: undefined },
    ...{ scopePolicy: undefined, custodyManifest: undefined },
    declaredRefreshUrl: undefined,
  })
  const { signInWrites: writes } = policy
  assert.ok(writes)
  const proxy = await authProxy(policy)
  t.after(() => proxy.close())
  const blocks = createSignInBlockRecorder()
  const observer = createAuthWireObserver({
    ...{ policy, exactOriginHeadersOnly: false, recordCustody: true },
    onNavigationOrigin: undefined,
    publicHeaders: [],
    provenHeaderNames: new Set(),
  })
  const did: string[] = []
  const replies = new Map<string, (what: string) => void>()
  const bodies = new Map<string, string>()
  const session = () => {
    const listeners = new Map<string, (event: unknown) => void>()
    const send = async (method: string, params: Record<string, string> = {}) => {
      did.push(method)
      const { requestId = '' } = params
      if (method === 'Target.getTargetInfo') return { targetInfo: { targetId: 'main' } }
      if (method === 'Fetch.getResponseBody')
        return { body: bodies.get(requestId) ?? '', base64Encoded: false }
      const answer =
        method.slice('Fetch.'.length) + (params.errorReason ? `:${params.errorReason}` : '')
      if (method !== 'Fetch.enable') replies.get(requestId)?.(answer)
      return {}
    }
    const on = (event: string, listener: (event: unknown) => void) =>
      void listeners.set(event, listener)
    return {
      api: { send, on, detach: async () => void did.push('detach') },
      emit: (event: string, value: unknown) => listeners.get(event)?.(value),
    }
  }
  const [browser, own] = [session(), session()]
  let onRoute: Parameters<AuthBrowserContext['route']>[1] | undefined
  const context = {
    route: async (_url: string, handler: typeof onRoute) => void (onRoute = handler),
    browser: () => ({ newBrowserCDPSession: async () => browser.api }),
    newCDPSession: async () => own.api,
    cookies: async () => [{ name: 'sid', value: 'held-1' }],
  } as unknown as AuthBrowserContext
  const guard = await installFormLoginRouteGuard(
    { timeoutMs: 5_000, browserHostSafety: async () => ok({ safe: true, addresses: [] }) },
    context,
    {
      ...{ policy, observer, pinnedHosts: new Map(), onRefusedWrite: blocks.onRefusedWrite },
      declaredHeaders: { operator: asRawCallerHeaders({}), lab: [] },
      ...{ onRefusedHop: blocks.onRefusedHop, listedOrigins: new Set<string>() },
      hidden: () => [],
      vendor: { routes, session: new LabVendorSession(), secrets: () => [] },
    },
  )
  await guard.attachPage({} as AuthBrowserPage)
  let hops = 0
  const paused = (id: string, hop: Hop, more: Record<string, unknown>) => {
    const { promise, resolve } = Promise.withResolvers<string>()
    replies.set(id, resolve)
    const { method = 'POST', url, headers = {}, body, type = 'Fetch' } = hop
    const postDataEntries =
      body === undefined ? [] : [{ bytes: Buffer.from(body).toString('base64') }]
    browser.emit('Fetch.requestPaused', {
      ...{ requestId: id, networkId: id, frameId: 'main', resourceType: type },
      ...(hop.redirectedFrom === undefined ? {} : { redirectedRequestId: hop.redirectedFrom }),
      request: { url, method, headers, hasPostData: body !== undefined, postDataEntries },
      ...more,
    })
    return promise
  }
  return {
    ...{ writes, blocks, observer, did, dispose: guard.dispose },
    post: () => through(proxy.proxyConfig, 'POST', `${origin}/login`),
    /** Chromium is about to send `hop`: its id, and what it was told to do. */
    ask: async (hop: Hop) => {
      const id = `job-${++hops}`
      own.emit('Network.requestWillBeSent', { requestId: id })
      return { id, told: await paused(id, hop, {}) }
    },
    /** Its answer's head is here: what Chromium was told to do with it. */
    answer: async (
      id: string,
      hop: Hop,
      status: number,
      headers: Record<string, string>,
      body = '',
    ) => {
      bodies.set(id, body)
      own.emit('Network.responseReceivedExtraInfo', { requestId: id, headers })
      const shown = Object.entries(headers).filter(([name]) => name !== 'set-cookie')
      const responseHeaders = shown.map(([name, value]) => ({ name, value }))
      return await paused(id, hop, { responseStatusCode: status, responseHeaders })
    },
    lose: (id: string) => own.emit('Network.loadingFailed', { requestId: id }),
    /** What Playwright's route was told to do with a request. */
    route: async (request: Record<string, () => unknown>) => {
      const told: string[] = []
      await onRoute?.({
        request: () => request,
        abort: async (code: string) => void told.push(`abort:${code}`),
        continue: async () => void told.push('continue'),
        fulfill: async () => void told.push('fulfill'),
      } as unknown as Parameters<typeof onRoute>[0])
      return told
    },
  }
}

const SIGN_IN = { kind: 'secret', typed: 'p-1', account: 'ada' } as const
const login = (origin: string): Hop => ({
  ...{ url: `${origin}/login`, body: 'password=p-1' },
  headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
})

describe('a form login in a page that writes in the background', () => {
  test('the proxy forwards a plaintext write only while a step is open', async t => {
    const app = await chattyLoginApp(t, '')
    const policy = formPolicy({ origin: app.origin, allowLocalLab: true })
    const proxy = await authProxy(policy)
    t.after(() => proxy.close())
    const send = (method: string, path: string) =>
      through(proxy.proxyConfig, method, `${app.origin}${path}`)
    assert.equal(await send('GET', '/login'), 200)
    for (const path of [POLL, PRESENCE, '/login'])
      assert.equal(await send('POST', path), 'severed', path)
    assert.deepEqual(app.writes, [])
    await policy.signInWrites?.withSubmit(SIGN_IN, 5, async () => {
      assert.equal(await send('POST', '/login'), 303)
    })
    assert.equal(await send('POST', '/login'), 'severed')
    policy.signInWrites?.markSignedIn()
    assert.equal(await send('POST', '/login'), 'severed')
    policy.signInWrites?.beginOperatorStep()
    assert.equal(await send('POST', '/checkout'), 200)
    assert.deepEqual(app.writes, ['POST /login', 'POST /checkout'])
  })

  test('the sign-in leaves, its answer ends the step, and the write after it is refused and kept', async t => {
    const app = 'http://127.0.0.1:9'
    const { writes, ask, answer, post, observer, did } = await guardedSignIn(t, app)
    assert.ok(did.includes('Fetch.enable') && did.includes('Network.enable'))
    assert.equal((await ask(login(app))).told, 'failRequest:Aborted', 'no step is open')
    await writes.withSubmit(SIGN_IN, 5, async ({ over }) => {
      const { id, told } = await ask(login(app))
      assert.equal(told, 'continueRequest')
      assert.equal(await answer(id, login(app), 200, {}), 'continueResponse')
      assert.equal(over.aborted, true)
      const order = { url: `${app}/orders?sig=1`, headers: { 'X-Auth-Token': 'tk-1' } }
      assert.equal((await ask(order)).told, 'failRequest:Aborted')
    })
    assert.equal(did.includes('Fetch.getResponseBody'), false, "the sign-in's answer is never read")
    assert.equal(await post(), 'severed')
    const { exchanges } = await observer.settleCustody()
    const kept = exchanges.map(({ method, url, status, requestHeaders, requestBody }) => ({
      ...{ method, url, status, requestHeaders, requestBody },
    }))
    assert.deepEqual(kept, [
      {
        ...{ method: 'POST', url: `${app}/orders?sig=1`, status: undefined },
        requestHeaders: { 'X-Auth-Token': 'tk-1' },
        requestBody: { kind: 'unobserved', why: 'unread' },
      },
    ])
  })

  test('a cookie is told by the page, a value by the body; one nobody tells counts', async t => {
    const app = 'http://127.0.0.1:9'
    const stats = { url: `${app}/ingest` }
    for (const [headers, body, next, told] of [
      [{}, '{}', { cookie: 'a=1' }, /another write had already left/],
      [{ 'set-cookie': 'a=1' }, '{}', { cookie: 'a=1' }, /set a cookie/],
      [{}, '{"token":"t-1"}', { 'x-any': 't-1' }, /headers carried a value/],
      [{ 'content-type': 'text/event-stream' }, '', {}, /read whole/],
      [{ 'content-length': '900000' }, '', {}, /read whole/],
    ] as const) {
      const { writes, ask, answer, blocks } = await guardedSignIn(t, app)
      await writes.withSubmit(SIGN_IN, 5, async () => {
        const { id } = await ask(stats)
        assert.equal(await answer(id, stats, 200, headers, body), 'continueResponse')
        const { cookie, 'x-any': any } = next as Record<string, string | undefined>
        const sent = { ...(cookie ? { cookie } : {}), ...(any ? { 'x-any': any } : {}) }
        assert.equal((await ask({ ...stats, headers: sent })).told, 'failRequest:Aborted')
        assert.match(blocks.blockedRequests([])[0]?.reason ?? '', told)
      })
    }
  })

  test('a redirect that repeats the write is stopped, and said as the reason', async t => {
    const app = 'http://127.0.0.1:9'
    const { writes, ask, answer, blocks } = await guardedSignIn(t, app)
    const announced = { url: () => `${app}/login`, resourceType: () => 'fetch' }
    blocks.attach({
      on: (_event: string, listener: (request: unknown) => void) => listener(announced),
    } as unknown as Parameters<typeof blocks.attach>[0])
    await writes.withSubmit(SIGN_IN, 5, async () => {
      const { id } = await ask(login(app))
      const moved = { location: '/api/mutate?token=p-1' }
      assert.equal(await answer(id, login(app), 307, moved), 'failRequest:Aborted')
    })
    const [blocked] = blocks.blockedRequests([])
    assert.equal(blocked?.code, 'redirect_blocked')
    assert.match(
      blockedSignInReason(blocks.blockedRequests([])) ?? '',
      /^Kovo blocked a request .*\/login \(a 307 would have repeated the write at .*\/api\/mutate\)/,
    )
  })

  test('a redirect hop is held to the policy like any first request', async t => {
    const app = 'http://127.0.0.1:9'
    const { ask } = await guardedSignIn(t, app)
    const hop = (url: string, type: Hop['type'] = 'Document') =>
      ask({ url, type, method: 'GET', redirectedFrom: 'job-0' }).then(({ told }) => told)
    assert.equal(await hop(`${app}/home`), 'continueRequest')
    assert.equal(await hop('https://sso.example.test/authorize'), 'continueRequest')
    assert.equal(await hop('http://127.0.0.1:10/elsewhere'), 'failRequest:BlockedByClient')
    assert.equal(await hop('https://other.example.test/'), 'failRequest:BlockedByClient')
  })

  test("a shared or service worker's script never loads, and a request that failed holds nothing up", async t => {
    const app = 'http://127.0.0.1:9'
    const { writes, ask, lose } = await guardedSignIn(t, app)
    for (const dest of ['sharedworker', 'serviceworker']) {
      const script = { url: `${app}/sw.js`, method: 'GET', headers: { 'Sec-Fetch-Dest': dest } }
      assert.equal((await ask(script)).told, 'failRequest:BlockedByClient')
    }
    await writes.withSubmit(SIGN_IN, 5, async () => {
      const { id } = await ask({ url: `${app}/ingest` })
      const next = ask(login(app))
      lose(id)
      assert.equal((await next).told, 'continueRequest')
    })
  })

  test('an answer being read when the page gives its request up is still that request’s one end', async t => {
    const app = 'http://127.0.0.1:9'
    const { writes, ask, answer, lose, blocks } = await guardedSignIn(t, app)
    await writes.withSubmit(SIGN_IN, 5, async () => {
      const stats = { url: `${app}/ingest` }
      const { id } = await ask(stats)
      const answered = answer(id, stats, 200, {}, '{"token":"t-1"}')
      lose(id)
      assert.equal(await answered, 'continueResponse')
      const order = { url: `${app}/orders`, headers: { 'x-any': 't-1' } }
      assert.equal((await ask(order)).told, 'failRequest:Aborted')
      assert.match(blocks.blockedRequests([])[0]?.reason ?? '', /headers carried a value/)
    })
  })

  test('a disposed gate gives up what is under way and ends its browser session', async t => {
    const app = 'http://127.0.0.1:9'
    const { writes, ask, dispose, did } = await guardedSignIn(t, app)
    await writes.withSubmit(SIGN_IN, 60_000, async () => {
      assert.equal((await ask({ url: `${app}/ingest` })).told, 'continueRequest')
      await dispose()
    })
    assert.deepEqual(did.slice(-2), ['Fetch.disable', 'detach'])
  })

  test('without CDP nobody judges a write, so none leaves, and that is said', async t => {
    const app = 'http://127.0.0.1:9'
    const policy = formPolicy({ origin: app, allowLocalLab: true })
    let onRoute: Parameters<AuthBrowserContext['route']>[1] | undefined
    const denied: string[] = []
    await installFormLoginRouteGuard(
      { timeoutMs: 5_000, browserHostSafety: async () => ok({ safe: true, addresses: [] }) },
      {
        route: async (_url: string, handler: typeof onRoute) => void (onRoute = handler),
      } as unknown as AuthBrowserContext,
      {
        ...{ policy, pinnedHosts: new Map() },
        declaredHeaders: { operator: asRawCallerHeaders({}), lab: [] },
        onRefusedHop: () => assert.fail('no hop is refused'),
        hidden: () => [],
        listedOrigins: new Set(),
        onRefusedWrite: ({ kind, reason }) => {
          assert.notEqual(kind, 'redirect', 'no redirect is refused')
          denied.push(reason)
        },
        observer: createAuthWireObserver({
          ...{ policy, exactOriginHeadersOnly: false, recordCustody: false },
          onNavigationOrigin: undefined,
          publicHeaders: [],
          provenHeaderNames: new Set(),
        }),
        vendor: { routes: NO_VENDOR, session: new LabVendorSession(), secrets: () => [] },
      },
    )
    const told: string[] = []
    const route = async (method: string) =>
      await onRoute?.({
        request: () => ({ url: () => `${app}/login`, method: () => method }),
        abort: async code => void told.push(`abort:${code}`),
        continue: async () => void told.push('continue'),
      })
    await policy.signInWrites?.withSubmit(SIGN_IN, 5, async () => {
      await route('POST')
      await route('GET')
    })
    assert.deepEqual(told, ['abort:blockedbyclient', 'continue'])
    assert.match(denied.join(), /nobody judge its writes/)
    void t
  })

  test("a renewal the lab's Firebase refuses cost the sign-in nothing once what Kovo typed left after it", async t => {
    const app = 'http://127.0.0.1:9'
    const host = 'securetoken.googleapis.com'
    const routes = { ...VENDOR, hosts: [{ host, vendor: 'firebase', label: 'Firebase' }] }
    const url = `https://${host}/v1/token`
    const neededAfter = async (...steps: readonly ('typed' | 'renewal')[]) => {
      const { writes, blocks, ask, route } = await guardedSignIn(t, app, routes)
      blocks.attach({
        on: (_event: string, listener: (request: unknown) => void) =>
          listener({ url: () => url, resourceType: () => 'fetch' }),
      })
      const renews = async () =>
        assert.deepEqual(
          await route({
            ...{ url: () => url, method: () => 'POST', headers: () => ({ origin: app }) },
            postDataBuffer: () => Buffer.from('grant_type=refresh_token&refresh_token=stale'),
          }),
          ['abort:blockedbyclient'],
        )
      await writes.withSubmit(SIGN_IN, 5, async () => {
        for (const step of steps)
          if (step === 'renewal') await renews()
          else await ask({ url: `${app}/login`, body: '{"password":"p-1"}' })
      })
      const [refused, ...more] = blocks.blockedRequests([])
      assert.deepEqual([refused?.url, more.length], [url, 0])
      return refused?.needed
    }
    assert.equal(await neededAfter('renewal', 'typed'), false)
    assert.equal(await neededAfter('typed', 'renewal'), true)
    assert.equal(await neededAfter('renewal', 'typed', 'renewal'), true)
    assert.equal(await neededAfter('renewal'), true)
  })

  test('a faked vendor page nobody could reach still leaves the app its hand-off', async t => {
    const app = 'http://127.0.0.1:9'
    const { writes, ask, answer, route } = await guardedSignIn(t, app, VENDOR)
    await writes.withSubmit({ kind: 'handoff' }, 5, async () => {
      const told = await route({
        ...{ url: () => 'https://idp.example.test/sign-in', method: () => 'POST' },
        ...{ resourceType: () => 'fetch', postDataBuffer: () => Buffer.from('{}') },
      })
      assert.deepEqual(told, ['abort:blockedbyclient'])
      const handoff = { url: `${app}/api/sessionLogin` }
      const { id, told: left } = await ask(handoff)
      assert.equal(left, 'continueRequest')
      assert.equal(await answer(id, handoff, 200, {}), 'continueResponse')
      assert.equal((await ask({ url: `${app}/graphql` })).told, 'failRequest:Aborted')
    })
  })

  test("a sign-in Kovo refused is Kovo's doing, not a wrong password", async t => {
    const app = 'http://127.0.0.1:9'
    const { writes, ask, blocks } = await guardedSignIn(t, app)
    const paths = ['ingest', 'login'].map(path => ({
      ...{ url: () => `${app}/${path}`, resourceType: () => 'fetch' },
    }))
    blocks.attach({
      on: (_event: string, listener: (request: unknown) => void) => paths.forEach(listener),
    } as unknown as Parameters<typeof blocks.attach>[0])
    const reason = () => blockedSignInReason(blocks.blockedRequests([]))
    await ask({ url: `${app}/ingest` })
    assert.equal(reason(), null, 'a background write before any step took nothing away')
    const [listed] = blocks.blockedRequests([])
    assert.deepEqual([listed?.url, listed?.needed], [`${app}/ingest`, false], 'and is listed')
    const keyed = { ...login(app), headers: { ...login(app).headers, 'X-Api-Key': 'k-1' } }
    await writes.withSubmit(SIGN_IN, 5, async () => void (await ask(keyed)))
    assert.match(
      reason() ?? '',
      /^Kovo blocked a request .*\/login \(it was signed with a credential/,
    )
  })

  test('refused background writes are logged once per method and origin, without their query', async t => {
    const app = 'http://127.0.0.1:9'
    const { ask } = await guardedSignIn(t, app)
    const logged = t.mock.method(console, 'info', () => undefined)
    for (const path of ['/poll?token=a1', '/poll?token=b2', '/presence'])
      await ask({ url: `${app}${path}` })
    const lines = logged.mock.calls.map(call => String(call.arguments[0]))
    const refused = lines.filter(line => line.includes('auth.sign_in_write.refused'))
    logged.mock.restore()
    assert.deepEqual(refused, [
      JSON.stringify({ type: 'auth.sign_in_write.refused', request: `POST ${app}/poll` }),
    ])
  })
})

// ---- the seal of a run -----------------------------------------------------------------------------

describe('a write at a shared account on a target origin nobody approved by name', () => {
  const RUN = 'run-r4'
  const IDS: Readonly<Record<string, string>> = {
    admin: '6f0c1b52-3f0e-4c1a-9a55-0d2f3a7b1c01',
    bob: '6f0c1b52-3f0e-4c1a-9a55-0d2f3a7b1c02',
  }
  const BOB = `/users/${IDS.bob}`

  /** A run whose personas may sign in to its app alone, sealed over `approved`, with both accounts attested. */
  async function openRun(t: TestContext, approved: readonly string[]) {
    const service = () =>
      serveWriteLedger(t, (req, res) => {
        const handle = String(req.headers.authorization ?? '').slice('Bearer '.length)
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(JSON.stringify(req.url === '/me' ? { id: IDS[handle] } : { ok: true }))
      })
    const [app, api] = [await service(), await service()]
    const personas = new Map(
      Object.keys(IDS).map(handle => [
        handle,
        {
          ...{ id: `persona-${handle}`, handle, roleLabel: handle, authKind: 'header' },
          ...{ headerName: 'Authorization', secret: `Bearer ${handle}`, canaryMarkers: [] },
          originAllowlist: [app.origin],
          loginConfig: { adapter: 'browser_session', idpOrigins: ['https://idp.test'] },
        } as unknown as ResolvedPersona,
      ]),
    )
    // Granted loopback alone lets these hops through: no local-lab flag, no scope role.
    const grant: Grant = {
      ...{ tier: 3, maxRpsPerOrigin: 1_000, personas, audit: () => undefined },
      canRead: origin => origin === app.origin || origin === api.origin,
      isStateChangeApproved: () => STATE_CHANGE_APPROVED,
    }
    const broker = new RequestBroker({})
    t.after(() => broker.closeTransport())
    sealRunEgress(broker, RUN, {
      ...{ authority: 'run_session', approvedOrigins: [app.origin, ...approved], personas },
      forkUniverse: () => ({
        ...{ kind: 'no_lab', reason: 'test_forkable', forkability: forkableAtS0 },
      }),
    })
    const http = (method: 'GET' | 'PATCH', origin: string, path: string, persona?: string) =>
      broker.executeHttp(
        {
          ...{ origin, method, pathAndQuery: path, runId: RUN, hopCustody: 'isolated_prove' },
          egress: { plane: 'script_http', roundId: 'r1' },
          ...(persona === undefined ? {} : { persona }),
          ...(method === 'GET' ? {} : { body: '{"role":"admin"}' }),
        },
        grant,
        AbortSignal.timeout(5_000),
      )
    for (const persona of Object.keys(IDS)) await http('GET', app.origin, '/me', persona)
    return { app, api, broker, http }
  }

  test('a granted loopback API without a role is judged like the app', async t => {
    const { app, api, broker, http } = await openRun(t, [])
    for (const { origin } of [app, api])
      await assert.rejects(
        http('PATCH', origin, BOB),
        (err: unknown) =>
          err instanceof BrokerDenied && err.reasonCode === 'fork_scope_unsupported',
      )
    assert.equal(
      broker.openRoundEgressJudge(RUN, 'r1')?.firstRefusal()?.code,
      'live_principal_write',
    )
    assert.equal((await http('GET', api.origin, BOB)).status, 200)
    assert.equal((await http('PATCH', api.origin, '/notes/1')).status, 200)
    assert.deepEqual([app.writes, api.writes], [[], ['PATCH /notes/1']])
  })

  test('the apex <-> www. sibling of an approved origin is judged like it', async t => {
    const { broker } = await openRun(t, ['https://app.test', 'https://www.shop.test'])
    // Judged without a dial: nothing serves these names, and a loopback address would be judged by itself.
    const patch = async (origin: string) => {
      const dial = { kind: 'pinned', origin, address: '203.0.113.7', port: 443 } as const
      const url = new URL(BOB, origin)
      const hop = {
        kind: 'http_request',
        plane: 'script_http',
        method: 'PATCH',
        url,
        dial,
      } as const
      const judge = broker.openRoundEgressJudge(RUN, 'r1')
      assert.ok(judge)
      return (await judge.judge(hop, AbortSignal.timeout(5_000))).kind
    }
    for (const host of ['app.test', 'www.app.test', 'www.shop.test', 'shop.test'])
      assert.equal(await patch(`https://${host}`), 'refuse', host)
    assert.equal(await patch('https://idp.test'), 'refuse', "a persona's identity provider")
    assert.equal(await patch('https://cdn.test'), 'admit')
  })
})
