/**
 * Two ways past the live egress judge, over real loopback servers, the real sign-in proxy and the real broker: a sign-in
 * page's own background writes, and a write to a target origin the run's seal did not name. What reached a target is
 * read off the target. The same sign-in in real Chromium: `tests/ui/sealed-egress-w1bc-r4-p1.test.ts`.
 */
import assert from 'node:assert/strict'
import { request } from 'node:http'
import { describe, test, type TestContext } from 'node:test'
import type { LabVendorRoutes } from '../src/domain.ts'
import { resolveAuthOriginPolicy } from '../src/server/boundary/auth/auth-origin-policy.ts'
import { createAuthWireObserver } from '../src/server/boundary/auth/auth-wire-observer.ts'
import { installFormLoginRouteGuard } from '../src/server/boundary/auth/persona-auth-browser.ts'
import type { PlaywrightFormContext } from '../src/server/boundary/auth/persona-auth-types.ts'
import {
  blockedSignInReason,
  createSignInBlockRecorder,
} from '../src/server/boundary/auth/sign-in-blocked-requests.ts'
import { createSignInHostFetch } from '../src/server/boundary/auth/sign-in-host-fetch.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { LabVendorSession } from '../src/server/boundary/egress/lab-vendor-route.ts'
import { BrokerDenied, RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import { STATE_CHANGE_APPROVED } from '../src/server/boundary/transport/request-admission.ts'
import { sealRunEgress } from '../src/server/orchestration/run-egress-seal.ts'
import { authProxy, formPolicy } from './helpers/auth-origin-policy-helpers.ts'
import { chattyLoginApp, POLL, PRESENCE, serveWriteLedger } from './helpers/chatty-login-app.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import type { ProxyConfig } from './helpers/persona-loopback-login-lab.ts'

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

type RouteHandler = Parameters<PlaywrightFormContext['route']>[1]
type Routed = ReturnType<Parameters<RouteHandler>[0]['request']>

const scriptPost = (url: string, headers: Record<string, string> = {}): Routed => ({
  ...{ allHeaders: async () => headers, postDataBuffer: () => Buffer.from('{}') },
  ...{ url: () => url, method: () => 'POST', resourceType: () => 'fetch' },
  isNavigationRequest: () => false,
})
const formPost = (url: string): Routed => ({
  ...{ url: () => url, method: () => 'POST', resourceType: () => 'document' },
  ...{ isNavigationRequest: () => true, frame: () => ({ parentFrame: () => null }) },
})

/** The real route guard, policy and proxy of one sign-in; the test is the browser that routes requests to them. */
async function guardedSignIn(
  t: TestContext,
  origin: string,
  routes: LabVendorRoutes,
  events: 'reported' | 'silent' = 'reported',
) {
  const policy = resolveAuthOriginPolicy({
    ...{ profile: 'form_login', targetUrl: new URL(origin), allowlist: [origin] },
    ...{ allowLocalLab: true, idpOrigins: ['https://sso.example.test'], assetOrigins: undefined },
    ...{ scopePolicy: undefined, custodyManifest: undefined },
  })
  const proxy = await authProxy(policy)
  t.after(() => proxy.close())
  const blocks = createSignInBlockRecorder()
  let onRoute: RouteHandler | undefined
  let jar: { name: string; value: string; domain: string }[] = []
  const listeners = new Map<string, (value: never) => void>()
  const context: PlaywrightFormContext = {
    route: async (_url, handler) => void (onRoute = handler),
    ...(events === 'silent'
      ? {}
      : {
          on: (event: string, listener: (value: never) => void) =>
            void listeners.set(event, listener),
        }),
    newPage: async () => assert.fail('no page is opened'),
    cookies: async () => jar,
    close: async () => undefined,
  }
  await installFormLoginRouteGuard(
    { timeoutMs: 5_000, browserHostSafety: async () => ({ safe: true, addresses: [] }) },
    context,
    {
      ...{ policy, pinnedHosts: new Map(), onRefusedWrite: blocks.onDenied },
      hostFetch: createSignInHostFetch({ policy, proxy, timeoutMs: 5_000 }),
      observer: createAuthWireObserver({
        ...{ policy, exactOriginHeadersOnly: false, recordCustody: true },
        onNavigationOrigin: undefined,
      }),
      vendor: { routes, session: new LabVendorSession(), secrets: [] },
    },
  )
  return {
    ...{ policy, blocks },
    post: () => through(proxy.proxyConfig, 'POST', `${origin}/login`),
    fail: (request: Routed) => listeners.get('requestfailed')?.(request as never),
    /** The browser keeps a cookie an answer set. */
    keep: (name: string, value: string) =>
      void (jar = [...jar, { name, value, domain: new URL(origin).hostname }]),
    /** What the guard told the browser to do with one request; `send` is what continuing it does. */
    route: async (routed: Routed, send = async () => {}) => {
      listeners.get('request')?.(routed as never)
      const did: string[] = []
      await onRoute?.({
        request: () => routed,
        abort: async code => void did.push(`abort:${code}`),
        continue: async () => (did.push('continue'), await send()),
        fulfill: async answer => void did.push(`fulfill:${answer.status}`),
      })
      return did
    },
  }
}

describe('a form login in a page that writes in the background', () => {
  test('the proxy alone refuses every write the route guard gave no pass', async t => {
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
    policy.signInWrites?.release({}, 'POST', new URL('/login', app.origin))
    assert.equal(await send('POST', '/login'), 303)
    assert.equal(await send('POST', '/login'), 'severed')
    assert.deepEqual(app.writes, ['POST /login'])
  })

  test('a write the browser gave up leaves the proxy no pass, and a write without a method is refused', async t => {
    const app = await chattyLoginApp(t, '')
    const { policy, post, route, fail } = await guardedSignIn(t, app.origin, NO_VENDOR)
    const request = formPost(`${app.origin}/login`)
    /** One submit of the driver whose write the browser routes: what the guard told the browser to do. */
    const submit = async (routed: Routed, send?: () => Promise<void>) =>
      await policy.signInWrites?.withSubmit(() => route(routed, send))
    assert.deepEqual(await submit(request), ['continue'])
    fail(request)
    assert.equal(await post(), 'severed', 'the request failed')
    const closed = async () => Promise.reject(new Error('Target closed'))
    assert.deepEqual(await submit(request, closed), ['continue', 'abort:blockedbyclient'])
    assert.equal(await post(), 'severed', 'the browser never sent it')
    assert.deepEqual(await submit({ url: request.url }), ['abort:blockedbyclient'])
    assert.equal(await post(), 'severed')
    assert.deepEqual(app.writes, [])
    assert.deepEqual(await submit(request), ['continue'])
    assert.equal(await post(), 303)
  })

  test('a spent pass is gone: the request it was for takes no later write its own', async t => {
    const app = await chattyLoginApp(t, '')
    const { policy, post, route, fail } = await guardedSignIn(t, app.origin, NO_VENDOR)
    const [first, again] = [formPost(`${app.origin}/login`), formPost(`${app.origin}/login`)]
    await policy.signInWrites?.withSubmit(async () => {
      assert.deepEqual(await route(first), ['continue'])
      assert.equal(await post(), 303)
      assert.equal(await post(), 'severed', 'a 307 that repeats it holds no pass')
      // The next write waits until the browser has an answer to this one, or gives it up.
      fail(first)
      assert.deepEqual(await route(again), ['continue'])
    })
    assert.equal(await post(), 303)
    assert.equal(await post(), 'severed')
    assert.deepEqual(app.writes, ['POST /login', 'POST /login'])
  })

  test('a write to a faked vendor page or an identity provider leaves the app its own', async t => {
    const app = await chattyLoginApp(t, '')
    const vendor: LabVendorRoutes = {
      ...{ kind: 'gate', proxy: { host: '127.0.0.1', port: 9 }, caPem: '' },
      hosts: [{ host: 'idp.example.test', vendor: 'idp', label: 'IdP' }],
    }
    for (const [routes, idp, told] of [
      [vendor, formPost('https://idp.example.test/sign-in'), 'abort:blockedbyclient'],
      [NO_VENDOR, scriptPost('https://sso.example.test/sign-in'), 'continue'],
    ] as const) {
      const { policy, route, keep } = await guardedSignIn(t, app.origin, routes)
      const callback = scriptPost(`${app.origin}/api/sessionLogin`)
      await policy.signInWrites?.withSubmit(async () => {
        assert.deepEqual(await route(idp), [told])
        assert.deepEqual(await route(callback), ['fulfill:200'], 'the provider signs nobody in')
        keep('sid', '1')
        assert.deepEqual(await route(scriptPost(`${app.origin}/graphql`)), ['abort:aborted'])
      })
    }
    assert.deepEqual(app.writes, ['POST /api/sessionLogin', 'POST /api/sessionLogin'])
  })

  test('a browser that does not tell what it sends and gets writes nothing', async t => {
    const app = await chattyLoginApp(t, '')
    const { policy, route } = await guardedSignIn(t, app.origin, NO_VENDOR, 'silent')
    await policy.signInWrites?.withSubmit(async () => {
      assert.deepEqual(await route(formPost(`${app.origin}/login`)), ['abort:aborted'])
    })
    assert.deepEqual(await route({ url: () => `${app.origin}/login`, method: () => 'GET' }), [
      'continue',
    ])
  })

  test("a sign-in refused because an earlier write ended its step is Kovo's doing, not a wrong password", async t => {
    const app = await chattyLoginApp(t, '')
    const { policy, route, blocks, keep } = await guardedSignIn(t, app.origin, NO_VENDOR)
    const [stats, login] = [scriptPost(`${app.origin}/ingest`), scriptPost(`${app.origin}/login`)]
    blocks.attach({
      on: (_event: string, listener: (request: unknown) => void) =>
        [stats, login].forEach(request => listener(request)),
    } as unknown as Parameters<typeof blocks.attach>[0])
    const reason = () => blockedSignInReason(blocks.blockedRequests([]), [])
    assert.deepEqual(await route(stats), ['abort:aborted'])
    assert.equal(reason(), null, 'a background write before any step took nothing away')
    await policy.signInWrites?.withSubmit(async () => {
      assert.deepEqual(await route(stats), ['fulfill:200'])
      keep('visit', '1')
      assert.deepEqual(await route(login), ['abort:aborted'])
    })
    assert.match(
      reason() ?? '',
      /^Kovo blocked a request .*\/login: an earlier response had already/,
    )
  })

  test('a write the host cannot get an answer to fails for the page, and ends nothing', async t => {
    const app = await chattyLoginApp(t, '')
    const { policy, route } = await guardedSignIn(t, app.origin, NO_VENDOR)
    const { allHeaders: _, ...untold } = scriptPost(`${app.origin}/ingest`)
    await policy.signInWrites?.withSubmit(async () => {
      assert.deepEqual(await route(untold), ['abort:failed'])
      assert.deepEqual(await route(formPost(`${app.origin}/login`)), ['continue'])
    })
    assert.deepEqual(app.writes, [])
  })

  test('refused background writes are logged once per method and origin, without their query', async t => {
    const app = await chattyLoginApp(t, '')
    const { route } = await guardedSignIn(t, app.origin, NO_VENDOR)
    const logged = t.mock.method(console, 'info', () => undefined)
    for (const path of ['/poll?token=a1', '/poll?token=b2', '/presence'])
      await route(scriptPost(`${app.origin}${path}`))
    const lines = logged.mock.calls.map(call => String(call.arguments[0]))
    const refused = lines.filter(line => line.includes('auth.sign_in_write.refused'))
    logged.mock.restore()
    assert.deepEqual(refused, [
      JSON.stringify({ type: 'auth.sign_in_write.refused', request: `POST ${app.origin}/poll` }),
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
