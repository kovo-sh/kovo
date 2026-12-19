/**
 * Browser egress: an explicitly granted `http://127.0.0.1:<port>` target origin passes BOTH browser egress gates
 * without the process-level local-lab opt-in (hosted runtime grant): the WireTap classifier AND the browser's
 * loopback proxy (`resolveAndValidateHost` via `allowLoopbackOrigin`). Before the shared exact-origin rule, the
 * proxy answered `403 Plaintext HTTP egress to "127.0.0.1" is not permitted` for the very origin the page was
 * granted. Sibling loopback ports, RFC1918, cloud metadata, DNS names resolving to loopback, and plaintext
 * public hosts still fail closed.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer, request as httpRequest } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import { ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import type { PlaywrightBrowserLike } from '../src/server/boundary/browser/scoped-browser-types.ts'
import {
  classifyBrowserHttpRequest,
  isGrantedLoopbackOrigin,
} from '../src/server/boundary/browser/scoped-browser-request-policy.ts'
import type { WireTapRoute } from '../src/server/boundary/browser/wire-tap.ts'
import { resolveAndValidateHost } from '../src/server/boundary/egress/gateway-address.ts'
import { EgressDeniedError } from '../src/server/boundary/egress/gateway-types.ts'
import type {
  BrokerExchangeResult,
  BrokerHttpRequest,
  Grant,
  RequestBroker,
} from '../src/server/boundary/transport/broker.ts'
import { UNGUARDED_REQUESTS } from '../src/server/boundary/browser/wire-tap-request-guard.ts'

const GRANTED = 'http://127.0.0.1:13501'

function deniedWith(code: string) {
  return (err: unknown) => err instanceof EgressDeniedError && err.code === code
}

function withoutLocalLab(t: TestContext): void {
  const prior = process.env.KOVO_ALLOW_LOCAL_LAB
  delete process.env.KOVO_ALLOW_LOCAL_LAB
  t.after(() => {
    if (prior === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
    else process.env.KOVO_ALLOW_LOCAL_LAB = prior
  })
}

async function startTarget(t: TestContext): Promise<number> {
  const server = createServer((_req, res) => {
    res.writeHead(200, { 'content-type': 'text/html' })
    res.end('<html><body>lab</body></html>')
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => new Promise<void>(r => server.close(() => r())))
  return (server.address() as AddressInfo).port
}

/** One plain-HTTP absolute-form request through the browser's loopback proxy (exactly what Chromium sends). */
function proxiedGet(
  proxy: { server: string; username: string; password: string },
  target: string,
): Promise<{ status: number; body: string }> {
  const auth = `Basic ${Buffer.from(`${proxy.username}:${proxy.password}`).toString('base64')}`
  return new Promise((resolve, reject) => {
    const req = httpRequest(
      {
        host: '127.0.0.1',
        port: Number(new URL(proxy.server).port),
        method: 'GET',
        path: target,
        headers: { host: new URL(target).host, 'proxy-authorization': auth },
      },
      res => {
        let body = ''
        res.setEncoding('utf8')
        res.on('data', c => (body += c))
        res.on('end', () => resolve({ status: res.statusCode ?? 0, body }))
      },
    )
    req.on('error', reject)
    req.end()
  })
}

function fakeBroker(): RequestBroker {
  return {
    executeHttp: async (req: BrokerHttpRequest) =>
      ({
        origin: req.origin,
        finalOrigin: req.origin,
        redirectOrigins: [],
        method: req.method,
        pathAndQuery: req.pathAndQuery,
        personaHandle: null,
        status: 200,
        mediaType: 'text/html',
        reqHeaders: {},
        respHeaders: { 'content-type': 'text/html' },
        setCookies: [],
        bodyPreview: '',
        body: '<html></html>',
        bodySha256: '0'.repeat(64),
        bodyBytes: 13,
        bodyTruncated: false,
        durationMs: 1,
        observation: { source: 'loopback-fixture' },
      }) as unknown as BrokerExchangeResult,
    sessionCookiesForBrowser: () => [],
    getRegisteredSecrets: () => [],
    getStorage: () => undefined,
  } as unknown as RequestBroker
}

describe('browser egress: explicitly granted plaintext loopback origin', () => {
  test('gateway admits only the exact granted loopback origin; everything else fails closed', async () => {
    const policy = { allowLoopbackOrigin: (o: string) => o === GRANTED }
    const ok = await resolveAndValidateHost(`${GRANTED}/projects/1/data/`, policy)
    assert.deepEqual(
      ok.addresses.map(a => a.address),
      ['127.0.0.1'],
    )

    await assert.rejects(
      resolveAndValidateHost('http://127.0.0.1:13502/', policy),
      deniedWith('scheme_blocked'),
    )
    await assert.rejects(
      resolveAndValidateHost('https://127.0.0.1:13502/', policy),
      deniedWith('loopback_blocked'),
    )
    await assert.rejects(
      resolveAndValidateHost('http://example.com/', policy),
      deniedWith('scheme_blocked'),
    )
    // A predicate that says yes to everything still never widens past loopback literals.
    const lenient = { allowLoopbackOrigin: () => true, resolveHost: async () => ['127.0.0.1'] }
    await assert.rejects(
      resolveAndValidateHost('http://rebind.example/', lenient),
      deniedWith('scheme_blocked'),
    )
    await assert.rejects(
      resolveAndValidateHost('https://rebind.example/', lenient),
      deniedWith('loopback_blocked'),
    )
    const literal = { allowLoopbackOrigin: () => true }
    await assert.rejects(
      resolveAndValidateHost('https://10.0.0.5/', literal),
      deniedWith('private_ip_blocked'),
    )
    await assert.rejects(
      resolveAndValidateHost('http://10.0.0.5/', literal),
      deniedWith('scheme_blocked'),
    )
    await assert.rejects(
      resolveAndValidateHost('http://169.254.169.254/', literal),
      deniedWith('scheme_blocked'),
    )
    await assert.rejects(
      resolveAndValidateHost('https://169.254.169.254/', literal),
      deniedWith('metadata_blocked'),
    )
  })

  test('shared browser rule + WireTap classifier agree on the granted port only', () => {
    const canRead = (o: string) => o === GRANTED
    assert.equal(isGrantedLoopbackOrigin(GRANTED, canRead), true)
    assert.equal(isGrantedLoopbackOrigin('http://127.0.0.1:13502', canRead), false)
    assert.equal(
      isGrantedLoopbackOrigin('http://example.com', () => true),
      false,
    )
    const classify = (url: string) =>
      classifyBrowserHttpRequest({
        method: 'GET',
        url,
        tier: 2,
        canRead,
        allowLocalLab: false,
        scopePolicy: undefined,
      })
    assert.equal(classify(`${GRANTED}/`).allowed, true)
    assert.equal(classify('http://127.0.0.1:13502/').reason, 'out_of_scope')
    assert.equal(classify('http://example.com/').reason, 'out_of_scope')
  })

  test('ScopedBrowser visit: proxy serves the granted origin, refuses others, and the visit records exchanges', async t => {
    withoutLocalLab(t)
    const port = await startTarget(t)
    const target = `http://127.0.0.1:${port}`
    const proxyConfigs: Array<{ server: string; username: string; password: string }> = []
    let wireTap: ((route: WireTapRoute) => Promise<void>) | null = null
    const proxied: Record<string, { status: number; body: string }> = {}

    const fakeBrowser: PlaywrightBrowserLike = {
      newContext: async (options = {}) => {
        const proxy = options.proxy as { server: string; username: string; password: string }
        proxyConfigs.push(proxy)
        return {
          addInitScript: async () => undefined,
          addCookies: async () => undefined,
          route: async (_pattern: string, handler: (route: WireTapRoute) => Promise<void>) => {
            wireTap = handler
          },
          routeWebSocket: async () => undefined,
          newPage: async () => ({
            setInputFiles: async () => undefined,
            on: () => undefined,
            goto: async (url: string) => {
              // Chromium routes the document through the WireTap; any direct byte would ride the proxy.
              let status = 0
              await wireTap!({
                request: () => ({
                  url: () => url,
                  method: () => 'GET',
                  headers: () => ({}),
                  postData: () => null,
                  resourceType: () => 'document',
                  isNavigationRequest: () => true,
                  frame: () => ({ parentFrame: () => null }),
                }),
                abort: async () => undefined,
                fulfill: async init => {
                  status = init.status ?? 200
                },
              })
              proxied.granted = await proxiedGet(proxy, `${target}/projects/1/data/`)
              proxied.otherPort = await proxiedGet(
                proxy,
                `http://127.0.0.1:${port === 65_535 ? 1 : port + 1}/`,
              )
              proxied.external = await proxiedGet(proxy, 'http://example.com/')
              return { status: () => status }
            },
            waitForTimeout: async () => undefined,
            waitForLoadState: async () => undefined,
            url: () => `${target}/projects/1/data/`,
            title: async () => 'lab',
            evaluate: async () =>
              ({
                domHtml: '<html></html>',
                links: [],
                forms: [],
                cookieNames: [],
                localStorageKeys: [],
                sessionStorageKeys: [],
                postMessageListeners: {
                  count: 0,
                  hasOnMessage: false,
                  handlers: [],
                  observedEvents: 0,
                  canaryHandledWithoutOriginCheck: false,
                },
              }) as never,
            close: async () => undefined,
          }),
          close: async () => undefined,
        }
      },
      isConnected: () => true,
      close: async () => undefined,
    }

    const scoped = new ScopedBrowser(fakeBroker(), { launchBrowser: async () => fakeBrowser })
    t.after(() => scoped.close())
    const grant: Grant = {
      canRead: o => o === target,
      audit: () => undefined,
      allowLocalLab: true,
      tier: 2,
    }
    const result = await scoped.visitPage(
      {
        requestGuard: UNGUARDED_REQUESTS,
        origin: target,
        pathAndQuery: '/projects/1/data/',
        runId: 'run-loopback-http',
      },
      grant,
      AbortSignal.timeout(4_000),
    )

    assert.equal(proxyConfigs.length, 1)
    assert.ok(result, 'visit result')
    assert.ok(result.exchanges.length >= 1, 'browserExchanges >= 1 for the granted loopback origin')
    assert.equal(proxied.granted?.status, 200, proxied.granted?.body)
    assert.match(proxied.granted?.body ?? '', /lab/)
    assert.equal(proxied.otherPort?.status, 403)
    assert.equal(proxied.external?.status, 403)
    assert.doesNotMatch(proxied.granted?.body ?? '', /Plaintext HTTP egress/)
  })
})
