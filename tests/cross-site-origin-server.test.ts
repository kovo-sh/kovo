/**
 * One virtual-origin path: the route-serving origin server (`openCrossSiteOriginServer`) and the canary origin both run
 * on the shared `openCrossSiteOrigin` primitive and differ ONLY in the request handler it is given.
 */
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import assert from 'node:assert/strict'
import { connect } from 'node:net'
import { describe, test } from 'node:test'
import { CANONICAL_LOGIN } from '../src/server/broker-session-isolation.ts'
import {
  openCrossSiteOriginServer,
  wrapCrossSiteLivePage,
} from '../src/server/boundary/browser/cross-site-origin-server.ts'
import {
  crossSiteCanaryHandler,
  mintCrossSiteVirtualHost,
  openCrossSiteOrigin,
} from '../src/server/boundary/browser/cross-site-proxy.ts'
import type { PlaywrightLivePage } from '../src/server/boundary/browser/launch.ts'
import { LiveFailureLatch } from '../src/server/boundary/browser/scoped-browser-live-locator.ts'
import type { EgressLoopbackProxy } from '../src/server/boundary/egress/gateway-types.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import type { NamedSecret } from '../src/server/redact.ts'

const TARGET = new URL('http://app-a.test:8080/')
const NO_EXTRA = new Map()

/** One raw HTTP/1.1 exchange through the loopback proxy, read to connection close. */
function viaProxy(
  proxy: EgressLoopbackProxy,
  host: string,
  head: string,
  body = '',
): Promise<string> {
  return new Promise((resolve, reject) => {
    const socket = connect(proxy.port, '127.0.0.1')
    let buf = ''
    socket.on('data', chunk => {
      buf += chunk.toString('latin1')
    })
    socket.on('error', reject)
    socket.on('close', () => resolve(buf))
    const lines = [
      head,
      `Host: ${host}`,
      `Proxy-Authorization: ${proxy.authorizationHeader}`,
      'Connection: close',
      `Content-Length: ${Buffer.byteLength(body)}`,
      '',
      body,
    ]
    socket.write(lines.join('\r\n'))
  })
}

describe('cross-site virtual origin: one primitive, parameterized handler', () => {
  test('openCrossSiteOrigin serves the given handler for the lower-cased virtual host', async () => {
    const host = mintCrossSiteVirtualHost()
    const seenHosts: string[] = []
    const origin = await openCrossSiteOrigin(
      TARGET,
      host.toUpperCase(),
      {
        scheme: 'http:',
        universe: CANONICAL_LOGIN,
        extraUpstreams: NO_EXTRA,
        wsCookies: { kind: 'unobserved' },
        custody: { kind: 'read_only' },
        isLabOrigin: () => false,
      },
      h => {
        seenHosts.push(h)
        return (_req, res) =>
          void res.writeHead(200, { 'content-type': 'text/plain' }).end('custom-handler')
      },
      AbortSignal.timeout(5000),
    )
    try {
      assert.deepEqual(seenHosts, [host])
      assert.equal(origin.origin, `http://${host}`)
      const res = await viaProxy(origin.proxy, host, `GET http://${host}/x HTTP/1.1`)
      assert.match(res, /^HTTP\/1\.1 200/)
      assert.match(res, /\r\ncustom-handler\r\n/)
    } finally {
      await origin.close()
    }
  })

  test('the canary handler keeps its GET/HEAD-only document contract', async () => {
    const host = mintCrossSiteVirtualHost()
    const origin = await openCrossSiteOrigin(
      TARGET,
      host,
      {
        scheme: 'http:',
        universe: CANONICAL_LOGIN,
        extraUpstreams: NO_EXTRA,
        wsCookies: { kind: 'unobserved' },
        custody: { kind: 'read_only' },
        isLabOrigin: () => false,
      },
      crossSiteCanaryHandler,
      AbortSignal.timeout(5000),
    )
    try {
      assert.match(
        await viaProxy(origin.proxy, host, `GET http://${host}/ HTTP/1.1`),
        /^HTTP\/1\.1 200/,
      )
      assert.match(
        await viaProxy(origin.proxy, host, `POST http://${host}/ HTTP/1.1`, 'a=1'),
        /^HTTP\/1\.1 405/,
      )
    } finally {
      await origin.close()
    }
  })

  test('openCrossSiteOriginServer captures requests and serves routes through the shared primitive', async () => {
    const host = mintCrossSiteVirtualHost()
    const server = await openCrossSiteOriginServer(
      TARGET,
      host,
      {
        scheme: 'http:',
        universe: CANONICAL_LOGIN,
        extraUpstreams: NO_EXTRA,
        wsCookies: { kind: 'unobserved' },
        custody: { kind: 'read_only' },
        isLabOrigin: () => false,
      },
      AbortSignal.timeout(5000),
    )
    try {
      assert.equal(server.origin, `http://${host}`)
      assert.deepEqual(server.tls, { scheme: 'http:' })
      server.setRoutes(
        new Map([['/page', { status: 201, headerEntries: [['X-Route', 'yes']], body: 'routed' }]]),
      )
      const routed = await viaProxy(
        server.proxy,
        host,
        `POST http://${host}/page?b=2&b=3 HTTP/1.1`,
        'k=v',
      )
      assert.match(routed, /^HTTP\/1\.1 201/)
      assert.match(routed, /x-route: yes/i)
      assert.match(routed, /\r\n\r\nrouted$/)
      const fallback = await viaProxy(
        server.proxy,
        host,
        `GET http://${host}/callback?code=c1 HTTP/1.1`,
      )
      assert.match(fallback, /^HTTP\/1\.1 200/)
      const [post, get] = server.requests()
      assert.equal(post?.method, 'POST')
      assert.equal(post?.path, '/page')
      assert.deepEqual(post?.searchParams, [
        ['b', '2'],
        ['b', '3'],
      ])
      assert.deepEqual(post?.capturedBody, { kind: 'complete', text: 'k=v' })
      assert.equal(get?.url, `http://${host}/callback?code=c1`)
    } finally {
      await server.close()
    }
  })

  test('virtual host validation is the shared primitive (fail closed before any listener opens)', async () => {
    await assert.rejects(
      openCrossSiteOriginServer(
        TARGET,
        'kovo-xs-1.example',
        {
          scheme: 'http:',
          universe: CANONICAL_LOGIN,
          extraUpstreams: NO_EXTRA,
          wsCookies: { kind: 'unobserved' },
          custody: { kind: 'read_only' },
          isLabOrigin: () => false,
        },
        AbortSignal.timeout(5000),
      ),
      /cross_site_virtual_host_invalid/,
    )
  })
})

describe('cross-site live page scrub: custody union read at scrub time', () => {
  const ORIGIN = requireCanonicalOrigin('http://kovo-xs-0123456789abcdef.invalid')
  /** A minimal Playwright page stub: only the members the wrap and `url()` / `content()` touch. */
  function stubPage(state: { href: string; html: string }): PlaywrightLivePage {
    return {
      on: () => undefined,
      url: () => state.href,
      content: async () => state.html,
      isClosed: () => false,
    } as unknown as PlaywrightLivePage
  }
  function wrap(page: PlaywrightLivePage, grant: Grant, registered: () => readonly NamedSecret[]) {
    return wrapCrossSiteLivePage({
      page,
      root: true,
      crossSiteOrigin: ORIGIN,
      grant,
      onPopup: async () => undefined,
      closeRoot: async () => undefined,
      observers: new WeakMap(),
      latch: new LiveFailureLatch(),
      click: async () => undefined,
      onInput: () => undefined,
      settleBodies: async () => undefined,
      registeredSecrets: registered,
    })
  }
  const grantWith = (secrets: NamedSecret[]): Grant => ({
    secrets,
    canRead: () => false,
    audit: () => undefined,
  })

  test('grant.secrets are scrubbed from content() and url()', async () => {
    const grantSecret = 'grant-secret-value-7f3a91c2'
    const page = stubPage({
      href: `${ORIGIN}/cb?code=${grantSecret}`,
      html: `<p>value ${grantSecret}</p>`,
    })
    const scoped = wrap(
      page,
      grantWith([{ value: grantSecret, placeholder: '[redacted:grant]' }]),
      () => [],
    )
    const html = await scoped.content()
    assert.ok(!html.includes(grantSecret), html)
    assert.match(html, /\[redacted:grant\]/)
    assert.ok(!scoped.url().includes(grantSecret))
  })

  test('secrets registered on the grant or broker AFTER the wrap are scrubbed on later reads', async () => {
    const adopted = 'adopted-jar-cookie-5b8e2d40'
    const csrf = 'csrf-slot-token-9c1f6a73'
    const state = { href: `${ORIGIN}/`, html: `<p>${adopted}</p><input value="${csrf}">` }
    const grantSecrets: NamedSecret[] = []
    const registered: NamedSecret[] = []
    const scoped = wrap(stubPage(state), grantWith(grantSecrets), () => registered)
    assert.ok((await scoped.content()).includes(adopted), 'nothing custodied yet: passes through')
    registered.push({ value: adopted, placeholder: '[redacted:jar_cookie]' })
    grantSecrets.push({ value: csrf, placeholder: '[redacted:csrf]' })
    const html = await scoped.content()
    assert.ok(!html.includes(adopted) && !html.includes(csrf), html)
    assert.match(html, /\[redacted:jar_cookie\]/)
    assert.match(html, /\[redacted:csrf\]/)
  })

  test('benign content passes through unmodified', async () => {
    const html = '<main><h1>Welcome</h1><a href="/next?page=2">next</a></main>'
    const href = `${ORIGIN}/landing?page=2`
    const scoped = wrap(
      stubPage({ href, html }),
      grantWith([{ value: 'unrelated-secret-0d4c7b19', placeholder: '[redacted:grant]' }]),
      () => [{ value: 'registered-secret-e2a85f36', placeholder: '[redacted:jar_cookie]' }],
    )
    assert.equal(await scoped.content(), html)
    assert.equal(scoped.url(), href)
  })
})

describe('cross-site live page navigation: bodies are read before the renderer is torn down', () => {
  const ORIGIN = requireCanonicalOrigin('http://kovo-xs-0123456789abcdef.invalid')
  /** A wrapped page whose every navigation and body settle is logged in call order. */
  function navigablePage(closed = false) {
    const steps: string[] = []
    const navigates = (step: string) => async () => {
      steps.push(step)
      return null
    }
    const page = {
      on: () => undefined,
      url: () => `${ORIGIN}/`,
      isClosed: () => closed,
      goto: navigates('goto'),
      reload: navigates('reload'),
      goBack: navigates('goBack'),
      goForward: navigates('goForward'),
    } as unknown as PlaywrightLivePage
    const scoped = wrapCrossSiteLivePage({
      page,
      root: true,
      crossSiteOrigin: ORIGIN,
      grant: { secrets: [], canRead: () => false, audit: () => undefined },
      onPopup: async () => undefined,
      closeRoot: async () => undefined,
      observers: new WeakMap(),
      latch: new LiveFailureLatch(),
      click: async () => undefined,
      onInput: () => undefined,
      settleBodies: async () => {
        // A navigation that did not wait would be logged first.
        await new Promise(resolve => setImmediate(resolve))
        steps.push('settled')
      },
      registeredSecrets: () => [],
    })
    return { scoped, steps }
  }

  test('goto and reload settle bodies before and after the navigation', async () => {
    const { scoped, steps } = navigablePage()
    await scoped.goto('/next')
    assert.deepEqual(steps.splice(0), ['settled', 'goto', 'settled'])
    await scoped.reload()
    assert.deepEqual(steps, ['settled', 'reload', 'settled'])
  })

  test('goBack and goForward settle bodies before the history navigation', async () => {
    const { scoped, steps } = navigablePage()
    await scoped.goBack()
    await scoped.goForward()
    assert.deepEqual(steps, ['settled', 'goBack', 'settled', 'goForward'])
  })

  test('a goto refused by the URL screen neither settles nor navigates', async () => {
    const { scoped, steps } = navigablePage()
    await assert.rejects(scoped.goto('https://other.example.test/'), /origin denied/)
    assert.deepEqual(steps, [])
  })

  test('a closed page has no body left to settle', async () => {
    const { scoped, steps } = navigablePage(true)
    await scoped.goto('/next')
    assert.deepEqual(steps, ['goto'])
  })
})
