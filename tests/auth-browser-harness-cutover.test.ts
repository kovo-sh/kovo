/**
 * The one auth browser harness (`auth-browser-session.ts`): DNS pins hold on every profile, a refresh goes on when its
 * page falls silent (no fixed sleep), a capture keeps the storage a refresh may seed, only an admitted refresh target
 * opens a browser, and teardown is ordered. The browser is scripted; the proxy and the app behind it are real.
 */
import assert from 'node:assert/strict'
import { createServer, request as httpRequest } from 'node:http'
import type { AddressInfo } from 'node:net'
import { test, type TestContext } from 'node:test'
import type { AuthBrowserDriver } from '../src/server/boundary/auth/auth-browser-driver.ts'
import { pinnedHostResolver } from '../src/server/boundary/auth/auth-browser-session.ts'
import {
  BrowserSessionRefreshBlockedError,
  refreshBrowserSession,
  startInteractiveLoginCapture,
  type AdmittedRefreshTarget,
  type BrowserSessionChromiumLaunchOptions,
  type PlaywrightStorageState,
} from '../src/server/boundary/auth/browser-session-auth.ts'
import { scopeToPersona } from '../src/server/boundary/custody/session-snapshot-scope.ts'
import {
  buildTestBrowserRefreshScopePolicy,
  createTestBrowserRefreshOptions,
} from './helpers/browser-session-test-factory.ts'
import { asAuthBrowserDriver, browserCdpOf } from './helpers/auth-browser-driver-fake.ts'
import { succeeded } from './helpers/sign-in-result.ts'

const APP = 'https://app.example.com'
const IDP = 'https://idp.example.net'
const PUBLIC = '93.184.216.34'
const METADATA = '169.254.169.254'

const cookie = (name: string, domain: string) => ({
  ...{ name, value: `${name}-opaque-0123456789`, domain, path: '/', expires: -1 },
  ...{ httpOnly: true, secure: true, sameSite: 'Lax' as const },
})
const signedIn: PlaywrightStorageState = {
  cookies: [cookie('sid', 'app.example.com')],
  origins: [],
}

interface Script {
  /** Runs inside `goto`, with the proxy the context was given and the context's event emitter. */
  readonly onGoto?: (at: {
    readonly url: string
    readonly proxy: { server: string; username: string; password: string }
    readonly emit: (event: string, value: unknown) => void
  }) => Promise<void> | void
  readonly state?: PlaywrightStorageState
  readonly failNewPage?: true
  /** The driver has no CDP. */
  readonly noCdp?: true
}

/** A browser that records its launch arguments and the order of what the harness does to it. */
function scripted(script: Script = {}) {
  const log: string[] = []
  const args: string[] = []
  const listeners: Array<[string, (value: never) => void]> = []
  const emit = (event: string, value: unknown): void => {
    for (const [name, listener] of listeners) if (name === event) listener(value as never)
  }
  /** Pauses a request as Chromium does before it leaves; its answer is in `hops`. */
  const pause = (requestId: string, method: string, url: string): void =>
    emit('Fetch.requestPaused', { requestId, request: { method, url } })
  const hops: Array<[string, string]> = []
  const cdp = {
    send: (method: string, params: unknown) => {
      if (method !== 'Fetch.enable')
        hops.push([(params as { requestId: string }).requestId, method])
    },
    listen: (event: string, listener: (value: never) => void) =>
      void listeners.push([event, listener]),
  }
  const closes = (name: string) => async () => void log.push(`close ${name}`)
  const launchBrowser = async (
    opts: BrowserSessionChromiumLaunchOptions,
  ): Promise<AuthBrowserDriver> => {
    args.push(...opts.args)
    let current = 'about:blank'
    return asAuthBrowserDriver({
      close: closes('browser'),
      newContext: async (options = {}) => ({
        on: (event: string, listener: (value: never) => void) =>
          void listeners.push([event, listener]),
        browser: script.noCdp ? () => null : browserCdpOf(cdp),
        addInitScript: async () => {},
        route: async () => {},
        routeWebSocket: async () => {},
        storageState: async () => {
          log.push('snapshot')
          return script.state ?? signedIn
        },
        close: closes('context'),
        newPage: async () => {
          if (script.failNewPage) throw new Error('no page')
          return {
            goto: async url => {
              const proxy = options.proxy as { server: string; username: string; password: string }
              await script.onGoto?.({ url, proxy, emit })
              current = url
              return { url: () => url, status: () => 200, text: async () => '<main>Account</main>' }
            },
            waitForTimeout: async () => assert.fail('a fixed sleep'),
            url: () => current,
            evaluate: async () => ({}) as never,
            close: closes('page'),
          }
        },
      }),
    })
  }
  return { log, args, hops, pause, launchBrowser }
}

const refreshOptions = (browser: ReturnType<typeof scripted>, settleMs = 2_500) =>
  createTestBrowserRefreshOptions({
    ...{ targetOrigin: APP, verifyPath: '/me', storageState: signedIn, settleMs },
    ...{ launchBrowser: browser.launchBrowser, resolveHost: async () => [PUBLIC] },
  })

const resolverRule = (args: readonly string[]): string =>
  args.find(arg => arg.startsWith('--host-resolver-rules=')) ?? ''

test('refresh and capture pin their hosts before launch, and never an unsafe resolution', async () => {
  const resolveHost = async (host: string) =>
    host === 'app.example.com' ? [PUBLIC] : [PUBLIC, METADATA]
  const refresh = scripted()
  succeeded(
    await refreshBrowserSession({
      ...refreshOptions(refresh),
      ...{ idpOrigins: [IDP], resolveHost },
    }),
  )
  const capture = scripted()
  const session = await startInteractiveLoginCapture({
    ...{ projectId: 'p', targetOrigin: APP, allowedOrigins: [IDP], resolveHost },
    launchBrowser: capture.launchBrowser,
  })
  await session.dispose()
  for (const { args } of [refresh, capture]) {
    assert.match(resolverRule(args), /MAP app\.example\.com 93\.184\.216\.34/)
    assert.doesNotMatch(resolverRule(args), /idp\.example\.net|169\.254/)
  }
})

test('the proxy resolver holds a pin, and holds the first answer of any other host', async () => {
  let answer = [PUBLIC]
  const resolve = pinnedHostResolver(
    new Map([['app.example.com', ['1.1.1.1']]]),
    async () => answer,
  )
  assert.deepEqual(await resolve('app.example.com'), ['1.1.1.1'])
  assert.deepEqual(await resolve('cdn.example.net'), [PUBLIC])
  answer = [METADATA]
  assert.deepEqual(await resolve('cdn.example.net'), [PUBLIC])
  answer = []
  assert.deepEqual(await resolve('late.example.net'), [])
  answer = [PUBLIC]
  assert.deepEqual(await resolve('late.example.net'), [PUBLIC], 'an empty answer is no pin')
})

async function labApp(t: TestContext): Promise<number> {
  const server = createServer((_req, res) => res.end('lab app'))
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  return (server.address() as AddressInfo).port
}

test('a host that rebinds after launch is still dialed at its pin', async t => {
  process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  const origin = `http://localhost:${await labApp(t)}`
  let lookups = 0
  let answered = ''
  const browser = scripted({
    onGoto: ({ url, proxy }) =>
      new Promise((resolve, reject) => {
        const { hostname, port } = new URL(proxy.server)
        const basic = Buffer.from(`${proxy.username}:${proxy.password}`).toString('base64')
        const headers = { 'proxy-authorization': `Basic ${basic}`, host: new URL(url).host }
        httpRequest({ hostname, port, path: url, headers }, res => {
          res.setEncoding('utf8')
          res.on('data', chunk => (answered += chunk))
          res.on('end', resolve)
        })
          .on('error', reject)
          .end()
      }),
  })
  const session = await startInteractiveLoginCapture({
    ...{ projectId: 'p', targetOrigin: origin, allowLocalLab: true },
    launchBrowser: browser.launchBrowser,
    resolveHost: async () => (lookups++ === 0 ? ['127.0.0.1'] : [METADATA]),
  })
  await session.dispose()
  assert.equal(answered, 'lab app')
  assert.equal(lookups, 1)
})

const pageRequest = { url: () => `${APP}/api/token`, resourceType: () => 'fetch' }

test('a refresh reads its state only after the page has answered requests and fallen silent', async () => {
  const browser = scripted({
    onGoto: ({ emit }) => {
      emit('request', pageRequest)
      setTimeout(() => {
        browser.log.push('token rotated')
        emit('requestfinished', pageRequest)
      }, 700)
    },
  })
  succeeded(await refreshBrowserSession(refreshOptions(browser)))
  assert.deepEqual(browser.log, [
    ...['token rotated', 'snapshot'],
    ...['close page', 'close context', 'close browser'],
  ])
})

test('a refresh waits for a request the page sends a second after it loaded', async () => {
  const browser = scripted({
    onGoto: ({ emit }) => {
      setTimeout(() => emit('request', pageRequest), 1_000)
      setTimeout(() => {
        browser.log.push('token rotated')
        emit('requestfinished', pageRequest)
      }, 1_200)
    },
  })
  succeeded(await refreshBrowserSession(refreshOptions(browser, 4_000)))
  assert.deepEqual(browser.log.slice(0, 2), ['token rotated', 'snapshot'])
})

test('a page that never falls silent is read at the settle deadline', async () => {
  const browser = scripted({ onGoto: ({ emit }) => emit('request', pageRequest) })
  succeeded(await refreshBrowserSession(refreshOptions(browser, 200)))
  assert.equal(browser.log[0], 'snapshot')
})

test('a capture drops the web storage of an uncaptured provider and an unvisited sibling, and no cookie', async t => {
  const told = t.mock.method(console, 'info', () => {})
  const stored = (origin: string) => ({
    origin,
    localStorage: [{ name: 'session', value: `opaque-${origin}` }],
  })
  const capture = async (origins: string[]) => {
    const state = {
      cookies: [cookie('sid', 'app.example.com'), cookie('sso', 'idp.example.net')],
      origins: origins.map(stored),
    }
    const session = await startInteractiveLoginCapture({
      ...{ projectId: 'p', targetOrigin: APP, resolveHost: async () => [PUBLIC] },
      launchBrowser: scripted({ state }).launchBrowser,
    })
    return await session.completeCapture()
  }
  const drops = () =>
    told.mock.calls
      .map(call => String(call.arguments[0]))
      .filter(line => line.includes('auth.capture_storage.dropped'))

  const own = await capture([APP])
  assert.equal(own.origins[APP]?.localStorage.session, `opaque-${APP}`)
  assert.deepEqual(drops(), [])

  const mixed = await capture([IDP, APP, 'https://api.example.com'])
  assert.deepEqual(Object.keys(mixed.origins), [APP])
  assert.deepEqual(mixed.cookies.map(c => c.name).sort(), ['sid', 'sso'])
  assert.equal(drops().length, 1)
  assert.match(drops()[0]!, /idp\.example\.net.*api\.example\.com/)
  assert.doesNotMatch(drops()[0]!, /opaque-/)
})

test('a capture that ends on a sibling keeps the session the target or an allowlisted app origin stores', async () => {
  const BILLING = 'https://billing.example.com'
  const EMBEDDED = 'https://widget.example.org'
  const state: PlaywrightStorageState = {
    cookies: [],
    origins: [APP, BILLING, EMBEDDED, IDP].map(origin => ({
      origin,
      localStorage: [{ name: 'session', value: `opaque-${origin}` }],
    })),
  }
  const session = await startInteractiveLoginCapture({
    ...{ projectId: 'p', targetOrigin: APP, allowedOrigins: [EMBEDDED] },
    ...{ resolveHost: async () => [PUBLIC], launchBrowser: scripted({ state }).launchBrowser },
  })
  await session.navigate(`${BILLING}/`)
  const capture = await session.completeCapture()
  assert.equal(capture.targetOrigin, BILLING)
  assert.deepEqual(Object.keys(capture.origins).sort(), [APP, BILLING, EMBEDDED])
  const persona = scopeToPersona(capture, [APP])
  assert.equal(persona.bundle?.storageByOrigin?.[APP]?.localStorage?.session, `opaque-${APP}`)
})

test('a capture keeps the web storage of a visited or operator-approved provider, never of another third party', async () => {
  const APPROVED = 'https://login.example.org'
  const WIDGET = 'https://widget.example.edu'
  const state: PlaywrightStorageState = {
    cookies: [cookie('sid', 'app.example.com')],
    origins: [APP, IDP, APPROVED, WIDGET].map(origin => ({
      origin,
      localStorage: [{ name: 'session', value: `opaque-${origin}` }],
    })),
  }
  const session = await startInteractiveLoginCapture({
    ...{ projectId: 'p', targetOrigin: APP, idpOrigins: [APPROVED] },
    ...{ resolveHost: async () => [PUBLIC], launchBrowser: scripted({ state }).launchBrowser },
  })
  await session.navigate(`${IDP}/login`)
  await session.navigate(`${APP}/`)
  const capture = await session.completeCapture()
  assert.deepEqual(session.captureMetadata().capturedIdpOrigins, [IDP])
  assert.deepEqual(Object.keys(capture.origins).sort(), [APP, IDP, APPROVED].sort())
  const persona = scopeToPersona(capture, [APP])
  assert.deepEqual(Object.keys(persona.bundle?.storageByOrigin ?? {}), [APP])
})

test('a target nobody admitted opens no browser, not even a copy of an admitted one', async () => {
  const browser = scripted()
  const options = refreshOptions(browser)
  await assert.rejects(
    refreshBrowserSession({ ...options, target: { ...options.target } as AdmittedRefreshTarget }),
    err => err instanceof BrowserSessionRefreshBlockedError && err.code === 'TARGET_NOT_ADMITTED',
  )
  assert.deepEqual([browser.args, browser.log], [[], []])
})

test('a browser that opens no page is closed in order and its error is kept', async () => {
  const browser = scripted({ failNewPage: true })
  await assert.rejects(refreshBrowserSession(refreshOptions(browser)), /no page/)
  assert.deepEqual(browser.log, ['close context', 'close browser'])
})

test('a refresh lets a paused hop leave only when its policy admits that method and URL', async () => {
  const browser = scripted({
    onGoto: () => {
      browser.pause('page', 'GET', `${APP}/me`)
      browser.pause('allowed hop', 'GET', `${APP}/home`)
      browser.pause('admitted write', 'POST', `${APP}/rotate`)
      browser.pause('repeated write', 'POST', `${APP}/api/mutate`)
      browser.pause('denylisted', 'GET', `${APP}/logout`)
      browser.pause('other origin', 'GET', `${IDP}/authorize`)
      browser.pause('no origin', 'GET', `blob:${APP}/part`)
    },
  })
  succeeded(
    await refreshBrowserSession(
      createTestBrowserRefreshOptions({
        ...{ targetOrigin: APP, verifyPath: '/me', storageState: signedIn, settleMs: 200 },
        ...{ launchBrowser: browser.launchBrowser, resolveHost: async () => [PUBLIC] },
        scopePolicy: buildTestBrowserRefreshScopePolicy({
          ...{ targetOrigin: APP, routeDenylist: ['/logout'] },
        }),
        custodyManifest: {
          ...{ v: 1, capturedAt: Date.now(), truncated: false },
          refreshTuples: [{ origin: APP, method: 'POST', path: '/rotate' }],
          ...{ loginEntryRoutes: [], sessionEndRoutes: [] },
        },
      }),
    ),
  )
  assert.deepEqual(browser.hops, [
    ['page', 'Fetch.continueRequest'],
    ['allowed hop', 'Fetch.continueRequest'],
    ['admitted write', 'Fetch.continueRequest'],
    ['repeated write', 'Fetch.failRequest'],
    ['denylisted', 'Fetch.failRequest'],
    ['other origin', 'Fetch.failRequest'],
    ['no origin', 'Fetch.continueRequest'],
  ])
})

test('a refresh opens no page in a browser that cannot show its redirect hops', async () => {
  const browser = scripted({ noCdp: true, onGoto: () => assert.fail('a page was opened') })
  await assert.rejects(refreshBrowserSession(refreshOptions(browser)), /hops cannot be judged/)
  assert.deepEqual(browser.log, ['close context', 'close browser'])
})
