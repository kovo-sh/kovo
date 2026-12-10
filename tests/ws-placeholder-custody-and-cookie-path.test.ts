/**
 * Blindspot audit P1-5 / P2-8 guards.
 *
 * - A browser context that holds `kovo_ph_*` placeholders for a WebSocket origin sends them verbatim on the
 *   CONNECT-tunnelled upgrade, so the resulting socket observation is never persona-credentialed.
 * - `Set-Cookie` without `Path` uses the RFC 6265 default-path (request directory), and an origin frame orders
 *   cookies longest-path-first so a rotated path-scoped cookie is never shadowed by a stale root cookie.
 */
import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import { test } from 'node:test'
import { parseSetCookieLine } from '../src/server/boundary/auth/persona-cookie-jar.ts'
import { ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import type { PlaywrightBrowserLike } from '../src/server/boundary/browser/scoped-browser-types.ts'
import { BrowserWirePlaceholderVault } from '../src/server/boundary/browser/scoped-browser-wire-vault.ts'
import {
  defaultCookiePath,
  frameForSessionOrigin,
} from '../src/server/boundary/custody/vault-bundle.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'

const APP = 'https://app.test'
const OTHER = 'https://other.test'

test('wire vault reports placeholder custody per origin', () => {
  const vault = new BrowserWirePlaceholderVault()
  assert.equal(vault.hasPlaceholdersFor(APP), false)
  vault.registerHttpOnlyCookie(
    { name: 'sid', value: 'real-sid', domain: 'app.test', path: '/', httpOnly: true, secure: true },
    [APP],
  )
  assert.equal(vault.hasPlaceholdersFor(APP), true)
  assert.equal(vault.hasPlaceholdersFor(`${APP}/`), true)
  assert.equal(vault.hasPlaceholdersFor(OTHER), false)
  assert.equal(vault.hasPlaceholdersFor('not a url'), false)

  const authOnly = new BrowserWirePlaceholderVault()
  authOnly.registerAuthorizationHeader('Bearer real-token', [OTHER])
  assert.equal(authOnly.hasPlaceholdersFor(OTHER), true)
  const customOnly = new BrowserWirePlaceholderVault()
  customOnly.registerCustomHeader('x-api-key', 'k', [APP])
  assert.equal(customOnly.hasPlaceholdersFor(APP), true)

  // Non-HttpOnly cookies ride in plain: no placeholder custody.
  const plain = new BrowserWirePlaceholderVault()
  plain.registerHttpOnlyCookie({ name: 'theme', value: 'dark', domain: 'app.test', path: '/' }, [
    APP,
  ])
  assert.equal(plain.hasPlaceholdersFor(APP), false)
  vault.clear()
  assert.equal(vault.hasPlaceholdersFor(APP), false)
})

function browserWithSocket(): PlaywrightBrowserLike {
  return {
    async newContext() {
      const cdp = new EventEmitter()
      let url = 'about:blank'
      return {
        addInitScript: async () => {},
        addCookies: async () => {},
        route: async () => {},
        routeWebSocket: async () => {},
        newCDPSession: async () => ({ on: cdp.on.bind(cdp), send: async () => undefined }),
        async newPage() {
          return {
            on() {},
            async goto(href) {
              url = href
              if (href !== 'about:blank') {
                cdp.emit('Network.webSocketCreated', {
                  requestId: 'socket',
                  url: 'wss://app.test/live',
                })
                cdp.emit('Network.webSocketHandshakeResponseReceived', {
                  requestId: 'socket',
                  response: { status: 101 },
                })
              }
              return { status: () => 200 }
            },
            url: () => url,
            title: async () => 'App',
            evaluate: async <T>() =>
              ({
                domHtml: '<html></html>',
                links: [],
                linkTotal: 0,
                forms: [],
                formTotal: 0,
                postMessageListeners: { count: 0, handlers: [] },
                cookieNames: [],
                localStorageKeys: [],
                sessionStorageKeys: [],
              }) as T,
            waitForTimeout: async () => {},
            close: async () => {},
          }
        },
        close: async () => {},
      }
    },
    close: async () => {},
  }
}

test('pooled visits exclude placeholder handshakes from persona request summaries', async () => {
  await using browser = new ScopedBrowser(new RequestBroker(), {
    launchBrowser: async () => browserWithSocket(),
  })
  const visit = { origin: APP, pathAndQuery: '/', waitForNetworkIdle: false }
  const cookie = { name: 'sid', value: 'real-sid', domain: 'app.test', path: '/', secure: true }
  const placeholderBundle = { cookies: [{ ...cookie, httpOnly: true }] }
  const results = await browser.visitPages(
    [
      { ...visit, persona: 'placeholder', sessionBundle: placeholderBundle },
      { ...visit, persona: 'plain', sessionBundle: { cookies: [cookie] } },
      { ...visit, persona: 'unseeded' },
      visit,
      { ...visit, sessionBundle: placeholderBundle },
      { ...visit, session: 'session-control' },
    ],
    { tier: 2, canRead: origin => origin === APP, audit: () => {} },
    AbortSignal.timeout(4_000),
  )
  assert.deepEqual(
    results.map(result => ({
      sockets: result.webSockets?.map(socket => [socket.handshakeStatus, socket.credentialed]),
      requests: result.allRequests
        ?.filter(request => request.resourceType === 'websocket')
        .map(request => request.url),
    })),
    [
      { sockets: [[101, false]], requests: [] },
      { sockets: [[101, true]], requests: ['wss://app.test/live'] },
      { sockets: [[101, false]], requests: [] },
      { sockets: [[101, false]], requests: ['wss://app.test/live'] },
      { sockets: [[101, false]], requests: [] },
      { sockets: [[101, false]], requests: [] },
    ],
  )
})

test('Set-Cookie without Path uses the RFC 6265 default-path', () => {
  assert.equal(defaultCookiePath('/api/auth/login'), '/api/auth')
  assert.equal(defaultCookiePath('/login'), '/')
  assert.equal(defaultCookiePath('/'), '/')
  assert.equal(defaultCookiePath(''), '/')
  assert.equal(parseSetCookieLine('sid=a', new URL(`${APP}/api/auth/login`))?.path, '/api/auth')
  assert.equal(parseSetCookieLine('sid=a; Path=relative', new URL(`${APP}/a/b`))?.path, '/a')
  assert.equal(parseSetCookieLine('sid=a; Path=/', new URL(`${APP}/a/b`))?.path, '/')
  assert.equal(parseSetCookieLine('sid=a', new URL(APP))?.path, '/')
})

test('origin frame orders rotated path-scoped cookies before stale root cookies', () => {
  const frame = frameForSessionOrigin(
    {
      value: '',
      headerType: 'cookie',
      bundle: {
        v: 2,
        cookies: [
          { name: 'sid', value: 'stale-root', domain: 'app.test', path: '/' },
          { name: 'theme', value: 'dark', domain: 'app.test', path: '/' },
          { name: 'sid', value: 'rotated', domain: 'app.test', path: '/app' },
          { name: 'deep', value: 'x', domain: 'app.test', path: '/app/admin' },
        ],
      },
    } as Parameters<typeof frameForSessionOrigin>[0],
    [APP],
    APP,
  )
  assert.ok(frame)
  assert.deepEqual(
    frame.cookies.map(cookie => `${cookie.name}=${cookie.value}`),
    ['deep=x', 'sid=rotated', 'sid=stale-root', 'theme=dark'],
  )
  assert.equal(frame.headers.Cookie, 'deep=x; sid=rotated; sid=stale-root; theme=dark')
})
