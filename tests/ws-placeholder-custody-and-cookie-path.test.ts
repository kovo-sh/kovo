/**
 * Blindspot audit P1-5 / P2-8 guards.
 *
 * - A browser context that holds `kovo_ph_*` placeholders for a WebSocket origin sends them verbatim on the
 *   CONNECT-tunnelled upgrade, so the resulting socket observation is never persona-credentialed.
 * - `Set-Cookie` without `Path` uses the RFC 6265 default-path (request directory), and an origin frame orders
 *   cookies longest-path-first so a rotated path-scoped cookie is never shadowed by a stale root cookie.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { parseSetCookieLine } from '../src/server/boundary/auth/persona-cookie-jar.ts'
import type { PooledVisitResultInput } from '../src/server/boundary/browser/scoped-browser-probe-snapshot.ts'
import { assemblePooledVisitResult } from '../src/server/boundary/browser/scoped-browser-probe-snapshot.ts'
import { BrowserWirePlaceholderVault } from '../src/server/boundary/browser/scoped-browser-wire-vault.ts'
import {
  defaultCookiePath,
  frameForSessionOrigin,
} from '../src/server/boundary/custody/vault-bundle.ts'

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

function pooledInput(socketCredentialed: (origin: string) => boolean): PooledVisitResultInput {
  const page = { url: () => `${APP}/`, title: async () => 'App' }
  const snapshot = {
    domHtml: '<html></html>',
    links: [],
    linkTotal: 0,
    forms: [],
    formTotal: 0,
    postMessageListeners: { count: 0, handlers: [] },
    cookieNames: [],
    localStorageKeys: [],
    sessionStorageKeys: [],
  }
  const state = {
    exchanges: [],
    exchangeIds: [],
    xhrRequests: [],
    allRequests: [],
    blockedOrigins: new Set<string>(),
    consoleMessages: [],
    signal: new AbortController().signal,
  }
  const sockets = new Map([
    [
      'ws-1',
      {
        url: 'wss://app.test/live',
        origin: APP,
        protocol: null,
        handshakeStatus: 101,
        openedAt: 0,
        frames: [],
        frameCount: 0,
        credentialed: true,
      },
    ],
    [
      'ws-2',
      {
        url: 'wss://other.test/live',
        origin: OTHER,
        protocol: null,
        handshakeStatus: 101,
        openedAt: 0,
        frames: [],
        frameCount: 0,
        credentialed: false,
      },
    ],
  ])
  return {
    page,
    snapshot,
    runtimeSecrets: [],
    state,
    sockets,
    socketCredentialed,
    initialOrigin: APP,
    targetHref: `${APP}/`,
    navResponse: { status: () => 200 },
    canaryToken: null,
    attestation: () => ({ verified: false, nonce: 'n' }),
    verifyTraceSinks: () => [],
    startedAt: Date.now(),
  } as unknown as PooledVisitResultInput
}

test('placeholder-holding socket origins are never credentialed observations', async () => {
  const vault = new BrowserWirePlaceholderVault()
  vault.registerHttpOnlyCookie(
    { name: 'sid', value: 'real-sid', domain: 'app.test', path: '/', httpOnly: true, secure: true },
    [APP],
  )
  const hasBundle = true
  const result = await assemblePooledVisitResult(
    pooledInput(origin => hasBundle && !vault.hasPlaceholdersFor(origin)),
  )
  const byOrigin = new Map(
    (result.webSockets ?? []).map(socket => [socket.origin, socket.credentialed]),
  )
  // The capture-time `credentialed: true` is overridden by host custody: APP holds placeholders.
  assert.equal(byOrigin.get(APP), false)
  assert.equal(byOrigin.get(OTHER), true)

  const anonymous = await assemblePooledVisitResult(pooledInput(() => false))
  assert.ok((anonymous.webSockets ?? []).every(socket => socket.credentialed === false))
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
