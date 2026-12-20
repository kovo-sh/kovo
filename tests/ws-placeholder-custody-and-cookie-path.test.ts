/**
 * Blindspot audit P1-5 / P2-8 guards.
 *
 * - The wire vault reports `kovo_ph_*` placeholder custody per origin (placeholders are never real credentials).
 * - `Set-Cookie` without `Path` uses the RFC 6265 default-path (request directory), and an origin frame orders
 *   cookies longest-path-first so a rotated path-scoped cookie is never shadowed by a stale root cookie.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { cookieCodec } from '../src/server/boundary/auth/auth-credential-codec.ts'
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
test('Set-Cookie without Path uses the RFC 6265 default-path', () => {
  assert.equal(defaultCookiePath('/api/auth/login'), '/api/auth')
  assert.equal(defaultCookiePath('/login'), '/')
  assert.equal(defaultCookiePath('/'), '/')
  assert.equal(defaultCookiePath(''), '/')
  assert.equal(
    cookieCodec.parseSetCookieRecord('sid=a', new URL(`${APP}/api/auth/login`))?.path,
    '/api/auth',
  )
  assert.equal(
    cookieCodec.parseSetCookieRecord('sid=a; Path=relative', new URL(`${APP}/a/b`))?.path,
    '/a',
  )
  assert.equal(cookieCodec.parseSetCookieRecord('sid=a; Path=/', new URL(`${APP}/a/b`))?.path, '/')
  assert.equal(cookieCodec.parseSetCookieRecord('sid=a', new URL(APP))?.path, '/')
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
