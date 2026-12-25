/**
 * Cookie path guards.
 *
 * - `Set-Cookie` without `Path` uses the RFC 6265 default-path (request directory), and an origin frame orders
 *   cookies longest-path-first so a rotated path-scoped cookie is never shadowed by a stale root cookie.
 */
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { cookieCodec } from '../src/server/boundary/auth/auth-credential-codec.ts'
import {
  defaultCookiePath,
  frameForSessionOrigin,
} from '../src/server/boundary/custody/vault-bundle.ts'

const APP = requireCanonicalOrigin('https://app.test')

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
