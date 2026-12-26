/**
 * One shared cookie / origin scope primitive (`core/http/cookie-scope.ts`) behind three custody readers that had
 * drifted apart:
 *
 * - leading-dot cookie domains: an imported `Domain=.app.example` cookie scopes the persona's origin (it was compared
 *   raw, so a cookie-only import registered no origin);
 * - path-scoped clears: a `Set-Cookie` clear at a path the request never carried (`Path=/admin` on a `/app` hop) is not
 *   a kill of the carried session cookie (it was matched by name only);
 * - origin-scoped refresh observers: a sibling port / scheme on the target host is another origin, and its
 *   credentials are never captured as the persona's (it was matched on host only).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  canonicalCookieDomain,
  cookieDomainMatchesHost,
  cookieSlotReaches,
} from '../src/server/core/http/cookie-scope.ts'
import { buildImportedBundle } from '../src/server/boundary/auth/persona-auth-cookies.ts'
import { createAuthWireObserver } from '../src/server/boundary/auth/auth-wire-observer.ts'
import { refreshPolicy } from './helpers/auth-origin-policy-helpers.ts'
import { sessionCookieEffect } from '../src/server/boundary/transport/persona-death-attribution.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'

test('primitive: leading dots, case and trailing dot canonicalize; IP literals domain-match only exactly', () => {
  assert.equal(canonicalCookieDomain('.App.Scope.Example.'), 'app.scope.example')
  assert.equal(cookieDomainMatchesHost('.scope.example', 'api.scope.example'), true)
  assert.equal(cookieDomainMatchesHost('.scope.example', 'scope.example'), true)
  assert.equal(cookieDomainMatchesHost('scope.example', 'evilscope.example'), false)
  assert.equal(cookieDomainMatchesHost('0.0.1', '10.0.0.1'), false)
  assert.equal(cookieDomainMatchesHost('10.0.0.1', '10.0.0.1'), true)
  assert.equal(cookieDomainMatchesHost('', 'scope.example'), false)
  assert.equal(
    cookieSlotReaches(
      { domain: '.scope.example', path: '/app' },
      new URL('https://scope.example/app/x'),
    ),
    true,
  )
  assert.equal(
    cookieSlotReaches(
      { domain: '.scope.example', path: '/admin' },
      new URL('https://scope.example/app/x'),
    ),
    false,
  )
  assert.equal(
    cookieSlotReaches(
      { domain: '.scope.example', path: '/app' },
      new URL('https://scope.example/apps'),
    ),
    false,
  )
})

test('n2: an imported leading-dot cookie scopes its allowlisted origin and rides the cookie header', () => {
  const origin = 'https://app.scope.example'
  const { session, origins } = buildImportedBundle({
    cookies: [
      { name: 'sid', value: 'imported_session_value_1', domain: '.app.scope.example', path: '/' },
    ],
    headersByOrigin: new Map(),
    storageByOrigin: new Map(),
    allowlist: [origin],
  })
  assert.deepEqual(origins, [origin], 'the dot-led cookie domain registers the allowlisted origin')
  assert.equal(session.value, 'sid=imported_session_value_1')
})

test('n2 rejecting twin: a dot-led cookie for a foreign apex registers no origin', () => {
  assert.throws(
    () =>
      buildImportedBundle({
        cookies: [
          { name: 'sid', value: 'foreign_session_value_1', domain: '.other.example', path: '/' },
        ],
        headersByOrigin: new Map(),
        storageByOrigin: new Map(),
        allowlist: ['https://app.scope.example'],
      }),
    /no usable cookies/,
  )
})

const cookiePersona: ResolvedPersona = {
  id: 'persona-scope-member',
  handle: 'scope_member',
  roleLabel: 'member',
  originAllowlist: ['https://app.scope.example'],
  authKind: 'cookie',
  headerName: null,
  secret: 'sid=carried_session_value_1',
  canaryMarkers: [],
}

const effectOf = (setCookie: string) =>
  sessionCookieEffect(
    cookiePersona,
    new URL('https://app.scope.example/app/items'),
    { 'set-cookie': setCookie },
    { sent: new Map([['sid', 'carried_session_value_1']]), jarAdopts: true },
  )

test('n5: a clear at a path the request never carried is not a kill of the carried session cookie', () => {
  assert.equal(effectOf('sid=; Path=/admin; Max-Age=0'), null)
  assert.equal(
    effectOf('sid=; Path=/application; Max-Age=0'),
    null,
    'path-match is segment-wise, not a raw prefix',
  )
})

test('n5 positive twin: a clear of a slot the request carried is still a kill', () => {
  assert.equal(effectOf('sid=; Path=/; Max-Age=0'), 'cleared')
  assert.equal(effectOf('sid=; Path=/app; Max-Age=0'), 'cleared')
  assert.equal(
    effectOf('sid=; Max-Age=0'),
    'cleared',
    'an omitted Path defaults to the request directory',
  )
  assert.equal(
    effectOf('sid=; Domain=.scope.example; Path=/; Max-Age=0'),
    'cleared',
    'dot-led Domain reaches the host',
  )
})

const fakeRequest = (url: string, headers: Record<string, string>) => ({
  url: () => url,
  headers: () => headers,
})

test('n6: the refresh observer never captures credentials of a sibling port or scheme on the target host', () => {
  const target = 'https://app.scope.example'
  const observer = createAuthWireObserver({
    policy: refreshPolicy({ targetUrl: new URL(target), allowLocalLab: false }),
    exactOriginHeadersOnly: true,
    recordCustody: false,
    onNavigationOrigin: undefined,
    publicHeaders: [],
    provenHeaderNames: new Set(),
  })
  observer.observeRouted(
    fakeRequest('http://app.scope.example:9999/api', {
      authorization: 'Bearer sibling_port_token',
    }),
  )
  observer.observeRouted(
    fakeRequest('http://app.scope.example/api', { authorization: 'Bearer plain_scheme_token' }),
  )
  assert.deepEqual(observer.snapshot().flatHeaders, {})
  assert.equal(observer.snapshot().headersByOrigin.size, 0)
  observer.observeRouted(
    fakeRequest('https://app.scope.example/api', { authorization: 'Bearer target_token_value' }),
  )
  assert.deepEqual(observer.snapshot().flatHeaders, { Authorization: 'Bearer target_token_value' })
  assert.deepEqual([...observer.snapshot().headersByOrigin.keys()], [target])
})
