/**
 * SL2-07 F2: cookie-only JSON logins keep the scoped Set-Cookie jar (domain/path/Secure/expiry) instead of
 * collapsing to a flat `Cookie` header that `promoteFlatSessionBundle` re-binds to every allowlisted origin,
 * and every Set-Cookie read routes through `parseSetCookieLine` / `mergeBundleCookies`.
 */
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import type { PersonaCookieRecord } from '../src/server/boundary/custody/vault.ts'
import {
  cookieCodec,
  promoteFlatSessionBundle,
} from '../src/server/boundary/auth/auth-credential-codec.ts'
import {
  createProjectPersona,
  frameForSessionOrigin,
  resolveRunPersonas,
} from '../src/server/boundary/custody/vault.ts'
import { Store } from '../src/server/store.ts'
import { signedInHome } from './helpers/cookie-login-probe.ts'
import { succeeded } from './helpers/sign-in-result.ts'

const APP = requireCanonicalOrigin('https://app.cookie-scope.example')
const API = requireCanonicalOrigin('https://api.cookie-scope.example')

/** Live (non-deleted) cookies a response at `url` sets: the jar codec's records merged into an empty jar. */
const liveSetCookies = (headers: Headers, url: URL): PersonaCookieRecord[] =>
  cookieCodec.merge(undefined, cookieCodec.readSetCookie(headers, url))?.cookies ?? []

function setCookieHeaders(lines: readonly string[]): Headers {
  const headers = new Headers({ 'content-type': 'application/json' })
  for (const line of lines) headers.append('set-cookie', line)
  return headers
}

test('Set-Cookie jar keeps same-name cookies on distinct paths and applies deletions', () => {
  const url = new URL(`${APP}/login`)
  const headers = setCookieHeaders([
    'sid=root_value; Path=/; HttpOnly',
    'sid=api_value; Path=/api; HttpOnly',
    'gone=; Path=/',
    'neg=bye; Max-Age=-1',
    'past=bye; Expires=Thu, 01 Jan 1970 00:00:00 GMT',
    'foreign=x; Domain=other.example',
  ])
  const live = liveSetCookies(headers, url)
  assert.deepEqual(
    live.map(c => `${c.name}@${c.path}`).sort(),
    ['sid@/', 'sid@/api'],
    'same-name cookies on different paths stay distinct; deletions and foreign domains drop',
  )
  assert.deepEqual(
    live
      .filter(c => c.name === 'sid')
      .map(c => `${c.path}=${c.value}`)
      .sort(),
    ['/=root_value', '/api=api_value'],
  )
  const records = cookieCodec.readSetCookie(headers, url)
  assert.ok(
    records.some(c => c.name === 'neg' && c.value === ''),
    'Max-Age=-1 is a tombstone',
  )
  assert.ok(
    records.some(c => c.name === 'past' && c.value === ''),
    'past Expires is a tombstone',
  )
})

test('cookieCodec.readSetCookie rejects Secure cookies over plain HTTP and public-suffix Domain attributes', () => {
  const headers = setCookieHeaders(['sec=v1; Secure', 'wide=v2; Domain=example', 'ok=v3'])
  const names = cookieCodec
    .readSetCookie(headers, new URL('http://local.cookie-scope.example/'))
    .map(c => c.name)
  assert.deepEqual(names, ['ok'])
})

test('a comma-folded Set-Cookie line still parses through the jar codec', () => {
  const headers = new Headers({
    'set-cookie': 'a=1; Expires=Wed, 09 Jun 2100 10:18:14 GMT, b=2; Path=/x',
  })
  const live = liveSetCookies(headers, new URL(`${APP}/`))
  assert.deepEqual(
    live.map(c => `${c.name}=${c.value}@${c.path}`),
    ['a=1@/', 'b=2@/x'],
  )
})

test('cookie-only JSON login returns the scoped bundle and never widens the cookie to sibling origins', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-cookie-scope-'))
  const storage = new Store(dir)
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { id: projectId } = storage.createProject({
    requestId: randomUUID(),
    name: 'Cookie scope custody',
    seeds: [APP],
    environment: 'public',
  })
  const created = createProjectPersona(storage, {
    requestId: randomUUID(),
    projectId,
    handle: 'scoped_member',
    roleLabel: 'Member',
    originAllowlist: [APP, API],
    authKind: 'login',
    loginConfig: {
      adapter: 'json',
      email: 'member@cookie-scope.example',
      loginUrl: `${APP}/session/login`,
      csrfPrefetchUrl: `${APP}/session/csrf`,
    },
    secret: 'ScopedPassword!42',
    canaryMarkers: [],
  })
  const manager = new PersonaAuthManager({
    fetchImpl: async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url
      if (url.endsWith('/session/csrf')) {
        const headers = setCookieHeaders([
          'pre_csrf=csrf_prefetch_value_1; Path=/',
          'flash=stale_flash_value; Path=/',
        ])
        return new Response(JSON.stringify({ csrfToken: 'csrf_body_value' }), {
          status: 200,
          headers,
        })
      }
      if (init?.method === 'GET') return signedInHome(init)
      const headers = setCookieHeaders([
        'sid=scoped_session_value_9f8e7d; Path=/; Secure; HttpOnly',
        'sid=scoped_admin_value_1a2b3c; Path=/admin; Secure; HttpOnly',
        'flash=; Max-Age=-1; Path=/',
      ])
      return new Response(JSON.stringify({ ok: true }), { status: 200, headers })
    },
  })
  t.after(() => manager.stopAll())

  const res = succeeded(await manager.authenticatePersona(storage, projectId, created.id))
  assert.equal(res.headerType, 'cookie')
  const session = resolveRunPersonas(storage, projectId, [created.id]).get(
    'scoped_member',
  )!.session!
  const bundle = session.bundle
  assert.ok(bundle?.cookies?.length, 'cookie-only JSON login must persist the scoped jar')
  const sids = bundle.cookies.filter(c => c.name === 'sid')
  assert.deepEqual(
    sids.map(c => c.path).sort(),
    ['/', '/admin'],
    'same-name path-scoped cookies stay distinct',
  )
  assert.ok(sids.every(c => c.secure === true && c.domain === new URL(APP).hostname))
  assert.ok(!bundle.cookies.some(c => c.name === 'flash'), 'Max-Age=-1 deletes the prefetch cookie')
  assert.ok(
    bundle.cookies.some(c => c.name === 'pre_csrf'),
    'prefetch cookies ride along with the session cookie',
  )

  // The custody bundle is authoritative: promotion must not re-bind it to every allowlisted origin.
  assert.equal(promoteFlatSessionBundle(session, [APP, API]), bundle)
  const apiFrame = frameForSessionOrigin(session, [APP, API], API)
  assert.ok(
    !apiFrame?.cookies.some(c => c.name === 'sid'),
    'host-only login cookie must not reach a sibling origin',
  )
  assert.ok(!/sid=/.test(apiFrame?.headers.Cookie ?? ''))
  const appFrame = frameForSessionOrigin(session, [APP, API], APP)
  assert.ok(appFrame?.cookies.some(c => c.name === 'sid' && c.path === '/'))
})
