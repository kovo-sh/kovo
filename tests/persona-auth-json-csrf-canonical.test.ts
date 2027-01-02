/**
 * C99 M5: the JSON persona login reads CSRF prefetch carriers only through the canonical `csrf-extract` primitives,
 * with no per-framework cookie / key switch. A response-header token echoes under its own name, a JSON body key is
 * echoed back under that same key, a readable double-submit cookie pairs with its canonical reader header, an
 * `HttpOnly` cookie is never replayed as a header, and an undecodable cookie fails closed.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { ok } from '../src/server/core/fx/result.ts'
import { jsonLoginStrategy } from '../src/server/boundary/auth/persona-auth-json.ts'
import type {
  PersonaAuthStrategyDeps,
  ValidatedCredentialTarget,
} from '../src/server/boundary/auth/persona-auth-types.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { PersonaLoginConfig } from '../src/domain.ts'
import { globalKillSwitch } from '../src/server/kill-switch.ts'
import { succeeded } from './helpers/sign-in-result.ts'

const ORIGIN = 'http://127.0.0.1:9'

interface Prefetch {
  readonly headers?: Record<string, string>
  readonly cookies?: readonly string[]
  readonly body?: string
}

interface LoginCapture {
  headers: Record<string, string>
  body: Record<string, unknown>
}

function jwt(): string {
  const enc = (v: unknown) => Buffer.from(JSON.stringify(v)).toString('base64url')
  return `${enc({ alg: 'none' })}.${enc({ sub: 'u', exp: Math.floor(Date.now() / 1000) + 3_600 })}.sig`
}

function deps(prefetch: Prefetch, capture: LoginCapture): PersonaAuthStrategyDeps {
  return {
    killSwitch: globalKillSwitch,
    timeoutMs: 4_000,
    signInTimers: {
      schedule: () => {
        throw new Error('sign-in timers not used')
      },
    },
    resolveHost: async () => ['127.0.0.1'],
    launchBrowser: async () => {
      throw new Error('browser not used')
    },
    launchBrowserSession: undefined,
    beginWrites: () => () => undefined,
    mfaAbortMessage: email => `mfa:${email}`,
    assertCredentialTarget: async rawUrl =>
      ok({
        url: new URL(rawUrl),
        addresses: ['127.0.0.1'],
        exactAllowlisted: true,
      } as ValidatedCredentialTarget),
    credentialFetch: async (url, init) => {
      if (url.endsWith('/csrf')) {
        const headers = new Headers(prefetch.headers)
        for (const cookie of prefetch.cookies ?? []) headers.append('set-cookie', cookie)
        return ok(new Response(prefetch.body ?? '', { status: 200, headers }))
      }
      capture.headers = { ...(init.headers as Record<string, string>) }
      capture.body = JSON.parse(String(init.body)) as Record<string, unknown>
      return ok(
        new Response(JSON.stringify({ access_token: jwt() }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        }),
      )
    },
    finishSession: (_sessionPath, session) => session,
    browserHostSafety: async () => ok({ safe: true, addresses: [] }),
    createFormLoopbackProxy: async () => {
      throw new Error('proxy not used')
    },
    resolveBrowserRefresherHostInputs: () => {
      throw new Error('refresher inputs not used')
    },
  }
}

async function login(prefetch: Prefetch, headers?: Record<string, string>): Promise<LoginCapture> {
  const capture: LoginCapture = { headers: {}, body: {} }
  succeeded(
    await jsonLoginStrategy(
      deps(prefetch, capture),
      { id: 'p-csrf', handle: 'csrf', originAllowlist: [ORIGIN] } as unknown as ResolvedPersona,
      {
        adapter: 'json',
        csrfPrefetchUrl: `${ORIGIN}/csrf`,
        tokenJsonPath: 'access_token',
        ...(headers ? { headers } : {}),
      } as unknown as PersonaLoginConfig,
      'u@csrf.example',
      'pw-csrf',
      ORIGIN,
      'https_only',
      undefined,
      null,
      false,
    ),
  )
  return capture
}

const lowerKeys = (headers: Record<string, string>): Record<string, string> =>
  Object.fromEntries(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), v]))

test('a JSON anti-forgery key is echoed back under its own key and on the default header', async () => {
  const seen = await login({
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ authenticity_token: 'rails-tok' }),
  })
  assert.deepEqual(
    seen.body,
    { authenticity_token: 'rails-tok', email: 'u@csrf.example', password: 'pw-csrf' },
    'the login body holds the credentials and the CSRF field, nothing else',
  )
  assert.equal(lowerKeys(seen.headers)['x-csrf-token'], 'rails-tok')
})

test('a response-header token echoes under the exact header name it arrived on', async () => {
  const seen = await login({ headers: { 'x-csrftoken': 'hdr-tok' } })
  assert.equal(lowerKeys(seen.headers)['x-csrftoken'], 'hdr-tok')
  assert.equal(seen.body.csrfToken, undefined)
})

test('a readable double-submit cookie pairs with its canonical reader header, decoded', async () => {
  const seen = await login({ cookies: ['csrf-token=a%2Bb%3D; Path=/'] })
  assert.equal(lowerKeys(seen.headers)['x-csrf-token'], 'a+b=')
})

test('a body token outranks the double-submit cookie value on the paired header', async () => {
  const seen = await login({
    headers: { 'content-type': 'text/html' },
    cookies: ['csrftoken=cookie-secret; Path=/'],
    body: '<meta name="csrf-token" content="masked-tok">',
  })
  assert.equal(lowerKeys(seen.headers)['x-csrftoken'], 'masked-tok')
})

test('a generic <meta> token never outranks a double-submit cookie or response header, but rides alone', async () => {
  const page = {
    headers: { 'content-type': 'text/html' },
    body: '<meta name="api-token" content="map-key-1a">',
  }
  const beside = lowerKeys(
    (await login({ ...page, cookies: ['XSRF-TOKEN=cookie-tok; Path=/'] })).headers,
  )
  assert.equal(beside['x-xsrf-token'], 'cookie-tok')
  assert.equal(beside['x-csrf-token'], undefined)
  const header = { ...page.headers, 'x-csrftoken': 'hdr-tok' }
  const besideHeader = lowerKeys((await login({ ...page, headers: header })).headers)
  assert.equal(besideHeader['x-csrftoken'], 'hdr-tok')
  assert.equal(besideHeader['x-csrf-token'], undefined)
  assert.equal(lowerKeys((await login(page)).headers)['x-csrf-token'], 'map-key-1a')
})

test('an HttpOnly CSRF-named cookie is never replayed as a request header', async () => {
  const seen = await login({ cookies: ['XSRF-TOKEN=server-secret; Path=/; HttpOnly'] })
  const headers = lowerKeys(seen.headers)
  assert.equal(headers['x-xsrf-token'], undefined)
  assert.equal(headers['x-csrf-token'], undefined)
  assert.match(headers.cookie ?? '', /XSRF-TOKEN=server-secret/)
})

test('a carrier header replaces an operator header of any case, never duplicating it', async () => {
  const seen = await login({ headers: { 'x-csrf-token': 'fresh' } }, { 'X-CSRF-Token': 'stale' })
  const names = Object.keys(seen.headers).filter(k => k.toLowerCase() === 'x-csrf-token')
  assert.deepEqual(names, ['x-csrf-token'])
  assert.equal(seen.headers['x-csrf-token'], 'fresh')
})

test('an undecodable double-submit cookie fails the login closed', async () => {
  await assert.rejects(
    login({ cookies: ['XSRF-TOKEN=%E0%A4%A; Path=/'] }),
    /invalid XSRF-TOKEN encoding/,
  )
})
