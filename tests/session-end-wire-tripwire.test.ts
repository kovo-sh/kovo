/**
 * Wire-attested session end replaces the deleted `logout` / `signout` URL wordlist.
 *
 * - The read-only privileged guard refuses only wire-attested session-end routes: `/api/catalog/logoff-codes` is a read.
 * - The broker's session-end tripwire: an unobserved persona `GET /account/sign-out` whose response deletes the session
 *   cookie (RFC 6265 §5.3) or sends `Clear-Site-Data: "cookies"` kills the jar generation it rode, records the route
 *   in the run's `sessionEndRoutes`, and re-auths cleanly: the sign-out is never replayed, the next exchange that rode
 *   the dead jar re-auths and retries once on the fresh session, and no dead-jar response is control evidence.
 * - Login capture persists wire-attested `loginEntryRoutes` / `sessionEndRoutes` in the custody manifest (a sign-in
 *   page clearing a stale cookie is never a session end; OIDC / RFC 7009 metadata endpoints are).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant, PublicAddress } from '../src/server/boundary/transport/broker.ts'
import type {
  BrokerHttpRequest,
  RawHttpResponse,
} from '../src/server/boundary/transport/broker-types.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { captureCustodyManifest } from '../src/server/boundary/auth/observed-custody-manifest.ts'
import type { CapturedExchange } from '../src/server/boundary/auth/credential-provenance.ts'
import { deriveVaultSessionLifecycleRoutes } from '../src/server/boundary/auth/vault-auth-custody-facts.ts'
import { CUSTODY_MANIFEST } from '../src/server/boundary/custody/custody-manifest-schema.ts'
import {
  advertisedSessionEndRoutes,
  clearSiteDataCookieDirective,
  sessionEndWireOf,
} from '../src/server/core/http/session-end-wire.ts'
import { evaluateReadOnlyPrivilegedGuard } from '../src/server/core/scope/policy.ts'

const APP = 'https://app-a.test'
const PUBLIC_ADDR: PublicAddress = { address: '93.184.216.34', family: 4 }
const GEN1 = 'sid=gen1-session-token-aaaa1111'
const GEN2 = 'sid=gen2-session-token-bbbb2222'

describe('read-only privileged guard: no URL session-end wordlist', () => {
  const guard = (
    pathAndQuery: string,
    routes: { origin: string; method: string; path: string }[],
  ) =>
    evaluateReadOnlyPrivilegedGuard({
      method: 'GET',
      origin: APP,
      pathAndQuery,
      sessionEndRoutes: routes,
      readOperation: false,
    }).reason
  test('/api/catalog/logoff-codes is no longer falsely blocked', () => {
    assert.equal(guard('/api/catalog/logoff-codes', []), null)
    assert.equal(guard('/api/catalog/logoff-codes?page=2', []), null)
  })
  test('only a wire-attested route is refused, a non-English one included', () => {
    const routes = [{ origin: APP, method: 'GET', path: '/konto/abmelden' }]
    assert.equal(guard('/konto/abmelden', routes), 'privileged_side_effect_get')
    assert.equal(guard('/api/catalog/logoff-codes', routes), null)
  })
})

describe('session-end wire grammar', () => {
  test('Clear-Site-Data: exact quoted cookie-clearing types only', () => {
    assert.equal(clearSiteDataCookieDirective({ 'Clear-Site-Data': '"cookies"' }), 'cookies')
    assert.equal(clearSiteDataCookieDirective({ 'clear-site-data': '"cache", "*"' }), '*')
    assert.equal(clearSiteDataCookieDirective({ 'clear-site-data': '"cache", "storage"' }), null)
    assert.equal(clearSiteDataCookieDirective({ 'clear-site-data': 'cookies' }), null)
    assert.equal(clearSiteDataCookieDirective({ 'clear-site-data': '"Cookies"' }), null)
    assert.equal(clearSiteDataCookieDirective({}), null)
  })
  test('sessionEndWireOf: Clear-Site-Data first, else the codec cookie-deletion verdict', () => {
    assert.deepEqual(sessionEndWireOf({ 'clear-site-data': '"cookies"' }, false), {
      kind: 'clear_site_data',
      directive: 'cookies',
    })
    assert.deepEqual(sessionEndWireOf({}, true), { kind: 'auth_cookie_deleted' })
    assert.equal(sessionEndWireOf({}, false), null)
  })
  test('authorization-server metadata advertises end_session (GET+POST) and revocation (POST)', () => {
    const metadata = JSON.stringify({
      issuer: 'https://idp-a.test',
      authorization_endpoint: 'https://idp-a.test/authorize',
      end_session_endpoint: 'https://idp-a.test/session/end?x=1',
      revocation_endpoint: 'https://idp-a.test/oauth2/revoke',
    })
    assert.deepEqual(advertisedSessionEndRoutes(metadata), [
      { origin: 'https://idp-a.test', method: 'GET', path: '/session/end' },
      { origin: 'https://idp-a.test', method: 'POST', path: '/session/end' },
      { origin: 'https://idp-a.test', method: 'POST', path: '/oauth2/revoke' },
    ])
    // No `issuer`, a duplicate key, or a non-JSON body advertises nothing.
    assert.deepEqual(
      advertisedSessionEndRoutes('{"end_session_endpoint":"https://idp-a.test/x"}'),
      [],
    )
    const duplicate =
      '{"issuer":"https://idp-a.test","issuer":"https://idp-a.test","revocation_endpoint":"https://idp-a.test/r"}'
    assert.deepEqual(advertisedSessionEndRoutes(duplicate), [])
    assert.deepEqual(advertisedSessionEndRoutes('<html></html>'), [])
  })
})

/** A cookie-session login persona whose re-login mints {@link GEN2}. */
function loginPersona(): ResolvedPersona {
  return {
    id: 'persona-member_a',
    handle: 'member_a',
    roleLabel: 'member',
    originAllowlist: [APP],
    authKind: 'login',
    headerName: null,
    secret: 'pw',
    canaryMarkers: [],
    session: { headerType: 'cookie', value: GEN1, adapterUsed: 'json' },
  }
}

function grantOf(persona: ResolvedPersona): Grant {
  return {
    origin: APP,
    tier: 2,
    allowLocalLab: false,
    maxRpsPerOrigin: 50,
    canRead: o => o === APP,
    audit: () => {},
    personas: new Map([[persona.handle, persona]]),
  }
}

/**
 * Real broker over a stub outer edge: `/account/sign-out` ends the session with `ending`; `/api/me` answers `200` for
 * ANY cookie (a dead jar's anonymous-looking `200` is exactly what must never count as control evidence).
 */
function tripwireBroker(persona: ResolvedPersona, ending: Record<string, string>) {
  const wire: string[] = []
  let reauths = 0
  const broker = new RequestBroker({
    resolve: async () => [PUBLIC_ADDR],
    reauth: async () => {
      reauths += 1
      persona.session = { headerType: 'cookie', value: GEN2, adapterUsed: 'json' }
      return { kind: 'refreshed' }
    },
    transport: async (url, _addr, _signal, options): Promise<RawHttpResponse> => {
      const cookie =
        Object.entries(options?.headers ?? {}).find(([k]) => k.toLowerCase() === 'cookie')?.[1] ??
        ''
      wire.push(
        `${url.pathname}:${cookie.includes(GEN2) ? 'gen2' : cookie.includes(GEN1) ? 'gen1' : 'none'}`,
      )
      const headers = url.pathname === '/account/sign-out' ? ending : {}
      const body = '{"ok":true}'
      return {
        status: 200,
        headers: { 'content-type': 'application/json', ...headers },
        body,
        bodyBytes: body.length,
      }
    },
  })
  return { broker, wire, reauths: () => reauths }
}

const request = (
  pathAndQuery: string,
  extra: Partial<BrokerHttpRequest> = {},
): BrokerHttpRequest => ({
  hopCustody: 'host_choreography',
  egress: { plane: 'script_http', roundId: null } as const,
  origin: APP,
  method: 'GET',
  pathAndQuery,
  persona: 'member_a',
  ...extra,
})

describe('broker session-end tripwire', () => {
  for (const [name, ending] of [
    ['Set-Cookie: sid=; Max-Age=0', { 'set-cookie': 'sid=; Path=/; Max-Age=0' }],
    ['Clear-Site-Data: "cookies"', { 'clear-site-data': '"cookies"' }],
  ] as const) {
    test(`unobserved GET /account/sign-out with ${name}: jar generation dead, route recorded, clean reauth`, async t => {
      const persona = loginPersona()
      const grant = grantOf(persona)
      const { broker, wire, reauths } = tripwireBroker(persona, ending)
      t.after(() => broker.closeTransport())
      assert.deepEqual(broker.sessionEndRoutes(undefined, grant), [])

      const signOut = await broker.executeHttp(
        request('/account/sign-out'),
        grant,
        AbortSignal.timeout(5_000),
      )
      assert.equal(signOut.status, 200)
      assert.equal(
        signOut.evidenceInvalid,
        'stale_generation',
        'the killing response is never evidence',
      )
      assert.equal(reauths(), 0, 'the session-ending hop is never re-authed + replayed')
      assert.deepEqual(broker.sessionEndRoutes(undefined, grant), [
        { origin: APP, method: 'GET', path: '/account/sign-out' },
      ])

      // The next exchange rode the dead jar: it re-auths once and retries on the fresh generation.
      const me = await broker.executeHttp(request('/api/me'), grant, AbortSignal.timeout(5_000))
      assert.equal(me.status, 200)
      assert.equal(me.evidenceInvalid, undefined, 'the retried exchange rode the healed generation')
      assert.equal(reauths(), 1)
      const after = await broker.executeHttp(request('/api/me'), grant, AbortSignal.timeout(5_000))
      assert.equal(after.evidenceInvalid, undefined)
      assert.equal(reauths(), 1, 'a healed generation never re-auths again')
      assert.deepEqual(wire, [
        '/account/sign-out:gen1',
        '/api/me:gen1',
        '/api/me:gen2',
        '/api/me:gen2',
      ])

      broker.disposeRun('default')
      assert.deepEqual(broker.sessionEndRoutes(undefined, grant), [])
    })
  }

  test('clean twin: a declared revocation and a response touching no session cookie never trip', async t => {
    const persona = loginPersona()
    const grant = grantOf(persona)
    const { broker, wire, reauths } = tripwireBroker(persona, {
      'set-cookie': 'sid=; Path=/; Max-Age=0',
    })
    t.after(() => broker.closeTransport())
    const declared = await broker.executeHttp(
      request('/account/sign-out', { allowSessionDestructive: true }),
      grant,
      AbortSignal.timeout(5_000),
    )
    assert.equal(declared.evidenceInvalid, undefined)
    const other = await broker.executeHttp(
      request('/api/catalog/logoff-codes'),
      grant,
      AbortSignal.timeout(5_000),
    )
    assert.equal(other.evidenceInvalid, undefined)
    assert.deepEqual(broker.sessionEndRoutes(undefined, grant), [])
    assert.equal(reauths(), 0)
    assert.deepEqual(wire, ['/account/sign-out:gen1', '/api/catalog/logoff-codes:gen1'])
  })
})

describe('login-capture custody manifest: wire-attested session lifecycle routes', () => {
  const exchange = (
    over: Partial<CapturedExchange> & Pick<CapturedExchange, 'method' | 'url'>,
  ): CapturedExchange => ({
    requestBody: { kind: 'empty' },
    requestHeaders: {},
    status: 200,
    responseHeaders: {},
    ...over,
  })
  const capture: CapturedExchange[] = [
    exchange({
      method: 'GET',
      url: `${APP}/sign-in`,
      requestHeaders: { cookie: 'sid=stale-before-login' },
      responseHeaders: {
        'content-type': 'text/html; charset=utf-8',
        'set-cookie': 'sid=; Max-Age=0',
      },
    }),
    exchange({
      method: 'POST',
      url: `${APP}/api/session`,
      requestHeaders: { referer: `${APP}/sign-in` },
      responseHeaders: { 'set-cookie': 'sid=fresh-session-value-123; Path=/; HttpOnly' },
    }),
    exchange({
      method: 'GET',
      url: `${APP}/api/me`,
      requestHeaders: { cookie: 'sid=fresh-session-value-123' },
    }),
    exchange({
      method: 'GET',
      url: `${APP}/konto/abmelden`,
      requestHeaders: { cookie: 'sid=fresh-session-value-123' },
      responseHeaders: { 'set-cookie': ['sid=; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT'] },
    }),
    exchange({
      method: 'GET',
      url: `${APP}/api/catalog/logoff-codes`,
      requestHeaders: { cookie: 'sid=fresh-session-value-123' },
    }),
    exchange({
      method: 'GET',
      url: 'https://idp-a.test/.well-known/openid-configuration',
      responseBody: JSON.stringify({
        issuer: 'https://idp-a.test',
        revocation_endpoint: 'https://idp-a.test/revoke',
      }),
    }),
  ]

  test('records the sign-in entry page and wire-attested session ends; the sign-in reset is login, not an end', () => {
    const manifest = captureCustodyManifest({
      exchanges: capture,
      nowMs: 1_700_000_000_000,
      onEvent: () => {},
    })
    assert.deepEqual(manifest.refreshTuples, [
      { origin: APP, method: 'POST', path: '/api/session' },
    ])
    assert.deepEqual(manifest.loginEntryRoutes, [{ origin: APP, method: 'GET', path: '/sign-in' }])
    assert.deepEqual(manifest.sessionEndRoutes, [
      { origin: APP, method: 'GET', path: '/konto/abmelden' },
      { origin: 'https://idp-a.test', method: 'POST', path: '/revoke' },
    ])
    const persona = { ...loginPersona(), custodyManifest: manifest }
    const lifecycle = deriveVaultSessionLifecycleRoutes(new Map([[persona.handle, persona]]))
    assert.deepEqual(lifecycle.sessionEndRoutes, manifest.sessionEndRoutes)
    const { broker } = tripwireBroker(persona, {})
    assert.deepEqual(broker.sessionEndRoutes('run-a', grantOf(persona)), manifest.sessionEndRoutes)
  })

  test('a manifest persisted before session-lifecycle capture parses with empty route lists', () => {
    const parsed = CUSTODY_MANIFEST.parse({
      v: 1,
      capturedAt: 1,
      refreshTuples: [],
      truncated: false,
    })
    assert.deepEqual([parsed.loginEntryRoutes, parsed.sessionEndRoutes], [[], []])
  })
})
