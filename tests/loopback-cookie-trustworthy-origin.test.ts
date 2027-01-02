/**
 * W3C Secure Contexts "potentially trustworthy" origins for cookie custody + browser seeding. `http://localhost`,
 * `http://127.0.0.0/8` and `http://[::1]` are trustworthy: Chromium stores `Secure` cookies there and attaches
 * `SameSite=None; Secure` cookies to cross-site fetches. So a loopback JSON login's `Secure` session cookie is kept
 * (`cookieCodec.readSetCookie`) and a loopback `SameSite=None` seed stays `None` (`pageCookieOf`), letting a real
 * Chromium witness feed the untouched `header_contract` kernel. Strict 0-FP controls:
 *   - non-loopback plain `http:` (RFC1918, internal DNS names, `localhost.<suffix>`) still drops `Secure` cookies and
 *     never keeps `SameSite=None`;
 *   - genuine `Lax` / `Strict` loopback cookies are never upgraded to `None` (Chromium keeps them home: kernel rejects);
 *   - the clean twin (no ACAO reflection) rejects on headers before Chromium launches.
 * Real-Chromium cases skip (with the launch error) only when this node has no Playwright Chromium; `$0`, loopback only.
 */
import { RUN_SESSION_CALLER } from '../src/server/core/ports/kovo-scan-runtime-http.ts'
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import { custodyCookieOfRecord } from '../src/server/boundary/custody/session-snapshot-codec.ts'
import { cookieCodec } from '../src/server/boundary/auth/auth-credential-codec.ts'
import assert from 'node:assert/strict'
import http from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, test } from 'node:test'

import { assembleJsonLoginSession } from '../src/server/boundary/auth/persona-auth-json-bundle.ts'
import type { PersonaCorsReadTarget } from '../src/server/boundary/browser/cross-site-browser-session.ts'
import { ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import {
  filterCookiesForOrigin,
  pageCookieOf,
} from '../src/server/boundary/browser/browser-session-hydration.ts'
import { isTrustworthyCookieOrigin } from '../src/server/boundary/custody/vault-bundle.ts'
import type { MintedPersonaSession } from '../src/server/boundary/custody/vault.ts'
import { type Grant, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { createHostVerifiedExchangeWitness } from '../src/server/kernel/index.ts'
import { sealWitnessedWireExchange } from '../src/server/kernel/wire-leaves.ts'
import type { ProveBrowserPort } from '../src/server/verify/coding-prove/prove-browser.ts'
import { settleCorsRead } from './helpers/cors-read-settlement.ts'
import { fetchProbe } from './helpers/cookie-login-probe.ts'

const CANARY = 'https://kovo-cors-10095ba7c0de.invalid'
const PERSONA = 'principal_b'
const SESSION = 'sess-loopback-4e1d'
const SECURE_NONE = `sid=${SESSION}; Path=/; HttpOnly; Secure; SameSite=None`

function headersWith(...setCookies: string[]): Headers {
  const headers = new Headers()
  for (const line of setCookies) headers.append('set-cookie', line)
  return headers
}

describe('trustworthy-origin cookie custody (unit)', () => {
  test('isTrustworthyCookieOrigin: https, loopback literals and the secure lab name only', () => {
    for (const origin of [
      'https://app.example.com',
      'http://localhost:3000',
      'http://127.0.0.1:8000',
      'http://127.10.0.2',
      'http://[::1]:8080',
      'http://web.shop-0123abcd.localhost:3000',
    ])
      assert.equal(isTrustworthyCookieOrigin(new URL(origin)), true, origin)
    for (const origin of [
      'http://192.168.1.10:8000',
      'http://10.0.0.5',
      'http://app.internal:8000',
      'http://localhost.attacker.example',
      'http://evil.localhost',
      'http://web.shop.localhost',
      'http://web.shop-0123abcd.localhost.attacker.example',
      'http://[fd00::1]',
      'ws://127.0.0.1',
    ])
      assert.equal(isTrustworthyCookieOrigin(new URL(origin)), false, origin)
  })

  test('cookieCodec.readSetCookie keeps loopback Secure cookies and drops them on non-loopback plain http', () => {
    const lines = [SECURE_NONE, 'pref=dark; Path=/']
    for (const loginUrl of [
      'http://127.0.0.1:8000/login',
      'http://localhost:8000/login',
      'http://[::1]:8000/login',
    ]) {
      const kept = cookieCodec.readSetCookie(headersWith(...lines), new URL(loginUrl))
      const sid = kept.find(c => c.name === 'sid')
      assert.ok(sid, loginUrl)
      assert.equal(sid.secure, true)
      assert.equal(sid.sameSite, 'None')
      assert.deepEqual(kept.map(c => c.name).sort(), ['pref', 'sid'], loginUrl)
    }
    for (const loginUrl of ['http://app.internal:8000/login', 'http://192.168.1.10:8000/login']) {
      const dropped = cookieCodec.readSetCookie(headersWith(...lines), new URL(loginUrl))
      assert.deepEqual(
        dropped.map(c => c.name),
        ['pref'],
        `${loginUrl} must drop the Secure cookie`,
      )
    }
  })

  test('pageCookieOf: loopback keeps/repairs None as Secure, never upgrades Lax/Strict; off-loopback http downgrades', () => {
    const base = { name: 'sid', value: SESSION, domain: '127.0.0.1', path: '/' }
    const loop = requireCanonicalOrigin('http://127.0.0.1:8000')
    const secureNone = pageCookieOf(
      custodyCookieOfRecord({ ...base, secure: true, sameSite: 'None' as const }),
      loop,
    )!
    assert.deepEqual([secureNone.secure, secureNone.sameSite], [true, 'None'])
    const bareNone = pageCookieOf(
      custodyCookieOfRecord({ ...base, secure: false, sameSite: 'None' as const }),
      loop,
    )!
    assert.deepEqual([bareNone.secure, bareNone.sameSite], [true, 'None'])
    for (const sameSite of ['Lax', 'Strict'] as const) {
      const kept = pageCookieOf(custodyCookieOfRecord({ ...base, secure: false, sameSite }), loop)!
      assert.deepEqual([kept.secure, kept.sameSite], [false, sameSite])
    }
    const internal = { ...base, domain: 'app.internal' }
    const offLoop = pageCookieOf(
      custodyCookieOfRecord({ ...internal, secure: false, sameSite: 'None' as const }),
      requireCanonicalOrigin('http://app.internal:8000'),
    )!
    assert.deepEqual([offLoop.secure, offLoop.sameSite], [false, 'Lax'])
  })

  test('filterCookiesForOrigin hydrates Secure cookies onto loopback but never onto non-loopback http', () => {
    const cookies = [
      { name: 'loop', value: 'v', domain: '127.0.0.1', path: '/', secure: true },
      { name: 'lan', value: 'v', domain: '192.168.1.10', path: '/', secure: true },
      { name: 'lan_plain', value: 'v', domain: '192.168.1.10', path: '/', secure: false },
    ].map(custodyCookieOfRecord)
    assert.deepEqual(
      filterCookiesForOrigin(cookies, 'http://127.0.0.1:3000').map(c => c.name),
      ['loop'],
    )
    assert.deepEqual(
      filterCookiesForOrigin(cookies, 'http://192.168.1.10:8000').map(c => c.name),
      ['lan_plain'],
    )
  })
})

type Twin = 'reflect_credentials' | 'strict'

/** Loopback app on `127.0.0.1`: `POST /login` issues `setCookie`; `/api/me` reads the victim only with the session. */
async function startApp(twin: Twin, setCookie: string) {
  const server = http.createServer((req, res) => {
    if (req.method === 'POST' && req.url === '/login') {
      res.writeHead(200, { 'content-type': 'application/json', 'set-cookie': setCookie })
      return void res.end(JSON.stringify({ ok: true }))
    }
    const headers: Record<string, string> = { 'content-type': 'application/json' }
    if (twin === 'reflect_credentials' && req.headers.origin) {
      headers['access-control-allow-origin'] = req.headers.origin
      headers['access-control-allow-credentials'] = 'true'
    }
    const authed = (req.headers.cookie ?? '').split(/;\s*/).includes(`sid=${SESSION}`)
    res.writeHead(authed ? 200 : 401, headers)
    res.end(
      JSON.stringify(
        authed
          ? { email: 'victim-b@tenant-b.test', plan: 'enterprise' }
          : { error: 'login required' },
      ),
    )
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const { port } = server.address() as AddressInfo
  return {
    origin: `http://127.0.0.1:${port}`,
    close: () =>
      new Promise<void>(resolve => {
        server.closeAllConnections()
        server.close(() => resolve())
      }),
  }
}

/** The JSON-login persona path: loopback `Set-Cookie` -> `cookieCodec.readSetCookie` -> scoped cookie session. */
async function loginPersona(origin: string): Promise<MintedPersonaSession> {
  const loginUrl = new URL('/login', origin)
  const res = await fetch(loginUrl, { method: 'POST', body: '{}' })
  const body: unknown = await res.json()
  const { session } = await assembleJsonLoginSession(res, body, {
    loginUrl,
    csrfCookies: [],
    tokenJsonPath: undefined,
    tokenCarrier: undefined,
    refreshToken: null,
    submittedSecrets: [],
    probe: fetchProbe(new URL('/api/me', origin)),
  })
  return session
}

let seq = 0
async function recordArm(origin: string, principal: string, cookie: string | null) {
  const requestHeaders: Record<string, string> = { origin: CANARY, ...(cookie ? { cookie } : {}) }
  const res = await fetch(`${origin}/api/me`, { headers: requestHeaders })
  const id = `loop-ex-${++seq}`
  return sealWitnessedWireExchange({
    hostWitness: createHostVerifiedExchangeWitness(id, 'broker_transcript'),
    seq,
    origin,
    method: 'GET',
    path: '/api/me',
    status: res.status,
    principal,
    credentialFingerprint: cookie ? 'fp-principal-b' : null,
    requestHeaders,
    requestBody: '',
    responseHeaders: Object.fromEntries(res.headers),
    responseBody: await res.text(),
  })
}

async function settle(
  twin: Twin,
  setCookie: string,
  targets: Array<{ close: () => Promise<void> }>,
) {
  const app = await startApp(twin, setCookie)
  targets.push(app)
  const session = await loginPersona(app.origin)
  const grant = {
    tier: 1,
    canRead: (o: string) => o === app.origin,
    audit: () => undefined,
    personas: new Map([[PERSONA, { authKind: 'login', secret: '', originAllowlist: [], session }]]),
  } as unknown as Grant
  const scoped = new ScopedBrowser(new RequestBroker())
  targets.push({ close: () => scoped.close() })
  const arms = {
    canaryOrigin: CANARY,
    victimRead: await recordArm(app.origin, PERSONA, `sid=${SESSION}`),
    anonControl: await recordArm(app.origin, 'anonymous', null),
  }
  const counters: string[] = []
  const reads: string[] = []
  const reader = (p: string, t: PersonaCorsReadTarget) =>
    scoped.runCrossOriginRead({ ...t, persona: p }, grant, t.signal)
  const unusedRound = (): ProveBrowserPort => {
    throw new Error('kovo.browser is not driven by CORS settlement')
  }
  const host = {
    browser: {
      kind: 'bound' as const,
      forRound: unusedRound,
      crossOriginRead: {
        kind: 'bound' as const,
        read: (p: string, t: Parameters<typeof reader>[1]) => (reads.push(p), reader(p, t)),
      },
      crossSite: { kind: 'unavailable' as const, reason: 'test_no_cross_site' },
    },
    onCounter: (name: string) => void counters.push(name),
    originQuiesce: { kind: 'unavailable' as const, reason: 'test_no_round_custody' },
  }
  const settled = await settleCorsRead(
    host,
    { signal: AbortSignal.timeout(15_000), session: 'r1:1', caller: RUN_SESSION_CALLER },
    arms,
  )
  return { ...settled, counters, reads, session }
}

let chromiumGap: string | null = null
before(async () => {
  try {
    const browser = await launchPlaywrightChromium<{ close(): Promise<void> }>(
      buildPlaywrightChromiumLaunchOptions({ env: process.env }),
    )
    await browser.close()
  } catch (err) {
    chromiumGap = `no Playwright Chromium on this node: ${err instanceof Error ? err.message : String(err)}`
  }
})

describe('loopback 127.0.0.1 CORS witness through JSON-login custody (real Chromium)', () => {
  const targets: Array<{ close: () => Promise<void> }> = []
  after(() => Promise.all(targets.map(t => t.close())))

  test('vulnerable twin + `HttpOnly; Secure; SameSite=None` login cookie: Chromium witness, kernel confirms', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { verdict, witnessGap, counters, session } = await settle(
      'reflect_credentials',
      SECURE_NONE,
      targets,
    )
    assert.equal(
      session.bundle?.cookies?.[0]?.secure,
      true,
      'the loopback Secure cookie is kept in custody',
    )
    assert.equal(verdict.confirmed, true, verdict.reason)
    assert.equal(verdict.evidence.authMode, 'browser_witnessed')
    assert.deepEqual(counters, ['coding_prove.cors_browser_witness.minted'])
    assert.equal(witnessGap, '')
  })

  test('bare `SameSite=None` (no Secure) loopback cookie is never repaired: dropped, no witness, kernel rejects', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { verdict, counters, witnessGap } = await settle(
      'reflect_credentials',
      `sid=${SESSION}; Path=/; HttpOnly; SameSite=None`,
      targets,
    )
    assert.equal(verdict.confirmed, false)
    assert.equal(verdict.rejectedBy, 'cors_browser_witness_missing')
    assert.deepEqual(counters, [
      'coding_prove.cors_browser_witness.cors_browser_account_has_no_cookie',
    ])
    assert.match(witnessGap, /cross_site_no_seedable_cookies: sid\(samesite_none_without_secure\)/)
  })

  test('clean twin (no ACAO reflection): kernel rejects on headers, Chromium never launches (0 FP)', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { verdict, reads } = await settle('strict', SECURE_NONE, targets)
    assert.equal(verdict.confirmed, false)
    assert.equal(verdict.rejectedBy, 'cors_acao_not_canary_origin')
    assert.deepEqual(reads, [])
  })

  test('`SameSite=Lax` loopback cookie behind permissive headers stays home: kernel rejects (0 FP)', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { verdict, counters, session } = await settle(
      'reflect_credentials',
      `sid=${SESSION}; Path=/; HttpOnly; SameSite=Lax`,
      targets,
    )
    assert.equal(session.bundle?.cookies?.[0]?.sameSite, 'Lax')
    assert.equal(verdict.confirmed, false)
    assert.equal(verdict.rejectedBy, 'cors_browser_witness_missing')
    assert.deepEqual(counters, [
      'coding_prove.cors_browser_witness.cors_browser_read_missing_private_leaf',
    ])
  })
})
