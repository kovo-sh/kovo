/**
 * Cookie custody mode parity on trustworthy origins: the `Secure` cookie a loopback JSON login keeps
 * (`cookieCodec.readSetCookie` -> `assembleJsonLoginSession`) must be replayed by the HTTP broker frame
 * (`frameForSessionOrigin`, feeding `PersonaSessionHandle.headersFor`) exactly as the browser seed path
 * (`filterCookiesForOrigin`) hydrates it. Otherwise a persona counts as authenticated while its HTTP probes
 * go out anonymous. 0-FP control: off-loopback plain `http:` still drops the `Secure` cookie in BOTH modes.
 */
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import assert from 'node:assert/strict'
import http from 'node:http'
import type { AddressInfo } from 'node:net'
import { test } from 'node:test'

import { assembleJsonLoginSession } from '../src/server/boundary/auth/persona-auth-json-bundle.ts'
import { filterCookiesForOrigin } from '../src/server/boundary/browser/browser-session-hydration.ts'
import {
  frameForSessionOrigin,
  isTrustworthyCookieOrigin,
} from '../src/server/boundary/custody/vault-bundle.ts'
import { custodyCookieOfRecord } from '../src/server/boundary/custody/session-snapshot-codec.ts'
import type { MintedPersonaSession } from '../src/server/boundary/custody/vault.ts'
import { fetchProbe } from './helpers/cookie-login-probe.ts'

const SESSION = 'sess-replay-9c2a'

async function loopbackLogin(): Promise<{ origin: string; session: MintedPersonaSession }> {
  const server = http.createServer((req, res) => {
    if (req.method === 'GET') {
      res.statusCode = req.headers.cookie?.includes(SESSION) ? 200 : 401
      return void res.end()
    }
    res.setHeader('set-cookie', [`sid=${SESSION}; Path=/; HttpOnly; Secure; SameSite=None`])
    res.setHeader('content-type', 'application/json')
    res.end('{"ok":true}')
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  try {
    const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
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
      probe: fetchProbe(new URL('/', origin)),
    })
    return { origin, session }
  } finally {
    server.closeAllConnections()
    server.close()
  }
}

const seededNames = (session: MintedPersonaSession, origin: string): string[] =>
  filterCookiesForOrigin((session.bundle?.cookies ?? []).map(custodyCookieOfRecord), origin).map(
    c => c.name,
  )

test('loopback Secure login cookie is replayed by the HTTP frame, matching the browser seed', async () => {
  const { origin, session } = await loopbackLogin()
  assert.equal(isTrustworthyCookieOrigin(new URL(origin)), true)
  const frame = frameForSessionOrigin(session, [origin], requireCanonicalOrigin(origin))
  assert.ok(frame, 'a minted cookie session must yield a credentialed HTTP frame')
  assert.deepEqual(
    frame.cookies.map(c => c.name),
    ['sid'],
  )
  assert.match(frame.headers.Cookie ?? '', new RegExp(`(^|; )sid=${SESSION}($|;)`))
  const seeded = seededNames(session, origin)
  assert.deepEqual(
    frame.cookies.map(c => c.name),
    seeded,
    'HTTP replay and browser seeding agree',
  )
})

test('off-loopback plain http drops the Secure cookie in both HTTP replay and browser seeding', () => {
  for (const origin of ['http://192.168.1.10:8000', 'http://app.internal:8000']) {
    const host = new URL(origin).hostname
    const session: MintedPersonaSession = {
      headerType: 'cookie',
      value: '',
      adapterUsed: 'json-login',
      bundle: {
        cookies: [
          { name: 'sid', value: SESSION, domain: host, path: '/', secure: true },
          { name: 'pref', value: 'dark', domain: host, path: '/', secure: false },
        ],
      },
    }
    const frame = frameForSessionOrigin(session, [origin], requireCanonicalOrigin(origin))
    assert.deepEqual(
      frame?.cookies.map(c => c.name),
      ['pref'],
      origin,
    )
    assert.ok(!/sid=/.test(frame?.headers.Cookie ?? ''), origin)
    const seeded = seededNames(session, origin)
    assert.deepEqual(seeded, ['pref'], origin)
  }
})
