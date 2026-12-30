/**
 * UI tier (real Chromium): an unattended session refresh holds every redirect hop to the policy it holds a direct
 * request to (the run's route denylist, and writes only to a custody-manifest tuple). The app keeps a ledger: a refused
 * request must never have reached it. Over plain HTTP the loopback proxy reads each hop; over HTTPS it sees a tunnel.
 */
import assert from 'node:assert/strict'
import { createHash, X509Certificate } from 'node:crypto'
import { once } from 'node:events'
import { createServer as createHttpServer, type RequestListener } from 'node:http'
import { createServer as createHttpsServer } from 'node:https'
import type { AddressInfo } from 'node:net'
import { before, describe, test, type TestContext } from 'node:test'
import { chromium } from 'playwright-core'
import type { AuthBrowserDriver } from '../../src/server/boundary/auth/auth-browser-driver.ts'
import type { BrowserSessionChromiumLaunchOptions } from '../../src/server/boundary/auth/browser-session-auth-types.ts'
import {
  buildTestBrowserRefreshScopePolicy,
  refreshBrowserSessionForTest,
} from '../helpers/browser-session-test-factory.ts'
import { trustedLoopbackCert } from '../helpers/loopback-tls-cert.ts'

type Scheme = 'http' | 'https'
type Answer = { readonly status?: number; readonly location?: string; readonly body?: string }
type Routes = Readonly<Record<string, Answer>>

const SIGNED_IN = '<main>Signed in as ada</main>'
/** A signed-in page that sends one request, then reports that it was answered or refused. */
const pageThatSends = (method: string, path: string): Answer => ({
  body: `${SIGNED_IN}<script>
    fetch('${path}', { method: '${method}' }).catch(() => {}).then(() => fetch('/sent'))
  </script>`,
})

before(() => {
  process.env.KOVO_ALLOW_LOCAL_LAB = '1' // this test file's own process: a loopback app is a lab app
})

/** Refresh a persona on `/dashboard` of an app serving `routes`: every request that reached the app, and the outcome. */
async function refreshAgainst(t: TestContext, scheme: Scheme, routes: Routes) {
  const ledger: string[] = []
  const serve: RequestListener = (req, res) => {
    const line = `${req.method} ${req.url}`
    ledger.push(line)
    const { status = 200, location, body = '' } = routes[line] ?? {}
    res.writeHead(status, { 'content-type': 'text/html', ...(location ? { location } : {}) })
    res.end(body)
  }
  const pem = trustedLoopbackCert(t, 'IP:127.0.0.1')
  const server = scheme === 'https' ? createHttpsServer(pem, serve) : createHttpServer(serve)
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => (server.closeAllConnections(), server.close()))
  const origin = `${scheme}://127.0.0.1:${(server.address() as AddressInfo).port}`

  // Production launch options, plus trust in this test's own certificate key.
  const key = new X509Certificate(pem.cert).publicKey.export({ type: 'spki', format: 'der' })
  const pin = createHash('sha256').update(key).digest('base64')
  const launchBrowser = async (options: BrowserSessionChromiumLaunchOptions) => {
    const args = [...(options.args ?? []), `--ignore-certificate-errors-spki-list=${pin}`]
    return (await chromium.launch({ ...options, args })) as unknown as AuthBrowserDriver
  }
  const outcome = await refreshBrowserSessionForTest({
    ...{ targetOrigin: origin, verifyPath: '/dashboard', allowLocalLab: true, launchBrowser },
    scopePolicy: buildTestBrowserRefreshScopePolicy({
      ...{ targetOrigin: origin, allowLocalLab: true, routeDenylist: ['/logout'] },
    }),
    storageState: {
      cookies: [
        {
          ...{ name: 'sid', value: 'loopback_session_1', domain: '127.0.0.1', path: '/' },
          ...{ expires: -1, httpOnly: true, secure: scheme === 'https', sameSite: 'Lax' },
        },
      ],
      origins: [],
    },
    custodyManifest: {
      ...{ v: 1, capturedAt: Date.now(), truncated: false },
      refreshTuples: [{ origin, method: 'POST', path: '/rotate' }],
      ...{ loginEntryRoutes: [], sessionEndRoutes: [] },
    },
    ...{ settleMs: 200, timeoutMs: 5_000 },
  }).then(
    () => 'refreshed',
    (err: unknown) => String(err),
  )
  return { outcome, ledger: ledger.filter(line => line !== 'GET /favicon.ico') }
}

for (const scheme of ['http', 'https'] as const)
  describe(`an unattended refresh over ${scheme}`, () => {
    test('a redirect to a denylisted route is not followed', async t => {
      const { ledger } = await refreshAgainst(t, scheme, {
        'GET /dashboard': { status: 302, location: '/logout' },
        'GET /logout': { body: 'Signed out' },
      })
      assert.deepEqual(ledger, ['GET /dashboard'])
    })

    test('a 307 that repeats an admitted write at an unadmitted path is not followed', async t => {
      const { ledger } = await refreshAgainst(t, scheme, {
        'GET /dashboard': pageThatSends('POST', '/rotate'),
        'POST /rotate': { status: 307, location: '/api/mutate' },
      })
      assert.deepEqual(ledger, ['GET /dashboard', 'POST /rotate', 'GET /sent'])
    })

    test('control: the same denylisted route and write asked for directly are refused', async t => {
      for (const [method, path] of [
        ['GET', '/logout'],
        ['POST', '/api/mutate'],
      ] as const) {
        const { ledger } = await refreshAgainst(t, scheme, {
          'GET /dashboard': pageThatSends(method, path),
        })
        assert.deepEqual(ledger, ['GET /dashboard', 'GET /sent'])
      }
    })

    test('control: a redirect to an allowed route is followed', async t => {
      const { ledger } = await refreshAgainst(t, scheme, {
        'GET /dashboard': { status: 302, location: '/home' },
        'GET /home': { body: SIGNED_IN },
      })
      assert.deepEqual(ledger, ['GET /dashboard', 'GET /home'])
    })

    test('control: an admitted write is sent, and the session is refreshed', async t => {
      const { ledger, outcome } = await refreshAgainst(t, scheme, {
        'GET /dashboard': pageThatSends('POST', '/rotate'),
      })
      assert.deepEqual(ledger, ['GET /dashboard', 'POST /rotate', 'GET /sent'])
      assert.equal(outcome, 'refreshed')
    })
  })
