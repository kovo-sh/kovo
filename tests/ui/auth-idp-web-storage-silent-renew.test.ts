/**
 * UI tier (real Chromium): an identity provider that keeps its sign-in in its own web storage renews the app's token
 * from a hidden frame. A capture must hand that storage to the unattended refresher, which admits and seeds exactly the
 * captured and operator-approved providers; the persona's own session still never holds it. Clean twin: a provider
 * nobody approved for the refresh gets nothing seeded, so the token stays the captured one.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { existsSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { test, type TestContext } from 'node:test'
import { chromium } from 'playwright-core'
import {
  startInteractiveLoginCapture,
  type InteractiveCaptureMetadata,
} from '../../src/server/boundary/auth/browser-session-auth.ts'
import { playwrightStorageStateOf } from '../../src/server/boundary/custody/session-snapshot-codec.ts'
import { type CaptureSnapshot, scopeToPersona } from '../../src/server/boundary/custody/vault.ts'
import { refreshBrowserSessionForTest } from '../helpers/browser-session-test-factory.ts'
import { assertLayoutGates } from './_gates.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
const SSO = 'opaque-provider-sign-in-0123456789'

async function serve(t: TestContext, page: (url: URL) => string): Promise<string> {
  const server = createServer((req, res) => {
    res.writeHead(200, { 'content-type': 'text/html' })
    res.end(
      `<!doctype html><html><body>${page(new URL(req.url ?? '/', 'http://lab.invalid'))}</body></html>`,
    )
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`
}

/** An app whose `/me` renews its token through a hidden frame of a provider on another origin of the same site. */
async function lab(t: TestContext): Promise<{ app: string; idp: string }> {
  const origins = { app: '', idp: '' }
  let minted = 0
  origins.idp = await serve(t, url => {
    const token = `opaque-app-token-${++minted}-0123456789`
    return url.pathname === '/authorize'
      ? `<script>localStorage.setItem('sso', '${SSO}');
           location.replace('${origins.app}/callback#${token}')</script>`
      : `<script>parent.postMessage(localStorage.getItem('sso') === '${SSO}' ? '${token}' : 'login_required',
           '${origins.app}')</script>`
  })
  origins.app = await serve(t, url => {
    if (url.pathname === '/callback')
      return `<main>Signed in</main><script>localStorage.setItem('token', location.hash.slice(1))
        history.replaceState({}, '', '/signed-in')</script>`
    if (url.pathname !== '/me') return '<main>Welcome</main>'
    return `<main>Account</main><script>
      addEventListener('message', event => {
        if (event.origin === '${origins.idp}' && event.data !== 'login_required')
          localStorage.setItem('token', event.data)
      })
      const frame = document.createElement('iframe')
      frame.hidden = true
      frame.src = '${origins.idp}/silent'
      document.body.append(frame)
    </script>`
  })
  return origins
}

const appToken = (capture: CaptureSnapshot, app: string) => capture.origins[app]?.localStorage.token

interface SignedInByHand {
  app: string
  idp: string
  capture: CaptureSnapshot
  meta: InteractiveCaptureMetadata
}

async function signInByHand(t: TestContext): Promise<SignedInByHand> {
  const { app, idp } = await lab(t)
  const session = await startInteractiveLoginCapture({
    ...{ projectId: 'p', targetOrigin: app, allowLocalLab: true, idpOrigins: [idp] },
    resolveHost: async () => ['127.0.0.1'],
  })
  t.after(() => session.dispose())
  await session.navigate(`${idp}/authorize`)
  const deadline = Date.now() + 15_000
  while (!session.currentUrl().startsWith(`${app}/signed-in`)) {
    assert.ok(Date.now() < deadline, `sign-in stayed on ${session.currentUrl()}`)
    await new Promise(resolve => setTimeout(resolve, 50))
  }
  const capture = await session.completeCapture()
  return { app, idp, capture, meta: session.captureMetadata() }
}

const refresh = (app: string, capture: CaptureSnapshot, idpOrigins: string[]) =>
  refreshBrowserSessionForTest({
    ...{ targetOrigin: app, allowLocalLab: true, verifyPath: '/me', idpOrigins },
    storageState: playwrightStorageStateOf(capture),
    resolveHost: async () => ['127.0.0.1'],
  })

const chromiumMissing = existsSync(chromium.executablePath())
  ? false
  : `Playwright chromium not installed at ${chromium.executablePath()}`

test(
  'a captured provider sign-in kept in web storage renews the app token',
  { skip: chromiumMissing },
  async t => {
    const { app, idp, capture, meta } = await signInByHand(t)
    assert.deepEqual(meta.capturedIdpOrigins, [idp])
    const before = appToken(capture, app)
    assert.match(before ?? '', /^opaque-app-token-/)
    assert.equal(capture.origins[idp]?.localStorage.sso, SSO)

    const renewed = await refresh(app, capture, [idp])
    const after = appToken(renewed.capture, app)
    assert.match(after ?? '', /^opaque-app-token-/)
    assert.notEqual(after, before)

    for (const session of [scopeToPersona(capture, [app]), renewed.session])
      assert.deepEqual(Object.keys(session.bundle?.storageByOrigin ?? {}), [app])
  },
)

test(
  'clean twin: a provider not approved for the refresh is never seeded',
  { skip: chromiumMissing },
  async t => {
    const { app, idp, capture } = await signInByHand(t)
    const refreshed = await refresh(app, capture, [])
    assert.equal(appToken(refreshed.capture, app), appToken(capture, app))
    assert.equal(refreshed.capture.origins[idp], undefined)
  },
)

test('the lab pages lay out cleanly', { skip: chromiumMissing }, async t => {
  const { app } = await lab(t)
  const browser = await chromium.launch()
  t.after(() => browser.close())
  const page = await browser.newPage()
  await page.goto(`${app}/me`)
  await assertLayoutGates(page, { label: 'silent renew lab account page' })
})
