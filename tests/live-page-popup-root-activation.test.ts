/**
 * A click-to-confirm interstitial driven through a popup is never an automatic navigation (real Chromium, loopback
 * app; skipped without a Playwright Chromium). The root page's fresh document opens a popup on load; the script clicks
 * the popup's "Continue", whose handler sets `opener.location` to an off-grant origin. The refused root navigation the
 * WireTap records must carry `activation: 'user_activated'` (the kernel's `liveNavWitnessError` then rejects it
 * `redirect_requires_interstitial_user_activation`), never `unactivated` (an automatic open redirect, a false
 * positive).
 *
 *  Clean twin (0 FP): popup "Continue" -> opener navigates off-grant -> the root attempt is user-activated.
 *  Parity:            a root document that navigates its opener-less self off-grant with NO input stays unactivated.
 */
import { CANONICAL_LOGIN } from '../src/server/broker-session-isolation.ts'
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, test } from 'node:test'

import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import { ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import type { ScopedBrowserRuntime } from '../src/server/boundary/browser/scoped-browser-grant.ts'
import type { LiveNavCustody } from '../src/server/boundary/browser/scoped-browser-live-page-types.ts'
import { HOP_LEASE_ONLY } from '../src/server/boundary/browser/wire-tap.ts'
import { UNGUARDED_REQUESTS } from './helpers/unguarded-requests.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import { bindLiveSeamBrowser } from '../src/server/engine/live-seam-browser.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'
import { PLAIN_LIVE_PAGE } from './helpers/live-page-test-fakes.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
const OFF_GRANT = 'http://offgrant.invalid/landing'
const html = (body: string): string =>
  `<!doctype html><html><head><title>i</title></head><body>${body}</body></html>`

function app(req: IncomingMessage, res: ServerResponse): void {
  req.resume()
  const url = new URL(req.url ?? '/', 'http://app.local')
  const send = (body: string): void =>
    void res.writeHead(200, { 'content-type': 'text/html', 'cache-control': 'no-store' }).end(body)
  // The interstitial opens its confirmation window on load (no input on the root document).
  if (url.pathname === '/interstitial')
    return send(html(`<p>leaving</p><script>window.open('/confirm')</script>`))
  // The confirmation window's "Continue" drives its opener off-grant.
  if (url.pathname === '/confirm')
    return send(
      html(`<button id="go" onclick="opener.location = '${OFF_GRANT}'">Continue</button>`),
    )
  // An automatic redirect: the document navigates itself off-grant on load.
  if (url.pathname === '/auto')
    return send(html(`<script>location = ${JSON.stringify(OFF_GRANT)}</script>`))
  return send(html('<p>plain</p>'))
}

const persona = (origin: string) =>
  ({
    id: 'p_viewer',
    handle: 'viewer',
    roleLabel: 'viewer',
    tenantRef: 'org-a',
    privilege: 'member',
    originAllowlist: [origin],
    canaryMarkers: [],
    authKind: 'cookie',
    headerName: 'Cookie',
    secret: 'viewersession=livePopupActivationSecret42',
  }) as unknown as ResolvedPersona

/** The lease's refused root navigation attempt to the off-grant origin (waits for Chromium to issue it). */
async function offGrantAttempt(custody: LiveNavCustody) {
  for (let i = 0; i < 100; i += 1) {
    const hit = custody.rootNavAttempts().find(a => a.denied.url.startsWith(OFF_GRANT))
    if (hit !== undefined) return hit
    await new Promise(resolve => setTimeout(resolve, 20))
  }
  throw new Error('no refused off-grant root navigation recorded')
}

describe('popup input activates the lease root document (real Chromium, loopback app)', () => {
  const server = createServer(app)
  let origin = ''
  let scoped: ScopedBrowser | null = null
  let runtime: ScopedBrowserRuntime | null = null
  let gap: string | null = null

  before(async () => {
    try {
      const probe = await launchPlaywrightChromium<{ close(): Promise<void> }>(
        buildPlaywrightChromiumLaunchOptions({ env: process.env }),
      )
      await probe.close()
    } catch (err) {
      gap = `no Playwright Chromium on this node: ${err instanceof Error ? err.message : String(err)}`
      return
    }
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
    origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
    scoped = new ScopedBrowser(new RequestBroker({ rejectUnauthorized: false }))
    const grant = makeLabGrant(origin, {
      tier: 3,
      personas: new Map([['viewer', persona(origin)]]),
    }) as unknown as Grant
    runtime = bindLiveSeamBrowser(scoped, grant, [origin], () => 'ex')
  })
  after(async () => {
    await scoped?.close()
    server.closeAllConnections()
    await new Promise<void>(resolve => server.close(() => resolve()))
  })

  const open = () => {
    if (runtime === null) throw new Error('runtime unbound')
    return runtime.openLivePage('viewer', {
      signal: new AbortController().signal,
      universe: CANONICAL_LOGIN,
      quiesceOf: HOP_LEASE_ONLY,
      requestGuard: UNGUARDED_REQUESTS,
      dialogNonces: () => [],
      entry: { kind: 'navigate' },
      jar: { jar: 'lease' },
      ...PLAIN_LIVE_PAGE,
    })
  }

  test('clean twin: a popup "Continue" that drives its opener off-grant is user-activated (0 FP)', async t => {
    if (gap) return t.skip(gap)
    const page = await open()
    try {
      const [popup] = await Promise.all([
        page.waitForEvent('popup'),
        page.goto(`${origin}/interstitial`),
      ])
      await popup.waitForLoadState('load')
      await popup.locator('#go').click()
      const attempt = await offGrantAttempt(page.navCustody)
      assert.equal(attempt.denied.navigation.kind, 'top_level_document')
      assert.equal(attempt.activation, 'user_activated', 'popup input activates the root document')
    } finally {
      await page.close()
    }
  })

  test('parity: a root document that redirects itself with no input stays unactivated', async t => {
    if (gap) return t.skip(gap)
    const page = await open()
    try {
      await page.goto(`${origin}/auto`).catch(() => null)
      const attempt = await offGrantAttempt(page.navCustody)
      assert.equal(attempt.denied.navigation.kind, 'top_level_document')
      assert.equal(attempt.activation, 'unactivated')
    } finally {
      await page.close()
    }
  })
})
