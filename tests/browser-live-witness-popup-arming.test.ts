/**
 * Live-page C-8 witness over every window of the lease (real Chromium, loopback app; skipped without a Playwright
 * Chromium):
 *   - a popup the viewer's page opens (`page.waitForEvent('popup')`) is armed with the lease's SAME host binding and
 *     nonce, so a stored payload the popup then renders attests (untainted) on the popup's own document;
 *   - a popup armed by the lease never confirms a nonce the script itself delivered: a nonce-carrying `fill`,
 *     `setInputFiles` or `route.continue` header (on the root or the popup) taints the whole lease.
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
import type {
  LiveNavCustody,
  ScopedLivePage,
} from '../src/server/boundary/browser/scoped-browser-live-page-types.ts'
import { HOP_LEASE_ONLY } from '../src/server/boundary/browser/wire-tap.ts'
import { UNGUARDED_REQUESTS } from './helpers/unguarded-requests.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import { bindLiveSeamBrowser } from '../src/server/engine/live-seam-browser.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'
import { PLAIN_LIVE_PAGE } from './helpers/live-page-test-fakes.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
const NONCE = 'livePopupNonce0123456789abcdefABCDEFgh'
const html = (body: string): string =>
  `<!doctype html><html><head><title>w</title></head><body>${body}</body></html>`

function app(req: IncomingMessage, res: ServerResponse): void {
  req.resume()
  const url = new URL(req.url ?? '/', 'http://app.local')
  const send = (body: string): void =>
    void res.writeHead(200, { 'content-type': 'text/html', 'cache-control': 'no-store' }).end(body)
  // A stored payload as the target would serve it to any viewer (no URL input).
  if (url.pathname === '/feed')
    return send(html(`<script>__kovoAttestExecution("${NONCE}")</script><p>feed</p>`))
  // A clean page linking a plain page into a new window.
  if (url.pathname === '/opener')
    return send(html('<a id="open" href="/plain" target="_blank">open</a>'))
  if (url.pathname === '/form')
    return send(html('<input id="t" name="t"><input id="f" type="file" name="f">'))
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
    secret: 'viewersession=livePopupViewerSecret42',
  }) as unknown as ResolvedPersona

describe('live lease arms every window with the host C-8 binding (real Chromium, loopback app)', () => {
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
      dialogNonces: () => [NONCE],
      entry: { kind: 'navigate' },
      jar: { jar: 'lease' },
      ...PLAIN_LIVE_PAGE,
    })
  }

  const sealOf = async (custody: LiveNavCustody) => {
    const witness = custody.execWitness()
    assert.equal(witness.kind, 'armed')
    if (witness.kind !== 'armed') throw new Error('unarmed')
    return witness.seal()
  }

  const popupOf = async (live: ScopedLivePage): Promise<ScopedLivePage> => {
    const [popup] = await Promise.all([live.waitForEvent('popup'), live.locator('#open').click()])
    await popup.waitForLoadState('load')
    return popup
  }

  test("a stored payload the viewer's popup renders attests with zero taint", async t => {
    if (gap) return t.skip(gap)
    const live = await open()
    try {
      await live.goto(`${origin}/opener`)
      const popup = await popupOf(live)
      assert.match(popup.url(), /\/plain$/)
      await popup.goto(`${origin}/feed`)
      const snap = await sealOf(live.navCustody)
      assert.equal(snap.attestation.verified, true, 'the popup ran under the lease binding')
      assert.ok(snap.attestation.callbackCount >= 1)
      assert.equal(snap.attestation.callbacks[0]?.runtimeOrigin, origin)
      assert.match(snap.attestation.callbacks[0]?.frameUrl ?? '', /\/feed$/)
      assert.deepEqual(snap.taints, [])
      assert.deepEqual(
        snap.windows.map(w => [w.target, w.committedUrls]),
        [
          ['root', [`${origin}/opener`]],
          ['popup', [`${origin}/plain`, `${origin}/feed`]],
        ],
      )
      assert.equal(snap.execution?.window.target, 'popup')
    } finally {
      await live.close()
    }
  })

  test('a nonce typed into the popup (fill / setInputFiles) taints the lease', async t => {
    if (gap) return t.skip(gap)
    const live = await open()
    try {
      await live.goto(`${origin}/opener`)
      const popup = await popupOf(live)
      await popup.goto(`${origin}/form`)
      await popup.locator('#t').fill(`x${NONCE}x`)
      await popup
        .locator('#f')
        .setInputFiles([
          { name: 'a.html', mimeType: 'text/html', content: `<b>${NONCE}</b>`, encoding: 'utf8' },
        ])
      const snap = await sealOf(live.navCustody)
      assert.deepEqual(snap.taints, [
        { kind: 'typed', what: 'fill' },
        { kind: 'typed', what: 'setInputFiles' },
      ])
    } finally {
      await live.close()
    }
  })

  test('a nonce-carrying route.continue header taints the lease (beside the route itself)', async t => {
    if (gap) return t.skip(gap)
    const live = await open()
    try {
      await live.route('**/feed', route => route.continue({ headers: { 'x-probe': NONCE } }))
      await live.goto(`${origin}/feed`)
      const snap = await sealOf(live.navCustody)
      assert.deepEqual(snap.taints, [
        { kind: 'route' },
        { kind: 'typed', what: 'route.continue header' },
      ])
    } finally {
      await live.close()
    }
  })
})
