/**
 * The CDP witness bus on real Chromium: a cross-site form posted into an iframe seals every redirect hop before the
 * drain returns, and a popup whose CDP attach fails leaves the wire log incomplete. Skips only when this node has no
 * Playwright Chromium; loopback only. Event orders and gaps: `tests/browser-witness-cdp-redirects-iframes.test.ts`.
 */
import assert from 'node:assert/strict'
import http from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, test } from 'node:test'
import { openCrossSiteLiveOrigin } from '../../src/server/boundary/browser/cross-site-browser-session.ts'
import type { CrossSiteOriginPageSession } from '../../src/server/boundary/browser/cross-site-browser-session.ts'
import type { PlaywrightBrowser } from '../../src/server/boundary/browser/launch.ts'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../../src/server/boundary/browser/launch.ts'
import { type Grant, RequestBroker } from '../../src/server/boundary/transport/broker.ts'
import { selectCrossSiteRequest } from '../../src/server/verify/coding-prove/prove-cross-site-record-assembly.ts'
import { CANONICAL_LOGIN } from '../../src/server/broker-session-isolation.ts'

describe('CDP witness bus (real Chromium)', () => {
  let gap: string | null = null
  let origin = ''
  const server = http.createServer((req, res) => {
    const reply = () => {
      if (req.url === '/transfer')
        res.writeHead(303, { location: '/done', 'set-cookie': ['state=1; Path=/', 'b=2; Path=/'] })
      else res.writeHead(200, { 'content-type': 'text/html' })
      res.end('<p>done</p>')
    }
    setTimeout(reply, 80)
  })
  before(async () => {
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
    origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
    try {
      const browser = await launchPlaywrightChromium<{ close(): Promise<void> }>(
        buildPlaywrightChromiumLaunchOptions({ env: process.env }),
      )
      await browser.close()
    } catch (err) {
      gap = `no Playwright Chromium on this node: ${String(err)}`
    }
  })
  after(() => {
    server.closeAllConnections()
    server.close()
  })

  /** One anonymous page on a fresh cross-site origin serving `html`. */
  async function withPage(
    html: string,
    run: (session: CrossSiteOriginPageSession, xsOrigin: string) => Promise<void>,
    launcher?: Parameters<typeof openCrossSiteLiveOrigin>[3],
  ): Promise<void> {
    const signal = AbortSignal.timeout(20_000)
    const grant = { tier: 1, canRead: (o: string) => o === origin, audit: () => undefined }
    const xs = await openCrossSiteLiveOrigin(
      {
        targetOrigin: origin,
        universe: CANONICAL_LOGIN,
        cookieSource: { kind: 'persona_baseline' },
        upstreams: new Map(),
        custody: { kind: 'guarded', admit: async () => undefined },
        signal,
      },
      grant as unknown as Grant,
      new RequestBroker(),
      launcher,
    )
    assert.ok(xs.kind === 'open')
    try {
      const route = { status: 200, headerEntries: [['content-type', 'text/html']], body: html }
      xs.setRoutes(new Map([['/', route as never]]))
      const session = await xs.newPage(null, signal, { kind: 'unarmed' })
      await session.page.goto(`${xs.origin}/`)
      await run(session, xs.origin)
    } finally {
      await xs.close()
    }
  }

  test('a delayed cross-site form POST into an iframe seals every hop before drain returns', async t => {
    if (gap !== null) return t.skip(gap)
    const form =
      `<iframe name="sink"></iframe><form method="POST" target="sink" action="${origin}/transfer">` +
      '<input name="amount" value="1"></form><script>document.forms[0].submit()</script>'
    await withPage(form, async (session, xsOrigin) => {
      await session.drain()
      const log = session.wireLog()
      assert.equal(log.kind, 'lossless')
      const hops = log.exchanges.filter(e => e.exchange.url.startsWith(origin))
      assert.deepEqual(
        hops.map(({ exchange: ex, redirectFollowUp }) => ({
          path: new URL(ex.url).pathname,
          sealed: ex.sealed,
          redirectFollowUp,
          status: ex.status,
          cookies: ex.attachedCookies,
          setCookies:
            ex.responseHeaders.kind === 'lossless' &&
            ex.responseHeaders.lines.filter(l => l.name.toLowerCase() === 'set-cookie').length,
        })),
        [
          { path: '/transfer', redirectFollowUp: false, status: 303, setCookies: 2 },
          { path: '/done', redirectFollowUp: true, status: 200, setCookies: 0 },
        ].map(h => ({ ...h, sealed: true, cookies: { kind: 'lossless', cookies: [] } })),
      )
      const post = selectCrossSiteRequest(session, origin, xsOrigin)
      assert.equal(post?.method, 'POST')
      assert.deepEqual(
        post.requestEntity.kind === 'lossless' && post.requestEntity.text,
        'amount=1',
      )
      const done = hops[1]!.exchange.responseEntity
      assert.equal(done.kind === 'lossless' && done.text, '<p>done</p>')
    })
  })

  test('a popup whose CDP attach fails makes the whole context incomplete', async t => {
    if (gap !== null) return t.skip(gap)
    const launcher = async (options: never) => {
      const { chromium } = await import('playwright-core')
      const browser = await chromium.launch(options)
      // The host attaches a popup from its browser-level session, as Chromium creates it (popup-target-watch.ts).
      const open = browser.newBrowserCDPSession.bind(browser)
      browser.newBrowserCDPSession = async () => {
        const session = await open()
        const send = session.send.bind(session) as (
          method: string,
          params?: object,
        ) => Promise<unknown>
        const refuse = async (method: string, params?: object) => {
          if (method === 'Target.attachToTarget') throw new Error('attach refused')
          return send(method, params)
        }
        session.send = refuse as typeof session.send
        return session
      }
      return browser as unknown as PlaywrightBrowser
    }
    const opener = `<script>open('${origin}/popup')</script>`
    await withPage(
      opener,
      async session => {
        for (let i = 0; i < 50 && session.wireLog().kind === 'lossless'; i += 1)
          await new Promise(resolve => setTimeout(resolve, 20))
        const log = session.wireLog()
        assert.ok(log.kind === 'incomplete', log.kind)
        assert.deepEqual(
          log.gaps.map(g => g.kind === 'attach_failed' && g.target),
          ['popup'],
        )
      },
      launcher as never,
    )
  })
})
