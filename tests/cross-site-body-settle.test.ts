/**
 * A script navigation on a cross-site page waits for finished response bodies, but never past the script's own `timeout`
 * (real Chromium, loopback app). A page whose main thread is blocked answers no DevTools round trip, so without that
 * bound the call would hang until the whole page closed.
 */
import assert from 'node:assert/strict'
import http from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, test } from 'node:test'
import { CANONICAL_LOGIN } from '../src/server/broker-session-isolation.ts'
import { openCrossSiteLiveOrigin } from '../src/server/boundary/browser/cross-site-browser-session.ts'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import { type Grant, RequestBroker } from '../src/server/boundary/transport/broker.ts'

const BODY = 'delivered '.repeat(200)
/** The page lives far longer than any navigation here may take. */
const PAGE_LIFETIME_MS = 60_000
const NAVIGATION_TIMEOUT_MS = 1_500
const SLOW_READ_MS = 400
/** How long the blocked page stays blocked when nothing leaves it. */
const BLOCK_MS = 10_000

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

const cleanups: (() => Promise<void>)[] = []
after(async () => {
  for (const close of cleanups.reverse()) await close()
})

/**
 * A page that is loading `/data` and whose main thread is blocked in a synchronous request until the test calls
 * `unblock`. `/data` has sent its first bytes and ends only when the test calls `finishData`.
 */
async function openBusyPage() {
  const data = Promise.withResolvers<http.ServerResponse>()
  const go = Promise.withResolvers<http.ServerResponse>()
  const block = Promise.withResolvers<http.ServerResponse>()
  const server = http.createServer((req, res) => {
    if (req.url === '/data') {
      res.writeHead(200, { 'content-type': 'text/plain' })
      res.write(BODY)
      return data.resolve(res)
    }
    if (req.url === '/go') return go.resolve(res)
    if (req.url === '/block') return block.resolve(res)
    res.writeHead(200, { 'content-type': 'text/html' })
    if (req.url !== '/busy') return void res.end('<p>next</p>')
    res.end(`<script>
      fetch('/data').then(r => (void r.text(), fetch('/go'))).then(() => {
        const held = new XMLHttpRequest()
        held.open('GET', '/block', false)
        held.send()
      })
    </script>`)
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  cleanups.push(async () => {
    server.closeAllConnections()
    await new Promise<void>(resolve => server.close(() => resolve()))
  })
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  const grant: Grant = { tier: 1, canRead: o => o === origin, audit: () => undefined }
  const lifetime = new AbortController()
  const signal = AbortSignal.any([lifetime.signal, AbortSignal.timeout(PAGE_LIFETIME_MS)])
  const live = await openCrossSiteLiveOrigin(
    {
      targetOrigin: origin,
      universe: CANONICAL_LOGIN,
      cookieSource: { kind: 'persona_baseline' },
      upstreams: new Map(),
      custody: { kind: 'read_only' },
      signal,
    },
    grant,
    new RequestBroker(),
  )
  assert.ok(live.kind === 'open', JSON.stringify(live))
  cleanups.push(() => {
    lifetime.abort()
    return live.close()
  })
  const session = await live.newPage(null, signal, { kind: 'unarmed' })
  await session.page.goto(live.origin)
  await session.page.goto(`${origin}/busy`)
  const response = await data.promise
  const gate = await go.promise
  gate.writeHead(204).end()
  const held = await block.promise
  return {
    origin,
    otherSite: live.origin,
    page: session.page,
    unblock: () => void held.writeHead(204).end(),
    finishData: () => void response.end(),
    dataEntity: () =>
      session.wireLog().exchanges.find(e => e.exchange.url === `${origin}/data`)?.exchange
        .responseEntity,
  }
}

type BusyPage = Awaited<ReturnType<typeof openBusyPage>>

describe('a script navigation away from a page with a blocked main thread', () => {
  const timeout = NAVIGATION_TIMEOUT_MS
  const ways = {
    goto: ({ page, otherSite }: BusyPage) => page.goto(otherSite, { timeout }),
    goBack: ({ page }: BusyPage) => page.goBack({ timeout }),
  }
  for (const [name, leave] of Object.entries(ways))
    test(`${name} stops waiting at its own timeout and leaves the unfinished body unread`, async t => {
      if (chromiumGap) return t.skip(chromiumGap)
      const busy = await openBusyPage()
      const codes: unknown[] = []
      const onWarning = (w: Error & { code?: unknown }): void => void codes.push(w.code)
      process.on('warning', onWarning)
      let unblocked = false
      const release = setTimeout(() => {
        unblocked = true
        busy.finishData()
        busy.unblock()
      }, BLOCK_MS)
      try {
        // Another site gets another renderer, so Chromium can leave the blocked page once the wait for it is over.
        const response = await leave(busy)
        assert.equal(response?.status, 200)
      } finally {
        clearTimeout(release)
        process.off('warning', onWarning)
      }
      assert.equal(unblocked, false, `${name} returned only once the page ran again`)
      assert.ok(codes.includes('KOVO_CROSS_SITE_DRAIN_DEADLINE'), 'the cut wait is reported')
      assert.deepEqual(busy.dataEntity(), { kind: 'truncated' })
    })

  test('still reads a slow body whole when it ends within the timeout', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const busy = await openBusyPage()
    busy.finishData()
    setTimeout(busy.unblock, SLOW_READ_MS)
    await busy.page.goto(`${busy.origin}/next`, { timeout: PAGE_LIFETIME_MS / 4 })
    assert.deepEqual(busy.dataEntity(), { kind: 'lossless', mediaType: 'text/plain', text: BODY })
  })

  test('`timeout: 0` sets no limit: a slow body is still read whole', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const busy = await openBusyPage()
    busy.finishData()
    setTimeout(busy.unblock, SLOW_READ_MS)
    await busy.page.goto(`${busy.origin}/next`, { timeout: 0 })
    assert.deepEqual(busy.dataEntity(), { kind: 'lossless', mediaType: 'text/plain', text: BODY })
  })
})
