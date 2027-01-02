/**
 * Real-Chromium proof of the warm per-run pool (`PooledChromium` behind `ScopedBrowser`):
 *   - every context opened on the ONE pooled process (hardened launch flags: `MAP * ~NOTFOUND` resolver rules,
 *     `<-loopback>` proxy bypass) routes its traffic through ITS OWN per-context loopback proxy, never a sibling's;
 *   - cookies and `localStorage` never cross contexts (sequential or concurrent), on one launch;
 *   - real `ScopedBrowser.visitPage` visits reuse one launch yet start with an empty jar + storage each time;
 *   - a crashed / disconnected process is relaunched transparently and `close()` leaves no process connected.
 */
import assert from 'node:assert/strict'
import { existsSync } from 'node:fs'
import { createServer, type IncomingMessage, type RequestListener, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, describe, test } from 'node:test'
import { chromium, type BrowserContext } from 'playwright-core'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../../src/server/boundary/browser/launch.ts'
import { PooledChromium } from '../../src/server/boundary/browser/scoped-browser-chromium-pool.ts'
import { ScopedBrowser } from '../../src/server/boundary/browser/scoped-browser.ts'
import type { BrowserVisitResult } from '../../src/server/boundary/browser/scoped-browser.ts'
import type {
  PlaywrightBrowserLike,
  PlaywrightContext,
} from '../../src/server/boundary/browser/scoped-browser-types.ts'
import { CANONICAL_LOGIN } from '../../src/server/broker-session-isolation.ts'
import { UNGUARDED_REQUESTS } from '../helpers/unguarded-requests.ts'
import type { Grant } from '../../src/server/boundary/transport/broker.ts'
import { withEnv } from '../helpers/with-env.ts'
import { SealedRunBroker } from '../helpers/sealed-run-broker.ts'

const servers: Server[] = []
after(async () => {
  for (const server of servers) {
    server.closeAllConnections()
    await new Promise<void>(resolve => server.close(() => resolve()))
  }
})

async function listen(handler: RequestListener): Promise<number> {
  const server = createServer(handler)
  servers.push(server)
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  return (server.address() as AddressInfo).port
}

/** Hardened Kovo launch flags (no sandbox: CI containers lack userns, same as the other tests/ui suites). */
function countingLauncher() {
  const counter = { launches: 0 }
  const launch = async (): Promise<PlaywrightBrowserLike> => {
    counter.launches += 1
    return await launchPlaywrightChromium<PlaywrightBrowserLike>(
      buildPlaywrightChromiumLaunchOptions({ insecureNoSandbox: true }),
    )
  }
  return { counter, launch }
}

interface ProxyHit {
  readonly url: string
  readonly cookie: string | undefined
}

/** A forward proxy that answers every absolute-form request itself and records what each context sent through it. */
async function recordingProxy(label: string) {
  const hits: ProxyHit[] = []
  const port = await listen((req: IncomingMessage, res) => {
    hits.push({ url: req.url ?? '', cookie: req.headers.cookie })
    const path = new URL(req.url ?? '/', 'http://app-a.test').pathname
    if (path === '/favicon.ico') return void res.writeHead(404).end()
    res.writeHead(200, {
      'content-type': 'text/html; charset=utf-8',
      ...(path === '/set' ? { 'set-cookie': `sid=${label}; Path=/` } : {}),
    })
    res.end(
      `<html><body data-proxy="${label}"><script>` +
        (path === '/set' ? `localStorage.setItem('owner', '${label}')` : '') +
        `</script></body></html>`,
    )
  })
  return { hits, port, server: `http://127.0.0.1:${port}` }
}

const hardened = (server: string) => ({
  ignoreHTTPSErrors: false as const,
  javaScriptEnabled: true,
  serviceWorkers: 'block' as const,
  proxy: { server },
})

const real = (context: PlaywrightContext) => context as unknown as BrowserContext

async function storageOf(context: BrowserContext, url: string) {
  const page = await context.newPage()
  await page.goto(url)
  const owner = await page.evaluate(() => localStorage.getItem('owner'))
  const via = await page.evaluate(() => document.body.dataset.proxy ?? null)
  return { owner, via, cookies: (await context.cookies()).map(c => `${c.name}=${c.value}`) }
}

describe('pooled Chromium: one process, isolated per-context proxy + storage', () => {
  assert.ok(existsSync(chromium.executablePath()), 'Playwright chromium is installed')

  test('each context routes through its own proxy; cookies / localStorage never cross contexts', async () => {
    const { counter, launch } = countingLauncher()
    const pool = new PooledChromium(launch)
    try {
      const a = await recordingProxy('A')
      const b = await recordingProxy('B')
      const contextA = real(await pool.newContext(hardened(a.server)))
      const seeded = await storageOf(contextA, 'http://app-a.test/set')
      assert.deepEqual(seeded, { owner: 'A', via: 'A', cookies: ['sid=A'] })
      // Same context keeps its own state (sanity: the jar is live, so an empty sibling jar below is meaningful).
      await storageOf(contextA, 'http://app-a.test/check')
      assert.equal(a.hits.at(-1)?.cookie, 'sid=A')

      const contextB = real(await pool.newContext(hardened(b.server)))
      const fresh = await storageOf(contextB, 'http://app-a.test/check')
      assert.deepEqual(fresh, { owner: null, via: 'B', cookies: [] }, 'B starts empty')
      assert.ok(b.hits.length > 0, 'B traffic reached B’s own proxy')
      assert.ok(
        b.hits.every(h => h.cookie === undefined),
        'B never sent A’s cookie',
      )
      assert.ok(a.hits.every(h => h.cookie === undefined || h.cookie === 'sid=A'))
      const aHits = a.hits.length

      // Concurrent contexts on the same process: each lands on its own proxy only.
      const c = await recordingProxy('C')
      const d = await recordingProxy('D')
      const [contextC, contextD] = await Promise.all([
        pool.newContext(hardened(c.server)),
        pool.newContext(hardened(d.server)),
      ])
      const [onC, onD] = await Promise.all([
        storageOf(real(contextC), 'http://app-a.test/set'),
        storageOf(real(contextD), 'http://app-a.test/check'),
      ])
      assert.deepEqual(onC, { owner: 'C', via: 'C', cookies: ['sid=C'] })
      assert.deepEqual(onD, { owner: null, via: 'D', cookies: [] })
      assert.equal(a.hits.length, aHits, 'no sibling traffic leaked onto A’s proxy')

      assert.equal(counter.launches, 1, 'four contexts, one Chromium launch')
      const process = contextA.browser()
      assert.ok(process)
      for (const ctx of [contextB, real(contextC), real(contextD)])
        assert.equal(ctx.browser(), process)
      for (const ctx of [contextA, contextB, real(contextC), real(contextD)]) await ctx.close()
    } finally {
      await pool.close()
    }
  })

  test('a crashed process is relaunched transparently; close() leaves nothing connected', async () => {
    const { counter, launch } = countingLauncher()
    const pool = new PooledChromium(launch)
    const proxy = await recordingProxy('R')
    const first = real(await pool.newContext(hardened(proxy.server)))
    const crashed = first.browser()
    assert.ok(crashed)
    await crashed.close() // out-of-band death of the pooled process
    assert.equal(crashed.isConnected(), false)
    const second = real(await pool.newContext(hardened(proxy.server)))
    assert.equal(counter.launches, 2, 'the dead process was replaced')
    assert.equal((await storageOf(second, 'http://app-a.test/check')).via, 'R')
    const live = second.browser()
    assert.ok(live)
    await pool.close()
    await pool.close()
    assert.equal(live.isConnected(), false, 'pool teardown closed the warm process')
  })
})

describe('ScopedBrowser visits reuse one pooled Chromium with a clean context each', () => {
  test('sequential + concurrent visits: one launch, zero storage / cookie carry-over', async () => {
    const target = await listen((req, res) => {
      const path = new URL(req.url ?? '/', 'http://127.0.0.1').pathname
      if (path === '/favicon.ico') return void res.writeHead(404).end()
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
      res.end(
        `<html><body><script>` +
          (path === '/set'
            ? `localStorage.setItem('visit_owner', '1'); document.cookie = 'js_owner=1; path=/'`
            : '') +
          `</script></body></html>`,
      )
    })
    const origin = `http://127.0.0.1:${target}`
    const grant: Grant = {
      origin,
      tier: 2,
      maxRpsPerOrigin: 1000,
      allowLocalLab: true,
      canRead: o => o === origin,
      audit: () => undefined,
    }
    await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, async () => {
      const { counter, launch } = countingLauncher()
      const browser = new ScopedBrowser(new SealedRunBroker({ rejectUnauthorized: false }), {
        launchBrowser: launch,
      })
      const visit = (pathAndQuery: string): Promise<BrowserVisitResult> =>
        browser.visitPage(
          {
            runId: null,
            universe: CANONICAL_LOGIN,
            requestGuard: UNGUARDED_REQUESTS,
            origin,
            pathAndQuery,
            timeoutMs: 8_000,
          },
          grant,
          AbortSignal.timeout(10_000),
        )
      try {
        const seeded = await visit('/set')
        assert.ok(
          seeded.localStorageKeys.includes('visit_owner'),
          'the seeding visit wrote storage',
        )
        assert.ok(seeded.cookieNames.includes('js_owner'), 'the seeding visit wrote a cookie')
        const later = [
          await visit('/check'),
          ...(await Promise.all([visit('/check'), visit('/set')])),
        ]
        const [check, concurrentCheck, concurrentSet] = later
        for (const clean of [check, concurrentCheck]) {
          assert.deepEqual(clean?.localStorageKeys, [], 'no localStorage carried over')
          assert.ok(!clean?.cookieNames.includes('js_owner'), 'no cookie carried over')
        }
        assert.ok(concurrentSet?.localStorageKeys.includes('visit_owner'))
        assert.equal(counter.launches, 1, 'four visits, one Chromium launch')
      } finally {
        await browser.close()
      }
    })
  })
})
