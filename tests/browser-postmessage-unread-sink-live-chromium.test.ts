/**
 * A page may post itself a value `JSON.stringify` refuses (a cycle, a `BigInt`). The sink hook cannot read it, and the
 * page must still get its message (real Chromium, real `ScopedBrowser.visitPage`, loopback app).
 */
import assert from 'node:assert/strict'
import { after, before, describe, it } from 'node:test'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import { ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { CANONICAL_LOGIN } from '../src/server/broker-session-isolation.ts'
import { UNGUARDED_REQUESTS } from './helpers/unguarded-requests.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const broker = new SealedRunBroker({ rejectUnauthorized: false })
let scoped: ScopedBrowser | null = null
let gap: string | null = null
before(async () => {
  try {
    const options = buildPlaywrightChromiumLaunchOptions({ env: process.env })
    await (await launchPlaywrightChromium<{ close(): Promise<void> }>(options)).close()
    scoped = new ScopedBrowser(broker)
  } catch (err) {
    gap = `no Playwright Chromium on this node: ${err instanceof Error ? err.message : String(err)}`
  }
})
after(async () => {
  await scoped?.close()
  await broker.closeTransport()
})

/** What the page posts to itself, and how many traces the sink hook keeps of it. */
const CASES: readonly [name: string, post: string, traces: number][] = [
  ['in a cycle', 'const m = { at: 1 }; m.self = m; window.postMessage(m, "*")', 0],
  ['beside a BigInt', 'window.postMessage({ at: 1n }, "*")', 0],
  ['in a plain object', 'window.postMessage({ at: 1 }, "*")', 1],
]

describe('a page that posts itself a message under the sink hook', () => {
  for (const [name, post, traces] of CASES) {
    it(`gets a value ${name}`, async t => {
      if (!scoped) return t.skip(gap ?? 'no browser')
      const { origin } = await listenDisposable(t, (_req, res) => {
        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
        res.end(`<!doctype html><title>waiting</title><script>
          addEventListener('message', m => { document.title = 'got ' + m.data.at })
          ${post}
        </script>`)
      })
      const visit = await scoped.visitPage(
        {
          ...{
            runId: null,
            universe: CANONICAL_LOGIN,
            requestGuard: UNGUARDED_REQUESTS,
            origin,
            pathAndQuery: '/',
          },
          enableSinkHook: true,
        },
        makeLabGrant(origin, { tier: 3 }) as unknown as Grant,
        AbortSignal.timeout(25_000),
      )
      assert.equal(visit.title, 'got 1')
      assert.equal(visit.domSinkTraces.filter(s => s.sink === 'postMessage').length, traces)
    })
  }
})
