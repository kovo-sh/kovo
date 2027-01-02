/**
 * A page that forwards the postMessage canary in a value `JSON.stringify` refuses (a cycle, a `BigInt`) is valid for
 * `postMessage`, so the sink hook saw a value it could not read. The visit report must say so, never "no observed
 * effect" (real Chromium, real `ScopedBrowser.visitPage`, loopback app).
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

/** What the page does with the probe's message, and what the visit must report of it. */
const CASES: readonly [name: string, handle: string, triggered: boolean, detail: RegExp][] = [
  [
    'forwarded in a cycle',
    'const copy = { token: m.data.kovoCanary }; copy.self = copy; window.postMessage(copy, "*")',
    false,
    /could not be read/,
  ],
  [
    'forwarded beside a BigInt',
    'window.postMessage({ token: m.data.kovoCanary, at: 1n }, "*")',
    false,
    /could not be read/,
  ],
  [
    'forwarded in a plain object',
    'window.postMessage({ token: m.data.kovoCanary }, "*")',
    true,
    /1 new sink trace/,
  ],
  ['ignored', '', false, /no observed effect/],
]

describe('postMessage canary report', () => {
  for (const [name, handle, triggered, detail] of CASES) {
    it(`a canary ${name}`, async t => {
      if (!scoped) return t.skip(gap ?? 'no browser')
      const { origin } = await listenDisposable(t, (_req, res) => {
        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
        res.end(`<!doctype html><title>inbox</title><script>
          addEventListener('message', m => { if (m.data.type === 'kovo-probe') { ${handle} } })
        </script>`)
      })
      const visit = await scoped.visitPage(
        {
          ...{ runId: null, requestGuard: UNGUARDED_REQUESTS, origin, pathAndQuery: '/' },
          ...{ checkKind: 'postmessage', enableSinkHook: true },
        },
        makeLabGrant(origin, { tier: 3 }) as unknown as Grant,
        AbortSignal.timeout(25_000),
      )
      assert.equal(visit.canaryCheck.triggered, triggered)
      assert.match(visit.canaryCheck.detail ?? '', detail)
    })
  }
})
