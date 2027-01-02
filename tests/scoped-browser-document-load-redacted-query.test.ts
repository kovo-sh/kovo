/**
 * Proof (P1 candidate 2, `redacted-key-join-mismatch`): `documentLoadOf` joins the RAW declared navigation target
 * (`pathname + search`) against the brokered exchange's `pathAndQuery`, which the broker projection already ran through
 * heuristic `redact()`. A top-level document whose query carries a credential-shaped key (`token=`, `code=`) is brokered
 * and tagged as the top-level navigation, yet its `documentLoad` should still be attested.
 *
 * Real Chromium -> WireTap -> real `RequestBroker` -> 127.0.0.1 app (same composition as
 * `scoped-browser-document-load-loopback.test.ts`). The clean twin (`/print?id=42`, no credential-shaped key) must
 * keep attesting.
 */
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
import { UNGUARDED_REQUESTS } from './helpers/unguarded-requests.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerExchangeResult, Grant } from '../src/server/boundary/transport/broker.ts'
import { bindLiveSeamBrowser } from '../src/server/engine/live-seam-browser.ts'
import { CANONICAL_LOGIN } from '../src/server/broker-session-isolation.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const page = (req: IncomingMessage, res: ServerResponse): void => {
  req.resume()
  res
    .writeHead(200, { 'content-type': 'text/html', 'cache-control': 'no-store' })
    .end('<!doctype html><html><body><p>ok</p></body></html>')
}

describe('documentLoad custody for a credential-shaped document query (real Chromium, loopback app)', () => {
  const server = createServer(page)
  const recorded: BrokerExchangeResult[] = []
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
    const grant = makeLabGrant(origin, { tier: 2 }) as unknown as Grant
    let n = 0
    runtime = bindLiveSeamBrowser(scoped, grant, [origin], ex => {
      recorded.push(ex)
      return `ex_${++n}`
    })
  })
  after(async () => {
    await scoped?.close()
    server.closeAllConnections()
    await new Promise<void>(resolve => server.close(() => resolve()))
  })

  const visit = async (path: string) => {
    if (!runtime) throw new Error('runtime unbound')
    recorded.length = 0
    return runtime.visitPage('anonymous', `${origin}${path}`, {
      universe: CANONICAL_LOGIN,
      requestGuard: UNGUARDED_REQUESTS,
      onCounter: () => undefined,
      timeoutMs: 15_000,
      signal: undefined,
    })
  }

  test('clean twin: a plain-query document attests its 200 documentLoad', async t => {
    if (gap) return t.skip(gap)
    const r = await visit('/print?id=42')
    assert.equal(r.documentLoad?.status, 200)
  })

  for (const path of ['/reset?token=abc123def456', '/cb?code=abcdef123456&state=xyz789']) {
    test(`a brokered top-level document at ${path} still attests its 200 documentLoad`, async t => {
      if (gap) return t.skip(gap)
      const r = await visit(path)
      assert.equal(
        r.finalUrl?.startsWith(`${origin}${path.split('?')[0]}`),
        true,
        'Chromium rendered it',
      )
      const docs = recorded.filter(e => e.status === 200 && e.method === 'GET')
      assert.equal(docs.length >= 1, true, 'the document was brokered')
      // Diagnostic: the broker's projected pathAndQuery the walk joins against.
      t.diagnostic(`brokered pathAndQuery: ${docs.map(e => e.pathAndQuery).join(', ')}`)
      assert.equal(r.documentLoad?.status, 200, `documentLoad unattested for ${path}`)
    })
  }
})
