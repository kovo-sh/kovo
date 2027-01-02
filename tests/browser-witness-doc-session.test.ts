/**
 * Document-load custody of a live page (`browser-session-hydration.ts` `DocumentNavigationLog`): every root document
 * stays recorded in wire order with its redirect chain, a `history.pushState` route is never a document, and an execution is judged on the document it ran in, not on the page's last one.
 */
import { CANONICAL_LOGIN } from '../src/server/broker-session-isolation.ts'
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, test } from 'node:test'

import {
  DocumentNavigationLog,
  PopupDocumentPool,
} from '../src/server/boundary/browser/browser-session-hydration.ts'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import { ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import type { ScopedBrowserRuntime } from '../src/server/boundary/browser/scoped-browser-grant.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import { bindLiveSeamBrowser } from '../src/server/engine/live-seam-browser.ts'
import { HOP_LEASE_ONLY } from '../src/server/boundary/browser/wire-tap.ts'
import { FEED, liveRound } from './helpers/live-witness-round.ts'
import { UNGUARDED_REQUESTS } from './helpers/unguarded-requests.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'
import { PLAIN_LIVE_PAGE } from './helpers/live-page-test-fakes.ts'

const APP = 'http://127.0.0.1:4100'

function newLog() {
  const log = new DocumentNavigationLog(t => t.replaceAll('s3cret', '[redacted]'))
  let clock = 0
  return {
    log,
    respond: (path: string, status = 200, redirect: string | null = null) =>
      log.noteResponse(responseAt(path, ++clock, status, redirect)),
  }
}

const responseAt = (
  path: string,
  respondedAtMs: number,
  status = 200,
  redirect: string | null = null,
) => ({
  ...{ url: `${APP}${path}`, status, exchangeRef: `ex:${path}`, respondedAtMs },
  redirect: redirect === null ? null : new URL(redirect, APP),
})

describe('ordered wire documents of a live page', () => {
  test('a later document never overwrites an earlier one, and a redirect chain keeps every hop', async () => {
    const { log, respond } = newLog()
    respond('/account', 302, '/login?t=s3cret')
    respond('/login?t=s3cret')
    respond('/feed')
    const [login, feed] = log.facts()
    assert.deepEqual(login?.wire, {
      url: `${APP}/account`,
      finalUrl: `${APP}/login?t=[redacted]`,
      status: 200,
      hops: [
        { url: `${APP}/account`, status: 302, exchangeId: 'ex:/account' },
        { url: `${APP}/login?t=[redacted]`, status: 200, exchangeId: 'ex:/login?t=s3cret' },
      ],
    })
    assert.equal(feed?.wire.hops.length, 1)
    assert.equal(log.facts().length, 2)
  })

  test('a redirect followed past the WireTap ends on its 3xx hop; a 204 target records nothing', async () => {
    const { log, respond } = newLog()
    respond('/a', 302, '/b')
    respond('/c')
    respond('/d', 302, '/e')
    respond('/e', 204)
    respond('/e')
    assert.deepEqual(
      log.facts().map(d => d.wire.hops.map(h => [h.url, h.status])),
      [[[`${APP}/a`, 302]], [[`${APP}/c`, 200]], [[`${APP}/e`, 200]]],
    )
  })
})

describe('a popup claims its own documents', () => {
  const poolOf = (...responses: Parameters<PopupDocumentPool['noteResponse']>[0][]) => {
    const pool = new PopupDocumentPool(t => t)
    for (const response of responses) pool.noteResponse(response)
    return pool
  }
  const hopsOf = (pool: PopupDocumentPool, path: string) =>
    pool.claim(`${APP}${path}`).map(d => d.wire.hops.map(h => [h.url, h.status]))

  test('by the URL it commits, redirect hops of interleaved popups included, once', () => {
    const pool = poolOf(responseAt('/a', 1, 302, '/b'), responseAt('/c', 2), responseAt('/b', 3))
    assert.deepEqual(hopsOf(pool, '/b#frag'), [
      [
        [`${APP}/a`, 302],
        [`${APP}/b`, 200],
      ],
    ])
    assert.deepEqual(hopsOf(pool, '/b'), [])
    assert.deepEqual(hopsOf(pool, '/c'), [[[`${APP}/c`, 200]]])
  })

  test('0 FP: two popups at one URL are ambiguous, and an unbrokered commit claims nothing', () => {
    const pool = poolOf(responseAt('/a', 1), responseAt('/a', 2))
    assert.deepEqual(hopsOf(pool, '/a'), [])
    assert.deepEqual(pool.claim('about:blank'), [])
  })
})

describe('the document an execution is judged on', () => {
  const movedOn = {
    url: new URL('/elsewhere', FEED).href,
    status: 200,
    exchangeRef: 'doc-later',
    redirect: null,
    respondedAtMs: Number.MAX_SAFE_INTEGER,
  }

  test('a page that moved on after executing still confirms against its own twin', async () => {
    const { out } = await liveRound('bob', 1, lease => lease.noteRootDocument(movedOn))
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })

  test('0 FP: an execution before the first answered document has no load to be judged on', async () => {
    const answeredLater = { ...movedOn, url: FEED }
    const { out } = await liveRound('bob', 1, lease => lease.noteRootDocument(answeredLater), {
      entryAnswered: false,
    })
    assert.equal(out.confirmed, false, JSON.stringify(out))
  })

  test('0 FP: the same page whose clean twin also fired never confirms', async () => {
    const { out } = await liveRound('bob', 1, lease => lease.noteRootDocument(movedOn), {
      twin: 'fired',
    })
    assert.equal(out.confirmed, false, JSON.stringify(out))
  })
})

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
const NONCE = 'docSessionNonce0123456789abcdefABCDEF'

function app(req: IncomingMessage, res: ServerResponse): void {
  req.resume()
  const send = (body: string): void =>
    void res
      .writeHead(200, { 'content-type': 'text/html', 'cache-control': 'no-store' })
      .end(`<!doctype html><html><body>${body}</body></html>`)
  if (req.url === '/old') return void res.writeHead(302, { location: '/spa' }).end()
  if (req.url === '/spa') return send('<script>history.pushState({}, "", "/spa/7")</script>')
  return send('<p>plain</p>')
}

describe('SPA routing over real Chromium (loopback app)', () => {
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
    const viewer = {
      id: 'p_viewer',
      handle: 'viewer',
      roleLabel: 'viewer',
      tenantRef: 'org-a',
      privilege: 'member',
      originAllowlist: [origin],
      canaryMarkers: [],
      authKind: 'cookie',
      headerName: 'Cookie',
      secret: 'viewersession=docSessionViewerSecret42',
    } as unknown as ResolvedPersona
    const grant = makeLabGrant(origin, {
      tier: 3,
      personas: new Map([['viewer', viewer]]),
    }) as unknown as Grant
    runtime = bindLiveSeamBrowser(scoped, grant, [origin], () => 'ex')
  })
  after(async () => {
    await scoped?.close()
    server.closeAllConnections()
    await new Promise<void>(resolve => server.close(() => resolve()))
  })

  test('a live page keeps both documents, the redirect hop, and no pushState route', async t => {
    if (gap !== null || runtime === null) return t.skip(gap ?? 'runtime unbound')
    const live = await runtime.openLivePage('viewer', {
      signal: new AbortController().signal,
      universe: CANONICAL_LOGIN,
      quiesceOf: HOP_LEASE_ONLY,
      requestGuard: UNGUARDED_REQUESTS,
      dialogNonces: () => [NONCE],
      entry: { kind: 'navigate' },
      jar: { jar: 'lease' },
      ...PLAIN_LIVE_PAGE,
    })
    try {
      await live.goto(`${origin}/old`)
      await live.goto(`${origin}/plain`)
      const witness = live.navCustody.execWitness()
      if (witness.kind !== 'armed') return assert.fail('lease must be armed')
      const [root] = (await witness.seal()).windows
      const [spa, plain, ...rest] = root?.documents ?? []
      assert.deepEqual(
        spa?.wire.hops.map(h => [h.url, h.status]),
        [
          [`${origin}/old`, 302],
          [`${origin}/spa`, 200],
        ],
      )
      assert.deepEqual(root?.committedUrls, [`${origin}/spa`, `${origin}/plain`])
      assert.equal(plain?.wire.finalUrl, `${origin}/plain`)
      assert.deepEqual(rest, [])
    } finally {
      await live.close()
    }
  })
})
