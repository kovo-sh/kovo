/**
 * Boundary browser, Surface #4c (<5s): an execution is attributed to the document that ran it, in the window that loaded
 * it, on a page that loads the scripts a visitor's would. Each case pairs what must attest with what must not.
 */
import assert from 'node:assert/strict'
import { createServer, type RequestListener, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, test, type TestContext } from 'node:test'

import { chromium, type Browser } from 'playwright-core'

import { CANONICAL_LOGIN } from '../src/server/broker-session-isolation.ts'
import {
  attachCdpWitnessBus,
  requiredHostCdpSession,
} from '../src/server/boundary/browser/browser-witness-cdp.ts'
import {
  attachCrossSiteCdpWitness,
  viewportPoint,
} from '../src/server/boundary/browser/cross-site-cdp-witness.ts'
import { committedUrlOf } from '../src/server/boundary/browser/frame-committed-url-tracker.ts'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import { NO_PRIOR_NONCES } from '../src/server/boundary/browser/scoped-browser-attestor.ts'
import type { ScopedLivePage } from '../src/server/boundary/browser/scoped-browser-live-page-types.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import type { ScopedBrowserRuntime } from '../src/server/boundary/browser/scoped-browser-grant.ts'
import {
  createHostExecutionAttestor,
  ScopedBrowser,
} from '../src/server/boundary/browser/scoped-browser.ts'
import { HOP_LEASE_ONLY } from '../src/server/boundary/browser/wire-tap.ts'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import { bindLiveSeamBrowser } from '../src/server/engine/live-seam-browser.ts'
import { callLongBinding, FakeCdpBrowserPage } from './helpers/scoped-browser-port-fake.ts'
import { UNGUARDED_REQUESTS } from './helpers/unguarded-requests.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
const APP = 'https://app-a.example'
const NONCE = 'boundaryWindowNonce0123456789abcdefABCD'
const FIRE = `__kovoAttestExecution("${NONCE}")`

describe('an execution is named by the document that ran it (C-65)', () => {
  const armed = async () => {
    const attestor = createHostExecutionAttestor({
      ...{ nonce: NONCE, expectedOrigin: APP, priorNonces: NO_PRIOR_NONCES, now: Date.now },
    })
    const fake = new FakeCdpBrowserPage({ url: `${APP}/spa`, securityOrigin: APP })
    await attestor.attachToPage(fake.page())
    const urls = () => attestor.frameBoundCallbacks().map(c => [c.frameUrl, c.routeUrl])
    return { attestor, fake, urls }
  }

  test('TP: a pushState route keeps the committed document, and the next document takes over', async () => {
    const { fake, urls } = await armed()
    fake.pushState('main', `${APP}/spa/items/7`)
    await callLongBinding(fake, 'main', NONCE)
    fake.navigate('main', `${APP}/next`, APP)
    await callLongBinding(fake, 'main', NONCE)
    assert.deepEqual(urls(), [
      [`${APP}/spa`, `${APP}/spa/items/7`],
      [`${APP}/next`, `${APP}/next`],
    ])
  })

  test('0 FP: a child frame that loaded its own document is never the page around it', async () => {
    const { fake, urls } = await armed()
    const child = { id: 'child', parentId: 'main', securityOrigin: APP }
    fake.addFrame({ ...child, url: `${APP}/uploads/a7.html` })
    fake.pushState('child', `${APP}/spa`)
    await callLongBinding(fake, 'child', NONCE)
    assert.deepEqual(urls(), [[`${APP}/uploads/a7.html`, `${APP}/spa`]])
  })

  test('TP: a frame the page fills with document.write is the document that wrote it', async () => {
    const { fake, urls } = await armed()
    fake.addFrame({ id: 'child', parentId: 'main', url: 'about:blank', securityOrigin: APP })
    fake.pushState('child', `${APP}/spa`)
    await callLongBinding(fake, 'child', NONCE)
    assert.deepEqual(urls(), [[`${APP}/spa`, `${APP}/spa`]])
  })

  test('0 FP: a call whose frame meanwhile holds another document names none', async () => {
    const record = { kind: 'committed', loaderId: 'L1', url: `${APP}/a` } as const
    assert.equal(committedUrlOf(record, { loaderId: 'L1', url: `${APP}/route` }), `${APP}/a`)
    assert.equal(committedUrlOf(record, { loaderId: 'L2', url: `${APP}/a` }), null)
    const { attestor, fake } = await armed()
    const release = fake.holdFrameTree()
    await callLongBinding(fake, 'main', NONCE)
    fake.navigate('main', `${APP}/next`, APP)
    release()
    await attestor.settleInFlight(AbortSignal.timeout(2_000))
    assert.equal(attestor.snapshot().callbackCount, 0)
    assert.equal(attestor.snapshot().rejectedAttempts, 1)
  })
})

const listen = async (server: Server): Promise<string> => {
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`
}
const doc = (body: string) => `<!doctype html><html><body>${body}</body></html>`
const requested: string[] = []

const cdnApp: RequestListener = (req, res) => {
  requested.push(req.url ?? '')
  res.writeHead(200, { 'content-type': 'text/javascript', 'access-control-allow-origin': '*' })
  if (req.url === '/main.js') return void res.end('import("./chunk.js").then(m => m.run())')
  if (req.url === '/chunk.js') return void res.end(`export const run = () => { ${FIRE} }`)
  res.end('document.title = "ran"')
}

describe('live pages and their windows (real Chromium, loopback apps)', () => {
  let cdn = ''
  let origin = ''
  const cdnServer = createServer(cdnApp)
  const server = createServer((req, res) => {
    res.writeHead(200, { 'content-type': 'text/html', 'cache-control': 'no-store' })
    const pages: Record<string, string> = {
      '/cdn': `<script type="module" src="${cdn}/main.js"></script>`,
      '/stray': `<script>const s = document.createElement('script'); s.src = '${cdn}/stray.js'; document.head.append(s)</script>`,
      '/moves': `<script src="${cdn}/lib.js"></script><script>location.href = 'http://app-b.invalid/out'</script>`,
      '/opener': '<a id="open" href="/feed" target="_blank" rel="opener">open</a>',
      '/isolated-opener': '<a id="open" href="/plain" target="_blank">open</a>',
      // Runs once the binding is there: which script of a popup's first document is early enough is a race under load.
      '/feed': `<script>const t = setInterval(() => {
        if (typeof __kovoAttestExecution !== 'function') return
        clearInterval(t); ${FIRE}; document.body.id = 'ran' }, 5)</script>`,
      '/self': `<a id="open" href="/plain" target="_blank" rel="opener">open</a><script>${FIRE}</script>`,
    }
    res.end(doc(pages[req.url ?? ''] ?? '<p id="p">plain</p>'))
  })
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
    cdn = await listen(cdnServer)
    origin = await listen(server)
    scoped = new ScopedBrowser(new RequestBroker({ rejectUnauthorized: false }))
    const viewer = {
      ...{ id: 'p_viewer', handle: 'viewer', roleLabel: 'viewer', tenantRef: 'org-a' },
      ...{ privilege: 'member', originAllowlist: [origin], canaryMarkers: [], authKind: 'cookie' },
      ...{ headerName: 'Cookie', secret: 'viewersession=boundaryWindowViewerSecret42' },
    } as unknown as ResolvedPersona
    const personas = new Map([['viewer', viewer]])
    const grant = makeLabGrant(origin, { tier: 3, personas }) as unknown as Grant
    runtime = bindLiveSeamBrowser(scoped, grant, [origin], () => 'ex')
  })
  after(async () => {
    await scoped?.close()
    server.closeAllConnections()
    cdnServer.closeAllConnections()
    if (gap !== null) return
    await new Promise<void>(resolve => server.close(() => resolve()))
    await new Promise<void>(resolve => cdnServer.close(() => resolve()))
  })

  const lease = async (t: TestContext, dialogNonces: readonly string[] = [NONCE]) => {
    if (gap !== null || runtime === null) return t.skip(gap ?? 'runtime unbound')
    const live = await runtime.openLivePage('viewer', {
      signal: new AbortController().signal,
      universe: CANONICAL_LOGIN,
      quiesceOf: HOP_LEASE_ONLY,
      requestGuard: UNGUARDED_REQUESTS,
      dialogNonces,
      entry: { kind: 'navigate' },
      jar: { jar: 'lease' },
    })
    t.after(() => live.close())
    const seal = async () => {
      const witness = live.navCustody.execWitness()
      return witness.kind === 'armed' ? await witness.seal() : assert.fail('lease must be armed')
    }
    return { live, seal }
  }

  test('TP: a CDN bundle hydrates the page, dynamic chunk included (C-66, C-67)', async t => {
    const opened = await lease(t)
    if (!opened) return
    await opened.live.goto(`${origin}/cdn`)
    await opened.live.waitForLoadState('networkidle')
    const snap = await opened.seal()
    assert.equal(snap.attestation.callbackCount, 1)
    assert.equal(snap.execution?.window.documents.at(-1)?.wire.finalUrl, `${origin}/cdn`)
  })

  test('0 FP: an unreferenced script of an origin no document names stays refused (C-67)', async t => {
    const opened = await lease(t)
    if (!opened) return
    await opened.live.goto(`${origin}/stray`)
    await opened.live.waitForLoadState('networkidle')
    assert.equal(requested.includes('/stray.js'), false)
  })

  test('a page with no armed nonce loads its CDN script without a host intervention (C-66)', async t => {
    const opened = await lease(t, [])
    if (!opened) return
    await opened.live.goto(`${origin}/moves`).catch(() => null)
    await opened.live.waitForLoadState('networkidle').catch(() => null)
    const [attempt] = opened.live.navCustody.rootNavAttempts()
    assert.equal(attempt?.denied.url, 'http://app-b.invalid/out')
    assert.equal(attempt.hostInterventionsBeforeNav, 0, JSON.stringify(attempt))
    assert.ok(requested.includes('/lib.js'))
  })

  const openPopup = async (live: ScopedLivePage) => {
    const [popup] = await Promise.all([live.waitForEvent('popup'), live.locator('#open').click()])
    await popup.waitForLoadState('load')
    return popup
  }

  test("TP: a popup's first document attests and is the document judged (C-69)", async t => {
    const opened = await lease(t)
    if (!opened) return
    await opened.live.goto(`${origin}/opener`)
    const popup = await openPopup(opened.live)
    await popup.locator('#ran').waitFor({ state: 'attached' })
    const { execution, windows } = await opened.seal()
    assert.equal(execution?.window.target, 'popup')
    assert.deepEqual(
      execution?.window.documents.map(d => [d.wire.finalUrl, d.wire.status]),
      [[`${origin}/feed`, 200]],
    )
    assert.deepEqual(execution?.window.committedUrls, [`${origin}/feed`])
    assert.deepEqual(
      windows[0]?.documents.map(d => d.wire.finalUrl),
      [`${origin}/opener`],
    )
  })

  test('TP: an execution before a popup was opened and closed stays on the root page (C-68, C-69)', async t => {
    const opened = await lease(t)
    if (!opened) return
    await opened.live.goto(`${origin}/self`)
    await (await openPopup(opened.live)).close()
    const { execution, attestation } = await opened.seal()
    assert.equal(attestation.callbackCount, 1)
    assert.equal(execution?.window.target, 'root')
    assert.equal(execution?.window.documents.at(-1)?.wire.finalUrl, `${origin}/self`)
  })

  test('0 FP: a silent noopener popup still loads and attests nothing (C-69)', async t => {
    const opened = await lease(t)
    if (!opened) return
    await opened.live.goto(`${origin}/isolated-opener`)
    const popup = await openPopup(opened.live)
    assert.equal(await popup.locator('#p').textContent(), 'plain')
    const snap = await opened.seal()
    assert.equal(snap.execution, null)
    assert.equal(snap.attestation.callbackCount, 0)
  })
})

describe('a framed control is hit where it is clicked, on scrolled pages too (N-B3-1)', () => {
  const button = '<button id="go" style="display:block;width:200px;height:40px">go</button>'
  const tall = '<div style="height:1500px"></div>'
  const cover = '<div style="position:fixed;inset:0;background:#fff"></div>'
  const server = createServer((req, res) => {
    const { port } = server.address() as AddressInfo
    const frame = `<iframe style="border:0;width:300px;height:200px;margin-left:30px" src="http://localhost:${port}/framed"></iframe>`
    res.writeHead(200, { 'content-type': 'text/html' })
    if (req.url === '/framed')
      return void res.end(doc(`${tall}${button}${tall}<script>scrollTo(0, 1450)</script>`))
    res.end(doc(tall + frame + tall + (req.url === '/covered' ? cover : '')))
  })
  let browser: Browser | null = null
  let gap: string | null = null
  before(async () => {
    try {
      // No resolver rules: the frame is `localhost`, another site than its `127.0.0.1` embedder.
      browser = await chromium.launch({ args: ['--site-per-process'] })
    } catch (err) {
      gap = `no Playwright Chromium on this node: ${err instanceof Error ? err.message : String(err)}`
    }
  })
  after(async () => {
    await browser?.close()
    server.closeAllConnections()
    if (server.listening) await new Promise<void>(resolve => server.close(() => resolve()))
  })

  const hitTest = async (path: string) => {
    const origin = server.listening
      ? `http://127.0.0.1:${(server.address() as AddressInfo).port}`
      : await listen(server)
    const context = await browser!.newContext()
    const page = await context.newPage()
    const session = await requiredHostCdpSession(context, page)
    const bus = await attachCdpWitnessBus(session, 'ctx-1', v => v, [])
    const witness = await attachCrossSiteCdpWitness(bus, { kind: 'unarmed' })
    await page.goto(`${origin}${path}`)
    await page.locator('iframe').scrollIntoViewIfNeeded()
    const box = await page.frames()[1]?.locator('#go').boundingBox()
    assert.ok(box)
    const hit = await witness.hitTest(viewportPoint(box.x + 50, box.y + 20))
    await context.close()
    return hit
  }

  test('TP: the button of a scrolled frame on a scrolled page', async t => {
    if (gap !== null) return t.skip(gap)
    const hit = await hitTest('/')
    assert.equal(hit.kind, 'hit', JSON.stringify(hit))
    if (hit.kind === 'hit')
      assert.deepEqual(hit.iframeComputed, { nodeName: 'BUTTON', elementId: 'go' })
  })

  test('0 FP: the same point under an opaque overlay of the page is a miss', async t => {
    if (gap !== null) return t.skip(gap)
    const hit = await hitTest('/covered')
    assert.deepEqual([hit.kind, hit.kind === 'miss' && hit.stage], ['miss', 'control'])
  })
})
