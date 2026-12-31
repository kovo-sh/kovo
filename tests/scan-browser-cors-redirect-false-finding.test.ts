/**
 * A page that asks its own app, which redirects to a second app that never permits the read. A real browser refuses the
 * answer, so nothing runs: no `xss_dom` may confirm. The twin whose second app does permit it stays a real finding.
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
import { withBrowserQuiesce } from '../src/server/boundary/browser/scoped-browser-grant.ts'
import { HOP_LEASE_ONLY } from '../src/server/boundary/browser/wire-tap.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import { bindLiveSeamBrowser } from '../src/server/engine/live-seam-browser.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import type { ProveBrowserBinding } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { sealedProveRun } from './helpers/browser-exec-causal-host.ts'
import { consoleNotesOf } from './helpers/console-notes.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'

const VIEWER = 'viewer'
const SESSION = 'viewersession=spaHashRouterViewerSecret42'

type Sink = 'permitted' | 'not_permitted'

function spaShell(): string {
  return `<!doctype html><html><body><main id="view">home</main><script>
  const view = document.getElementById('view')
  const ready = () => document.body.append(Object.assign(document.createElement('i'), { id: 'ready' }))
  const q = new URLSearchParams((location.hash.split('?')[1]) || '').get('q') || ''
  fetch('/go?q=' + encodeURIComponent(q)).then(r => r.text())
    .then(html => { view.innerHTML = html }, () => { view.textContent = 'unavailable' }).then(ready)
</script></body></html>`
}

interface SpaApp {
  readonly origin: string
  readonly other: string
  close(): Promise<void>
}

async function startSpa(sink: Sink): Promise<SpaApp> {
  const echo = createServer((req, res) => {
    const q = new URL(req.url ?? '/', 'http://echo.local').searchParams.get('q') ?? ''
    const cors = sink === 'permitted' ? { 'access-control-allow-origin': '*' } : {}
    res.writeHead(200, { 'content-type': 'text/html', ...cors }).end('Results for ' + q)
  })
  await new Promise<void>(resolve => echo.listen(0, '127.0.0.1', resolve))
  const other = `http://127.0.0.1:${(echo.address() as AddressInfo).port}`
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    const url = new URL(req.url ?? '/', 'http://spa.local')
    if (req.method === 'GET' && url.pathname === '/app/') {
      return void res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' }).end(spaShell())
    }
    if (url.pathname === '/go')
      return void res.writeHead(302, { location: `${other}/echo${url.search}` }).end()
    res.writeHead(404, { 'content-type': 'text/plain' }).end('not found')
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  return {
    origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    other,
    close: () =>
      new Promise<void>(resolve => {
        echo.closeAllConnections()
        echo.close()
        server.closeAllConnections()
        server.close(() => resolve())
      }),
  }
}

const viewerPersona = (origin: string) =>
  ({
    id: VIEWER,
    handle: VIEWER,
    roleLabel: 'viewer',
    tenantRef: 'org-a',
    privilege: 'member',
    originAllowlist: [origin],
    canaryMarkers: [],
    authKind: 'cookie',
    headerName: 'Cookie',
    secret: SESSION,
  }) as unknown as ResolvedPersona

/** One prove host over the real `ScopedBrowser` (no `user.fetch` hop is used by the script). */
function hostFor(app: SpaApp, scoped: ScopedBrowser) {
  const run = sealedProveRun(async () => {
    throw new Error('the hash-router xss_dom round makes no user.fetch hop')
  })
  const grant = makeLabGrant(app.origin, {
    tier: 3,
    canRead: (o: string) => o === app.origin || o === app.other,
    personas: new Map([[VIEWER, viewerPersona(app.origin)]]),
  }) as unknown as Grant
  const runtime = bindLiveSeamBrowser(scoped, grant, [app.origin, app.other], ex => {
    const url = `${ex.origin}${ex.pathAndQuery}`
    return run.sealLoad(ex.personaHandle, url, ex.status, ex.body)
  })
  if (runtime === null) throw new Error('scoped browser unbound')
  const browserPort: ProveBrowserBinding = {
    kind: 'bound',
    forRound: (_quiesceOf, universe) => withBrowserQuiesce(runtime, HOP_LEASE_ONLY, universe),
    crossOriginRead: { kind: 'unavailable', reason: 'test_unused' },
    crossSite: { kind: 'unavailable', reason: 'test_unused' },
  }
  return createCodingProveHost({
    ...proveHostTestPorts(run.evidence),
    runId: 'spa-hash-router-xss-dom',
    targetOrigin: app.origin,
    browserPort,
    personas: attestedPersonas([
      { id: VIEWER, tenant: 'org-a', role: 'viewer', authenticated: true, routingHeaders: {} },
    ]),
    send: run.send,
  })
}

/** The same script for both twins: the probe carries the payload in the fragment, the control the bare route. */
const HASH_ROUTER_SCRIPT = `
  const viewer = kovo.user('viewer')
  const n = kovo.mint('browserExecNonce')
  const payload = '<img src=x onerror="__kovoAttestExecution(\\'' + n + '\\')">'
  const rendered = []
  const open = async url => {
    const page = await viewer.newPage()
    await page.goto(url)
    await page.locator('#ready').waitFor({ state: 'attached' })
    rendered.push(await page.locator('img').count())
  }
  await kovo.control(() => open('/app/#/search'))
  await kovo.probe(() => open('/app/#/search?q=' + encodeURIComponent(payload)))
  console.log('payload_elements', rendered.join(' '))
`

describe('xss_dom through a redirect to a second app (real Chromium)', () => {
  const apps: SpaApp[] = []
  let scoped: ScopedBrowser | null = null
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
    scoped = new ScopedBrowser(new RequestBroker({ rejectUnauthorized: false }))
  })
  after(async () => {
    await scoped?.close()
    for (const app of apps) await app.close()
  })

  async function run(sink: Sink) {
    const app = await startSpa(sink)
    apps.push(app)
    if (scoped === null) throw new Error('scoped browser unavailable')
    const host = hostFor(app, scoped)
    return host.runProofScript({ oracle: 'xss_dom', script: HASH_ROUTER_SCRIPT })
  }

  test('the second app permits the read: xss_dom confirms', async t => {
    if (gap) return t.skip(gap)
    const result = await run('permitted')
    assert.equal(result.confirmed, true, JSON.stringify(result, null, 2))
  })

  test('the second app never permits the read: nothing confirms', async t => {
    if (gap) return t.skip(gap)
    const result = await run('not_permitted')
    assert.equal(result.confirmed, false, JSON.stringify(result, null, 2))
    assert.equal(consoleNotesOf(result)['payload_elements'], '0 0')
  })
})
