/**
 * Real-Chromium SPA hash-router `xss_dom` end-to-end loopback: `node:http` hash-router SPA -> the run's ONE
 * `ScopedBrowser` bound by production `bindLiveSeamBrowser` (real Chromium over a real `RequestBroker`) ->
 * `CodingProveHost` `user.newPage()` (the host resolves the round's mint handle inside the URL `#fragment`) ->
 * host C-8 execution attestation -> `settleBrowserExecRound` -> causal `browser_exec` -> the untouched kernel.
 *
 * The SPA's `#/search?q=` route renders the fragment-carried query. The vulnerable twin writes it through
 * `innerHTML` (a DOM execution sink): the host-minted sink nonce executes only in the probe visit -> confirms
 * `xss_dom`. The clean twin renders the same query through `textContent`: nothing executes -> rejects (0 FP).
 *
 * The run fact log is the `sealedProveRun` test fill of the broker WireTap (`tests/helpers/browser-exec-causal-host.ts`):
 * every browser document exchange the real broker served is recorded there under the id the browser binds.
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

type Sink = 'innerHTML' | 'textContent'

/** Hash-router SPA shell: `#/search?q=<text>` renders the decoded query through `sink`. */
function spaShell(sink: Sink): string {
  return `<!doctype html><html><body><main id="view">home</main><script>
  const view = document.getElementById('view')
  function route() {
    const [path, qs] = location.hash.slice(1).split('?')
    if (path !== '/search') return void (view.textContent = 'home')
    const q = new URLSearchParams(qs || '').get('q') || ''
    view.${sink} = 'Results for ' + q
  }
  addEventListener('hashchange', route)
  route()
</script></body></html>`
}

interface SpaApp {
  readonly origin: string
  close(): Promise<void>
}

async function startSpa(sink: Sink): Promise<SpaApp> {
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    const url = new URL(req.url ?? '/', 'http://spa.local')
    if (req.method === 'GET' && url.pathname === '/app/') {
      return void res
        .writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
        .end(spaShell(sink))
    }
    res.writeHead(404, { 'content-type': 'text/plain' }).end('not found')
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  return {
    origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    close: () =>
      new Promise<void>(resolve => {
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
    personas: new Map([[VIEWER, viewerPersona(app.origin)]]),
  }) as unknown as Grant
  const runtime = bindLiveSeamBrowser(scoped, grant, [app.origin], ex => {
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
    rendered.push(await page.locator('img').count())
  }
  await kovo.control(() => open('/app/#/search'))
  await kovo.probe(() => open('/app/#/search?q=' + encodeURIComponent(payload)))
  console.log('payload_elements', rendered.join(' '))
`

describe('browser_exec SPA hash-router xss_dom (real Chromium)', () => {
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

  test('vulnerable: location.hash rendered through innerHTML executes the probe nonce -> xss_dom confirms', async t => {
    if (gap) return t.skip(gap)
    const result = await run('innerHTML')
    const dump = JSON.stringify(result, null, 2)
    assert.equal(result.confirmed, true, dump)
    assert.match(JSON.stringify(result.receipt), /"vulnClass":"xss_dom"/, dump)
  })

  test('clean twin: location.hash rendered through textContent never executes (0 FP)', async t => {
    if (gap) return t.skip(gap)
    const result = await run('textContent')
    const dump = JSON.stringify(result, null, 2)
    assert.equal(result.confirmed, false, dump)
    // The kernel's causal primitive: the probe page never invoked the host C-8 binding with the armed nonce.
    assert.equal(result.reasonCode, 'binding_not_invoked', dump)
    assert.equal(
      consoleNotesOf(result)['payload_elements'],
      '0 0',
      'neither page built the payload element',
    )
  })
})
