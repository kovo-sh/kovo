/**
 * A page visit that shows reflected script execution, on an app whose every page also posts JSON telemetry to a second
 * in-scope app (real Chromium, real broker, real prove host and kernel, 127.0.0.1 apps). When the second app's CORS
 * preflight does not permit that POST, the host never sends it, as a plain browser would not. No write can be lost, so
 * the visit stays the phase's request:
 *   - vulnerable search page: confirms, whether the telemetry is refused at its preflight or answered;
 *   - escaping twin: the same requests never confirm;
 *   - a permitted POST whose connection breaks after the app received it may have changed state: still fails closed;
 *   - so does one whose preflight got no answer at all: nothing says that a browser would not have sent it.
 * The refused POST never becomes the phase's armed probe write, and a nonce in its URL is still a breach: its preflight
 * showed the second app that URL.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { after, before, describe, test, type TestContext } from 'node:test'

import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import { withBrowserQuiesce } from '../src/server/boundary/browser/scoped-browser-grant.ts'
import { ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import { HOP_LEASE_ONLY } from '../src/server/boundary/browser/wire-tap.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { bindLiveSeamBrowser } from '../src/server/engine/live-seam-browser.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import type { ProveBrowserBinding } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { sealedProveRun } from './helpers/browser-exec-causal-host.ts'
import { consoleNotesOf } from './helpers/console-notes.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const VIEWER = 'viewer'
const SESSION = 'viewersession=refusedPreflightViewer42'

type Telemetry =
  | 'preflight_refused'
  | 'preflight_refused_url_echo'
  | 'preflight_refused_then_own_write'
  | 'preflight_broken'
  | 'answered'
  | 'connection_broken'
type Search = 'reflects' | 'escapes'

const escapeHtml = (text: string): string =>
  text.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('"', '&quot;')

/** The search page: it renders `q`, then marks itself ready once its telemetry POST settled either way. */
const searchPage = (q: string, collector: string, telemetry: Telemetry): string =>
  `<!doctype html><main>Results for ${q}</main><script>
  const ready = () => document.body.append(Object.assign(document.createElement('i'), { id: 'ready' }))
  const post = url => fetch(url, {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: '{"event":"view"}',
  }).catch(() => null)
  addEventListener('load', async () => {
    await post('${collector}/collect'${telemetry === 'preflight_refused_url_echo' ? ' + location.search' : ''})
    ${telemetry === 'preflight_refused_then_own_write' ? "await post('/viewed')" : ''}
    ready()
  })
</script>`

async function serveApps(t: TestContext, search: Search, telemetry: Telemetry) {
  const arrived: string[] = []
  const timeline: string[] = []
  const collector = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    arrived.push(req.method ?? '')
    timeline.push(`collector ${req.method}`)
    if (telemetry === 'preflight_broken') return void res.destroy()
    const cors = telemetry.startsWith('preflight_refused')
      ? {}
      : {
          'access-control-allow-origin': req.headers.origin ?? '',
          'access-control-allow-headers': 'content-type',
          'access-control-allow-credentials': 'true',
        }
    if (req.method === 'POST' && telemetry === 'connection_broken') return void res.destroy()
    res.writeHead(204, cors).end()
  })
  const app = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const url = new URL(req.url ?? '/', 'http://loopback')
    timeline.push(`app ${req.method}`)
    if (url.pathname === '/viewed') return void res.writeHead(204).end()
    if (url.pathname !== '/search') return void res.writeHead(404).end()
    const q = url.searchParams.get('q') ?? ''
    res
      .writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
      .end(searchPage(search === 'reflects' ? q : escapeHtml(q), collector.origin, telemetry))
  })
  return { origin: app.origin, collector: collector.origin, arrived, timeline }
}

const viewerPersona = (origin: string) =>
  ({
    ...{ id: VIEWER, handle: VIEWER, roleLabel: 'viewer', tenantRef: 'org-a' },
    ...{ privilege: 'member', originAllowlist: [origin], canaryMarkers: [] },
    ...{ authKind: 'cookie', headerName: 'Cookie', secret: SESSION },
  }) as unknown as ResolvedPersona

const SCRIPT = `
  const viewer = kovo.user('viewer')
  const n = kovo.mint('browserExecNonce')
  const payload = '<img src=x onerror="__kovoAttestExecution(\\'' + n + '\\')">'
  const rendered = []
  const open = async q => {
    const page = await viewer.newPage()
    await page.goto('/search?q=' + encodeURIComponent(q))
    await page.locator('#ready').waitFor({ state: 'attached' })
    rendered.push(await page.locator('img').count())
  }
  await kovo.control(() => open('shoes'))
  await kovo.probe(() => open(payload))
  console.log('payload_elements', rendered.join(' '))
`

describe('a reflected execution beside a telemetry write to a second app (real Chromium)', () => {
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
    scoped = new ScopedBrowser(new SealedRunBroker({ rejectUnauthorized: false }))
  })
  after(() => scoped?.close())

  async function prove(t: TestContext, search: Search, telemetry: Telemetry) {
    if (scoped === null) throw new Error('scoped browser unavailable')
    const apps = await serveApps(t, search, telemetry)
    const origins = [apps.origin, apps.collector]
    const run = sealedProveRun(async () => {
      throw new Error('this round makes no user.fetch hop')
    })
    const runId = `refused-preflight-${search}-${telemetry}`
    // Two approved origins, as a project with two seeds gives a run.
    const grant = makeLabGrant(apps.origin, {
      tier: 3,
      personas: new Map([[VIEWER, viewerPersona(apps.origin)]]),
      canRead: (o: string) => origins.includes(o),
      scopePolicy: { mode: 'ephemeral_lab', targetOrigins: origins, runId },
      isStateChangeApproved: () => ({ kind: 'approved' }),
    })
    const runtime = bindLiveSeamBrowser(scoped, grant, origins, ex =>
      run.sealLoad(ex.personaHandle, `${ex.origin}${ex.pathAndQuery}`, ex.status, ex.body),
    )
    if (runtime === null) throw new Error('scoped browser unbound')
    const browserPort: ProveBrowserBinding = {
      kind: 'bound',
      forRound: (_quiesceOf, universe) => withBrowserQuiesce(runtime, HOP_LEASE_ONLY, universe),
      crossOriginRead: { kind: 'unavailable', reason: 'test_unused' },
      crossSite: { kind: 'unavailable', reason: 'test_unused' },
    }
    const counters: string[] = []
    const host = createCodingProveHost({
      ...proveHostTestPorts(run.evidence),
      runId,
      targetOrigin: apps.origin,
      browserPort,
      personas: attestedPersonas([
        { id: VIEWER, tenant: 'org-a', role: 'viewer', authenticated: true, routingHeaders: {} },
      ]),
      send: run.send,
      onCounter: (name: string) => {
        counters.push(name)
        apps.timeline.push(name)
      },
    })
    const out = await host.runProofScript({ oracle: 'xss_reflected', script: SCRIPT })
    const count = (method: string) => apps.arrived.filter(m => m === method).length
    const brief = JSON.stringify({ out, arrived: apps.arrived, counters }, null, 2)
    return { out, count, brief, counters, timeline: apps.timeline }
  }

  test('vulnerable, telemetry answered: confirms', async t => {
    if (gap) return t.skip(gap)
    const { out, count, brief } = await prove(t, 'reflects', 'answered')
    assert.ok(count('POST') >= 2, brief)
    assert.equal(out.confirmed, true, brief)
  })

  test('vulnerable, telemetry refused at its preflight and never sent: confirms', async t => {
    if (gap) return t.skip(gap)
    const { out, brief } = await prove(t, 'reflects', 'preflight_refused')
    assert.equal(out.confirmed, true, brief)
  })

  for (const telemetry of ['answered', 'preflight_refused'] as const)
    test(`escaping twin, telemetry ${telemetry}: never confirms`, async t => {
      if (gap) return t.skip(gap)
      const { out, count, brief } = await prove(t, 'escapes', telemetry)
      assert.equal(out.confirmed, false, brief)
      if (telemetry === 'preflight_refused') assert.equal(count('POST'), 0, 'never sent')
      if (telemetry === 'answered')
        assert.equal(consoleNotesOf(out)['payload_elements'], '0 0', brief)
    })

  test('a permitted telemetry write that was received but never answered: fails closed', async t => {
    if (gap) return t.skip(gap)
    const { out, count, brief } = await prove(t, 'reflects', 'connection_broken')
    assert.ok(count('POST') >= 1, brief)
    assert.equal(out.confirmed, false, brief)
    assert.match(brief, /sent a POST page request that got no broker answer/)
  })

  test('a telemetry write whose preflight got no answer: fails closed', async t => {
    if (gap) return t.skip(gap)
    const { out, count, brief } = await prove(t, 'reflects', 'preflight_broken')
    assert.ok(count('OPTIONS') >= 1, brief)
    assert.equal(count('POST'), 0, 'never sent')
    assert.equal(out.confirmed, false, brief)
    assert.match(brief, /opened a page whose request the host refused to send/)
  })

  const BREACH = 'coding_prove.browser_exec.nonce_breach.uncommitted_hop_carried_nonce'
  test('a refused write whose URL carries the nonce is a breach; the same URL without it is none', async t => {
    if (gap) return t.skip(gap)
    const echoed = await prove(t, 'escapes', 'preflight_refused_url_echo')
    assert.equal(echoed.count('POST'), 0, 'never sent')
    assert.equal(echoed.counters.filter(c => c === BREACH).length, 1, echoed.brief)
    assert.equal(echoed.out.confirmed, false, echoed.brief)
    const plain = await prove(t, 'escapes', 'preflight_refused')
    assert.equal(plain.counters.includes(BREACH), false, plain.brief)
  })

  const ARMED = 'coding_prove.live_round.pre_probe_hook'
  test('a refused write never becomes the armed probe write: the page own write after it does', async t => {
    if (gap) return t.skip(gap)
    const alone = await prove(t, 'reflects', 'preflight_refused')
    assert.equal(alone.counters.includes(ARMED), false, alone.brief)
    const { timeline, brief } = await prove(t, 'reflects', 'preflight_refused_then_own_write')
    const steps = timeline.filter(e => [ARMED, 'collector OPTIONS', 'app POST'].includes(e))
    const armedAt = steps.flatMap((e, i) => (e === ARMED ? [i] : []))
    assert.ok(armedAt.length > 0, brief)
    // Armed once per round, between the refused write's preflight and the page's own write.
    for (const i of armedAt)
      assert.deepEqual(steps.slice(i - 1, i + 2), ['collector OPTIONS', ARMED, 'app POST'])
  })
})
