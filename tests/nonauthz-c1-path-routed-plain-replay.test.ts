/**
 * The clean twin of a deep link whose query or path segment a client-side router renders on load, with no later URL change
 * (`prove-browser-exec-plain-replay.ts`). The page runs the inert copy of the payload too, so the host replays the
 * probe's URL with a plain value and the untouched kernel judges that render.
 *
 * Real Chromium (skipped where none is installed): loopback SPA -> `ScopedBrowser` -> `CodingProveHost` -> kernel.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it, type TestContext } from 'node:test'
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
import { sealedProveRun } from './helpers/browser-exec-causal-host.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'

const REPLAY = 'coding_prove.browser_exec.plain_replay.'
const WITHHELD = 'coding_prove.browser_exec.inert_twin.withheld_binding_called'

/** One shell for every `/app/*` path; its router renders the input of `/app/search?q=` or `/app/view/<input>` on load. */
const shell = (sink: 'innerHTML' | 'textContent', extra = '') => `<!doctype html>
<main id="view"></main><script>
  const [, , route, segment] = location.pathname.split('/')
  const q = route === 'view'
    ? decodeURIComponent(segment || '')
    : new URLSearchParams(location.search).get('q') || ''
  document.getElementById('view').${sink} = 'Results for ' + q
  ${extra}
</script>`

/** The `probe` arm opens `path` + the payload + `tail`, after a `control` visit of `control` when one is given. */
const scriptOf = (path: string, tail = '', control: string | null = null) => `
  const viewer = kovo.user('viewer')
  const n = kovo.mint('browserExecNonce')
  const payload = '<img src=x onerror="__kovoAttestExecution(\\'' + n + '\\')">'
  const open = async url => {
    const page = await viewer.newPage()
    await page.goto(url)
    await page.waitForLoadState('networkidle')
  }
  ${control === null ? '' : `await kovo.control(() => open('${control}'))`}
  await kovo.probe(() => open('${path}' + encodeURIComponent(payload) + '${tail}'))
`

const QUERY = '/app/search?tab=all&q='

describe('plain replay of a deep link rendered on load (real Chromium)', () => {
  const closers: (() => Promise<void>)[] = []
  let scoped: ScopedBrowser | null = null
  let gap: string | null = null

  before(async () => {
    try {
      const options = buildPlaywrightChromiumLaunchOptions({ env: process.env })
      const probe = await launchPlaywrightChromium<{ close(): Promise<void> }>(options)
      await probe.close()
    } catch (err) {
      gap = `no Playwright Chromium on this node: ${String(err)}`
      return
    }
    scoped = new ScopedBrowser(new RequestBroker({ rejectUnauthorized: false }))
  })
  after(async () => {
    await scoped?.close()
    for (const close of closers) await close()
  })

  async function prove(
    t: TestContext,
    html: string | ((url: URL) => string | null),
    script = scriptOf(QUERY),
  ) {
    if (scoped === null) {
      t.skip(gap ?? 'no browser')
      return null
    }
    const loads: string[] = []
    const server = createServer((req, res) => {
      const url = new URL(req.url ?? '/', 'http://app.test')
      const found = url.pathname.startsWith('/app/')
      if (found) loads.push(`${url.pathname}${url.search}`)
      const body = !found ? null : typeof html === 'string' ? html : html(url)
      res.writeHead(body === null ? 404 : 200, { 'content-type': 'text/html' }).end(body ?? '')
    })
    await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
    closers.push(
      () =>
        new Promise<void>(r => {
          server.closeAllConnections()
          server.close(() => r())
        }),
    )
    const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
    const run = sealedProveRun(async () => {
      throw new Error('the round makes no user.fetch hop')
    })
    const viewer = {
      ...{ id: 'viewer', handle: 'viewer', roleLabel: 'viewer', tenantRef: 'org-a' },
      ...{ privilege: 'member', originAllowlist: [origin], canaryMarkers: [] },
      ...{ authKind: 'cookie', headerName: 'Cookie', secret: 'viewersession=c1DeepLinkViewer42' },
    } as unknown as ResolvedPersona
    const personas = new Map([['viewer', viewer]])
    const grant = makeLabGrant(origin, { tier: 3, personas }) as unknown as Grant
    const runtime = bindLiveSeamBrowser(scoped, grant, [origin], ex =>
      run.sealLoad(ex.personaHandle, `${ex.origin}${ex.pathAndQuery}`, ex.status, ex.body),
    )
    assert.ok(runtime)
    const counters: string[] = []
    const host = createCodingProveHost({
      ...proveHostTestPorts(run.evidence),
      runId: 'c1-deep-link',
      targetOrigin: origin,
      browserPort: {
        kind: 'bound',
        forRound: (_quiesceOf, universe) => withBrowserQuiesce(runtime, HOP_LEASE_ONLY, universe),
        crossOriginRead: { kind: 'unavailable', reason: 'test_unused' },
        crossSite: { kind: 'unavailable', reason: 'test_unused' },
      },
      personas: attestedPersonas([
        { id: 'viewer', tenant: 'org-a', role: 'viewer', authenticated: true, routingHeaders: {} },
      ]),
      send: run.send,
      onCounter: name => void counters.push(name),
    })
    const out = await host.runProofScript({ oracle: 'xss_dom', script })
    const replays = counters.filter(c => c.startsWith(REPLAY)).map(c => c.slice(REPLAY.length))
    const verdict = [out.confirmed, out.reasonCode] as const
    return { out, verdict, dump: JSON.stringify(out), counters, replays, loads }
  }

  it('vulnerable: the plain value is silent on the same route, and the kernel confirms', async t => {
    const r = await prove(t, shell('innerHTML'))
    if (r === null) return
    assert.equal(r.out.confirmed, true, r.dump)
    assert.match(JSON.stringify(r.out.receipt), /"vulnClass":"xss_dom"/)
    assert.ok(r.counters.includes(WITHHELD), 'the page ran the inert copy too')
    assert.deepEqual([...new Set(r.replays)], ['sealed'])
    assert.equal(r.loads.at(-1), `${QUERY}plain`)
  })

  it('hardened: the router renders the input as text, and nothing confirms (0 FP)', async t => {
    const r = await prove(t, shell('textContent'))
    if (r === null) return
    assert.equal(r.out.confirmed, false, r.dump)
    assert.ok(!r.replays.includes('sealed'))
  })

  it('both fire: a page that calls the binding on the plain value too is rejected (0 FP)', async t => {
    const r = await prove(t, shell('innerHTML', "__kovoAttestExecution('own')"))
    if (r === null) return
    assert.deepEqual(r.verdict, [false, 'clean_twin_fired'], r.dump)
    assert.deepEqual(r.replays, ['binding_called'])
  })

  it('a page the server wrote the input into is no client route: it needs its own control', async t => {
    const r = await prove(t, url => `<!doctype html><main>${url.searchParams.get('q')}</main>`)
    if (r === null) return
    assert.deepEqual(r.verdict, [false, 'browser_exec_clean_twin_missing'], r.dump)
    assert.deepEqual(r.replays, ['unrun.server_rendered_input'])
  })

  const VIEW = '/app/view/'

  it('path input, vulnerable: the plain segment is silent in the same document, and the kernel confirms', async t => {
    const r = await prove(t, shell('innerHTML'), scriptOf(VIEW))
    if (r === null) return
    assert.equal(r.out.confirmed, true, r.dump)
    assert.ok(r.counters.includes(WITHHELD), 'the page ran the inert copy too')
    assert.deepEqual([...new Set(r.replays)], ['sealed'])
    assert.equal(r.loads.at(-1), `${VIEW}plain`)
  })

  it('path input, vulnerable: only the input segment is made plain', async t => {
    const r = await prove(t, shell('innerHTML'), scriptOf(VIEW, '/edit?tab=all'))
    if (r === null) return
    assert.equal(r.out.confirmed, true, r.dump)
    assert.equal(r.loads.at(-1), `${VIEW}plain/edit?tab=all`)
  })

  it('path input, hardened: the router renders the segment as text, and nothing confirms (0 FP)', async t => {
    const r = await prove(t, shell('textContent'), scriptOf(VIEW))
    if (r === null) return
    assert.equal(r.out.confirmed, false, r.dump)
    assert.ok(!r.replays.includes('sealed'))
  })

  it('path input, both fire: a page that calls the binding on the plain segment is rejected (0 FP)', async t => {
    const r = await prove(t, shell('innerHTML', "__kovoAttestExecution('own')"), scriptOf(VIEW))
    if (r === null) return
    assert.deepEqual(r.verdict, [false, 'clean_twin_fired'], r.dump)
    assert.deepEqual(r.replays, ['binding_called'])
  })

  it('path input: a server that sends another document for the plain segment proves no twin (0 FP)', async t => {
    const other = '<!doctype html><main>a static page</main>'
    const html = (url: URL) => (url.pathname === `${VIEW}plain` ? other : shell('innerHTML'))
    const r = await prove(t, html, scriptOf(VIEW))
    if (r === null) return
    assert.deepEqual(r.verdict, [false, 'clean_twin_not_same_page'], r.dump)
  })

  it('path input the server wrote into the page opens no replay (0 FP)', async t => {
    const html = (url: URL) =>
      `<!doctype html><main>${decodeURIComponent(url.pathname.slice(VIEW.length))}</main>`
    const r = await prove(t, html, scriptOf(VIEW))
    if (r === null) return
    assert.equal(r.out.confirmed, false, r.dump)
    assert.deepEqual(r.replays, ['unrun.server_rendered_input'])
  })

  it('an input in the path and the query opens no replay', async t => {
    const tail = "?q=' + encodeURIComponent(payload) + '"
    const r = await prove(t, shell('innerHTML'), scriptOf(VIEW, tail))
    if (r === null) return
    assert.deepEqual(r.verdict, [false, 'browser_exec_clean_twin_missing'], r.dump)
    assert.deepEqual(r.replays, ['unrun.input_in_document_path'])
  })

  for (const [label, path, tail, control] of [
    ['another route prefix', '/app/admin/', '', '/app/public/plain'],
    ['another segment count', VIEW, '/extra', `${VIEW}plain`],
  ] as const) {
    it(`path input: a silent control on ${label} is never the clean twin (0 FP)`, async t => {
      // One shell renders the third segment of every path, but the probe's own plain path is not served: the script's
      // control is the only silent render left.
      const page = shell('innerHTML').replace("route === 'view'", 'route')
      const html = (url: URL) => (url.pathname === `${path}plain${tail}` ? null : page)
      const r = await prove(t, html, scriptOf(path, tail, control))
      if (r === null) return
      // The host drops a live control off the probe's page; `kernel-browser-path-input-twin` pins the kernel's own reject.
      assert.deepEqual(r.verdict, [false, 'browser_exec_clean_twin_missing'], r.dump)
      assert.deepEqual(r.replays, ['unrun.document_off_page'])
    })
  }
})
