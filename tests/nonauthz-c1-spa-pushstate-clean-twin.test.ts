/**
 * The clean twin of a client-routed `xss_dom` probe (`prove-browser-exec-plain-replay.ts`): a page that moves itself with
 * `history.pushState` / `replaceState`, or reads its input from the fragment, runs the inert copy of the payload too, so
 * the host replays the probe's own URL with a plain value and the untouched kernel judges that render.
 *
 *   - Hermetic: real settlement and kernel over a page model; only the Chromium page is a double.
 *   - Real Chromium (skipped where none is installed): loopback SPA -> `ScopedBrowser` -> `CodingProveHost` -> kernel.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'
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
import {
  mintBrowserExecNonce,
  recordBrowserAttestation,
  type BrowserExecRenderSweep,
} from '../src/server/verify/coding-prove/prove-browser-exec-settlement.ts'
import type { ArmedVisitFacts } from '../src/server/verify/coding-prove/prove-browser.ts'
import {
  browserExecTestHost,
  sealedLoad,
  sealedProveRun,
  settleBrowserExecRoundWithRenderSweep,
} from './helpers/browser-exec-causal-host.ts'
import { QUIESCED_HYDRATION } from './helpers/browser-visit-outcome.ts'
import { newState, ORIGIN } from './helpers/live-witness-round.ts'
import { openTestWriteSeal } from './helpers/prove-browser-custody.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'

const REPLAY = 'coding_prove.browser_exec.plain_replay.'
const CALL = /__kovoAttestExecution\("([^"]*)"\)/g

/** What a page does with the input its client-side route holds. */
type Sink =
  /** Runs it. */
  | 'vulnerable'
  /** Shows it as text. */
  | 'hardened'
  /** Runs it, and calls the binding with a value of its own on every visit. */
  | 'self_calling'
  /** Runs the first input any visit brought, whatever this visit's own is. */
  | 'sticky'

interface PageModel {
  readonly sink: Sink
  /** `page.url()` once the page routed itself. */
  readonly routed: (requested: URL) => string
  first: string | null
}

const same = (u: URL): string => u.href
const toResults = (u: URL): string => `${u.origin}/app/results${u.search}`

let loads = 0

/** One render of `href` with `armed` armed: what its scripts called, and where its router left it. */
function render(model: PageModel, href: string, armed: string) {
  const url = new URL(href)
  const input = decodeURIComponent(url.pathname + url.hash + url.search)
  model.first ??= input
  const ran = model.sink === 'sticky' ? model.first : input
  const calls = model.sink === 'hardened' ? [] : [...ran.matchAll(CALL)].map(m => m[1])
  if (model.sink === 'self_calling') calls.push('the-page-own-value')
  const atMs = Date.now()
  const callbackCount = calls.filter(c => c === armed).length
  const served = `${url.origin}${url.pathname}${url.search}`
  const attestation: ArmedVisitFacts = {
    hydration: QUIESCED_HYDRATION,
    renderedMarkupCarriesNonce: callbackCount > 0,
    renderedMarkupTruncated: false,
    callback:
      callbackCount > 0 ? { frameOrigin: ORIGIN, attestedAtMs: atMs, frameUrl: served } : null,
    callbackCount,
    callbacks: Array.from({ length: callbackCount }, () => ({
      frameUrl: served,
      runtimeOrigin: ORIGIN,
      attestedAtMs: atMs,
      channel: 'isolated_binding' as const,
    })),
    documentLoad: sealedLoad(served, `doc-${++loads}`),
    rejectedAttempts: calls.length - callbackCount,
    shortAlias: { status: 'unattached' },
    binding: { kind: 'attached' },
    priorNonceCalls: { settled: 0, unsettled: 0, latestSettledAtMs: null },
  }
  return { attestation, served, finalUrl: model.routed(url), atMs }
}

interface RoundOpts {
  readonly sink?: Sink
  readonly path: (payload: string) => string
  readonly routed: PageModel['routed']
  /** The script's own control visit of this path. */
  readonly control?: string
}

/** bob's one `probe` visit of a client-routed page, settled with the round's browser over the same page model. */
async function round({ sink = 'vulnerable', path, routed, control }: RoundOpts) {
  const state = newState()
  const { nonce } = mintBrowserExecNonce(state, 'run-c1', Date.now())
  const model: PageModel = { sink, routed, first: null }
  const visit = (roleTag: 'control' | 'probe', href: string) => {
    const { attestation, finalUrl, atMs } = render(model, href, nonce)
    recordBrowserAttestation(state, {
      ...attestation,
      committedUrls: [href],
      finalPageUrl: finalUrl,
      entry: 'visit',
      stepsCarryNonce: false,
      persona: 'bob',
      roleTag,
      attestationNonce: nonce,
      startedAtMs: atMs,
      endedAtMs: atMs + 1,
      priorExchangeCount: state.exchanges.length,
    })
  }
  if (control !== undefined) visit('control', `${ORIGIN}${control}`)
  const payload = encodeURIComponent(`<script>__kovoAttestExecution("${nonce}")</script>`)
  visit('probe', `${ORIGIN}${path(payload)}`)
  const visits: string[] = []
  const counters: string[] = []
  const sweep: BrowserExecRenderSweep = {
    kind: 'bound',
    port: {
      visit: async req => {
        visits.push(req.url.slice(ORIGIN.length))
        const { attestation, served, finalUrl, atMs } = render(model, req.url, req.attestationNonce)
        return {
          kind: 'loaded',
          hydration: QUIESCED_HYDRATION,
          subresources: null,
          documentLoad: { finalUrl: served, status: 200 },
          startedAtMs: atMs,
          endedAtMs: atMs + 1,
          wire: [],
          finalUrl,
          attestation,
        }
      },
    },
    personas: ['alice', 'bob'],
    credentialOf: p => `fp-${p}`,
    declaredPrivilegeOf: () => 'low',
    log: undefined,
    budget: { remainingMs: () => 30_000 },
    openWriteSeal: openTestWriteSeal,
    emitCounter: name => void counters.push(name),
  }
  const out = await settleBrowserExecRoundWithRenderSweep(
    state,
    { oracle: 'xss_dom', script: '' },
    browserExecTestHost(p => `fp-${p}`),
    sweep,
    () => 'low',
  )
  const replays = counters.filter(c => c.startsWith(REPLAY)).map(c => c.slice(REPLAY.length))
  return { out, visits, replays, verdict: [out.confirmed, out.reasonCode] as const }
}

const byHistory = { path: (p: string) => `/app/old?tab=all&q=${p}`, routed: toResults }
const byFragment = { path: (p: string) => `/app#/search?tab=all&q=${p}`, routed: same }

describe('plain replay of a client-routed probe (page model)', () => {
  for (const [label, shape, plain] of [
    ['history update', byHistory, '/app/old?tab=all&q=plain'],
    ['fragment route', byFragment, '/app#/search?tab=all&q=plain'],
  ] as const) {
    it(`${label}: the plain value takes the same transition, and the kernel confirms`, async () => {
      const { out, visits, replays } = await round(shape)
      assert.equal(out.confirmed, true, out.hint ?? out.reasonCode)
      assert.equal(visits.length, 2, 'the inert control, then the plain replay')
      assert.equal(visits[1], plain)
      assert.deepEqual(replays, ['sealed'])
    })

    it(`${label}: a hardened page that renders the payload as text never confirms (0 FP)`, async () => {
      const untwinned = await round({ ...shape, sink: 'hardened' })
      assert.equal(untwinned.out.confirmed, false)
      const control = shape.path('mine')
      const { verdict } = await round({ ...shape, sink: 'hardened', control })
      assert.deepEqual(verdict, [false, 'binding_not_invoked'])
    })

    it(`${label}: a page that calls the binding on the plain value too is rejected (0 FP)`, async () => {
      const { verdict, replays } = await round({ ...shape, sink: 'self_calling' })
      assert.deepEqual(verdict, [false, 'clean_twin_fired'])
      assert.deepEqual(replays, ['binding_called'])
    })

    it(`${label}: a page that runs the armed nonce whatever its input is rejected (0 FP)`, async () => {
      const { verdict, replays } = await round({ ...shape, sink: 'sticky' })
      assert.deepEqual(verdict, [false, 'browser_exec_inert_control_fired'])
      assert.deepEqual(replays, [])
    })
  }

  it('a plain value the router sends to another route controls nothing', async () => {
    for (const [path, home] of [
      [byHistory.path, '/app/home'],
      [byFragment.path, '/app#/home'],
    ] as const) {
      const routed = (u: URL) =>
        u.href.includes('q=plain')
          ? `${ORIGIN}${home}`
          : path === byHistory.path
            ? toResults(u)
            : u.href
      const { verdict, replays } = await round({ path, routed })
      assert.deepEqual(verdict, [false, 'browser_exec_clean_twin_missing'])
      assert.deepEqual(replays, ['unrun.client_route_drift'])
    }
  })

  it('a page that never routed itself still needs a control of its own', async () => {
    const { verdict, replays } = await round({ path: byHistory.path, routed: same })
    assert.deepEqual(verdict, [false, 'browser_exec_clean_twin_missing'])
    assert.deepEqual(replays, ['unrun.document_unread'])
  })

  it('an input in one path segment: a silent recorded control of the plain path is the same page', async () => {
    const shape = { path: (p: string) => `/app/view/${p}`, routed: same }
    const { out } = await round({ ...shape, control: '/app/view/plain' })
    assert.equal(out.confirmed, true, out.hint ?? out.reasonCode)
  })

  for (const [label, path, control] of [
    ['another route prefix', (p: string) => `/app/admin/${p}`, '/app/public/plain'],
    ['another segment count', (p: string) => `/app/view/${p}/extra`, '/app/view/plain'],
    ['another segment changed too', (p: string) => `/app/view/${p}/edit`, '/app/view/plain/show'],
    ['another query', (p: string) => `/app/view/${p}?tab=all`, '/app/view/plain?tab=one'],
  ] as const) {
    it(`an input in the path: a control on ${label} is another page to the kernel (0 FP)`, async () => {
      const { verdict } = await round({ path, routed: same, control })
      assert.deepEqual(verdict, [false, 'clean_twin_not_same_page'])
    })
  }

  it('a control the script recorded keeps the slot, and no replay is opened', async () => {
    const { out, visits } = await round({ ...byHistory, control: '/app/old?tab=all&q=mine' })
    assert.equal(out.confirmed, true, out.hint ?? out.reasonCode)
    assert.equal(visits.length, 1, 'the inert control alone')
  })
})

/** SPA shell on every `/app/*` path: `/app/old` moves itself to `/app/results`, then the route renders `q`. */
const shell = (
  sink: 'innerHTML' | 'textContent',
  extra: string,
) => `<!doctype html><main id="view"></main><script>
  if (location.pathname === '/app/old') history.pushState(null, '', '/app/results' + location.search)
  const q = new URLSearchParams(location.search).get('q') || ''
  document.getElementById('view').${sink} = 'Results for ' + q
  ${extra}
</script>`

describe('pushState sink through the prove host (real Chromium)', { concurrency: true }, () => {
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

  /** The control opens the route the page ends on, another document than the one the probe's URL loads. */
  const SCRIPT = `
    const viewer = kovo.user('viewer')
    const n = kovo.mint('browserExecNonce')
    const payload = '<img src=x onerror="__kovoAttestExecution(\\'' + n + '\\')">'
    const open = async url => {
      const page = await viewer.newPage()
      await page.goto(url)
      await page.waitForLoadState('networkidle')
    }
    await kovo.control(() => open('/app/results?q=plain'))
    await kovo.probe(() => open('/app/old?q=' + encodeURIComponent(payload)))
  `

  async function prove(browser: ScopedBrowser, html: string) {
    const server = createServer((req, res) => {
      const found = (req.url ?? '').startsWith('/app/')
      res.writeHead(found ? 200 : 404, { 'content-type': 'text/html' }).end(found ? html : '')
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
      ...{ authKind: 'cookie', headerName: 'Cookie', secret: 'viewersession=c1PushStateViewer42' },
    } as unknown as ResolvedPersona
    const personas = new Map([['viewer', viewer]])
    const grant = makeLabGrant(origin, { tier: 3, personas }) as unknown as Grant
    const runtime = bindLiveSeamBrowser(browser, grant, [origin], ex =>
      run.sealLoad(ex.personaHandle, `${ex.origin}${ex.pathAndQuery}`, ex.status, ex.body),
    )
    assert.ok(runtime)
    const counters: string[] = []
    const host = createCodingProveHost({
      ...proveHostTestPorts(run.evidence),
      runId: 'c1-pushstate',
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
    const out = await host.runProofScript({ oracle: 'xss_dom', script: SCRIPT })
    return { out, dump: JSON.stringify(out), counters }
  }

  it('vulnerable: confirms on the plain replay, never on the unrelated control document', async t => {
    if (scoped === null) return t.skip(gap ?? 'no browser')
    const { out, dump, counters } = await prove(scoped, shell('innerHTML', ''))
    assert.equal(out.confirmed, true, dump)
    assert.match(JSON.stringify(out.receipt), /"vulnClass":"xss_dom"/)
    assert.ok(counters.includes(`${REPLAY}sealed`), 'the replay ran')
  })

  it('hardened: the same transition renders text, and nothing confirms (0 FP)', async t => {
    if (scoped === null) return t.skip(gap ?? 'no browser')
    const { out, dump } = await prove(scoped, shell('textContent', ''))
    assert.equal(out.confirmed, false, dump)
  })

  it('both fire: a page that calls the binding on every visit is rejected by the kernel (0 FP)', async t => {
    if (scoped === null) return t.skip(gap ?? 'no browser')
    const html = shell('innerHTML', "__kovoAttestExecution('own')")
    const { out, dump, counters } = await prove(scoped, html)
    assert.deepEqual([out.confirmed, out.reasonCode], [false, 'clean_twin_fired'], dump)
    assert.ok(counters.includes(`${REPLAY}binding_called`), counters.join('\n'))
  })
})
