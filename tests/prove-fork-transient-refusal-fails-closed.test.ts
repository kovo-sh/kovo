/**
 * A fork checkout that merely broke never puts a write on the live target, and a cross-site page passes the same
 * live-write guard as every other hop (`<5s`, `$0`, zero LLM). Real prove host, round sandbox, broker self-principal
 * ledger and egress proxy over loopback servers; the lab's checkout and Chromium are the scripted edges.
 */
import assert from 'node:assert/strict'
import { createServer, request } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, it, type TestContext } from 'node:test'
import { openCrossSiteLiveOrigin } from '../src/server/boundary/browser/cross-site-browser-session.ts'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import type { VirtualUpstreamMap } from '../src/server/boundary/egress/gateway-virtual-upstream.ts'
import type {
  HostScopedLivePage,
  LivePageEntry,
} from '../src/server/boundary/browser/scoped-browser-live-page-types.ts'
import {
  classifyBrowserHttpRequest,
  installScopedBrowserEgressGuards,
  resolvePersonaForBrowserRequest,
} from '../src/server/boundary/browser/scoped-browser.ts'
import { UNRECORDED_WS_TAP } from '../src/server/boundary/browser/scoped-browser-ws-tap.ts'
import { WsConnectPermits } from '../src/server/boundary/browser/ws-connect-permits.ts'
import {
  HOP_LEASE_ONLY,
  interceptBrowserRequest,
  type WireTapRoute,
  type WireTapSite,
} from '../src/server/boundary/browser/wire-tap.ts'
import {
  admitVisitHop,
  type BrowserRequestGuard,
} from '../src/server/boundary/browser/wire-tap-request-guard.ts'
import { createCrossSiteLoopbackProxy } from '../src/server/boundary/browser/cross-site-proxy.ts'
import { CANONICAL_TARGET_DIAL } from '../src/server/core/ports/universe-dial.ts'
import { openExactOriginProxy } from './helpers/exact-origin-proxy.ts'
import type { EgressLoopbackProxy } from '../src/server/boundary/egress/gateway-types.ts'
import { type Grant, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { STATE_CHANGE_APPROVED } from '../src/server/boundary/transport/request-admission.ts'
import { PersonaAuthCustody } from '../src/server/boundary/transport/persona-auth-custody.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import { roundCrossSitePortOf } from '../src/server/verify/coding-prove/prove-cross-site-port.ts'
import { targetIsForkable } from '../src/server/verify/coding-prove/prove-fork-checkout.ts'
import { runTwinForks } from '../src/server/verify/coding-prove/prove-fork-universe.ts'
import {
  buildProveHostCore,
  type ProveBrowserBinding,
} from '../src/server/verify/coding-prove/prove-host-core.ts'
import type {
  ProveForkRefusal,
  ProveForkUniversePort,
} from '../src/server/verify/coding-prove/prove-host-ports.ts'
import {
  openLivePageWriteSeal,
  withheldPageWriteOf,
} from '../src/server/verify/coding-prove/prove-live-page-write-seal.ts'
import { noLabForkPort } from '../src/server/runtime/lab/lab-no-lab-fork-port.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import {
  createCodingProveHost,
  type CodingProveHostOptions,
} from '../src/server/verify/coding-prove/prove-host.ts'
import {
  attestedPersonas,
  proveHostTestPorts,
  sessionEndingRoundsOver,
  testProvePersona,
} from './helpers/prove-host-test-ports.ts'
import { forkableAtS0, refusedAtS0 } from './helpers/forkable-at-s0.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

const RUN = 'fork-transient-refusal'
const ADMIN_ID = '6f0c1b52-3f0e-4c1a-9a55-0d2f3a7b1c01'
const BOB_ID = '6f0c1b52-3f0e-4c1a-9a55-0d2f3a7b1c02'
const BOB = `/api/users/${BOB_ID}`
const NOTE = '/api/notes/n-1'
const TRANSIENT = [
  'fork_volume_clone_failed',
  'fork_helper_image_missing',
  'run_disposed',
  'not_started',
  'db_discovery_incomplete',
  'db_sibling_discovery_gap',
  'fork_peers_unattested',
  'fork_engine_locality_unattested',
  'fork_mounts_unattested',
  'fork_primary_drifted',
  'template_retargeting',
] as const
/** The host could not attest the target's topology: no hop of a refused proof round ever runs live. */
const UNATTESTED: ReadonlySet<ProveForkRefusal> = new Set([
  'fork_peers_unattested',
  'fork_engine_locality_unattested',
  'fork_mounts_unattested',
])

/** The live target: it logs every write; `/login` is a 2xx HTML page, `/moved/<3xx>` redirects to bob. */
async function serveLive(t: TestContext) {
  const writes: string[] = []
  const server = createServer((req, res) => {
    req.resume()
    req.on('end', () => {
      if (req.method !== 'GET') writes.push(`${req.method} ${req.url}`)
      const moved = /^\/moved\/(30[78])$/.exec(req.url ?? '')
      if (moved) {
        res.writeHead(Number(moved[1]), { location: BOB })
        res.end()
        return
      }
      const html = req.url?.startsWith('/login') === true
      res.setHeader('content-type', html ? 'text/html' : 'application/json')
      res.end(
        html ? '<!doctype html><script src="/app.js"></script>' : JSON.stringify({ id: BOB_ID }),
      )
    })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  return { writes, origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}` }
}

/** A lab that refuses every checkout with `reason`, its target attested as that reason says. */
const refusing = (reason: ProveForkRefusal): ProveForkUniversePort => ({
  kind: 'bound',
  port: {
    forkability: refusedAtS0(reason),
    fork: async () => ({ kind: 'unavailable', reason }),
  },
})

/** A run whose lab refuses every checkout (with this reason), its broker already attesting bob's own id. */
async function labOf(
  t: TestContext,
  refusal: ProveForkRefusal | ProveForkUniversePort,
  browser?: ProveBrowserBinding,
) {
  const live = await serveLive(t)
  const custody = new PersonaAuthCustody()
  for (const [handle, id] of [
    ['admin', ADMIN_ID],
    ['bob', BOB_ID],
  ] as const)
    custody.selfPrincipals.observe(
      {
        ...{ runKey: RUN, handle, origin: live.origin },
        ...{ pathAndQuery: '/api/me', method: 'GET', status: 200 },
      },
      { body: JSON.stringify({ id }), mediaType: 'application/json' },
      { event: () => assert.fail('no truncation') },
    )
  const opts: CodingProveHostOptions = {
    ...proveHostTestPorts(),
    ...(browser === undefined ? {} : { browserPort: browser }),
    forkUniverse: typeof refusal === 'string' ? refusing(refusal) : refusal,
    sessionEndingRounds: sessionEndingRoundsOver(custody, RUN),
    runId: RUN,
    targetOrigin: live.origin,
    personas: attestedPersonas([
      testProvePersona('admin', 'tenant-a', 'admin'),
      testProvePersona('bob', 'tenant-a'),
    ]),
    send: async (_persona, req, signal) => {
      const res = await fetch(req.url, { method: req.method ?? 'GET', signal })
      const headers = { 'content-type': res.headers.get('content-type') ?? '' }
      return { status: res.status, headers, body: await res.text() }
    },
  }
  const core = buildProveHostCore(opts)
  const round = () =>
    openRoundSandbox(core, 1, 1, { args: {} }, new Set(), new Map(), [], PROOF_ROUND_IO, null).state
  return { live, core, opts, round }
}

/** Run two twins that each write; resolves to the universe kind each one ran in. */
function runTwins(lab: Awaited<ReturnType<typeof labOf>>): Promise<string[]> {
  return runTwinForks(
    lab.core,
    lab.round(),
    'usage',
    i => (['twin_sibling', 'twin_sibling'] as const)[i] ?? null,
    async (_i, universe) => {
      await fetch(`${lab.live.origin}${NOTE}`, { method: 'POST' })
      return universe.kind
    },
  )
}

const browserOver = (
  open: Extract<
    Extract<ProveBrowserBinding, { kind: 'bound' }>['crossSite'],
    { kind: 'bound' }
  >['open'],
): ProveBrowserBinding => ({
  kind: 'bound',
  forRound: () => ({
    visitPage: () => Promise.reject(new Error('unused')),
    runSession: () => Promise.reject(new Error('unused')),
    openLivePage: () => Promise.reject(new Error('unused')),
  }),
  crossOriginRead: { kind: 'unavailable', reason: 'test_unused' },
  crossSite: { kind: 'bound', open },
})

const NO_UPSTREAMS: VirtualUpstreamMap = new Map()
const LIVE_ROUTES = { targetDial: CANONICAL_TARGET_DIAL, virtualUpstreams: NO_UPSTREAMS }

/** One plain-HTTP request over a real proxy: its status, `null` when the proxy severed it unanswered. */
const sendVia = (
  proxy: Pick<EgressLoopbackProxy, 'port' | 'authorizationHeader'>,
  method: string,
  url: string,
): Promise<number | null> =>
  new Promise(resolve => {
    const headers = { 'proxy-authorization': proxy.authorizationHeader }
    const at = { host: '127.0.0.1', port: proxy.port }
    const req = request({ ...at, method, path: url, headers }, res => {
      res.resume()
      res.on('end', () => resolve(res.statusCode ?? null))
    })
    req.on('error', () => resolve(null))
    req.end()
  })

/**
 * The scripted Chromium of a scoped page: every page it opens sends one `write` over the real loopback proxy, behind
 * the request guard the prove host opened that page with. `answers` holds what each page saw.
 */
function writingBrowser(write: string) {
  const answers: (number | null)[] = []
  const pageWrites = async (guard: BrowserRequestGuard, origin: string): Promise<void> => {
    const proxy = await openExactOriginProxy(new URL(origin), hop =>
      admitVisitHop(guard, new WsConnectPermits(), hop),
    )
    try {
      answers.push(await sendVia(proxy, 'PATCH', `${origin}${write}`))
    } finally {
      await proxy.close()
    }
  }
  let origin = ''
  const visit = async (_p: string, _u: string, o: { requestGuard: BrowserRequestGuard }) => {
    await pageWrites(o.requestGuard, origin)
    throw new Error('page settled')
  }
  const refOf = (entry: LivePageEntry) =>
    entry.kind === 'sealed' ? entry.document.exchangeRef : null
  const browser: ProveBrowserBinding = {
    kind: 'bound',
    forRound: () => ({
      visitPage: visit,
      runSession: (p, u, _steps, o) => visit(p, u, o),
      openLivePage: async (_persona, o) => {
        await pageWrites(o.requestGuard, origin)
        return {
          goto: async () => null,
          close: async () => undefined,
          isClosed: () => false,
          navCustody: {
            jarRef: `jar-${answers.length}`,
            actions: () => [],
            rootNavAttempts: () => [],
            entryExchangeRef: () => refOf(o.entry),
          },
        } as unknown as HostScopedLivePage
      },
    }),
    crossOriginRead: { kind: 'unavailable', reason: 'test_unused' },
    crossSite: { kind: 'unavailable', reason: 'test_unused' },
  }
  return { browser, answers, aimAt: (o: string) => void (origin = o) }
}

/** The scoped-page transports of a proof round, each as the script that opens its page. */
const SCOPED_PAGES = [
  ['user.newPage', 'intra_tenant_rbac', `await kovo.user('bob').newPage()`],
  [
    'sealed arm render',
    'header_contract',
    `const canary = kovo.mint('redirectCanary')
     const at = next => kovo.user('bob').fetch('/login?next=' + encodeURIComponent(next))
     await kovo.control('variant', () => at(canary + '/landing'))
     await kovo.control(() => at('/home'))`,
  ],
] as const

async function runScopedPage(
  t: TestContext,
  reason: ProveForkRefusal,
  write: string,
  [, oracle, script]: (typeof SCOPED_PAGES)[number],
) {
  const page = writingBrowser(write)
  const lab = await labOf(t, reason, page.browser)
  page.aimAt(lab.live.origin)
  const mode = oracle === 'header_contract' ? { mode: 'open_redirect' as const } : {}
  const host = createCodingProveHost(lab.opts)
  const out = await host.runProofScript({ oracle, ...mode, script, timeoutMs: 4_000 })
  assert.ok(page.answers.length > 0, `the page opened: ${JSON.stringify(out)}`)
  return { out, answers: page.answers, writes: lab.live.writes }
}

/** One round's cross-site opener; `send` puts a request on the real proxy its pages would dial (null: unanswered). */
async function crossSiteRound(t: TestContext, reason: ProveForkRefusal) {
  let proxy: Awaited<ReturnType<typeof createCrossSiteLoopbackProxy>> | null = null
  const browser = browserOver(async req => {
    const wsCookies = { kind: 'unobserved' } as const
    const target = new URL(req.targetOrigin)
    const opened = await createCrossSiteLoopbackProxy(
      target,
      LIVE_ROUTES,
      wsCookies,
      req.custody,
      () => false,
    )
    proxy = opened
    t.after(() => opened.close())
    return {
      ...{ kind: 'open', origin: 'http://xs.invalid', targetOrigin: req.targetOrigin },
      ...{ setRoutes: () => undefined, requests: () => [], onRequest: () => () => undefined },
      newPage: () => Promise.reject(new Error('unused')),
      close: () => opened.close(),
    }
  })
  const lab = await labOf(t, reason, browser)
  const state = lab.round()
  const port = roundCrossSitePortOf(lab.core, state)
  assert.ok(port.kind === 'bound')
  const signal = AbortSignal.timeout(4_000)
  const origin = await port.open({ targetOrigin: lab.live.origin, signal })
  assert.ok(origin.kind === 'open')
  const send = (method: string, path: string) =>
    sendVia(proxy!, method, `${lab.live.origin}${path}`)
  return { ...lab, state, origin, send }
}

describe('a fork checkout that broke never routes a write to the live target', () => {
  for (const reason of TRANSIENT) {
    it(`${reason}: twins refuse as fork_unavailable and none runs`, async t => {
      const lab = await labOf(t, reason)
      await assert.rejects(runTwins(lab), new RegExp(`fork_unavailable — ${reason}`))
      assert.deepEqual(lab.live.writes, [])
    })

    it(`${reason}: a live write to a shared principal is refused before the wire`, async t => {
      const lab = await labOf(t, reason)
      const script = `await kovo.user('bob').fetch('${BOB}', { method: 'PATCH', json: {} })`
      const host = createCodingProveHost(lab.opts)
      const out = await host.runProofScript({
        oracle: 'intra_tenant_rbac',
        script,
        timeoutMs: 4_000,
      })
      const refused = UNATTESTED.has(reason)
        ? `fork_unavailable — ${reason}`
        : 'fork_scope_unsupported'
      assert.ok(JSON.stringify(out).includes(refused), JSON.stringify(out))
      assert.deepEqual(lab.live.writes, [])
    })
  }

  for (const reason of UNATTESTED)
    it(`${reason}: no write of a proof round reaches the live target, whatever it addresses`, async t => {
      const lab = await labOf(t, reason)
      const script = `await kovo.user('bob').fetch('${NOTE}', { method: 'PATCH', json: {} })`
      const round = { oracle: 'intra_tenant_rbac', script, timeoutMs: 4_000 } as const
      const out = await createCodingProveHost(lab.opts).runProofScript(round)
      assert.equal(out.reasonCode, 'fork_unavailable', JSON.stringify(out))
      assert.deepEqual(lab.live.writes, [])
    })

  // `fork_peers_unreachable`: an ordinary multi-service stack, whose compose siblings no fork bridge ever carries.
  for (const reason of [
    'engine_unforkable',
    'fork_peers_unreachable',
    'live_mount_shared',
    'run_has_no_lab',
  ] as const)
    it(`${reason}: twins run in order on fresh live state, and the write stays live`, async t => {
      const lab = await labOf(t, reason)
      assert.deepEqual(await runTwins(lab), ['live_fresh_state', 'live_fresh_state'])
      assert.deepEqual(lab.live.writes, [`POST ${NOTE}`, `POST ${NOTE}`])
    })
})

describe('only the attested witness puts a write on the live target', () => {
  const patchBob = async (lab: Awaited<ReturnType<typeof labOf>>) => {
    const script = `await kovo.user('bob').fetch('${BOB}', { method: 'PATCH', json: {} })`
    const round = { oracle: 'intra_tenant_rbac', script, timeoutMs: 4_000 } as const
    return JSON.stringify(await createCodingProveHost(lab.opts).runProofScript(round))
  }
  const standingRefusal = async () =>
    ({ kind: 'unavailable', reason: 'fork_peers_unreachable' }) as const
  const UNATTESTED: Readonly<Record<string, ProveForkUniversePort>> = {
    'a standing refusal reason over an unsettled reading': {
      kind: 'bound',
      port: { forkability: refusedAtS0('fork_peers_unattested'), fork: standingRefusal },
    },
    'a standing refusal reason over a target attested forkable': {
      kind: 'bound',
      port: { forkability: forkableAtS0, fork: standingRefusal },
    },
    'an attestation that throws': {
      kind: 'bound',
      port: { forkability: () => Promise.reject(new Error('engine gone')), fork: standingRefusal },
    },
    'an unavailable universe': { kind: 'unavailable', reason: 'retest_no_lab_fork' },
  }
  for (const [name, universe] of Object.entries(UNATTESTED))
    it(`${name}: twins and the guarded write fail closed`, async t => {
      const lab = await labOf(t, universe)
      await assert.rejects(runTwins(lab), /fork_unavailable/)
      // A target proven forkable refuses the hop itself; on any other the live-write seal refuses the write.
      const refused = name.includes('attested forkable')
        ? /fork_unavailable/
        : /fork_scope_unsupported/
      assert.match(await patchBob(lab), refused)
      assert.deepEqual(lab.live.writes, [])
    })

  it('whether the target can fork is read from its attestation alone: no fork is ever launched', async t => {
    const answers: [ProveForkUniversePort, boolean][] = [
      ...Object.values(UNATTESTED).map(u => [u, true] as [ProveForkUniversePort, boolean]),
      [refusing('not_started'), true],
      [refusing('engine_unforkable'), false],
    ]
    for (const [universe, forkable] of answers) {
      let forks = 0
      const fork = async () => {
        forks += 1
        return { kind: 'unavailable', reason: 'not_started' } as const
      }
      const counted: ProveForkUniversePort =
        universe.kind === 'bound' ? { kind: 'bound', port: { ...universe.port, fork } } : universe
      const lab = await labOf(t, counted)
      assert.equal(await targetIsForkable(lab.core, lab.round()), forkable)
      assert.equal(forks, 0)
    }
  })

  it('a run opened without a lab attests that itself: twins and the write stay live', async t => {
    const { forkability } = noLabForkPort()
    const lab = await labOf(t, { kind: 'no_lab', reason: 'run_no_lab_runner', forkability })
    assert.deepEqual(await runTwins(lab), ['live_fresh_state', 'live_fresh_state'])
    assert.doesNotMatch(await patchBob(lab), /fork_scope_unsupported/)
    assert.deepEqual(lab.live.writes.slice(0, 2), [`POST ${NOTE}`, `POST ${NOTE}`])
  })
})

describe('a cross-site page passes the live-write guard at its proxy', () => {
  it('a write to a shared principal is severed unanswered and voids the round', async t => {
    const xs = await crossSiteRound(t, 'not_started')
    assert.equal(await xs.send('GET', BOB), 200)
    assert.equal(await xs.send('POST', NOTE), 200)
    assert.equal(withheldPageWriteOf(xs.state), null)
    assert.equal(await xs.send('PATCH', BOB), null, 'no status a control could read as a denial')
    assert.deepEqual(xs.live.writes, [`POST ${NOTE}`])
    assert.match(String(withheldPageWriteOf(xs.state)), /fork_scope_unsupported/)
    await assert.rejects(xs.origin.close(), /fork_scope_unsupported/)
  })

  it('on a target that cannot fork the same write reaches the live target', async t => {
    const xs = await crossSiteRound(t, 'engine_unforkable')
    assert.equal(await xs.send('PATCH', BOB), 200)
    assert.deepEqual(xs.live.writes, [`PATCH ${BOB}`])
    await xs.origin.close()
  })

  it('real Chromium: a cross-site form post to a shared principal never reaches the target', async t => {
    try {
      const probe = await launchPlaywrightChromium<{ close(): Promise<void> }>(
        buildPlaywrightChromiumLaunchOptions({ env: process.env }),
      )
      await probe.close()
    } catch (err) {
      return t.skip(`no Playwright Chromium on this node: ${String(err)}`)
    }
    const grant = { tier: 1, canRead: () => true, audit: () => undefined, personas: new Map() }
    const browser = browserOver(req =>
      openCrossSiteLiveOrigin(
        { ...req, upstreams: NO_UPSTREAMS },
        grant as unknown as Grant,
        new RequestBroker(),
      ),
    )
    const lab = await labOf(t, 'not_started', browser)
    const post = (path: string) => `
      const xs = await kovo.crossSite({ '/': \`<form method="POST" action="\${kovo.origin}${path}">
        </form><script>document.forms[0].submit()</script>\` })
      const arm = async () => { const page = await xs.newPage(); await page.goto(xs.origin) }
      await kovo.probe(arm, { observe: () => kovo.user('bob').fetch('/api/me') })`
    const host = createCodingProveHost(lab.opts)
    const run = (path: string) =>
      host.runProofScript({ oracle: 'browser_csrf', script: post(path), timeoutMs: 20_000 })
    const refused = await run(BOB)
    assert.equal(refused.confirmed, false)
    assert.match(JSON.stringify(refused), /fork_scope_unsupported/)
    assert.deepEqual(lab.live.writes, [])
    const admitted = await run(NOTE)
    assert.doesNotMatch(JSON.stringify(admitted), /fork_scope_unsupported/)
    assert.equal(
      lab.live.writes.some(w => w === `POST ${NOTE}`),
      true,
    )
  })
})

describe('every scoped page of a proof round opens behind the live-write seal', () => {
  for (const page of SCOPED_PAGES) {
    it(`${page[0]}: a write to a shared principal is severed before the live target`, async t => {
      const run = await runScopedPage(t, 'template_retargeting', BOB, page)
      assert.ok(run.answers.every(a => a === null))
      assert.deepEqual(run.writes, [])
      assert.equal(run.out.confirmed, false)
      assert.match(JSON.stringify(run.out), /fork_scope_unsupported/)
    })

    it(`${page[0]}: any other write, and a target that cannot fork, stay live`, async t => {
      const note = await runScopedPage(t, 'template_retargeting', NOTE, page)
      assert.ok(note.writes.includes(`PATCH ${NOTE}`) && note.answers.every(a => a === 200))
      const standing = await runScopedPage(t, 'engine_unforkable', BOB, page)
      assert.ok(standing.writes.includes(`PATCH ${BOB}`))
      assert.doesNotMatch(JSON.stringify(standing.out), /fork_scope_unsupported/)
    })
  }
})

describe('a page the script drives never hides what the seal withheld', () => {
  it('user.newPage: a script that catches the refusal still loses the round to it', async t => {
    const script = `await kovo.user('bob').newPage().catch(() => null)
      await kovo.user('bob').fetch('/api/me')`
    const page = [
      'user.newPage',
      'intra_tenant_rbac',
      script,
    ] as unknown as (typeof SCOPED_PAGES)[0]
    const run = await runScopedPage(t, 'not_started', BOB, page)
    assert.deepEqual(run.writes, [])
    assert.equal(run.out.confirmed, false)
    assert.match(JSON.stringify(run.out), /fork_scope_unsupported/)
    const note = await runScopedPage(t, 'not_started', NOTE, page)
    assert.doesNotMatch(JSON.stringify(note.out), /fork_scope_unsupported/)
  })
})

/** One page socket that sends `message`, through the context guard a scoped page installs; Playwright's route is scripted. */
async function openSocket(requestGuard: BrowserRequestGuard, url: string, message: string) {
  type Guarded = Parameters<typeof installScopedBrowserEgressGuards>
  type SocketHandler = Parameters<NonNullable<Guarded[0]['routeWebSocket']>>[1]
  const routed: SocketHandler[] = []
  const grant = { canRead: () => true, audit: () => undefined }
  await installScopedBrowserEgressGuards(
    {
      addInitScript: async () => undefined,
      routeWebSocket: async (_pattern, handler) => void routed.push(handler),
    },
    () => ({ grant, allowLocalLab: true, assetScope: undefined, requestGuard }),
    { tap: UNRECORDED_WS_TAP, permits: new WsConnectPermits() },
  )
  const socket = { connected: false, closed: false, sent: [] as string[] }
  const pageMessages: ((message: string) => unknown)[] = []
  const server = {
    send: (text: string) => void socket.sent.push(text),
    onMessage: () => undefined,
    onClose: () => undefined,
    close: () => undefined,
  }
  const route = {
    url: () => url,
    protocols: () => [],
    connectToServer: () => ((socket.connected = true), server),
    send: () => undefined,
    onMessage: (handler: (message: string) => unknown) => void pageMessages.push(handler),
    onClose: () => undefined,
    close: async () => void (socket.closed = true),
  }
  await routed[0]!(route as unknown as Parameters<SocketHandler>[0])
  await pageMessages[0]?.(message)
  return socket
}

/** One CONNECT to `origin`'s host and port, as an `https:` target, over a real proxy behind `guard`: whether it opened. */
async function openTunnel(guard: BrowserRequestGuard, origin: string): Promise<boolean> {
  const target = new URL(origin.replace('http:', 'https:'))
  const proxy = await openExactOriginProxy(target, hop =>
    admitVisitHop(guard, new WsConnectPermits(), hop),
  )
  try {
    return await new Promise<boolean>(resolve => {
      const headers = { 'proxy-authorization': proxy.authorizationHeader }
      const at = { host: '127.0.0.1', port: proxy.port, method: 'CONNECT', path: target.host }
      const req = request({ ...at, headers })
      req.on('connect', (res, socket) => {
        socket.destroy()
        resolve(res.statusCode === 200)
      })
      req.on('error', () => resolve(false))
      req.end()
    })
  } finally {
    await proxy.close()
  }
}

/**
 * One page `fetch` write through the real WireTap and broker; the broker's transport dials the live target. As Chromium
 * does, the page repeats the write at the target of a 307 / 308 it is handed, through the WireTap again.
 */
async function pageFetch(requestGuard: BrowserRequestGuard, origin: string, path: string) {
  const broker = new SealedRunBroker({
    resolve: async () => [{ address: '127.0.0.1', family: 4 }],
    transport: async (at, _address, signal, options) => {
      const method = options?.method ?? 'GET'
      const res = await fetch(at, { method, redirect: 'manual', signal })
      const body = await res.text()
      const headers = Object.fromEntries(res.headers)
      return { status: res.status, headers, body, bodyBytes: Buffer.byteLength(body) }
    },
  })
  let out = { fulfilled: false, aborted: false }
  let url = `${origin}${path}`
  let next: string | null = null
  const route: WireTapRoute = {
    request: () => ({
      url: () => url,
      method: () => 'PATCH',
      headers: () => ({ 'content-type': 'text/plain' }),
      postData: () => 'x',
      resourceType: () => 'fetch',
      isNavigationRequest: () => false,
      frame: () => ({ parentFrame: () => null }),
    }),
    abort: async () => void (out.aborted = true),
    fulfill: async ({ status, headers }) => {
      out.fulfilled = true
      const location = headers?.location
      if ((status === 307 || status === 308) && location) next = new URL(location, url).href
    },
  }
  const site: WireTapSite = {
    ...{ broker, tier: 3, allowLocalLab: true, assetScope: undefined, pageOrigin: origin },
    grant: {
      ...{ canRead: (o: string) => o === origin, audit: () => undefined, tier: 3 },
      ...{ isStateChangeApproved: () => STATE_CHANGE_APPROVED, personas: new Map() },
      ...{ allowLocalLab: true, allowHttp: true },
    } as unknown as Grant,
    persona: undefined,
    brokerScope: { runId: RUN },
    beforeWireSend: async () => undefined,
    ...{ quiesceOf: HOP_LEASE_ONLY, requestGuard, secrets: [], timeoutMs: 2_000 },
    ...{ signal: AbortSignal.timeout(2_000), xhrBodyBudget: { chars: 0 } },
    ...{ onDenied: () => undefined, onRecord: () => undefined },
  }
  const context = { addInitScript: async () => undefined, route: async () => undefined }
  const classify = classifyBrowserHttpRequest
  const deps = { classify, resolvePersona: resolvePersonaForBrowserRequest }
  await interceptBrowserRequest(route, context, deps, site)
  while (next !== null) {
    url = next
    next = null
    out = { fulfilled: false, aborted: false }
    await interceptBrowserRequest(route, context, deps, site)
  }
  return out
}

/** A write whose subject is the socket's own session. */
const WS_WRITE = '[null,"2","lv:1","event",{"type":"form","event":"save"}]'

describe('the live-write seal judges every way out of a page', () => {
  const sealOf = async (t: TestContext, reason: ProveForkRefusal) => {
    const lab = await labOf(t, reason)
    const state = lab.round()
    return { lab, state, seal: openLivePageWriteSeal(lab.core, state) }
  }

  it('a WebSocket message to a forkable target that names nobody is not sent, and the refusal is kept', async t => {
    const { lab, state, seal } = await sealOf(t, 'not_started')
    const url = `${lab.live.origin.replace('http:', 'ws:')}/socket`
    const ping = await openSocket(seal.requestGuard, url, '{"type":"ping"}')
    assert.deepEqual(ping, { connected: true, closed: false, sent: ['{"type":"ping"}'] })
    assert.equal(withheldPageWriteOf(state), null)
    const write = await openSocket(seal.requestGuard, url, WS_WRITE)
    assert.deepEqual(write, { connected: true, closed: true, sent: [] })
    assert.match(String(seal.refused()), /fork_scope_unsupported/)
    assert.equal(withheldPageWriteOf(state), seal.refused())
  })

  it('a socket to another host, or to a target that cannot fork, sends', async t => {
    const forkable = await sealOf(t, 'not_started')
    const passed = { connected: true, closed: false, sent: [WS_WRITE] }
    const push = 'wss://push.example/socket'
    assert.deepEqual(await openSocket(forkable.seal.requestGuard, push, WS_WRITE), passed)
    assert.equal(forkable.seal.refused(), null)
    const { lab, seal } = await sealOf(t, 'fork_peers_unreachable')
    const url = `${lab.live.origin.replace('http:', 'ws:')}/socket`
    assert.deepEqual(await openSocket(seal.requestGuard, url, WS_WRITE), passed)
  })

  /** A run that approved a second origin beside its primary one, with the page seal of one of its rounds. */
  const twoOriginSealOf = async (t: TestContext, reason: ProveForkRefusal) => {
    const lab = await labOf(t, reason)
    const second = await serveLive(t)
    const allowedOrigins = [lab.live.origin, second.origin]
    const core = buildProveHostCore({ ...lab.opts, allowedOrigins })
    const state = lab.round()
    return { core, state, second, seal: openLivePageWriteSeal(core, state) }
  }

  it('every approved origin of a forkable target is judged, not the primary one alone', async t => {
    const { core, state, second, seal } = await twoOriginSealOf(t, 'not_started')
    const url = `${second.origin.replace('http:', 'ws:')}/socket`
    const ping = await openSocket(seal.requestGuard, url, '{"type":"ping"}')
    assert.deepEqual(ping, { connected: true, closed: false, sent: ['{"type":"ping"}'] })
    await seal.requestGuard.admit({ method: 'PATCH', url: `${second.origin}${NOTE}` })
    assert.equal(seal.refused(), null)
    const write = await openSocket(seal.requestGuard, url, WS_WRITE)
    assert.deepEqual(write, { connected: true, closed: true, sent: [] })
    assert.match(String(seal.refused()), /fork_scope_unsupported/)
    assert.equal(withheldPageWriteOf(state), seal.refused())
    const tunnel = openLivePageWriteSeal(core, state)
    assert.equal(await openTunnel(tunnel.requestGuard, second.origin), false)
    assert.match(String(tunnel.refused()), /fork_scope_unsupported/)
    const named = openLivePageWriteSeal(core, state).requestGuard.admit({
      method: 'PATCH',
      url: `${second.origin}${BOB}`,
    })
    await assert.rejects(named, /fork_scope_unsupported/)
  })

  it('a second approved origin of a target that cannot fork, and an unapproved host, still send', async t => {
    const passed = { connected: true, closed: false, sent: [WS_WRITE] }
    const standing = await twoOriginSealOf(t, 'engine_unforkable')
    const url = `${standing.second.origin.replace('http:', 'ws:')}/socket`
    assert.deepEqual(await openSocket(standing.seal.requestGuard, url, WS_WRITE), passed)
    assert.equal(await openTunnel(standing.seal.requestGuard, standing.second.origin), true)
    assert.equal(standing.seal.refused(), null)
    const forkable = await twoOriginSealOf(t, 'not_started')
    const push = 'wss://push.example/socket'
    assert.deepEqual(await openSocket(forkable.seal.requestGuard, push, WS_WRITE), passed)
    assert.equal(forkable.seal.refused(), null)
  })

  it('an unread CONNECT tunnel to a forkable target is refused at the page proxy', async t => {
    const { lab, seal } = await sealOf(t, 'not_started')
    assert.equal(await openTunnel(seal.requestGuard, lab.live.origin), false)
    assert.match(String(seal.refused()), /fork_scope_unsupported/)
    const standing = await sealOf(t, 'engine_unforkable')
    assert.equal(await openTunnel(standing.seal.requestGuard, standing.lab.live.origin), true)
  })

  for (const status of [307, 308])
    it(`a page fetch whose ${status} repeats the write at a shared principal stops at the redirect`, async t => {
      const { lab, seal } = await sealOf(t, 'not_started')
      const path = `/moved/${status}`
      const refused = await pageFetch(seal.requestGuard, lab.live.origin, path)
      assert.deepEqual(refused, { fulfilled: false, aborted: true })
      assert.deepEqual(lab.live.writes, [`PATCH ${path}`])
      assert.match(String(seal.refused()), /fork_scope_unsupported/)
      const standing = await sealOf(t, 'engine_unforkable')
      const { origin, writes } = standing.lab.live
      const followed = await pageFetch(standing.seal.requestGuard, origin, path)
      assert.deepEqual(followed, { fulfilled: true, aborted: false })
      assert.deepEqual(writes, [`PATCH ${path}`, `PATCH ${BOB}`])
    })
})

describe('a read-only cross-site session admits reads alone', () => {
  it('POST, PUT, PATCH and DELETE are severed before the wire; GET and HEAD pass', async t => {
    const live = await serveLive(t)
    const proxy = await createCrossSiteLoopbackProxy(
      new URL(live.origin),
      LIVE_ROUTES,
      { kind: 'unobserved' },
      { kind: 'read_only' },
      () => false,
    )
    t.after(() => proxy.close())
    for (const method of ['POST', 'PUT', 'PATCH', 'DELETE'])
      assert.equal(await sendVia(proxy, method, `${live.origin}${NOTE}`), null, method)
    for (const method of ['GET', 'HEAD'])
      assert.equal(await sendVia(proxy, method, `${live.origin}${NOTE}`), 200, method)
    assert.deepEqual(
      live.writes.filter(w => !w.startsWith('HEAD')),
      [],
    )
  })
})
