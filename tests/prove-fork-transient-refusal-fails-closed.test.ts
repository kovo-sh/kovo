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
  admitProxiedHop,
  type BrowserRequestGuard,
} from '../src/server/boundary/browser/wire-tap-request-guard.ts'
import {
  createCrossSiteLoopbackProxy,
  createExactOriginLoopbackProxy,
} from '../src/server/boundary/egress/exact-origin-proxy.ts'
import type { EgressLoopbackProxy } from '../src/server/boundary/egress/gateway-types.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { PersonaAuthCustody } from '../src/server/boundary/transport/persona-auth-custody.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import {
  canonicalCrossSitePortOf,
  refusedCrossSiteHopOf,
} from '../src/server/verify/coding-prove/prove-fork-cross-site.ts'
import { runTwinForks } from '../src/server/verify/coding-prove/prove-fork-universe.ts'
import {
  buildProveHostCore,
  type ProveBrowserBinding,
} from '../src/server/verify/coding-prove/prove-host-core.ts'
import type { ProveForkRefusal } from '../src/server/verify/coding-prove/prove-host-ports.ts'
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

const RUN = 'fork-transient-refusal'
const ADMIN_ID = '6f0c1b52-3f0e-4c1a-9a55-0d2f3a7b1c01'
const BOB_ID = '6f0c1b52-3f0e-4c1a-9a55-0d2f3a7b1c02'
const BOB = `/api/users/${BOB_ID}`
const NOTE = '/api/notes/n-1'
const TRANSIENT = [
  'fork_volume_clone_failed',
  'pool_exhausted',
  'run_disposed',
  'disposed',
  'not_started',
  'db_discovery_incomplete',
  'db_sibling_discovery_gap',
  'fork_peers_unreachable',
] as const

/** The live target: it logs every write it serves; `/login` is a 2xx HTML page, anything else JSON. */
async function serveLive(t: TestContext) {
  const writes: string[] = []
  const server = createServer((req, res) => {
    req.resume()
    req.on('end', () => {
      if (req.method !== 'GET') writes.push(`${req.method} ${req.url}`)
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

/** A run whose lab refuses every checkout with `reason`, its broker already attesting bob's own id. */
async function labOf(t: TestContext, reason: ProveForkRefusal, browser?: ProveBrowserBinding) {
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
    forkUniverse: {
      kind: 'bound',
      port: { fork: async () => ({ kind: 'unavailable', reason }) },
    },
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
    ['twin_sibling', 'twin_sibling'],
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
    const proxy = await createExactOriginLoopbackProxy(new URL(origin), hop =>
      admitProxiedHop(guard, hop),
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

/** The three scoped-page transports of a proof round, each as the script that opens its page. */
const SCOPED_PAGES = [
  ['kovo.browser.visit', 'intra_tenant_rbac', `await kovo.browser.visit('bob', '/profile')`],
  [
    'kovo.browser.session',
    'intra_tenant_rbac',
    `await kovo.browser.session('bob', '/profile', [{ kind: 'click', selector: '#save' }])`,
  ],
  ['user.newPage', 'intra_tenant_rbac', `await kovo.user('bob').newPage()`],
  [
    'sealed arm render',
    'header_contract',
    `const canary = kovo.mint('redirectCanary')
     const at = next => kovo.http('bob', '/login?next=' + encodeURIComponent(next))
     kovo.bind({ variant: await at(canary + '/landing') })
     kovo.bind({ control: await at('/home') })`,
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
    const opened = await createCrossSiteLoopbackProxy(target, NO_UPSTREAMS, wsCookies, req.custody)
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
  const port = canonicalCrossSitePortOf(lab.core, state)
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
      const script = `await kovo.http('bob', '${BOB}', { method: 'PATCH', json: {} })`
      const host = createCodingProveHost(lab.opts)
      const out = await host.runProofScript({
        oracle: 'intra_tenant_rbac',
        script,
        timeoutMs: 4_000,
      })
      assert.match(JSON.stringify(out), /fork_scope_unsupported/)
      assert.deepEqual(lab.live.writes, [])
    })
  }

  it('engine_unforkable: twins run in order on fresh live state, and the write stays live', async t => {
    const lab = await labOf(t, 'engine_unforkable')
    assert.deepEqual(await runTwins(lab), ['live_fresh_state', 'live_fresh_state'])
    assert.deepEqual(lab.live.writes, [`POST ${NOTE}`, `POST ${NOTE}`])
  })
})

describe('a cross-site page passes the live-write guard at its proxy', () => {
  it('a write to a shared principal is severed unanswered and voids the round', async t => {
    const xs = await crossSiteRound(t, 'pool_exhausted')
    assert.equal(await xs.send('GET', BOB), 200)
    assert.equal(await xs.send('POST', NOTE), 200)
    assert.equal(refusedCrossSiteHopOf(xs.state), null)
    assert.equal(await xs.send('PATCH', BOB), null, 'no status a control could read as a denial')
    assert.deepEqual(xs.live.writes, [`POST ${NOTE}`])
    assert.match(String(refusedCrossSiteHopOf(xs.state)), /fork_scope_unsupported/)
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
        () => [],
      ),
    )
    const lab = await labOf(t, 'pool_exhausted', browser)
    const post = (path: string) => `
      const xs = await kovo.crossSite({ '/': \`<form method="POST" action="\${kovo.origin}${path}">
        </form><script>document.forms[0].submit()</script>\` })
      const arm = async () => { const page = await xs.newPage(); await page.goto(xs.origin) }
      await kovo.diff({ observe: () => kovo.http('bob', '/api/me'), control: arm, probe: arm })`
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
      const run = await runScopedPage(t, 'fork_peers_unreachable', BOB, page)
      assert.ok(run.answers.every(a => a === null))
      assert.deepEqual(run.writes, [])
      assert.equal(run.out.confirmed, false)
      // A page the script opened itself only sees its request fail; the other reads are the host's own evidence.
      if (page[0] !== 'user.newPage')
        assert.match(JSON.stringify(run.out), /fork_scope_unsupported/)
    })

    it(`${page[0]}: any other write, and a target that cannot fork, stay live`, async t => {
      const note = await runScopedPage(t, 'fork_peers_unreachable', NOTE, page)
      assert.ok(note.writes.includes(`PATCH ${NOTE}`) && note.answers.every(a => a === 200))
      const standing = await runScopedPage(t, 'engine_unforkable', BOB, page)
      assert.ok(standing.writes.includes(`PATCH ${BOB}`))
      assert.doesNotMatch(JSON.stringify(standing.out), /fork_scope_unsupported/)
    })
  }
})

describe('a read-only cross-site session admits reads alone', () => {
  it('POST, PUT, PATCH and DELETE are severed before the wire; GET and HEAD pass', async t => {
    const live = await serveLive(t)
    const proxy = await createCrossSiteLoopbackProxy(
      new URL(live.origin),
      NO_UPSTREAMS,
      { kind: 'unobserved' },
      { kind: 'read_only' },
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
