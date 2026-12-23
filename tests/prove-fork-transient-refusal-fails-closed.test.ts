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
import { createCrossSiteLoopbackProxy } from '../src/server/boundary/egress/exact-origin-proxy.ts'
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
const TRANSIENT = ['fork_volume_clone_failed', 'pool_exhausted', 'run_disposed'] as const

/** The live target: it logs every write it serves. */
async function serveLive(t: TestContext) {
  const writes: string[] = []
  const server = createServer((req, res) => {
    req.resume()
    req.on('end', () => {
      if (req.method !== 'GET') writes.push(`${req.method} ${req.url}`)
      res.setHeader('content-type', 'application/json')
      res.end(JSON.stringify({ id: BOB_ID }))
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
      return { status: res.status, headers: {}, body: await res.text() }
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
  const send = (method: string, path: string): Promise<number | null> =>
    new Promise(resolve => {
      const { port: at, authorizationHeader } = proxy!
      const headers = { 'proxy-authorization': authorizationHeader }
      const url = `${lab.live.origin}${path}`
      const req = request({ host: '127.0.0.1', port: at, method, path: url, headers }, res => {
        res.resume()
        res.on('end', () => resolve(res.statusCode ?? null))
      })
      req.on('error', () => resolve(null))
      req.end()
    })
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
