/**
 * Rung-1 (<5s, $0): a guarded WireTap visit (the render sweep's fence) never rotates a persona's broker session jar.
 *
 * Failure class: the broker stores a response's `Set-Cookie` into the dispatch's jar inside `executeHttp`, before the
 * WireTap consults the guard. A sweep visit (persona, default role, no session label) resolved to the persona's
 * run-scoped baseline jar, so a refused `Set-Cookie` had already rotated the jar every later principal hop of the run
 * reuses. A guarded visit's hops now bind no jar at all (`jarIsolation: 'isolated'`, no session / CSRF bind).
 *
 * Drives a REAL `RequestBroker` against a loopback twin; the unguarded control shows the same response does rotate the
 * jar, so the guarded arm (not the twin) is what keeps the jar intact.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, it, type TestContext } from 'node:test'
import {
  classifyBrowserHttpRequest,
  resolvePersonaForBrowserRequest,
} from '../src/server/boundary/browser/scoped-browser.ts'
import {
  HOP_LEASE_ONLY,
  interceptBrowserRequest,
  type WireTapRoute,
  type WireTapSite,
} from '../src/server/boundary/browser/wire-tap.ts'
import type { BrowserRequestGuard } from '../src/server/boundary/browser/wire-tap-request-guard.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ROTATED = 'rotatedsession0123456789'

async function twin(t: TestContext): Promise<string> {
  const server = createServer((req, res) => {
    req.resume()
    const path = new URL(req.url ?? '/', 'http://twin.local').pathname
    const rotate = path === '/welcome' ? { 'set-cookie': `sid=${ROTATED}; Path=/` } : {}
    const prime = path === '/prime' ? { 'set-cookie': 'theme=baselinetheme01; Path=/' } : {}
    res.writeHead(200, {
      'content-type': 'text/html',
      'cache-control': 'no-store',
      ...rotate,
      ...prime,
    })
    res.end('<html><body>hi</body></html>')
  })
  t.after(
    () =>
      new Promise<void>(resolve => {
        server.closeAllConnections()
        server.close(() => resolve())
      }),
  )
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`
}

function persona(origin: string): ResolvedPersona {
  return {
    id: 'p_bob',
    handle: 'bob',
    roleLabel: 'bob',
    tenantRef: 'org-b',
    privilege: 'member',
    originAllowlist: [origin],
    canaryMarkers: [],
    authKind: 'cookie',
    headerName: 'Cookie',
    secret: 'sessionid=bobvaultsession01',
  } as unknown as ResolvedPersona
}

async function rig(t: TestContext) {
  const origin = await twin(t)
  const p = persona(origin)
  const grant = makeLabGrant(origin, {
    tier: 3,
    personas: new Map([[p.handle, p]]),
  }) as unknown as Grant
  const broker = new RequestBroker({ rejectUnauthorized: false })
  const runId = `run-${randomUUID()}`
  // An earlier same-run principal hop opened the persona's run-scoped baseline jar.
  await broker.executeHttp(
    {
      origin,
      method: 'GET',
      pathAndQuery: '/prime',
      headers: {},
      persona: p.handle,
      runId,
      csrfBind: true,
    },
    grant,
    new AbortController().signal,
  )
  const jarCookies = () =>
    broker
      .sessionCookiesForBrowser({ persona: p.handle, runId }, origin, grant)
      .map(c => `${c.name}=${c.value}`)
  async function load(
    path: string,
    requestGuard: BrowserRequestGuard,
  ): Promise<'fulfilled' | 'aborted'> {
    let outcome: 'fulfilled' | 'aborted' | null = null
    const route: WireTapRoute = {
      request: () => ({
        url: () => `${origin}${path}`,
        method: () => 'GET',
        headers: (): Record<string, string> => ({}),
        postData: () => null,
        resourceType: () => 'document',
        isNavigationRequest: () => true,
        frame: () => ({ parentFrame: () => null }),
      }),
      abort: async () => void (outcome = 'aborted'),
      fulfill: async () => void (outcome = 'fulfilled'),
    }
    const site: WireTapSite = {
      broker,
      grant,
      tier: 3,
      allowLocalLab: true,
      assetScope: undefined,
      pageOrigin: origin,
      persona: p.handle,
      brokerScope: { runId },
      quiesceOf: HOP_LEASE_ONLY,
      requestGuard,
      secrets: [],
      timeoutMs: 4_000,
      signal: AbortSignal.timeout(4_000),
      xhrBodyBudget: { chars: 0 },
      onDenied: () => undefined,
      onRecord: () => undefined,
    }
    const context = { addInitScript: async () => undefined, route: async () => undefined }
    const deps = {
      classify: classifyBrowserHttpRequest,
      resolvePersona: resolvePersonaForBrowserRequest,
    }
    await interceptBrowserRequest(route, context, deps, site)
    assert.ok(outcome !== null, 'the WireTap settled the route')
    return outcome
  }
  return { jarCookies, load }
}

const sweepGuard: BrowserRequestGuard = {
  kind: 'guarded',
  consult: e => (e.setCookie || e.method !== 'GET' ? 'abort' : 'proceed'),
}

describe('guarded WireTap visit binds no broker session jar', () => {
  it('a refused Set-Cookie never rotates the persona run-scoped jar; the unguarded control does', async t => {
    const { jarCookies, load } = await rig(t)
    const baseline = jarCookies()
    assert.ok(
      baseline.includes('theme=baselinetheme01'),
      'precondition: the run-scoped baseline jar exists',
    )

    assert.equal(
      await load('/welcome', sweepGuard),
      'aborted',
      'the guard refused the jar-rotating response',
    )
    assert.deepEqual(jarCookies(), baseline, 'the refused response left the persona jar untouched')

    assert.equal(await load('/welcome', { kind: 'unguarded' }), 'fulfilled')
    assert.ok(
      jarCookies().includes(`sid=${ROTATED}`),
      'control: the same response rotates the jar when unguarded',
    )
  })

  it('a guarded visit still serves an admitted read (vault custody only, no jar write)', async t => {
    const { jarCookies, load } = await rig(t)
    const baseline = jarCookies()
    assert.equal(await load('/feed', sweepGuard), 'fulfilled')
    assert.deepEqual(jarCookies(), baseline)
  })
})
