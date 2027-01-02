/**
 * Rung-1 (<5s) paired loopback tests of the render sweep, local-lab `Secure` cookies, pre-write twins and the explore
 * persona lane, over the real WireTap seam, `RequestBroker`, `PersonaAuthManager` and prove host core:
 *   (a) a sweep renders a page that answers `Set-Cookie` and leaves the persona's live jar unrotated (an unguarded visit
 *       of the same page rotates it); a mutating subrequest still aborts before the wire;
 *   (b) a plain-HTTP lab app's `Secure` session cookie survives a JSON sign-in and rides the broker's jar; a public
 *       plain-HTTP origin, a `__Host-` cookie and a sign-in outside the lab grant keep the browser's rule;
 *   (c) pre-write twins are keyed by `(viewer, url)`: no viewer reads another's;
 *   (d) a forkable explore round's canonical plane sends as the same lane as an unforkable one; prove seats stay out.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, describe, it, type TestContext } from 'node:test'

import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import type {
  ScopedBrowserRuntime,
  ScopedBrowserVisitOptions,
} from '../src/server/boundary/browser/scoped-browser-grant.ts'
import { wireTapDeps } from '../src/server/boundary/browser/scoped-browser-request-policy.ts'
import { UNGUARDED_REQUESTS } from './helpers/unguarded-requests.ts'
import {
  HOP_LEASE_ONLY,
  interceptBrowserRequest,
  type WireTapRoute,
  type WireTapSite,
} from '../src/server/boundary/browser/wire-tap.ts'
import { secureCookieRidesTo } from '../src/server/boundary/custody/lab-cookie-origin.ts'
import { createProjectPersona, type ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { Grant, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { Store } from '../src/server/store.ts'
import { scopedRenderSweepPort } from '../src/server/verify/coding-prove/prove-browser-render-sweep-port.ts'
import {
  capturePrewriteTwins,
  sweepCrossPrincipalRenders,
  type RenderSweepHost,
} from '../src/server/verify/coding-prove/prove-browser-render-sweep.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import { buildProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { sendablePersonasOf } from '../src/server/verify/coding-prove/prove-host-persona-sessions.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { CANONICAL_LOGIN } from '../src/server/broker-session-isolation.ts'
import { QUIESCED_HYDRATION } from './helpers/browser-visit-outcome.ts'
import { sealedLoad } from './helpers/browser-exec-causal-host.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { unexpectedRuntimeLivePage } from './helpers/live-page-test-fakes.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { storeAsPublicProject } from './helpers/legacy-lab-scope.ts'
import { withEnv } from './helpers/with-env.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { succeeded } from './helpers/sign-in-result.ts'
import { roundVisitsOf } from './helpers/rendered-live-page.ts'

const RUN_ID = 'run-stage2-cf04'
const HANDLE = '__KOVO_MINT_cf04__'
const SESSION = 'cf04-lab-session-0123456789abcdef'
const HOST_COOKIE = 'cf04-host-cookie-0123456789abcdef'

/** `/feed` refreshes a CSRF cookie on every `GET`; `/login` answers a JSON sign-in with a `Secure` session cookie. */
const seen: { readonly key: string; readonly cookie: string }[] = []
const server = createServer((req: IncomingMessage, res: ServerResponse) => {
  req.resume()
  const key = `${req.method} ${req.url}`
  seen.push({ key, cookie: req.headers.cookie ?? '' })
  if (key === 'POST /login') {
    const cookies = [
      `sid=${SESSION}; Path=/; HttpOnly; Secure; SameSite=Lax`,
      `__Host-csrf=${HOST_COOKIE}; Path=/; Secure`,
    ]
    res.writeHead(200, { 'content-type': 'application/json', 'set-cookie': cookies })
    return void res.end('{"ok":true}')
  }
  res.writeHead(200, {
    'content-type': 'text/html',
    ...(req.url === '/feed' || req.url === '/inbox'
      ? { 'set-cookie': 'csrf=refreshed-0123456789; Path=/' }
      : {}),
  })
  const who = req.url === '/' && req.headers.cookie?.includes(`sid=${SESSION}`) ? 'bob' : 'feed'
  res.end(`<html><body>${who}</body></html>`)
})
let port = 0
let origin = ''
before(async () => {
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  port = (server.address() as AddressInfo).port
  origin = `http://127.0.0.1:${port}`
})
after(() => {
  server.closeAllConnections()
  return new Promise<void>(r => server.close(() => r()))
})

const vaultPersona = (id: string, at: string): ResolvedPersona =>
  ({
    id,
    handle: id,
    roleLabel: 'member',
    tenantRef: `tenant-${id}`,
    originAllowlist: [at],
    canaryMarkers: [],
    authKind: 'cookie',
    headerName: 'Cookie',
    secret: `vault=${id}-0123456789abcdef`,
  }) as unknown as ResolvedPersona

const grantAt = (at: string, extra: Partial<Grant> = {}): Grant => ({
  origin: at,
  tier: 3,
  maxRpsPerOrigin: 1000,
  personas: new Map(['bob', 'carol'].map(id => [id, vaultPersona(id, at)])),
  canRead: o => o === at,
  audit: () => undefined,
  isStateChangeApproved: () => ({ kind: 'approved' as const }),
  ...extra,
})

/** One page request of `persona` through the real WireTap seam; `null` = the WireTap aborted it. */
async function tapped(
  broker: RequestBroker,
  persona: string,
  method: string,
  url: string,
  opts: ScopedBrowserVisitOptions,
): Promise<string | null> {
  let body: string | null = null
  const resourceType = method === 'GET' ? 'document' : 'fetch'
  const route: WireTapRoute = {
    request: () => ({
      url: () => url,
      method: () => method,
      headers: () => ({}),
      postData: () => (method === 'GET' ? null : '{}'),
      resourceType: () => resourceType,
      isNavigationRequest: () => method === 'GET',
      frame: () => ({ parentFrame: () => null }),
    }),
    abort: async () => undefined,
    fulfill: async init => void (body = String(init.body ?? '')),
  }
  const site: WireTapSite = {
    broker,
    grant: grantAt(origin),
    tier: 3,
    allowLocalLab: true,
    assetScope: undefined,
    pageOrigin: origin,
    persona,
    brokerScope: { runId: RUN_ID },
    beforeWireSend: async () => undefined,
    quiesceOf: HOP_LEASE_ONLY,
    requestGuard: opts.requestGuard,
    secrets: [],
    timeoutMs: 2_000,
    signal: AbortSignal.timeout(2_000),
    xhrBodyBudget: { chars: 0 },
    onDenied: () => undefined,
    onRecord: () => undefined,
  }
  const context = { addInitScript: async () => undefined, route: async () => undefined }
  await interceptBrowserRequest(route, context, wireTapDeps, site)
  return body
}

/** A loopback browser runtime: `/inbox` also fires a mark-read POST from the page. */
function runtimeOver(broker: RequestBroker): ScopedBrowserRuntime {
  let loads = 0
  return {
    openLivePage: unexpectedRuntimeLivePage,
    async visitPage(persona, url, opts) {
      const html = await tapped(broker, persona ?? '', 'GET', url, opts)
      if (html === null) throw new Error('document aborted')
      if (url.endsWith('/inbox'))
        await tapped(broker, persona ?? '', 'POST', `${origin}/read`, opts)
      opts.signal?.throwIfAborted()
      return {
        status: 200,
        finalUrl: url,
        title: '',
        domText: html,
        domHtml: html,
        domHtmlTruncated: false,
        exchangesOmitted: 0,
        exchanges: [],
        console: [],
        steps: [],
        c8Attested: false,
        hydration: QUIESCED_HYDRATION,
        c8Attestation: {
          verified: false,
          callbackCount: 0,
          rejectedAttempts: 0,
          frameOrigin: null,
          attestedAtMs: null,
          callbacks: [],
          shortAlias: { status: 'intact' },
          binding: { kind: 'attached' },
          priorNonceCalls: { settled: 0, unsettled: 0, latestSettledAtMs: null },
        },
        documentLoad: sealedLoad(url, `doc-${++loads}`),
      }
    },
  }
}

let seq = 0
function exchange(actorPersona: string, method: string, path: string): RecordedProveExchange {
  const write = method !== 'GET'
  const body = write ? '{"text":"x"}' : undefined
  return {
    exchangeId: `ex-${++seq}`,
    seq,
    origin,
    method,
    path,
    pathAndQuery: path,
    query: {},
    rawRequestUrl: `${origin}${path}`,
    rawRequestHeaders: {},
    rawRequestBody: body,
    requestHeaders: write ? { 'content-type': 'application/json' } : {},
    requestBody: body,
    requestJson: write ? { text: 'x' } : undefined,
    status: write ? 201 : 200,
    responseHeaders: {},
    responseBody: '',
    responseJson: undefined,
    actorPersona,
    actorTenant: null,
    actorRole: null,
    credentialFingerprint: `fp-${actorPersona}`,
    usedHandles: write ? [HANDLE] : [],
  }
}

function sweepHost(broker: RequestBroker, exchanges: RecordedProveExchange[]) {
  const counters: string[] = []
  const emitCounter = (name: string) => void counters.push(name)
  const host: RenderSweepHost = {
    exchanges,
    personas: ['alice', 'bob', 'carol'],
    credentialOf: p => `fp-${p}`,
    declaredPrivilegeOf: () => 'low',
    port: scopedRenderSweepPort(
      roundVisitsOf(runtimeOver(broker)),
      new AbortController().signal,
      emitCounter,
    ),
    log: undefined,
    budget: { remainingMs: () => 5_000 },
    attestationNonce: 'cf04-sweep-nonce-0123456789',
    emitCounter,
  }
  const activations = () =>
    counters.filter(c => c === 'coding_prove.browser_render_sweep.candidates_visited').length
  return { host, counters, activations }
}

const jarOf = (broker: RequestBroker, persona: string) =>
  broker.sessionCookiesForBrowser({ persona, runId: RUN_ID }, origin).map(c => c.name)

const sweepAfterWrite = async (
  host: RenderSweepHost & { readonly exchanges: RecordedProveExchange[] },
  twins: Awaited<ReturnType<typeof capturePrewriteTwins>>,
) => {
  const write = exchange('alice', 'POST', '/comments')
  host.exchanges.push(write)
  const at = { exchangeId: write.exchangeId, handle: HANDLE, completedAtMs: Date.now() }
  const out = await sweepCrossPrincipalRenders(host, at, twins, new Map())
  assert.equal(out.kind, 'swept')
  return out.kind === 'swept' ? out.candidates : []
}

describe('(a) an isolated render sweep renders on through Set-Cookie', () => {
  it('pairs a cookie-refreshing page with its pre-write twin and never rotates the live jar', async () => {
    const broker = new SealedRunBroker()
    const exchanges = [exchange('bob', 'GET', '/feed')]
    const { host, activations } = sweepHost(broker, exchanges)
    const candidates = await sweepAfterWrite(
      { ...host, exchanges },
      await capturePrewriteTwins(host, 'alice', 'POST /comments'),
    )
    assert.equal(candidates.find(c => c.kind === 'paired')?.probe.url, `${origin}/feed`)
    assert.ok(activations() > 0)
    assert.deepEqual(jarOf(broker, 'bob'), [], 'the sweep hop bound no session jar')
    // Control: the same page on an unguarded visit does rotate the persona's jar.
    await tapped(broker, 'bob', 'GET', `${origin}/feed`, {
      universe: CANONICAL_LOGIN,
      requestGuard: UNGUARDED_REQUESTS,
      onCounter: () => undefined,
      signal: undefined,
    })
    assert.deepEqual(jarOf(broker, 'bob'), ['csrf'])
  })

  it('clean twin: a page that also mutates still aborts before the wire', async () => {
    seen.length = 0
    const broker = new SealedRunBroker()
    const exchanges = [exchange('bob', 'GET', '/inbox')]
    const { host, counters } = sweepHost(broker, exchanges)
    const candidates = await sweepAfterWrite({ ...host, exchanges }, null)
    const inbox = candidates.find(c => c.kind === 'inconclusive')
    assert.equal(inbox?.kind === 'inconclusive' && inbox.reason, 'wire_unsafe_method')
    assert.ok(counters.includes('coding_prove.browser_render_sweep.wire_refused'))
    assert.ok(!seen.some(h => h.key === 'POST /read'))
  })
})

/** A JSON sign-in of a real `PersonaAuthManager` against the loopback app, reached as the lab service `app`. */
async function jsonSignIn(t: TestContext, labAtSignIn: boolean) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-cf04-'))
  const storage = new Store(dir)
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const at = `http://app:${port}`
  const { id: projectId } = storage.createProject({
    requestId: randomUUID(),
    name: 'cf04',
    seeds: [at],
  })
  const persona = createProjectPersona(storage, {
    requestId: randomUUID(),
    projectId,
    handle: 'bob',
    roleLabel: 'member',
    originAllowlist: [at],
    authKind: 'login',
    loginConfig: { adapter: 'json', email: 'bob@lab.test', loginUrl: `${at}/login` },
    secret: 'lab-pass-cf04',
    canaryMarkers: [],
  })
  const manager = new PersonaAuthManager({ resolveHost: async () => ['127.0.0.1'] })
  // The project's environment at sign-in time decides the plaintext grant.
  if (!labAtSignIn) storeAsPublicProject(storage, projectId)
  return succeeded(await manager.authenticatePersona(storage, projectId, persona.id))
}

describe('(b) one Secure-cookie rule for sign-in custody and the broker jar on a plain-HTTP lab', () => {
  it('a JSON sign-in keeps the lab Secure session cookie (never a __Host- cookie)', async t => {
    const { session } = await jsonSignIn(t, true)
    assert.deepEqual(
      session?.bundle?.cookies?.map(c => [c.name, c.value, c.secure ?? false]),
      [['sid', SESSION, false]],
    )
  })

  it('clean twin: outside the lab grant the plain-HTTP sign-in is refused before the wire', async t => {
    seen.length = 0
    await assert.rejects(jsonSignIn(t, false), /credentials are never sent over plaintext HTTP/)
    assert.equal(seen.length, 0)
  })

  it('the broker jar replays the lab Secure cookie on the next hop, never the __Host- one', async () => {
    using _env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
    seen.length = 0
    const at = `http://app:${port}`
    const broker = new SealedRunBroker({
      resolve: async () => [{ address: '127.0.0.1', family: 4 }],
    })
    const grant = grantAt(at, { allowLocalLab: true })
    const hop = (method: 'GET' | 'POST', pathAndQuery: string) =>
      broker.executeHttp(
        {
          origin: at,
          method,
          pathAndQuery,
          persona: 'bob',
          runId: RUN_ID,
          session: 'cf04',
          hopCustody: 'isolated_prove',
          egress: { plane: 'script_http', roundId: null },
        },
        grant,
        AbortSignal.timeout(3_000),
      )
    await hop('POST', '/login')
    await hop('GET', '/me')
    const me = seen.find(h => h.key === 'GET /me')
    assert.match(me?.cookie ?? '', new RegExp(`sid=${SESSION}`))
    assert.doesNotMatch(me?.cookie ?? '', /__Host-csrf/)
  })

  it('clean twin: a Secure cookie never rides plain HTTP to a public origin', () => {
    const rides = (name: string, url: string) =>
      secureCookieRidesTo({ name, secure: true }, new URL(url))
    assert.equal(rides('sid', 'http://app:3000'), true)
    // A private-LAN address may be a company's own server: never a lab.
    assert.equal(rides('sid', 'http://10.0.0.5:3000'), false)
    assert.equal(rides('sid', 'http://app.example.com'), false)
    assert.equal(rides('sid', 'http://203.0.113.7'), false)
    assert.equal(rides('__Secure-sid', 'http://app:3000'), false)
    assert.equal(rides('__Host-sid', 'https://app.example.com'), true)
  })
})

describe('(c) pre-write twins are keyed by (viewer, url)', () => {
  it('captures each distinct viewer its own twin of the same URL', async () => {
    const reads = ['alice', 'bob', 'carol'].map(p => exchange(p, 'GET', '/feed'))
    const { host } = sweepHost(new SealedRunBroker(), reads)
    const twins = await capturePrewriteTwins(host, 'alice', 'POST /comments')
    for (const viewer of ['bob', 'carol'])
      assert.equal(twins?.of(viewer).get(`${origin}/feed`)?.persona, viewer)
    assert.equal(twins?.of('alice').size, 0, 'the writer is never its own twin viewer')
  })

  it('clean twin: a viewer that never read the page has no twin, whatever another viewer read', async () => {
    const { host } = sweepHost(new SealedRunBroker(), [exchange('carol', 'GET', '/feed')])
    const twins = await capturePrewriteTwins(host, 'alice', 'POST /comments')
    assert.equal(twins?.of('carol').size, 1)
    assert.equal(twins?.of('bob').size, 0)
    const exchanges = [...host.exchanges]
    const candidates = await sweepAfterWrite({ ...host, exchanges }, twins)
    const paired = candidates.flatMap(c => (c.kind === 'paired' ? [c] : []))
    assert.deepEqual(
      paired.map(c => [c.probe.persona, c.twin.persona]),
      [['carol', 'carol']],
      'bob is never paired with the twin of carol',
    )
    assert.ok(candidates.some(c => c.kind === 'probe_only' && c.probe.persona === 'bob'))
  })
})

describe('(d) explore persona parity on the canonical plane', () => {
  const persona = (
    id: string,
    custody: 'recon_only' | 'shared_any' | 'prove_lane',
    role: string,
  ) => ({
    id,
    role,
    declaredRole: role,
    tenant: `tenant-${id}`,
    authenticated: true,
    routingHeaders: {},
    custody,
  })
  const canonicalLane = (forkable: boolean) => {
    const core = buildProveHostCore({
      ...proveHostTestPorts(),
      forkUniverse: forkable
        ? {
            kind: 'bound',
            port: {
              forkability: forkableAtS0,
              fork: () => Promise.reject(new Error('no hop is dialed')),
            },
          }
        : { kind: 'unavailable', reason: 'remote_target_unforkable' },
      runId: RUN_ID,
      targetOrigin: 'http://127.0.0.1:9',
      personas: attestedPersonas([
        persona('recon_1', 'recon_only', 'member'),
        persona('recon_2', 'recon_only', 'member'),
        persona('admin_1', 'shared_any', 'admin'),
        persona('prove_1', 'prove_lane', 'member'),
      ]),
      send: async () => ({ status: 200, headers: {}, body: '' }),
    })
    const none = new Set<string>()
    const { state } = openRoundSandbox(
      core,
      1,
      0,
      { args: {} },
      none,
      new Map(),
      [],
      PROOF_ROUND_IO,
      null,
    )
    return sendablePersonasOf(core, state, 'canonical_only').map(p => p.id)
  }

  it('a forkable round reserves the elevated persona an unforkable round reserves; the prove seat stays reserved', () => {
    const forkable = canonicalLane(true)
    assert.deepEqual(forkable, canonicalLane(false))
    assert.deepEqual([...forkable].sort(), ['recon_1', 'recon_2'])
    assert.ok(!forkable.includes('admin_1'))
    assert.ok(!forkable.includes('prove_1'))
  })
})
