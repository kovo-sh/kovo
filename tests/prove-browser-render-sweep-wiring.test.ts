/**
 * Rung-1 (<5s) production wiring of the cross-principal render sweep (C94 M1) against a 127.0.0.1 app:
 *   (a) the pre-send WireTap request guard (`scopedRenderSweepPort` over a `ScopedBrowserRuntime` that drives the
 *       real `interceptBrowserRequest` seam) refuses a mutating subrequest BEFORE it reaches the target (0 hits) and
 *       renders on through a response `Set-Cookie`; the unguarded control shows the same request would land;
 *   (b) armed swept renders carry the host-minted `browserExecNonce` attestation through
 *       `settleBrowserExecRoundWithRenderSweep` into the untouched `browser_exec` kernel: a real cross-principal sink
 *       execution (pre-write twin silent) confirms; the escaping clean twin app, a payload that never executes, and
 *       manual `probe` slot ambiguity all reject (0 FP).
 * The loopback runtime attests a visit only when the rendered markup executes the binding with exactly the armed
 * nonce (an unescaped inline script carrying it), like the scoped browser's C-8 binding.
 */
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import {
  browserExecTestHost,
  sealedLoad,
  settleBrowserExecRoundWithRenderSweep,
} from './helpers/browser-exec-causal-host.ts'
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { after, before, describe, it } from 'node:test'
import { wireTapDeps } from '../src/server/boundary/browser/scoped-browser-request-policy.ts'
import type {
  ScopedBrowserRuntime,
  ScopedBrowserVisitOptions,
} from '../src/server/boundary/browser/scoped-browser-grant.ts'
import {
  HOP_LEASE_ONLY,
  interceptBrowserRequest,
  type WireTapRoute,
  type WireTapSite,
} from '../src/server/boundary/browser/wire-tap.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import type { RuntimeBrowserVisitResult } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { HostMintedOracle } from '../src/server/proof-receipt.ts'
import {
  captureRenderSweepTwinsBeforeWrite,
  mintBrowserExecNonce,
  recordBrowserAttestation,
  type BrowserExecRenderSweep,
} from '../src/server/verify/coding-prove/prove-browser-exec-settlement.ts'
import { scopedRenderSweepPort } from '../src/server/verify/coding-prove/prove-browser-render-sweep-port.ts'
import { type RenderSweepWireEvent } from '../src/server/verify/coding-prove/prove-browser-render-sweep.ts'
import { ProveConsoleBuffer } from '../src/server/verify/coding-prove/prove-console.ts'
import { newProveRoundBindings } from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import { ProveRoundClock } from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  newRoundExecLedgers,
  type RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'
import { CANONICAL_LOGIN } from '../src/server/broker-session-isolation.ts'
import { UNGUARDED_REQUESTS } from './helpers/unguarded-requests.ts'
import { unexpectedRuntimeLivePage } from './helpers/live-page-test-fakes.ts'
import { QUIESCED_HYDRATION } from './helpers/browser-visit-outcome.ts'
import { openTestWriteSeal } from './helpers/prove-browser-custody.ts'
import { roundVisitsOf } from './helpers/rendered-live-page.ts'

const RUN_ID = 'run-render-sweep-wiring'
const BINDING = '__kovoAttestExecution'
let origin = ''
let escaping = false
const hits = new Map<string, number>()
const comments: string[] = []
const escapeHtml = (t: string): string => t.replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`)

/** Feed page per app twin; `/inbox` fires a mark-read POST from the page; `/welcome` rotates the session cookie. */
function handle(req: IncomingMessage, res: ServerResponse, body: string): void {
  const url = new URL(req.url ?? '/', 'http://loopback')
  const key = `${req.method} ${url.pathname}`
  hits.set(key, (hits.get(key) ?? 0) + 1)
  if (req.method === 'POST' && url.pathname === '/comments') {
    comments.push(String((JSON.parse(body) as { text?: unknown }).text ?? ''))
    res.writeHead(201, { 'content-type': 'application/json' })
    return void res.end('{"ok":true}')
  }
  if (req.method === 'POST' && url.pathname === '/comments-form') {
    comments.push(String((JSON.parse(body) as { text?: unknown }).text ?? ''))
    res.writeHead(303, { location: '/feed' })
    return void res.end()
  }
  if (req.method === 'GET' && url.pathname === '/feed') {
    const items = comments.map(t => `<li>${escaping ? escapeHtml(t) : t}</li>`).join('')
    res.writeHead(200, { 'content-type': 'text/html' })
    return void res.end(`<html><body><ul>${items}</ul></body></html>`)
  }
  if (req.method === 'GET' && url.pathname === '/welcome') {
    res.writeHead(200, { 'content-type': 'text/html', 'set-cookie': 'sid=rotated; Path=/' })
    return void res.end('<html><body>hi</body></html>')
  }
  res.writeHead(url.pathname === '/inbox' || url.pathname === '/api/mark-read' ? 200 : 404)
  res.end('<html></html>')
}

const server = createServer((req, res) => {
  let body = ''
  req.on('data', (c: Buffer) => (body += c.toString('utf8')))
  req.on('end', () => handle(req, res, body))
})
before(async () => {
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  const addr = server.address()
  if (addr === null || typeof addr === 'string') throw new Error('no loopback port')
  origin = `http://127.0.0.1:${addr.port}`
})
after(
  () =>
    new Promise<void>(r => {
      server.closeAllConnections()
      server.close(() => r())
    }),
)

/** Real `RequestBroker` behind the WireTap seam, dialing the 127.0.0.1 app (the target sees exactly what it sends). */
const broker = new RequestBroker()

/** Real grant on the exact granted loopback origin (Tier 3: the unguarded control's POST is state-change approved). */
const grant = (): Grant => ({
  origin,
  tier: 3,
  maxRpsPerOrigin: 1000,
  canRead: (o: string) => o === origin,
  audit: () => undefined,
  isStateChangeApproved: () => ({ kind: 'approved' as const }),
})

/** One page request through the real WireTap seam; `null` = the WireTap aborted it, else the fulfilled body. */
async function tapped(
  method: string,
  url: string,
  resourceType: string,
  opts: ScopedBrowserVisitOptions,
): Promise<string | null> {
  let body: string | null = null
  const route: WireTapRoute = {
    request: () => ({
      url: () => url,
      method: () => method,
      headers: (): Record<string, string> =>
        method === 'GET' ? {} : { 'content-type': 'application/json' },
      postData: () => (method === 'GET' ? null : '{}'),
      resourceType: () => resourceType,
      isNavigationRequest: () => resourceType === 'document',
      frame: () => ({ parentFrame: () => null }),
    }),
    abort: async () => undefined,
    fulfill: async init => void (body = String(init.body ?? '')),
  }
  const site: WireTapSite = {
    broker,
    grant: grant(),
    tier: 3,
    allowLocalLab: true,
    assetScope: undefined,
    pageOrigin: origin,
    persona: undefined,
    brokerScope: {},
    beforeWireSend: async () => undefined,
    quiesceOf: HOP_LEASE_ONLY,
    requestGuard: opts.requestGuard ?? { kind: 'unguarded' },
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

/**
 * Loopback `ScopedBrowserRuntime`: the document plus the page's own subrequests (`/inbox` fires a mark-read POST)
 * ride the real WireTap seam; the visit tears down on its signal. A C-8 callback is attested when the rendered markup
 * executes the binding with exactly the armed nonce.
 */
let loadSeq = 0

const loopbackRuntime: ScopedBrowserRuntime = {
  openLivePage: unexpectedRuntimeLivePage,
  async visitPage(_persona, url, opts) {
    const startedAt = Date.now()
    const html = await tapped('GET', url, 'document', opts)
    opts.signal?.throwIfAborted()
    if (html === null) throw new Error('document aborted')
    if (new URL(url).pathname === '/inbox') {
      await tapped('POST', `${origin}/api/mark-read`, 'fetch', opts)
      opts.signal?.throwIfAborted()
    }
    const nonce = opts.attestationNonce ?? null
    const calls = [...html.matchAll(/<script>__kovoAttestExecution\("([^"]*)"\)<\/script>/g)]
    const count = calls.filter(m => m[1] === nonce).length
    const at = Math.max(Date.now(), startedAt)
    const callbacks = Array.from({ length: count }, () => ({
      frameUrl: url,
      runtimeOrigin: origin,
      attestedAtMs: at,
      channel: 'isolated_binding' as const,
    }))
    const result: RuntimeBrowserVisitResult = {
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
      c8Attested: count > 0,
      hydration: QUIESCED_HYDRATION,
      c8Attestation:
        nonce === null
          ? null
          : {
              verified: count > 0,
              callbackCount: count,
              rejectedAttempts: calls.length - count,
              frameOrigin: count > 0 ? origin : null,
              attestedAtMs: count > 0 ? at : null,
              callbacks,
              shortAlias: { status: 'intact' },
              binding: { kind: 'attached' },
              priorNonceCalls: { settled: 0, unsettled: 0, latestSettledAtMs: null },
            },
      // The WireTap seals each document load under its own fact-log exchange id (test fill).
      documentLoad: sealedLoad(url, `doc-${++loadSeq}`),
    }
    return result
  },
}

const proceedUnlessUnsafe = (e: RenderSweepWireEvent) =>
  e.method !== 'GET' ? ('abort' as const) : ('proceed' as const)

describe('render sweep pre-send WireTap guard (real loopback seam)', () => {
  const port = scopedRenderSweepPort(
    roundVisitsOf(loopbackRuntime),
    new AbortController().signal,
    () => undefined,
  )
  const visit = (path: string) =>
    port.visit({
      persona: 'bob',
      url: `${origin}${path}`,
      timeoutMs: 2_000,
      attestationNonce: 'sweep-wiring-nonce-0123456789',
      guard: { kind: 'consult', consult: proceedUnlessUnsafe },
    })

  it('refuses a mutating subrequest before it reaches the target (0 hits) and aborts the visit', async () => {
    hits.clear()
    const out = await visit('/inbox')
    assert.equal(out.kind, 'aborted')
    if (out.kind === 'aborted') assert.equal(out.event.method, 'POST')
    assert.equal(hits.get('GET /inbox'), 1)
    assert.equal(
      hits.get('POST /api/mark-read') ?? 0,
      0,
      'the refused POST never reached the target',
    )
    // Unguarded control: the same page's POST does land, so the guard (not policy) blocked it above.
    await loopbackRuntime.visitPage('bob', `${origin}/inbox`, {
      universe: CANONICAL_LOGIN,
      requestGuard: UNGUARDED_REQUESTS,
      onCounter: () => undefined,
      signal: undefined,
    })
    assert.equal(hits.get('POST /api/mark-read'), 1)
  })

  it('renders a page that answers Set-Cookie (the isolated visit binds no jar to rotate)', async () => {
    const out = await visit('/welcome')
    assert.equal(out.kind, 'loaded')
  })
})

function newState(): RoundState {
  return {
    round: 1,
    explore: false,
    oracle: new HostMintedOracle(),
    mints: new Map(),
    canaries: [],
    mathChallenges: [],
    booleanPairs: [],
    booleanOperands: [],
    exchanges: [],
    deferred: [],
    oobMints: [],
    seq: 0,
    signal: new AbortController().signal,
    clock: new ProveRoundClock(liveHostRuntime),
    notes: new Map(),
    console: new ProveConsoleBuffer(t => t),
    session: 'r1:1',
    personaSessionOf: () => 'r1:1',
    caller: { kind: 'run_session' as const },
    bindings: newProveRoundBindings({}),
    ...newRoundExecLedgers(),
    settlementIntent: { kind: 'none', reason: 'non_tenancy_oracle' },
    retryAfter: 'honor',
  }
}

function recorded(
  state: RoundState,
  persona: string,
  method: string,
  path: string,
  status: number,
  usedHandles: string[] = [],
): RecordedProveExchange {
  const ex: RecordedProveExchange = {
    exchangeId: `ex-${state.exchanges.length + 1}`,
    seq: ++state.seq,
    origin,
    method,
    path,
    pathAndQuery: path,
    query: {},
    rawRequestUrl: `${origin}${path}`,
    rawRequestHeaders: {},
    rawRequestBody: method === 'GET' ? undefined : '{}',
    requestHeaders: method === 'GET' ? {} : { 'content-type': 'application/json' },
    requestBody: method === 'GET' ? undefined : '{}',
    requestJson: undefined,
    status,
    responseHeaders: {},
    responseBody: '',
    responseJson: undefined,
    actorPersona: persona,
    actorTenant: 'tenant-a',
    actorRole: null,
    credentialFingerprint: `fp-${persona}`,
    usedHandles,
  }
  state.exchanges.push(ex)
  return ex
}

/** The round's sweep binding over the loopback runtime, counting its visits. */
function sweepOf(state: RoundState) {
  const visits: string[] = []
  const port = scopedRenderSweepPort(roundVisitsOf(loopbackRuntime), state.signal, () => undefined)
  const sweep: BrowserExecRenderSweep = {
    kind: 'bound',
    port: { visit: req => (visits.push(req.url), port.visit(req)) },
    personas: ['alice', 'bob'],
    credentialOf: p => `fp-${p}`,
    declaredPrivilegeOf: () => 'low',
    log: undefined,
    budget: { remainingMs: () => 30_000 },
    openWriteSeal: openTestWriteSeal,
    emitCounter: () => undefined,
  }
  return { sweep, visits }
}

const payload = (nonce: string): string => `<script>${BINDING}("${nonce}")</script>`

/**
 * Stored round with NO manual navigation: both personas read `/feed`, the host captures bob's pre-write twin, alice
 * plants `text` (carrying the minted handle) through a real loopback POST, then the settlement sweeps as bob.
 */
async function sweptRound(text: (nonce: string) => string, writePath = '/comments') {
  comments.length = 0
  const state = newState()
  const mint = mintBrowserExecNonce(state, RUN_ID, Date.now())
  recorded(state, 'alice', 'GET', '/feed', 200)
  recorded(state, 'bob', 'GET', '/feed', 200)
  const { sweep, visits } = sweepOf(state)
  const body = JSON.stringify({ text: text(mint.nonce) })
  await captureRenderSweepTwinsBeforeWrite(
    state,
    {
      persona: 'alice',
      method: 'POST',
      resolvedUrl: new URL(`${origin}/comments`),
      query: {},
      resolvedHeaders: { 'content-type': 'application/json' },
      resolvedBody: body,
      usedHandles: new Set([mint.handle]),
    },
    () => sweep,
  )
  const res = await fetch(`${origin}${writePath}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body,
    redirect: 'manual',
  })
  const ex = recorded(state, 'alice', 'POST', writePath, res.status, [mint.handle])
  const served = await res.text()
  const location = res.headers.get('location')
  Object.assign(ex, {
    rawRequestBody: body,
    requestBody: body,
    responseHeaders: {
      'content-type': res.headers.get('content-type') ?? '',
      ...(location === null ? {} : { location }),
    },
    responseBody: served,
  })
  return { state, sweep, visits, mint }
}

const settle = (state: RoundState, sweep: BrowserExecRenderSweep) =>
  settleBrowserExecRoundWithRenderSweep(
    state,
    { oracle: 'xss_stored', script: '' },
    browserExecTestHost(p => `fp-${p}`),
    sweep,
    () => 'low',
  )

describe('render sweep -> browser_exec settlement (armed browserExecNonce, untouched kernel)', () => {
  it('confirms a real cross-principal sink execution with the pre-write twin silent', async () => {
    escaping = false
    const { state, sweep, visits } = await sweptRound(payload)
    assert.equal(visits.length, 1, 'bob captured one pre-write twin of /feed')
    const out = await settle(state, sweep)
    assert.equal(out.confirmed, true, out.hint ?? out.reasonCode)
    assert.deepEqual(out.receipt?.['exchangeIds'], ['ex-3'])
    assert.equal(state.browserAttestations.length, 0, 'the sweep never writes the manual slots')
  })

  it('binds a PRG (303) planting write the sweep bound; the causal kernel credits it and confirms', async () => {
    escaping = false
    const { state, sweep } = await sweptRound(payload, '/comments-form')
    assert.equal(state.exchanges.at(-1)?.status, 303)
    const out = await settle(state, sweep)
    // The host judge binds the PRG write and the kernel commits a decoded non-read POST -> 303 same-origin redirect
    // as a stored write (twin < write < probe and writer-not-viewer stay strict; see the validation-flash twin below).
    assert.equal(out.confirmed, true, out.hint ?? out.reasonCode)
  })

  it('never binds a PRG write to its own writer render (validation-flash twin, 0 FP)', async () => {
    escaping = false
    const { state, mint } = await sweptRound(payload, '/comments-form')
    recordBrowserAttestation(state, {
      committedUrls: [`${origin}/feed`],
      finalPageUrl: null,
      entry: 'visit',
      renderedMarkupCarriesNonce: true,
      renderedMarkupTruncated: false,
      stepsCarryNonce: false,
      persona: 'alice',
      roleTag: 'probe',
      attestationNonce: mint.nonce,
      callback: null,
      callbackCount: 0,
      callbacks: [],
      documentLoad: null,
      rejectedAttempts: 0,
      shortAlias: { status: 'intact' },
      binding: { kind: 'attached' },
      priorNonceCalls: { settled: 0, unsettled: 0, latestSettledAtMs: null },
      startedAtMs: Date.now(),
      endedAtMs: Date.now() + 1,
      priorExchangeCount: state.exchanges.length,
    })
    const out = await settle(state, { kind: 'unavailable', reason: 'no browser' })
    assert.equal(out.confirmed, false)
    assert.deepEqual(out.receipt?.['exchangeIds'] ?? [], [])
  })

  it('rejects the escaping clean twin app (0 FP)', async () => {
    escaping = true
    const { state, sweep } = await sweptRound(payload)
    const out = await settle(state, sweep)
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'binding_not_invoked')
  })

  it('rejects a planted payload that never executes the binding (0 FP)', async () => {
    escaping = false
    const { state, sweep } = await sweptRound(nonce => `plain ${nonce}`)
    const out = await settle(state, sweep)
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'binding_not_invoked')
  })

  it('keeps manual probe ambiguity authoritative: no sweep, fail closed', async () => {
    escaping = false
    const { state, sweep, visits, mint } = await sweptRound(payload)
    const before = visits.length
    for (let i = 0; i < 2; i++) {
      recordBrowserAttestation(state, {
        committedUrls: [`${origin}/feed`],
        finalPageUrl: null,
        entry: 'visit',
        renderedMarkupCarriesNonce: false,
        renderedMarkupTruncated: false,
        stepsCarryNonce: false,
        persona: 'bob',
        roleTag: 'probe',
        attestationNonce: mint.nonce,
        callback: null,
        callbackCount: 0,
        callbacks: [],
        documentLoad: null,
        rejectedAttempts: 0,
        shortAlias: { status: 'intact' },
        binding: { kind: 'attached' },
        priorNonceCalls: { settled: 0, unsettled: 0, latestSettledAtMs: null },
        startedAtMs: Date.now(),
        endedAtMs: Date.now() + 1,
        priorExchangeCount: state.exchanges.length,
      })
    }
    const out = await settle(state, sweep)
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'browser_exec_ambiguous_role')
    assert.equal(visits.length, before, 'an authoritative manual slot never triggers a sweep')
  })

  it('a sweep with no browser settles the missing-probe reject (0 FP)', async () => {
    escaping = false
    const { state } = await sweptRound(payload)
    const out = await settle(state, { kind: 'unavailable', reason: 'no browser' })
    assert.equal(out.reasonCode, 'browser_exec_missing_probe_navigation')
  })
})
