/**
 * BFP-B1: the live page -> round exchange ledger bridge and the WireTap B4/B5 bedrock, hermetic ($0, no Chromium, no
 * network, well under 5s). Real `interceptBrowserRequest` + a recording broker double; real
 * `openPlaywrightRoundRecorder` + `commitRoundExchange` over a structural round.
 *
 *  B4   a page hop never forwards a cache validator (`If-None-Match` / `If-Modified-Since`): the target answers in full.
 *  B5   an anonymous page (or a control hop) forwards no page-set `CREDENTIAL_HEADERS` value (`x-api-key`); a persona
 *       page keeps it; `Origin` / `Referer` pass byte for byte; a non-UTF-8 multipart body reaches the broker as its
 *       exact bytes (`bodyBase64`); a declared body Chromium does not expose is refused, never sent body-less.
 *  TAP  the hop's event carries the very admission object `quiesceOf` resolved (the round's send-tick key).
 *  ORD  browser and `kovo.http` hops share one round ledger: one `seq` axis and one host order axis (a page hop sent
 *       after an HTTP hop landed is stamped strictly after it), the page hop keeps the run recorder's exchange id.
 *  JAR  the tap's `scopeRef` is the round session's broker handle (the jar `kovo.http` rides); a committed `Set-Cookie`
 *       rotation reaches jar listeners (page re-mirror), and unsubscribe stops it.
 *  STA  passive static resource types are never operation-bearing (ledgers skip them).
 *  FP   clean twin: an anonymous page hop commits as `anonymous` with a null credential fingerprint and no credential
 *       header, so it can never stand in for an authenticated principal; a raw-bytes hop is never committed.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { describe, test } from 'node:test'

import { wireTapDeps } from '../src/server/boundary/browser/scoped-browser-request-policy.ts'
import {
  HOP_LEASE_ONLY,
  interceptBrowserRequest,
  type BrowserHopQuiesce,
  type WireTapContext,
  type WireTapEvent,
  type WireTapRoute,
  type WireTapSite,
} from '../src/server/boundary/browser/wire-tap.ts'
import {
  isStaticResourceType,
  tappedBodyOf,
} from '../src/server/boundary/browser/wire-tap-resource-types.ts'
import { asRawCallerHeaders as H } from '../src/server/core/http/header-planes.ts'
import type { DeniedRequest } from '../src/server/boundary/browser/wire-tap-nav-ledger.ts'
import { UNGUARDED_REQUESTS } from '../src/server/boundary/browser/wire-tap-request-guard.ts'
import type {
  BrokerExchangeResult,
  BrokerHttpRequest,
  Grant,
  RequestBroker,
} from '../src/server/boundary/transport/broker.ts'
import { resolveJarKey } from '../src/server/boundary/transport/broker-jar.ts'
import { liveJarScopeOf } from '../src/server/boundary/browser/scoped-browser-live-page-jar.ts'
import { roundSessionBrokerHandle } from '../src/server/broker-session-isolation.ts'
import {
  RUN_SESSION_CALLER,
  type RuntimeRoundCaller,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  createSeamRoundCustody,
  type SeamKernelState,
} from '../src/server/engine/coding-swarm/seam-kernel-port.ts'
import { workerAssignmentIdOf } from '../src/server/engine/coding-swarm/seam-worker-identity.ts'
import type {
  ProveHostCore,
  ProveOriginQuiescePort,
} from '../src/server/verify/coding-prove/prove-host-core.ts'
import { commitRoundExchange } from '../src/server/verify/coding-prove/prove-host-dispatch.ts'
import { nextHostTick, roundHostOrder } from '../src/server/verify/coding-prove/prove-host-order.ts'
import { openPlaywrightRoundRecorder } from '../src/server/verify/coding-prove/prove-playwright-round-recorder.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'

const APP = 'https://app.example'

function exchangeOf(
  req: BrokerHttpRequest,
  extra: Partial<BrokerExchangeResult> = {},
): BrokerExchangeResult {
  return {
    origin: req.origin,
    finalOrigin: req.origin,
    redirectOrigins: [],
    method: req.method,
    pathAndQuery: req.pathAndQuery,
    personaHandle: req.persona ?? null,
    status: 200,
    mediaType: 'application/json',
    reqHeaders: {},
    respHeaders: { 'content-type': 'application/json' },
    setCookies: [],
    bodyPreview: '{}',
    body: '{"ok":true}',
    bodySha256: '',
    bodyBytes: 11,
    bodyTruncated: false,
    durationMs: 1,
    ...extra,
  } as unknown as BrokerExchangeResult
}

interface Harness {
  readonly site: WireTapSite
  readonly sent: BrokerHttpRequest[]
  readonly events: WireTapEvent[]
  readonly denied: DeniedRequest[]
  readonly admissions: BrowserHopQuiesce[]
}

function harness(
  opts: { persona?: string; control?: boolean; brokerScope?: WireTapSite['brokerScope'] } = {},
): Harness {
  const sent: BrokerHttpRequest[] = []
  const events: WireTapEvent[] = []
  const denied: DeniedRequest[] = []
  const admissions: BrowserHopQuiesce[] = []
  const broker = {
    executeHttp: async (req: BrokerHttpRequest) => {
      sent.push(req)
      return exchangeOf(req)
    },
    sessionCookiesForBrowser: () => [],
  } as unknown as RequestBroker
  const grant = {
    tier: 2,
    canRead: (o: string) => o === APP,
    audit: () => undefined,
  } as unknown as Grant
  const site: WireTapSite = {
    broker,
    grant,
    tier: 2,
    allowLocalLab: false,
    assetScope: undefined,
    pageOrigin: APP,
    persona: opts.persona,
    brokerScope: opts.brokerScope ?? {
      runId: `run-${randomUUID()}`,
      session: 'round-jar',
      ...(opts.control ? { sessionGroupRole: 'control' as const } : {}),
    },
    quiesceOf: async origin => {
      const admitted = { ...(await HOP_LEASE_ONLY(origin)) }
      admissions.push(admitted)
      return admitted
    },
    requestGuard: UNGUARDED_REQUESTS,
    secrets: [],
    timeoutMs: 5_000,
    signal: AbortSignal.timeout(5_000),
    xhrBodyBudget: { chars: 0 },
    onDenied: d => void denied.push(d),
    onRecord: (_record, event) => void events.push(event),
  }
  return { site, sent, events, denied, admissions }
}

interface PageReq {
  readonly method?: string
  readonly path?: string
  readonly resourceType?: string
  readonly headers?: Record<string, string>
  readonly postData?: string | null
  readonly postDataBuffer?: Buffer | null
}

const noopContext: WireTapContext = {
  addInitScript: async () => undefined,
  route: async () => undefined,
}

async function tap(site: WireTapSite, r: PageReq): Promise<string[]> {
  const out: string[] = []
  const route: WireTapRoute = {
    request: () => ({
      url: () => `${APP}${r.path ?? '/api/notes'}`,
      method: () => r.method ?? 'GET',
      headers: () => r.headers ?? {},
      postData: () => r.postData ?? null,
      ...(r.postDataBuffer !== undefined ? { postDataBuffer: () => r.postDataBuffer ?? null } : {}),
      resourceType: () => r.resourceType ?? 'fetch',
      isNavigationRequest: () => false,
      frame: () => ({}),
    }),
    abort: async code => void out.push(`abort:${code ?? ''}`),
    fulfill: async res => void out.push(`fulfill:${res.status ?? 200}`),
  }
  await interceptBrowserRequest(route, noopContext, wireTapDeps, site)
  return out
}

const PAGE_HEADERS = {
  accept: 'application/json',
  origin: APP,
  referer: `${APP}/notes/1?tab=a%20b`,
  'if-none-match': 'W/"etag-1"',
  'If-Modified-Since': 'Tue, 01 Dec 2026 00:00:00 GMT',
  'x-api-key': 'page-learnt-key',
  authorization: 'Bearer page-token',
  'sec-fetch-mode': 'cors',
  'x-trace': 't-1',
}

describe('WireTap B4/B5 bedrock', () => {
  test('B4: cache validators never reach the broker; Origin / Referer pass byte for byte', async () => {
    const h = harness({ persona: 'owner' })
    assert.deepEqual(await tap(h.site, { headers: PAGE_HEADERS }), ['fulfill:200'])
    const headers = h.sent[0]!.headers!
    assert.equal(headers['if-none-match'], undefined)
    assert.equal(headers['If-Modified-Since'], undefined)
    assert.equal(headers.origin, APP)
    assert.equal(headers.referer, `${APP}/notes/1?tab=a%20b`)
    assert.equal(headers['sec-fetch-mode'], undefined, 'fetch metadata stays broker-owned')
    assert.equal(headers.authorization, undefined, 'RFC credential carriers stay broker-owned')
  })

  test('B5: an anonymous page and a control hop forward no CREDENTIAL_HEADERS value; a persona page keeps x-api-key', async () => {
    const anon = harness()
    await tap(anon.site, { headers: PAGE_HEADERS })
    assert.equal(anon.sent[0]!.headers!['x-api-key'], undefined)
    assert.equal(
      anon.sent[0]!.headers!['x-trace'],
      't-1',
      'non-credential context headers still ride',
    )
    const control = harness({ persona: 'owner', control: true })
    await tap(control.site, { headers: PAGE_HEADERS })
    assert.equal(control.sent[0]!.headers!['x-api-key'], undefined)
    const persona = harness({ persona: 'owner' })
    await tap(persona.site, { headers: PAGE_HEADERS })
    assert.equal(persona.sent[0]!.headers!['x-api-key'], 'page-learnt-key')
  })

  test('B5: a non-UTF-8 multipart body reaches the broker as its exact bytes; UTF-8 text as text', async () => {
    const bytes = Buffer.concat([
      Buffer.from('--b\r\ncontent-disposition: form-data; name="f"; filename="a.bin"\r\n\r\n'),
      Buffer.from([0x00, 0xff, 0xfe, 0x80]),
      Buffer.from('\r\n--b--\r\n'),
    ])
    const h = harness({ persona: 'owner' })
    const headers = { 'content-type': 'multipart/form-data; boundary=b' }
    await tap(h.site, {
      method: 'POST',
      headers,
      postData: bytes.toString('utf8'),
      postDataBuffer: bytes,
    })
    assert.equal(h.sent[0]!.body, undefined)
    assert.ok(Buffer.from(h.sent[0]!.bodyBase64!, 'base64').equals(bytes), 'byte-exact upload')
    assert.equal(h.events[0]!.hop.body.kind, 'bytes')
    const json = harness({ persona: 'owner' })
    const text = '{"title":"ünïcode"}'
    await tap(json.site, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      postData: text,
      postDataBuffer: Buffer.from(text, 'utf8'),
    })
    assert.equal(json.sent[0]!.body, text)
    assert.equal(json.sent[0]!.bodyBase64, undefined)
  })

  test('B5: a declared body Chromium does not expose is refused before the broker (fail closed)', async () => {
    const h = harness({ persona: 'owner' })
    const out = await tap(h.site, {
      method: 'POST',
      headers: { 'content-type': 'application/octet-stream' },
      postData: null,
      postDataBuffer: null,
    })
    assert.deepEqual(out, ['abort:blockedbyclient'])
    assert.equal(h.sent.length, 0, 'zero egress')
    assert.deepEqual(h.denied[0]!.reason, {
      kind: 'policy',
      code: 'request_body_unavailable',
      offGrant: false,
    })
    // A lossy decode with no raw bytes is refused the same way; a body-less GET is not.
    const lossy = tappedBodyOf('PUT', H({}), { postData: () => 'a\uFFFDb' })
    assert.equal(lossy.kind, 'unavailable')
    assert.equal(
      tappedBodyOf('GET', H({ 'content-type': 'text/plain' }), { postData: () => null }).kind,
      'none',
    )
    // An explicit zero length declares an empty body beside a content-type; without a length it stays declared.
    const empty = { postData: () => null }
    const typed = { 'content-type': 'application/json' }
    assert.equal(tappedBodyOf('POST', H({ ...typed, 'Content-Length': '0' }), empty).kind, 'none')
    assert.equal(tappedBodyOf('POST', H(typed), empty).kind, 'unavailable')
    assert.equal(
      tappedBodyOf('POST', H({ ...typed, 'content-length': 'x' }), empty).kind,
      'unavailable',
    )
    assert.equal(tappedBodyOf('POST', H({ 'content-length': '5' }), empty).kind, 'unavailable')
  })

  test('TAP: the hop event carries the very admission object quiesceOf resolved', async () => {
    const h = harness({ persona: 'owner' })
    await tap(h.site, {})
    assert.equal(h.events[0]!.hop.admission, h.admissions[0], 'identity, not a copy')
  })

  test('STA: passive static resource types are never operation-bearing', () => {
    for (const t of ['image', 'stylesheet', 'font', 'media', 'script', 'manifest', 'texttrack'])
      assert.equal(isStaticResourceType(t), true, t)
    for (const t of ['document', 'xhr', 'fetch', 'websocket', 'other'])
      assert.equal(isStaticResourceType(t), false, t)
  })
})

/** A structural round over the real round ledger primitives. */
function roundOf(
  originQuiesce: ProveOriginQuiescePort = { kind: 'unavailable', reason: 'test_no_round_broker' },
  caller: RuntimeRoundCaller = RUN_SESSION_CALLER,
): { core: ProveHostCore; state: RoundState; counters: string[] } {
  const counters: string[] = []
  const core = {
    runId: 'run-round-bridge',
    targetOrigin: APP,
    personaMap: new Map([
      [
        'owner',
        {
          id: 'owner',
          tenant: 'tenant-a',
          role: 'member',
          authenticated: true,
          routingHeaders: {},
        },
      ],
    ]),
    attestedCredentials: new Map(),
    hostPersonaSessions: new Map(),
    onCounter: (name: string) => void counters.push(name),
    originQuiesce,
  } as unknown as ProveHostCore
  const state = {
    round: 1,
    explore: false,
    session: 'r1:7',
    exchanges: [] as RecordedProveExchange[],
    canaries: [],
    mints: new Map([
      [
        '__KOVO_MINT_0123456789abcdef__',
        { handle: '__KOVO_MINT_0123456789abcdef__', plaintext: 'canary-plain-42' },
      ],
    ]),
    mathChallenges: [],
    seq: 0,
    caller,
  } as unknown as RoundState
  return { core, state, counters }
}

/** One `kovo.http` hop committed the way `recordPreparedExchange` commits it. */
function commitHttpHop(
  core: ProveHostCore,
  state: RoundState,
  setCookie: boolean,
): RecordedProveExchange {
  const sentOrder = nextHostTick(state)
  const doneOrder = nextHostTick(state)
  const responseHeaders: Record<string, string> = setCookie
    ? { 'set-cookie': 'sid=rotated; Path=/' }
    : {}
  return commitRoundExchange(core, state, {
    recorderExchangeId: null,
    persona: 'owner',
    usedHandles: new Set(),
    status: 200,
    roleTag: null,
    sentOrder,
    doneOrder,
    build: ({ exchangeId, seq }) => ({
      exchangeId,
      seq,
      origin: APP,
      method: 'POST',
      path: '/api/login',
      pathAndQuery: '/api/login',
      query: {},
      rawRequestUrl: `${APP}/api/login`,
      rawRequestHeaders: {},
      rawRequestBody: undefined,
      requestHeaders: {},
      requestBody: undefined,
      requestJson: undefined,
      status: 200,
      responseHeaders,
      responseBody: '',
      responseJson: undefined,
      actorPersona: 'owner',
      actorTenant: 'tenant-a',
      actorRole: 'member',
      credentialFingerprint: null,
      usedHandles: [],
    }),
  })
}

const browserExchange = (persona: string | null, extra: Partial<BrokerExchangeResult> = {}) =>
  exchangeOf(
    {
      origin: APP,
      method: 'POST',
      pathAndQuery: '/api/notes',
      ...(persona ? { persona } : {}),
    } as BrokerHttpRequest,
    extra,
  )

describe('round exchange ledger bridge', () => {
  test('ORD: browser and kovo.http hops share one seq axis and one causal host order axis', () => {
    const { core, state } = roundOf()
    const tapRound = openPlaywrightRoundRecorder(core, state)
    const http = commitHttpHop(core, state, false)
    // The page hop is admitted after the HTTP hop landed and lands before the next HTTP hop is sent.
    const sentOrder = tapRound.tick()
    const doneOrder = tapRound.tick()
    tapRound.commit({
      url: new URL(`${APP}/api/notes?x=1`),
      request: {
        method: 'POST',
        resourceType: 'fetch',
        headers: H({ 'content-type': 'application/json' }),
        body: { kind: 'text', text: '{"title":"canary-plain-42"}' },
      },
      exchange: browserExchange('owner', { credentialFingerprint: 'fp-owner' }),
      exchangeRef: 'run-ex-browser-1',
      sentOrder,
      doneOrder,
      redirectedFrom: null,
    })
    const after = commitHttpHop(core, state, false)
    assert.deepEqual(
      state.exchanges.map(e => e.seq),
      [1, 2, 3],
    )
    const page = state.exchanges[1]!
    assert.equal(page.exchangeId, 'run-ex-browser-1', 'the run recorder id is the ledger id')
    const o = (id: string) => roundHostOrder(state, id)
    assert.ok(
      o(http.exchangeId).doneOrder! < o(page.exchangeId).sentOrder!,
      'page sent after HTTP landed',
    )
    assert.ok(
      o(page.exchangeId).doneOrder! < o(after.exchangeId).sentOrder!,
      'next HTTP sent after page landed',
    )
    assert.equal(page.actorPersona, 'owner')
    assert.equal(page.credentialFingerprint, 'fp-owner')
    assert.equal(page.pathAndQuery, '/api/notes?x=1')
    assert.equal(page.requestBody, '{"title":"canary-plain-42"}', 'resolved wire body')
    assert.equal(
      page.rawRequestBody,
      '{"title":"__KOVO_MINT_0123456789abcdef__"}',
      'masked back to its handle',
    )
    assert.deepEqual(page.usedHandles, ['__KOVO_MINT_0123456789abcdef__'])
  })

  test('JAR: the tap rides the round jar and re-mirrors on a committed Set-Cookie rotation', () => {
    const { core, state } = roundOf()
    const tapRound = openPlaywrightRoundRecorder(core, state)
    assert.equal(tapRound.scopeRef, roundSessionBrokerHandle('r1:7'), 'the jar kovo.http rides')
    const rotated: string[] = []
    const off = tapRound.onJarRotated(origin => void rotated.push(origin))
    commitHttpHop(core, state, false)
    commitHttpHop(core, state, true)
    assert.deepEqual(rotated, [APP])
    off()
    commitHttpHop(core, state, true)
    assert.deepEqual(rotated, [APP], 'unsubscribed')
  })

  test('FP: a clean anonymous twin can never stand in for a principal; raw-bytes / repeated-query hops are never committed', () => {
    const { core, state, counters } = roundOf()
    const tapRound = openPlaywrightRoundRecorder(core, state)
    tapRound.commit({
      url: new URL(`${APP}/api/notes/1`),
      request: {
        method: 'GET',
        resourceType: 'fetch',
        headers: H({ accept: 'application/json' }),
        body: { kind: 'none' },
      },
      exchange: browserExchange(null),
      exchangeRef: null,
      sentOrder: tapRound.tick(),
      doneOrder: tapRound.tick(),
      redirectedFrom: null,
    })
    const anon = state.exchanges[0]!
    assert.equal(anon.actorPersona, 'anonymous')
    assert.equal(anon.credentialFingerprint, null)
    assert.equal(anon.actorTenant, null)
    assert.equal(anon.requestBody, undefined)
    assert.ok(
      anon.exchangeId.startsWith('run-round-bridge:r1:7:'),
      'host-minted id when no run recorder',
    )
    tapRound.commit({
      url: new URL(`${APP}/api/upload`),
      request: {
        method: 'POST',
        resourceType: 'fetch',
        headers: H({}),
        body: { kind: 'bytes', text: '\uFFFD', base64: Buffer.from([0xff]).toString('base64') },
      },
      exchange: browserExchange('owner'),
      exchangeRef: 'run-ex-upload',
      sentOrder: tapRound.tick(),
      doneOrder: tapRound.tick(),
      redirectedFrom: null,
    })
    assert.equal(state.exchanges.length, 1, 'no re-encoded body ever enters the ledger')
    assert.ok(counters.includes('coding_prove.live_round.bytes_body_unrecorded'))
    tapRound.commit({
      url: new URL(`${APP}/api/notes?id=1&id=2`),
      request: { method: 'GET', resourceType: 'fetch', headers: H({}), body: { kind: 'none' } },
      exchange: browserExchange('owner'),
      exchangeRef: 'run-ex-repeated',
      sentOrder: tapRound.tick(),
      doneOrder: tapRound.tick(),
      redirectedFrom: null,
    })
    assert.equal(
      state.exchanges.length,
      1,
      'a repeated query key is never folded last-wins into the ledger',
    )
    assert.ok(counters.includes('coding_prove.live_round.repeated_query_unrecorded'))
  })

  test('CUT: a broker-cut page body rides the reserved cut mark; its complete twin carries none', () => {
    const { core, state } = roundOf()
    const tapRound = openPlaywrightRoundRecorder(core, state)
    const commit = (exchangeRef: string, bodyTruncated: boolean) =>
      tapRound.commit({
        url: new URL(`${APP}/api/notes/1`),
        request: { method: 'GET', resourceType: 'fetch', headers: H({}), body: { kind: 'none' } },
        exchange: browserExchange(null, { body: '{"ok":tr', bodyTruncated }),
        exchangeRef,
        sentOrder: tapRound.tick(),
        doneOrder: tapRound.tick(),
        redirectedFrom: null,
      })
    commit('run-ex-cut', true)
    commit('run-ex-whole', false)
    const [cut, whole] = state.exchanges
    assert.equal(cut!.responseBody, '{"ok":tr', 'the captured prefix is recorded as-is')
    assert.equal(cut!.responseHeaders['x-kovo-truncated'], '1', 'a cut prefix never reads as whole')
    assert.equal(whole!.responseHeaders['x-kovo-truncated'], undefined, 'clean twin: no cut mark')
  })
})

describe('round jar key: a round page and kovo.http ride ONE broker jar on every admission', () => {
  const SESSION_ASSIGNMENT = 'asg-session'
  /** The engine's real round custody: its origin quiesce port mints the round's broker assignment. */
  const seamCustody = () =>
    createSeamRoundCustody(
      {
        runId: 'run-round-bridge',
        seam: { v9ProveRoundBroker: { workerId: SESSION_ASSIGNMENT, broker: {} } },
        bump: () => undefined,
      } as unknown as SeamKernelState,
      async () => {
        throw new Error('no prove send in this test')
      },
    )

  for (const caller of [
    RUN_SESSION_CALLER,
    {
      kind: 'swarm_worker',
      workerId: 'w3',
      signal: new AbortController().signal,
      lane: { kind: 'shared_fallback', reason: 'no_tenant_pair' },
      refusedWrites: { refusedWrite: () => {} },
    } as const,
  ]) {
    test(`JAR-KEY (${caller.kind}): a per-hop-leased page hop keys the jar kovo.http and user.loginAs ride`, async () => {
      const { core, state } = roundOf(seamCustody().originQuiesce, caller)
      const tapRound = openPlaywrightRoundRecorder(core, state)
      const assignmentId = workerAssignmentIdOf(SESSION_ASSIGNMENT, caller)
      assert.deepEqual(tapRound.assignment, { kind: 'bound', assignmentId })
      // The live page's own scope; its hop enters on a per-hop lease (`HOP_LEASE_ONLY`: no worker on the hop).
      const h = harness({
        persona: 'owner',
        brokerScope: liveJarScopeOf(core.runId, tapRound, tapRound.scopeRef),
      })
      assert.deepEqual(await tap(h.site, { method: 'POST', postData: '{}' }), ['fulfill:200'])
      // `HOP_LEASE_ONLY` stamps the page hop's host custody: a non-round page hop is a shared explore hop.
      assert.deepEqual(h.admissions, [{ kind: 'hop_lease', hopCustody: 'shared_explore' }])
      // The jar a round `kovo.http` hop rides (`live-egress` broker request) and `user.loginAs` mints into.
      const httpJar = resolveJarKey({
        runId: core.runId,
        persona: 'owner',
        session: roundSessionBrokerHandle(state.session),
        assignmentId,
      }).jarKey
      assert.equal(resolveJarKey(h.sent[0]!).jarKey, httpJar, 'one jar, never `${runId}\\0default`')
    })
  }

  test('JAR-KEY: a round tap with no round broker custody fails closed (no page on a guessed jar key)', () => {
    const { core, state } = roundOf()
    const tapRound = openPlaywrightRoundRecorder(core, state)
    assert.deepEqual(tapRound.assignment, { kind: 'unavailable', reason: 'test_no_round_broker' })
    assert.throws(
      () => liveJarScopeOf(core.runId, tapRound, tapRound.scopeRef),
      /live_page_round_jar_unbound: test_no_round_broker/,
    )
    // A `lease` jar keys its own session handle (no round assignment).
    assert.deepEqual(liveJarScopeOf(null, null, 'lp_x'), { runId: undefined, session: 'lp_x' })
  })
})
