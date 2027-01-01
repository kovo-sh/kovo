/**
 * Rung-1 (<5s, $0, no Chromium) wire-length fidelity of live page hops in the round ledger. The broker's redacted
 * projection swaps a CSRF token for a longer `[redacted:...]` marker but keeps the wire `Content-Length`, so a page hop
 * committed from it read as a cut capture (`declared_length_mismatch`). A page hop now commits the exact wire view a
 * `user.fetch` hop commits (`pageHopWireView`: only Kovo's own persona secrets scrubbed).
 *
 * Real `ScopedBrowser.openLivePage` -> WireTap -> `RequestBroker` -> `127.0.0.1` target -> `openPlaywrightRoundRecorder` ->
 * kernel views; only the Chromium process edge is a double (its `goto` issues one document request into the installed
 * context route).
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer, type OutgoingHttpHeaders } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, test } from 'node:test'

import { ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import type {
  LiveRoundHop,
  LiveRoundTap,
} from '../src/server/boundary/browser/scoped-browser-live-page-types.ts'
import type {
  PlaywrightBrowserLike,
  PlaywrightContext,
  PlaywrightPage,
} from '../src/server/boundary/browser/scoped-browser-types.ts'
import { HOP_LEASE_ONLY } from '../src/server/boundary/browser/wire-tap.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { OriginQuiesceBarrierRegistry } from '../src/server/boundary/transport/origin-quiesce-barrier.ts'
import { CANONICAL_LOGIN } from '../src/server/broker-session-isolation.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { RUN_SESSION_CALLER } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  assessEnvelopeCompleteness,
  frameResponseWireBody,
} from '../src/server/kernel/evidence-view/wire-completeness.ts'
import { BROKER_RESPONSE_BODY_HARD_MAX_BYTES } from '../src/server/run-safety-budgets.ts'
import {
  toOutcomeOracleExchange,
  toRbacExchange,
  toTenancyExchange,
} from '../src/server/verify/coding-prove/prove-exchange-views.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import { CANONICAL_DIAL } from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import { buildProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import {
  pairScriptPageArms,
  roundLiveEntry,
} from '../src/server/verify/coding-prove/prove-live-nav-arms.ts'
import { openPlaywrightRoundRecorder } from '../src/server/verify/coding-prove/prove-playwright-round-recorder.ts'
import {
  attestedPersonas,
  barrierQuiescePort,
  proveHostTestPorts,
} from './helpers/prove-host-test-ports.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { UNGUARDED_REQUESTS } from './helpers/unguarded-requests.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'
import { PLAIN_LIVE_PAGE } from './helpers/live-page-test-fakes.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const RUN = 'run-live-page-wire-length'
const TOKEN = 'f3a91c07d2e84b56a1c9e0d7'
const SESSION = 'kovo-original-sess-0b1c2d3e'
const ROTATED = 'kovo-rotated-sess-7f3a9c2e1b4d'
const BINARY = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x00, 0xff, 0xfe, 0x01])
const formPage = (field: string) =>
  `<html><body><form method="post" action="/profile">${field}<input name="bio"></form></body></html>`
const CSRF_PAGE = formPage(`<input type="hidden" name="csrfmiddlewaretoken" value="${TOKEN}">`)
const PLAIN_PAGE = formPage('')

const HTML = { 'content-type': 'text/html' }
const RESPONSES: Record<string, { headers: OutgoingHttpHeaders; body: string | Buffer }> = {
  '/csrf': { headers: HTML, body: CSRF_PAGE },
  '/plain': { headers: HTML, body: PLAIN_PAGE },
  '/huge': { headers: HTML, body: 'a'.repeat(BROKER_RESPONSE_BODY_HARD_MAX_BYTES + 1) },
  '/download': { headers: { 'content-type': 'application/octet-stream' }, body: BINARY },
  '/echo': {
    headers: { ...HTML, 'x-echo': SESSION, 'set-cookie': `sid=${ROTATED}; Path=/; HttpOnly` },
    body: `<p>${SESSION}</p><p>${ROTATED}</p><p>${TOKEN}</p>`,
  },
}
const server = createServer((req, res) => {
  const { headers, body } = RESPONSES[new URL(req.url ?? '/', 'http://x').pathname]!
  res.writeHead(200, { ...headers, 'content-length': Buffer.byteLength(body) })
  res.end(body)
})
let origin = ''
before(async () => {
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
})
after(() => {
  server.closeAllConnections()
  server.close()
})

/** The Chromium edge: `goto` sends one main-frame document request through the context's installed route. */
function chromiumContext(): PlaywrightContext {
  let handler: Parameters<PlaywrightContext['route']>[1] | null = null
  const frame = { parentFrame: () => null }
  const goto = async (url: string) => {
    const request = {
      url: () => url,
      method: () => 'GET',
      headers: () => ({}),
      postData: () => null,
      postDataBuffer: () => null,
      resourceType: () => 'document',
      isNavigationRequest: () => true,
      redirectedFrom: () => null,
      frame: () => frame,
    }
    assert.ok(handler, 'the WireTap installed its route')
    await handler({
      request: () => request,
      abort: async code => assert.fail(`page hop aborted: ${code}`),
      fulfill: async () => undefined,
    })
    return null
  }
  const unused = (): never => assert.fail('no such call of the page in this test')
  const page: PlaywrightPage & Record<'locator' | 'route' | 'waitForEvent' | 'keyboard', unknown> =
    {
      goto,
      ...{ waitForTimeout: unused, setInputFiles: unused, url: unused, title: unused },
      evaluate: unused,
      on: () => undefined,
      locator: () => undefined,
      route: async () => undefined,
      waitForEvent: async () => undefined,
      keyboard: { press: async () => undefined },
      ...{ mainFrame: () => frame },
      close: async () => undefined,
    }
  const context: PlaywrightContext & Record<'on' | 'clearCookies' | 'exposeBinding', unknown> = {
    on: () => undefined,
    clearCookies: async () => undefined,
    addCookies: async () => undefined,
    addInitScript: async () => undefined,
    exposeBinding: async () => undefined,
    routeWebSocket: async () => undefined,
    route: async (_url, h) => void (handler = h),
    newPage: async () => page,
    close: async () => undefined,
  }
  return context
}

/** The Chromium process: each page is opened in a context of its own. */
const chromium: PlaywrightBrowserLike = {
  newContext: async () => chromiumContext(),
  isConnected: () => true,
  close: async () => undefined,
}

/** One real proof round whose live pages are opened by the production lease. */
function roundLab() {
  const broker = new SealedRunBroker({})
  const core = buildProveHostCore({
    ...proveHostTestPorts(),
    runId: RUN,
    targetOrigin: origin,
    personas: attestedPersonas([
      { id: 'owner', tenant: 'tenant-a', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    send: async () => assert.fail('no prove send in this test'),
    originQuiesce: barrierQuiescePort(
      new OriginQuiesceBarrierRegistry(liveHostRuntime).forRun(RUN),
      'a1',
    ),
  })
  const { state } = openRoundSandbox(
    core,
    7,
    1,
    { args: {}, caller: RUN_SESSION_CALLER },
    new Set(),
    new Map(),
    [],
    PROOF_ROUND_IO,
    null,
  )
  const recorder = openPlaywrightRoundRecorder(core, state, CANONICAL_DIAL)
  const hops: LiveRoundHop[] = []
  let recordedRuns = 0
  const tap: LiveRoundTap = {
    ...recorder,
    commit: hop => {
      hops.push(hop)
      return recorder.commit(hop)
    },
  }
  const owner: ResolvedPersona = {
    id: 'p-owner',
    handle: 'owner',
    roleLabel: 'member',
    originAllowlist: [origin],
    authKind: 'cookie',
    headerName: null,
    secret: `sid=${SESSION}`,
    canaryMarkers: [],
  }
  const grant = makeLabGrant(origin, {
    tier: 3,
    personas: new Map([['owner', owner]]),
    scopePolicy: { runId: RUN, mode: 'staging_isolated', targetOrigins: [origin] },
  }) as unknown as Grant
  const browser = new ScopedBrowser(broker, { launchBrowser: async () => chromium })
  /** `page.goto(path)` on a fresh lease, entered as the round's script pages are. */
  const visit = async (path: string, persona: string | null = null) => {
    const signal = AbortSignal.timeout(5_000)
    const session = await browser.openLivePage(
      {
        persona,
        runId: RUN,
        universe: CANONICAL_LOGIN,
        quiesceOf: HOP_LEASE_ONLY,
        requestGuard: UNGUARDED_REQUESTS,
        dialogNonces: () => [],
        onExchange: () => `run-ex-${++recordedRuns}`,
        scrub: text => text,
        entry: { kind: 'navigate' },
        jar: { jar: 'round', tap },
        ...PLAIN_LIVE_PAGE,
      },
      grant,
      signal,
    )
    const committed = state.exchanges.length
    await roundLiveEntry(state)(persona ?? 'anonymous', session.navCustody, () =>
      session.page.goto(`${origin}${path}`),
    )
    await session.page.close()
    assert.equal(state.exchanges.length, committed + 1, `${path}: one hop committed`)
    return { recorded: state.exchanges.at(-1)!, hop: hops.at(-1)! }
  }
  const close = async () => {
    await browser.close()
    await broker.closeTransport()
  }
  return { state, recorder, visit, close }
}

type Lab = ReturnType<typeof roundLab>
type Recorded = Lab['state']['exchanges'][number]

async function withLab(run: (lab: Lab) => Promise<void>): Promise<void> {
  const lab = roundLab()
  try {
    await run(lab)
  } finally {
    await lab.close()
  }
}

/** The kernel's completeness verdict of one recorded response plane. */
const completenessOf = (ex: {
  readonly responseHeaders?: unknown
  readonly responseBody?: unknown
}) =>
  assessEnvelopeCompleteness(
    frameResponseWireBody(
      ex.responseBody,
      undefined,
      {
        method: 'GET',
        status: 200,
        target: '/',
        requestHeaders: [],
        responseHeaders: Object.entries(ex.responseHeaders as Record<string, string>),
      },
      false,
    ),
  )

/** The verdict in each kernel view the round ledger feeds: tenancy, RBAC and the outcome oracles. */
const viewVerdicts = (ex: Recorded) =>
  [
    toTenancyExchange(ex, { kind: 'unattested' }),
    toRbacExchange(ex),
    toOutcomeOracleExchange(ex),
  ].map(completenessOf)

const thrice = <T>(verdict: T): T[] => [verdict, verdict, verdict]

describe('live page hops keep the wire body length in the round ledger', () => {
  test('a CSRF page and its token-free twin are complete in every kernel view', () =>
    withLab(async lab => {
      for (const [path, body] of [
        ['/csrf', CSRF_PAGE],
        ['/plain', PLAIN_PAGE],
      ] as const) {
        const { recorded, hop } = await lab.visit(path)
        assert.equal(hop.exchange.body === body, path === '/plain', 'only the token is redacted')
        assert.equal(recorded.responseBody, body)
        const wireBytes = Buffer.byteLength(body)
        assert.equal(recorded.responseHeaders['content-length'], String(wireBytes), 'wire header')
        assert.deepEqual(viewVerdicts(recorded), thrice({ kind: 'complete', wireBytes }))
      }
    }))

  test('a body past the capture ceiling stays a flagged cut capture', () =>
    withLab(async lab => {
      const { recorded } = await lab.visit('/huge')
      assert.deepEqual(
        viewVerdicts(recorded),
        thrice({ kind: 'truncated', cause: 'capture_flagged' }),
      )
    }))

  test('a hop one byte short of its Content-Length is still a length mismatch', () =>
    withLab(async lab => {
      const { hop } = await lab.visit('/csrf')
      const { headers, body } = hop.wireView!
      lab.recorder.commit({
        ...hop,
        exchangeRef: 'one-byte-short',
        wireView: { headers, body: body.slice(0, -1) },
      })
      assert.deepEqual(
        viewVerdicts(lab.state.exchanges.at(-1)!),
        thrice({ kind: 'truncated', cause: 'declared_length_mismatch' }),
      )
    }))

  test('a binary download carries its exact bytes', () =>
    withLab(async lab => {
      const { recorded } = await lab.visit('/download')
      assert.deepEqual(toTenancyExchange(recorded, { kind: 'unattested' }).responseBinary, {
        bodyBase64: BINARY.toString('base64'),
        truncated: false,
      })
    }))

  test('persona secrets and a vault cookie rotated on the same hop never enter the ledger', () =>
    withLab(async lab => {
      const { recorded } = await lab.visit('/echo', 'owner')
      const ledger = JSON.stringify(recorded)
      assert.ok(!ledger.includes(SESSION), 'persona secret scrubbed')
      assert.ok(!ledger.includes(ROTATED), 'rotated vault cookie scrubbed')
      assert.ok(recorded.responseBody.includes(TOKEN), 'control: target values stay readable')
    }))

  test('a hop without a raw capture falls back to the redacted projection', () =>
    withLab(async lab => {
      const { hop } = await lab.visit('/csrf')
      lab.recorder.commit({ ...hop, exchangeRef: 'no-capture', wireView: null })
      const fallback = lab.state.exchanges.at(-1)!
      assert.equal(fallback.responseBody, hop.exchange.body)
      assert.ok(!JSON.stringify(fallback).includes(TOKEN))
    }))

  test('sealed script-page entries of a CSRF page are complete', () =>
    withLab(async lab => {
      const canary = 'https://canary-r1.example.test'
      await lab.visit(`/csrf?next=${encodeURIComponent(canary)}`)
      await lab.visit('/csrf?next=%2Fhome')
      const arms = pairScriptPageArms(lab.state, canary, () => ({
        kind: 'unprojected',
        reason: 'fact_log_unbound',
      }))
      assert.ok(arms.kind === 'paired', JSON.stringify(arms))
      for (const arm of [arms.variant, arms.control]) {
        assert.equal(arm.responseBody, CSRF_PAGE)
        assert.equal(completenessOf(arm).kind, 'complete')
      }
    }))
})
