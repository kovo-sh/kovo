/**
 * Rung-1 (<5s, $0) rendered-visit wire-length fidelity: the broker swaps a CSRF token in its redacted projection for a
 * longer `[redacted:...]` marker but keeps the wire `Content-Length`. The live seam's browser-visit recorder used to
 * stamp that redacted body + the wire header into `HostFactLog`, so the sealer read every such visit as a cut envelope
 * (`declared_length_mismatch`) and every later proof of the run was vetoed. The wire tap now binds the broker's
 * pre-redaction capture to the exchange and the recorder stamps the wire's own bytes (as `live-egress.ts` does for
 * `kovo.get` hops), while every LLM-facing surface (persisted exchange, wire-tap record) stays redacted.
 * The isolated visit's passive subresource gate parses those same executed bytes (a `<script src>` the redacted
 * projection rewrote was refused), the bound grant heuristic-redacts every pinned href / refused origin at egress, and a
 * best-effort CDP tally splits each refused origin's requests by initiator type (`parser` / `script` / `other`).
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
  type WireTapContext,
  type WireTapRecord,
  type WireTapRoute,
  type WireTapSite,
} from '../src/server/boundary/browser/wire-tap.ts'
import { answeredExchangeOf } from '../src/server/boundary/browser/wire-tap-delivery.ts'
import type { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type {
  BrokerExchangeResult,
  Grant,
  PublicAddress,
  RawHttpResponse,
} from '../src/server/boundary/transport/broker.ts'
import { createBrowserPort } from '../src/server/boundary/browser/port.ts'
import {
  createHostExecutionAttestor,
  KOVO_EXECUTION_ATTESTATION_BINDING,
  ScopedBrowser,
} from '../src/server/boundary/browser/scoped-browser.ts'
import type { ShortAliasHostExecutionAttestor } from '../src/server/boundary/browser/scoped-browser-isolated-visit.ts'
import { NO_PRIOR_NONCES } from '../src/server/boundary/browser/scoped-browser-nonce-ledger.ts'
import { FakeCdpBrowserPage } from './helpers/scoped-browser-port-fake.ts'
import { bindScopedBrowserGrant } from '../src/server/boundary/browser/scoped-browser-grant.ts'
import type { PlaywrightBrowserLike } from '../src/server/boundary/browser/scoped-browser-types.ts'
import { redact } from '../src/server/redact.ts'
import { BROKER_RESPONSE_BODY_HARD_MAX_BYTES } from '../src/server/run-safety-budgets.ts'
import { createBrowserVisitRecorder } from '../src/server/engine/live-browser-visit-recorder.ts'
import { LiveRoleDenialLedger } from '../src/server/engine/live-role-denial-ledger.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { assessEnvelopeCompleteness } from '../src/server/kernel/evidence-view/wire-completeness.ts'
import type { LiveRoleDenialExchange } from '../src/server/engine/live-role-denial-ledger.ts'
import { CANONICAL_LOGIN } from '../src/server/broker-session-isolation.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'
import { UNGUARDED_REQUESTS } from './helpers/unguarded-requests.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const TOKEN = 'f3a91c07d2e84b56a1c9e0d7'
const formPage = (token: string | undefined): string =>
  '<html><body><form method="post" action="/profile">' +
  (token === undefined ? '' : `<input type="hidden" name="csrfmiddlewaretoken" value="${token}">`) +
  '<input type="text" name="bio" value="plain visible bio"></form></body></html>'

const context: WireTapContext = {
  route: async () => undefined,
}

/** The sealer's envelope verdict for one recorded response (same inputs `seal.ts` derives from the fact). */
function envelopeOf(body: string, headers: Readonly<Record<string, string>>) {
  const declared = Object.entries(headers).find(([k]) => k.toLowerCase() === 'content-length')
  return assessEnvelopeCompleteness({
    kind: 'raw_wire',
    text: body,
    wireBytes: Buffer.byteLength(body, 'utf8'),
    declaredBytes: declared ? Number(declared[1]) : null,
    captureTruncated: Object.keys(headers).some(k => k.toLowerCase() === 'x-kovo-truncated'),
  })
}

async function visitHarness(
  t: TestContext,
  page: string,
  onPageBody: (body: string | Buffer | undefined) => void = () => undefined,
) {
  const server = createServer((req, res) => {
    req.resume()
    res.writeHead(200, {
      'content-type': 'text/html',
      'cache-control': 'no-store',
      'content-length': String(Buffer.byteLength(page)),
    })
    res.end(page)
  })
  t.after(
    () =>
      new Promise<void>(resolve => {
        server.closeAllConnections()
        server.close(() => resolve())
      }),
  )
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  const factLog = new HostFactLog()
  const persisted: BrokerExchangeResult[] = []
  const ledger: LiveRoleDenialExchange[] = []
  const denials = new LiveRoleDenialLedger({})
  denials.recordExchange = ex => void ledger.push(ex)
  const records: WireTapRecord[] = []
  const recorder = createBrowserVisitRecorder({
    chargeUnrecorded: () => undefined,
    grant: { personas: new Map() },
    count: () => undefined,
    factLog,
    persist: x => {
      persisted.push(x)
      return `ex_${persisted.length}`
    },
    liveRoleDenial: { ledger: denials },
  })
  const exchangeIds: string[] = []
  const site: WireTapSite = {
    broker: new SealedRunBroker({ rejectUnauthorized: false }),
    grant: makeLabGrant(origin, { tier: 3 }) as unknown as Grant,
    tier: 3,
    allowLocalLab: true,
    assetScope: undefined,
    pageOrigin: origin,
    persona: undefined,
    brokerScope: { session: 'r1-alice', runId: `run-${randomUUID()}` },
    beforeWireSend: async () => undefined,
    quiesceOf: HOP_LEASE_ONLY,
    requestGuard: { kind: 'unguarded' },
    secrets: [],
    timeoutMs: 4_000,
    signal: AbortSignal.timeout(4_000),
    xhrBodyBudget: { chars: 0 },
    onDenied: () => undefined,
    // Mirrors `runIsolatedVisit`: every non-asset exchange reaches the run's `onExchange` (the live recorder).
    onRecord: (rec, ev, raw) => {
      records.push(rec)
      const exchange = answeredExchangeOf(ev)
      if (exchange && !ev.assetHydration) exchangeIds.push(recorder.record(exchange, raw))
    },
  }
  const route: WireTapRoute = {
    request: () => ({
      url: () => `${origin}/profile`,
      method: () => 'GET',
      headers: () => ({}),
      postData: () => null,
      resourceType: () => 'document',
      isNavigationRequest: () => true,
      frame: () => ({ parentFrame: () => null }),
    }),
    abort: async code => assert.fail(`page resource aborted: ${code ?? 'aborted'}`),
    fulfill: async response => onPageBody(response.body),
  }
  await interceptBrowserRequest(
    route,
    context,
    { classify: classifyBrowserHttpRequest, resolvePersona: resolvePersonaForBrowserRequest },
    site,
  )
  assert.equal(exchangeIds.length, 1, 'precondition: the visit recorded one exchange')
  const fact = factLog.getExchange(exchangeIds[0]!)
  assert.ok(fact, 'precondition: the visit is a host fact')
  return { fact, persisted, ledger, records, recorder }
}

describe('rendered-visit host facts keep the wire body length', () => {
  it('a CSRF-redacted visit stamps pre-redaction bytes matching the wire Content-Length', async t => {
    const page = formPage(TOKEN)
    const { fact, persisted, ledger, records } = await visitHarness(t, page)
    const redacted = persisted[0]!
    assert.ok(!redacted.body.includes(TOKEN), 'precondition: the broker redacted the CSRF token')
    assert.ok(redacted.body.includes('[redacted'), 'precondition: a redaction marker replaced it')
    assert.equal(
      envelopeOf(redacted.body, redacted.respHeaders).kind,
      'truncated',
      'precondition: the redacted projection reads as declared_length_mismatch',
    )

    assert.equal(fact.rawResponseBody, page, 'the host fact holds the wire bytes')
    assert.equal(fact.responseHeaders['content-length'], String(Buffer.byteLength(page)))
    assert.deepEqual(envelopeOf(fact.rawResponseBody ?? '', fact.responseHeaders), {
      kind: 'complete',
      wireBytes: Buffer.byteLength(page),
    })
    // DJ-SDR S2: a fact-stamped anonymous visit rides the ledger's same-origin veto transcript (never pair evidence).
    assert.deepEqual(
      ledger.map(x => [x.credKey ?? null, x.hostOrder, x.responseBody]),
      [[null, { kind: 'fact_log', seq: fact.seq }, page]],
      'the anonymous visit reaches the veto transcript with its host seq and wire bytes',
    )

    // LLM-facing planes stay redacted: the persisted exchange and the wire-tap record never carry the raw token.
    assert.ok(!JSON.stringify(persisted).includes(TOKEN))
    assert.ok(!JSON.stringify(records).includes(TOKEN))
  })

  it('an exchange recorded without its raw capture falls back to the redacted projection', async t => {
    const { persisted, recorder } = await visitHarness(t, formPage(TOKEN))
    const factLog = new HostFactLog()
    const again = createBrowserVisitRecorder({
      chargeUnrecorded: () => undefined,
      grant: { personas: new Map() },
      count: () => undefined,
      factLog,
      persist: () => 'ex_again',
      liveRoleDenial: { ledger: new LiveRoleDenialLedger({}) },
    })
    again.record(persisted[0]!, null)
    assert.ok(!factLog.getExchange('ex_again')?.rawResponseBody?.includes(TOKEN))
    assert.equal(recorder.dropped, 0)
  })

  it('a page past the capture ceiling reaches Chromium whole and its fact is sealed as a cut capture', async t => {
    const page = `<html><!--${'a'.repeat(BROKER_RESPONSE_BODY_HARD_MAX_BYTES)}--><p>end</p></html>`
    let delivered: string | Buffer | undefined
    const { fact, persisted } = await visitHarness(t, page, body => {
      delivered = body
    })
    assert.ok(Buffer.from(page).equals(Buffer.from(delivered ?? '')), 'the page loads every byte')
    assert.equal(persisted[0]!.bodyTruncated, true)
    assert.equal(persisted[0]!.bodyBytes, BROKER_RESPONSE_BODY_HARD_MAX_BYTES)
    assert.ok(!fact.rawResponseBody?.includes('<p>end</p>'), 'the fact holds only the capture')
    assert.equal(envelopeOf(fact.rawResponseBody ?? '', fact.responseHeaders).kind, 'truncated')
  })

  it('clean twin: a visit with no redacted secret stamps its body verbatim and complete', async t => {
    const page = formPage(undefined)
    const { fact, persisted } = await visitHarness(t, page)
    assert.equal(persisted[0]!.body, page)
    assert.equal(fact.rawResponseBody, page)
    assert.equal(envelopeOf(page, fact.responseHeaders).kind, 'complete')
  })
})

const APP = 'https://app.fixture.test'
const CDN = 'https://cdn.fixture.test'
const FOREIGN = 'https://foreign.fixture.test'
const WIDGET_SRC = `${CDN}/w.js?token=${TOKEN}`
/** The bytes Chromium executes; the broker's projection heuristic-redacts the token inside the `<script src>`. */
const RAW_DOCUMENT = `<html><body><script src="${WIDGET_SRC}"></script></body></html>`

interface CdpRequest {
  readonly url: string
  readonly resourceType: string
  /** CDP `Network.requestWillBeSent` initiator type; `null` = no CDP event for this request. */
  readonly initiator: string | null
}

/** Playwright double whose context exposes a host CDP session: each request first emits `requestWillBeSent`. */
function fakeCdpChromium(
  subrequests: readonly CdpRequest[],
  served: string[],
  cdp: boolean,
): PlaywrightBrowserLike {
  return {
    close: async () => undefined,
    isConnected: () => true,
    newContext: async () => {
      let handler: ((route: unknown) => Promise<void> | void) | null = null
      const listeners: Array<(params: unknown) => void> = []
      const drive = async (spec: CdpRequest) => {
        for (const l of spec.initiator === null ? [] : listeners)
          l({ request: { url: spec.url }, initiator: { type: spec.initiator } })
        await handler?.({
          request: () => ({
            url: () => spec.url,
            method: () => 'GET',
            headers: () => ({}),
            postData: () => null,
            resourceType: () => spec.resourceType,
            isNavigationRequest: () => spec.resourceType === 'document',
            frame: () => ({ parentFrame: () => null }),
          }),
          abort: async () => undefined,
          fulfill: async () => void served.push(spec.url),
        })
      }
      const page = {
        goto: async (url: string) => {
          await drive({ url, resourceType: 'document', initiator: 'other' })
          for (const s of subrequests) await drive(s)
          return { status: () => 200 }
        },
        url: () => `${APP}/page`,
        title: async () => 'fixture',
        waitForTimeout: async () => undefined,
        waitForLoadState: async () => undefined,
        on: () => undefined,
        close: async () => undefined,
        evaluate: async (fn: () => unknown) =>
          fn.toString().includes('MutationObserver')
            ? undefined
            : {
                domHtml: '<html></html>',
                links: [],
                forms: [],
                cookieNames: [],
                localStorageKeys: [],
                sessionStorageKeys: [],
                postMessageListeners: {
                  count: 0,
                  hasOnMessage: false,
                  handlers: [],
                  observedEvents: 0,
                  canaryHandledWithoutOriginCheck: false,
                },
                canaryTriggered: false,
                canaryDetail: null,
                sinkTraces: [],
                selectorResult: null,
                fetchResult: null,
              },
      }
      return {
        addInitScript: async () => undefined,
        addCookies: async () => undefined,
        route: async (_pattern: string, h: (route: unknown) => Promise<void> | void) => {
          handler = h
        },
        routeWebSocket: async () => undefined,
        newPage: async () => page,
        ...(cdp
          ? {
              newCDPSession: async () => ({
                send: async () => ({}),
                on: (event: string, l: (params: unknown) => void) => {
                  if (event === 'Network.requestWillBeSent') listeners.push(l)
                },
              }),
            }
          : {}),
        close: async () => undefined,
      } as never
    },
  }
}

const publicAddr: PublicAddress = { address: '93.184.216.34', family: 4 }

/**
 * Real `RequestBroker` over a stub outer-edge wire transport serving the executed document / widget bytes: the broker
 * hands the wire tap its own pre-redaction capture and returns its own heuristic-redacted projection.
 */
function rawWireBroker(sent: string[]): RequestBroker {
  const transport = async (url: URL): Promise<RawHttpResponse> => {
    sent.push(url.href)
    const app = url.origin === APP
    const body = app ? RAW_DOCUMENT : 'render(widget)'
    const headers = { 'content-type': app ? 'text/html' : 'application/javascript' }
    return { status: 200, headers, body, bodyBytes: Buffer.byteLength(body) }
  }
  return new SealedRunBroker({ resolve: async () => [publicAddr], transport })
}

async function isolatedVisit(subrequests: readonly CdpRequest[], cdp = true) {
  const sent: string[] = []
  const served: string[] = []
  const taken: string[] = []
  const scoped = new ScopedBrowser(rawWireBroker(sent), {
    launchBrowser: async () => fakeCdpChromium(subrequests, served, cdp),
  })
  const runtime = bindScopedBrowserGrant({
    port: createBrowserPort({
      openBrowser: async () => ({ browser: scoped, close: () => scoped.close() }),
    }),
    grant: {
      origin: APP,
      tier: 2,
      maxRpsPerOrigin: 1000,
      canRead: o => o === APP,
      audit: () => undefined,
    },
    allowedOrigins: [APP],
    maxConcurrent: 1,
    // The live recorder is handed the same raw capture the initiator gate parsed.
    onExchange: (_exchange, raw) => {
      taken.push(raw?.body ?? '<none>')
      return `ex_${taken.length}`
    },
  })
  const result = await runtime.visitPage('anonymous', `${APP}/page`, {
    universe: CANONICAL_LOGIN,
    requestGuard: UNGUARDED_REQUESTS,
    attestationNonce: 'raw_custody_gate_nonce_0123456789abcdef',
    signal: undefined,
  })
  return { result, sent, served, taken }
}

describe('isolated visit parses the executed document bytes', () => {
  it('admits + pins the raw-referenced <script src>, redacts it at egress and splits refused initiators', async () => {
    const { result, sent, served, taken } = await isolatedVisit([
      { url: WIDGET_SRC, resourceType: 'script', initiator: 'parser' },
      { url: `${FOREIGN}/a.js`, resourceType: 'script', initiator: 'parser' },
      { url: `${FOREIGN}/b.js`, resourceType: 'script', initiator: 'script' },
      { url: `${FOREIGN}/c.css`, resourceType: 'stylesheet', initiator: 'preload' },
      { url: `${FOREIGN}/d.js`, resourceType: 'script', initiator: null },
    ])
    assert.ok(
      redact(RAW_DOCUMENT).includes('[redacted'),
      'precondition: the projection rewrote the src URL',
    )
    assert.deepEqual(
      sent,
      [`${APP}/page`, WIDGET_SRC],
      'the exact executed <script src> reaches the wire as a passive asset hop',
    )
    assert.deepEqual(served, [`${APP}/page`, WIDGET_SRC])
    assert.deepEqual(taken, [RAW_DOCUMENT], 'the fact-log recorder still takes the raw capture')
    const sub = result.subresources
    assert.equal(
      sub?.documentBytes,
      Buffer.byteLength(RAW_DOCUMENT),
      'document bytes are the executed wire bytes',
    )
    assert.equal(sub?.pinned.length, 1)
    assert.ok(sub?.pinned[0]?.href.startsWith(`${CDN}/w.js?`), JSON.stringify(sub))
    assert.ok(
      !JSON.stringify(result).includes(TOKEN),
      'the pinned href never leaves with its secret',
    )
    assert.deepEqual(sub?.denied, [{ origin: FOREIGN, count: 4 }])
    assert.deepEqual(sub?.deniedInitiators, [{ origin: FOREIGN, parser: 1, script: 1, other: 1 }])
  })

  it('a context without a CDP channel reports no initiator split; the gate verdicts are unchanged', async () => {
    const { result, served } = await isolatedVisit(
      [
        { url: WIDGET_SRC, resourceType: 'script', initiator: 'parser' },
        { url: `${FOREIGN}/a.js`, resourceType: 'script', initiator: 'script' },
      ],
      false,
    )
    assert.deepEqual(served, [`${APP}/page`, WIDGET_SRC])
    assert.deepEqual(result.subresources?.denied, [{ origin: FOREIGN, count: 1 }])
    assert.equal(result.subresources?.deniedInitiators, undefined)
  })
})

describe('isolated visit deadline bounds the C-8 settle drain', () => {
  const app = 'https://app.settle-deadline.example'
  const fakePage = () => new FakeCdpBrowserPage({ url: `${app}/inbox`, securityOrigin: app })

  it('an in-flight Page.getFrameTree read that never answers drains within the visit deadline', async () => {
    const attestor = createHostExecutionAttestor({
      now: Date.now,
      expectedOrigin: app,
      shortBindingName: 'q7',
      priorNonces: NO_PRIOR_NONCES,
    })
    const fake = fakePage()
    await attestor.attachToPage(fake.page())
    // Host CDP frame-tree read hangs forever: only the visit deadline can end the drain.
    fake.holdFrameTree()
    fake.run('main', `${KOVO_EXECUTION_ATTESTATION_BINDING}(${JSON.stringify(attestor.nonce)})`)
    // The visit hands its own `deadline` signal to the settle (typed by the isolated-visit seam).
    const settle: ShortAliasHostExecutionAttestor['settle'] = signal => attestor.settle(signal)
    const started = Date.now()
    await settle(AbortSignal.timeout(50))
    checkPerfBudget({
      file: import.meta.filename,
      name: 'settle-deadline-abort',
      ms: Date.now() - started,
      budgetMs: 2_000,
    })
    assert.equal(attestor.snapshot().verified, false, 'an undrained ancestry read never attests')
  })

  it('clean twin: a promptly answered frame-tree read drains and attests before the deadline', async () => {
    const attestor = createHostExecutionAttestor({
      now: Date.now,
      expectedOrigin: app,
      priorNonces: NO_PRIOR_NONCES,
    })
    const fake = fakePage()
    await attestor.attachToPage(fake.page())
    fake.run('main', `${KOVO_EXECUTION_ATTESTATION_BINDING}(${JSON.stringify(attestor.nonce)})`)
    await attestor.settle(AbortSignal.timeout(2_000))
    assert.equal(attestor.snapshot().verified, true)
  })
})
