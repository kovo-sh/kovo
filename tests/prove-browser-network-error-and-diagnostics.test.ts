/**
 * Rung-1 (<5s): a prove round's page waits out a transient origin outage exactly as `user.fetch` does (an open breaker,
 * a restarting target's connect refusal) instead of failing `network_error` -> `circuit_open`, and never re-sends a
 * request the target may have acted on. A failure that stays carries its concrete cause to the worker: the socket
 * error, the circuit's scope and route, and the clean twin's URL and status.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, describe, test, type TestContext } from 'node:test'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import {
  LiveNavFailure,
  rootNavAttemptEventOf,
} from '../src/server/boundary/browser/live-nav-failure.ts'
import { ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import { wireTapDeps } from '../src/server/boundary/browser/scoped-browser-request-policy.ts'
import {
  deniedRequestOf,
  WireTapNavLedger,
  type DeniedRequest,
} from '../src/server/boundary/browser/wire-tap-nav-ledger.ts'
import {
  interceptBrowserRequest,
  type WireTapRoute,
  type WireTapSite,
} from '../src/server/boundary/browser/wire-tap.ts'
import type { Grant, RawHttpResponse } from '../src/server/boundary/transport/broker.ts'
import { brokerFailureDetailOf } from '../src/server/boundary/transport/broker-denial.ts'
import { BrokerCircuitOpen } from '../src/server/boundary/transport/broker-types.ts'
import type { RuntimeHopRound } from '../src/server/core/ports/kovo-scan-runtime-http.ts'
import { createSeamRoundCustody } from '../src/server/engine/coding-swarm/seam-kernel-port.ts'
import { createSeamSend } from '../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import { bindLiveSeamBrowser } from '../src/server/engine/live-seam-browser.ts'
import { kernelReasonFacts } from '../src/server/verify/coding-prove/prove-browser-exec-reason-facts.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { realRunStore } from './helpers/real-run-store.ts'
import { createTestExecutionSeam, createTestSeamBridgeState } from './helpers/seam-test-factory.ts'
import { UNGUARDED_REQUESTS } from './helpers/unguarded-requests.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

/** A loopback port nothing listens on until `start()`: a restarting target. */
async function restartingTarget(t: TestContext) {
  const wire: string[] = []
  const server = createServer((req, res) => {
    wire.push(`${req.method} ${req.url}`)
    res.writeHead(200, { 'content-type': 'text/html' }).end('<title>Sign in</title>')
  })
  const listen = async (port: number) => {
    server.listen(port, '127.0.0.1')
    await once(server, 'listening')
    return (server.address() as AddressInfo).port
  }
  const port = await listen(0)
  await new Promise<void>(resolve => server.close(() => resolve()))
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  return { origin: `http://127.0.0.1:${port}`, wire, start: () => listen(port) }
}

/** The real prove host over the seam's round custody, the real broker and real Chromium; `null` without Chromium. */
async function proveHostOn(
  t: TestContext,
  origin: string,
  onCircuitOpen: () => void = () => undefined,
) {
  try {
    const options = buildPlaywrightChromiumLaunchOptions({ env: process.env })
    await (await launchPlaywrightChromium<{ close(): Promise<void> }>(options)).close()
  } catch (err) {
    t.skip(`no Playwright Chromium: ${err instanceof Error ? err.message : String(err)}`)
    return null
  }
  const runId = `run-${randomUUID()}`
  // One refusal opens the breaker, so the page meets both halves of the outage: the refusal, then the open circuit.
  const broker = new SealedRunBroker({ circuit5xxThreshold: 1 })
  const scoped = new ScopedBrowser(broker)
  t.after(async () => {
    await scoped.close()
    broker.closeTransport()
  })
  const grant = {
    ...makeLabGrant(origin, { tier: 3 }),
    audit: (outcome: string) => outcome === 'circuit_open' && onCircuitOpen(),
    scopePolicy: { mode: 'staging_isolated', targetOrigins: [origin], runId },
  } as unknown as Grant
  const browser = bindLiveSeamBrowser(scoped, grant, [origin], () => 'ex')
  const custody = createSeamRoundCustody(
    createTestSeamBridgeState(
      runId,
      createTestExecutionSeam({
        storage: realRunStore(after, { runs: [runId] }).store,
        v9ProveRoundBroker: { workerId: 'w1', broker },
        browser,
      }),
    ),
    async () => assert.fail('the script sends no user.fetch'),
  )
  return createCodingProveHost({
    ...proveHostTestPorts(),
    runId,
    targetOrigin: origin,
    send: custody.send,
    personas: attestedPersonas([]),
    originQuiesce: custody.originQuiesce,
    browserPort: custody.browser,
  })
}

const gotoLogin = (options: string) => `
  const page = await kovo.users.anon.newPage()
  const res = await page.goto('/login', ${options})
  throw new Error('login answered ' + res.status())`

describe('a prove round page on an origin that is briefly down', () => {
  test('page.goto waits the outage out and loads the page once', async t => {
    const target = await restartingTarget(t)
    let outages = 0
    const host = await proveHostOn(t, target.origin, () => {
      // Back up only once the page has met the outage.
      if (outages++ === 0) void target.start()
    })
    if (host === null) return
    const out = await host.runProofScript({ oracle: 'xss_stored', script: gotoLogin('{}') })
    assert.equal(outages, 1)
    assert.match(out.hint ?? '', /login answered 200/, JSON.stringify(out))
    assert.equal(target.wire.filter(line => line === 'GET /login').length, 1)
  })

  test('an origin that stays down is named in the error the worker reads', async t => {
    const target = await restartingTarget(t)
    const host = await proveHostOn(t, target.origin)
    if (host === null) return
    const script = gotoLogin('{ timeout: 1200 }')
    const out = await host.runProofScript({ oracle: 'xss_stored', script })
    assert.equal(out.confirmed, false)
    assert.match(out.hint ?? '', /waiting for the target to recover: /, JSON.stringify(out))
    assert.match(out.hint ?? '', /ECONNREFUSED/, JSON.stringify(out))
  })
})

const APP = 'http://127.0.0.1:9'
const socketError = (code: string) => Object.assign(new Error(`socket ${code}`), { code })
const OK: RawHttpResponse = {
  status: 200,
  headers: { 'content-type': 'text/html' },
  body: 'ok',
  bodyBytes: 2,
}

/** One page hop through the real WireTap and broker, over a wire that answers each dial from `script` in turn. */
async function tapHop(
  script: readonly (Error | RawHttpResponse)[],
  round: RuntimeHopRound,
  hop: { readonly method: string; readonly resourceType: string },
) {
  let dials = 0
  const broker = new SealedRunBroker({
    transport: async () => {
      const step = script[Math.min(dials++, script.length - 1)]
      if (step instanceof Error) throw step
      return step ?? OK
    },
  })
  const denied: DeniedRequest[] = []
  const settled: string[] = []
  const site: WireTapSite = {
    broker,
    grant: makeLabGrant(APP, { tier: 3 }) as unknown as Grant,
    tier: 3,
    allowLocalLab: true,
    assetScope: undefined,
    pageOrigin: APP,
    persona: undefined,
    brokerScope: { runId: `run-${randomUUID()}` },
    beforeWireSend: async () => undefined,
    quiesceOf: async () => ({ kind: 'hop_lease', hopCustody: 'isolated_prove', round }),
    requestGuard: UNGUARDED_REQUESTS,
    secrets: [],
    timeoutMs: 2_000,
    signal: AbortSignal.timeout(4_000),
    xhrBodyBudget: { chars: 0 },
    harvestMode: 'safe_interactive',
    onDenied: d => void denied.push(d),
    onRecord: () => undefined,
  }
  const route: WireTapRoute = {
    request: () => ({
      url: () => `${APP}/login`,
      method: () => hop.method,
      headers: () => ({}),
      postData: () => (hop.method === 'GET' ? null : 'a=1'),
      resourceType: () => hop.resourceType,
      isNavigationRequest: () => false,
      frame: () => ({ parentFrame: () => null }),
    }),
    abort: async () => void settled.push('abort'),
    fulfill: async res => void settled.push(`fulfill ${res.status}`),
  }
  await interceptBrowserRequest(route, { route: async () => undefined }, wireTapDeps, site)
  broker.closeTransport()
  return { dials, settled, reasons: denied.map(d => d.reason) }
}

const ROUND: RuntimeHopRound = { kind: 'round', session: 'r1' }
const NO_ROUND: RuntimeHopRound = { kind: 'no_round', reason: 'test' }
const DOCUMENT = { method: 'GET', resourceType: 'document' }

describe('which page hops are sent again', () => {
  test('a refused connect of a round page is; outside a round it fails at once, with its cause', async () => {
    const refusedOnce = [socketError('ECONNREFUSED'), OK]
    const inRound = await tapHop(refusedOnce, ROUND, DOCUMENT)
    assert.deepEqual([inRound.dials, inRound.settled], [2, ['fulfill 200']])
    const outside = await tapHop(refusedOnce, NO_ROUND, DOCUMENT)
    assert.deepEqual([outside.dials, outside.settled], [1, ['abort']])
    assert.deepEqual(outside.reasons, [
      {
        kind: 'broker_failed',
        code: 'network_error',
        detail: 'Error ECONNREFUSED: socket ECONNREFUSED',
      },
    ])
  })

  test('a reset the target may have acted on never is (a form POST stays one write)', async () => {
    const reset = [socketError('ECONNRESET'), OK]
    const out = await tapHop(reset, ROUND, { method: 'POST', resourceType: 'document' })
    assert.deepEqual([out.dials, out.settled], [1, ['abort']])
    assert.deepEqual(out.reasons, [
      {
        kind: 'broker_failed',
        code: 'network_error',
        detail: 'Error ECONNRESET: socket ECONNRESET',
      },
    ])
  })
})

const routeOpen = () => new BrokerCircuitOpen(APP, 'route tripped', 'unsent', 'route', '/login')

describe('a failure keeps its concrete cause', () => {
  test('BROKER_CIRCUIT_OPEN names the scope and route it covers', async () => {
    const seam = createTestExecutionSeam({
      storage: realRunStore(after, { runs: ['run-circuit-scope'] }).store,
    })
    const st = createTestSeamBridgeState('run-circuit-scope', seam)
    const { send } = createSeamSend(
      st,
      new Set(),
      () => undefined,
      async () => {
        throw routeOpen()
      },
    )
    await assert.rejects(
      send('anonymous', {
        method: 'GET',
        url: `${APP}/login`,
        round: NO_ROUND,
      }),
      { error: 'BROKER_CIRCUIT_OPEN', message: /scope=route route=\/login/ },
    )
    assert.equal(
      brokerFailureDetailOf(routeOpen()),
      'BrokerCircuitOpen scope=route route=/login wire=unsent: route tripped',
    )
  })

  test('the navigation error and the run event carry the refusal, scrubbed', async () => {
    const scrub = (text: string) => text.replaceAll('hunter2', '[redacted]')
    const reason = {
      kind: 'broker_failed',
      code: 'network_error',
      detail: 'Error: token hunter2 refused',
    } as const
    const denied = deniedRequestOf(
      `${APP}/login`,
      { kind: 'top_level_document', method: 'GET' },
      reason,
    )
    const nav = new LiveNavFailure(scrub)
    const blocked = () => {
      nav.noteDenied(denied)
      return Promise.reject(new Error('page.goto: net::ERR_BLOCKED_BY_CLIENT\nCall log:'))
    }
    const said = '(broker_failed network_error: Error: token [redacted] refused)'
    await assert.rejects(nav.run(`${APP}/login`, blocked), {
      message: `page.goto: net::ERR_BLOCKED_BY_CLIENT ${said}\nCall log:`,
    })
    // The next navigation starts clean: an earlier refusal is never blamed for its failure.
    const own = () => Promise.reject(new Error('page.goto: Timeout'))
    await assert.rejects(nav.run(`${APP}/other`, own), { message: 'page.goto: Timeout' })

    const ledger = new WireTapNavLedger(
      () => undefined,
      () => 'unattested',
    )
    const event = rootNavAttemptEventOf(ledger.recordDenied(denied), scrub)
    assert.deepEqual(event.reason, { ...reason, detail: 'Error: token [redacted] refused' })
  })

  test('an unserved clean twin is named with its URL and status', () => {
    type Args = Parameters<typeof kernelReasonFacts>
    const probe = { binding: { kind: 'installed' } } as unknown as Args[1]
    const wire = { exchanges: [], alsoRendered: [], scrub: (t: string) => t } as ReturnType<Args[2]>
    const load = { origin: APP, pathAndQuery: '/notes/7', status: 500 } as ReturnType<Args[3]>
    assert.equal(
      kernelReasonFacts(
        'clean_twin_unserved',
        probe,
        () => wire,
        () => load,
        null,
      ),
      `cleanTwinUrl=${APP}/notes/7 cleanTwinStatus=500`,
    )
  })
})
