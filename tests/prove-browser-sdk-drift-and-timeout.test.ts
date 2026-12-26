/**
 * Rung-1 (<5s, $0) contract: `kovo.browser` guidance and runtime agree inside `--prove` rounds (SDK-DRIFT).
 *   - the `browser_exec` `xss_no_sink_witness` hint never prescribes a `domSnapshot` step (proof rounds bind no scratch
 *     dir, so the step always fails there); it names the visit result's `domHtml` instead;
 *   - a browser visit's wire deadline never outlives the round: a script `timeoutMs` (or the port default) past the
 *     round's remaining budget is clamped to it (`coding_prove.browser.timeout_clamped`), through the real host too.
 *
 * Hermetic: in-memory browser port and a counting `send`; no Chromium, no network.
 */
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  browserExecTestHost,
  sealedLoad,
  settleBrowserExecRound,
} from './helpers/browser-exec-causal-host.ts'

import { maxBrowserTimeoutMs } from '../src/server/boundary/browser/scoped-browser-visit-validation.ts'
import type { RuntimeBrowserVisitResult } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { HostMintedOracle } from '../src/server/proof-receipt.ts'
import type { ScopedBrowserVisitOptions } from '../src/server/boundary/browser/scoped-browser-grant.ts'
import {
  mintBrowserExecNonce,
  recordBrowserAttestation,
} from '../src/server/verify/coding-prove/prove-browser-exec-settlement.ts'
import {
  createProveBrowserApi,
  type ProveBrowserPort,
} from '../src/server/verify/coding-prove/prove-browser.ts'
import { ProveConsoleBuffer } from '../src/server/verify/coding-prove/prove-console.ts'
import { newProveRoundBindings } from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { ProveRoundClock } from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import {
  newRoundExecLedgers,
  type RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'
import { testBrowserCustody } from './helpers/prove-browser-custody.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { unexpectedRuntimeLivePage } from './helpers/live-page-test-fakes.ts'
import { QUIESCED_HYDRATION } from './helpers/browser-visit-outcome.ts'

const ORIGIN = 'http://127.0.0.1:9'
const RUN_ID = 'run-browser-sdk-drift'

function roundState(): RoundState {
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

function silentVisit(state: RoundState, roleTag: string, nonce: string, path: string): void {
  const startedAtMs = Date.now()
  recordBrowserAttestation(state, {
    navigatedUrls: [`${ORIGIN}${path}`],
    documentLoad: sealedLoad(`${ORIGIN}${path}`, `doc-${roleTag}`),
    entry: 'visit',
    renderedMarkupCarriesNonce: false,
    stepsCarryNonce: false,
    persona: 'bob',
    roleTag,
    attestationNonce: nonce,
    callback: null,
    callbackCount: 0,
    rejectedAttempts: 0,
    shortAlias: { status: 'unattached' },
    binding: { kind: 'attached' },
    priorNonceCalls: { settled: 0, unsettled: 0, latestSettledAtMs: null },
    startedAtMs,
    endedAtMs: startedAtMs + 1,
    priorExchangeCount: 0,
  })
}

function visitResult(url: string): RuntimeBrowserVisitResult {
  return {
    status: 200,
    finalUrl: url,
    title: 'Home',
    domText: '',
    domHtml: '<p>home</p>',
    domHtmlTruncated: false,
    exchangesOmitted: 0,
    exchanges: [],
    console: [],
    steps: [],
    c8Attested: false,
    hydration: QUIESCED_HYDRATION,
    c8Attestation: null,
  }
}

/** A browser port recording the options every drive received. */
function recordingPort(): { port: ProveBrowserPort; seen: ScopedBrowserVisitOptions[] } {
  const seen: ScopedBrowserVisitOptions[] = []
  return {
    seen,
    port: {
      openLivePage: unexpectedRuntimeLivePage,
      visitPage: async (_persona, url, opts) => (seen.push(opts), visitResult(url)),
      runSession: async (_persona, url, _steps, opts) => (seen.push(opts), visitResult(url)),
    },
  }
}

function countingHost(port: ProveBrowserPort | null = null) {
  const counters = new Map<string, number>()
  let sends = 0
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: RUN_ID,
    targetOrigin: ORIGIN,
    personas: [
      { id: 'alice', tenant: 't-a', role: 'admin', authenticated: true, routingHeaders: {} },
    ],
    send: async () => (sends++, { status: 200, headers: {}, body: '{}' }),
    onCounter: (name, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
    ...(port
      ? {
          browserPort: {
            kind: 'bound',
            forRound: () => port,
            crossOriginRead: { kind: 'unavailable', reason: 'test_no_cors_reader' },
            crossSite: { kind: 'unavailable', reason: 'test_no_cross_site' },
          } as const,
        }
      : {}),
  })
  return { host, counters, sends: () => sends }
}

describe('browser_exec settlement guidance matches the --prove browser contract', () => {
  it('xss_no_sink_witness never prescribes a DOM inspection step', () => {
    const state = roundState()
    const mint = mintBrowserExecNonce(state, RUN_ID, Date.now())
    silentVisit(state, 'probe', mint.nonce, `/search?q=${mint.nonce}`)
    silentVisit(state, 'control', mint.nonce, '/search?q=plain')
    const out = settleBrowserExecRound(
      state,
      { oracle: 'xss_reflected', script: '' },
      browserExecTestHost(p => `fp-${p}`),
    )
    assert.equal(out.reasonCode, 'binding_not_invoked', JSON.stringify(out))
    const hint = String(out.hint)
    assert.ok(!hint.includes('domSnapshot'), hint)
    assert.ok(!hint.includes('domHtml'), hint)
  })
})

describe('browser timeoutMs is bounded by the remaining round budget', () => {
  const api = (remainingRoundMs: number | null) => {
    const counters = new Map<string, number>()
    const { port, seen } = recordingPort()
    const browser = createProveBrowserApi({
      browserPort: port,
      emitCounter: (name, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
      onCapturedExchange: () => {},
      allowedOrigins: [ORIGIN],
      personas: ['alice'],
      custody: testBrowserCustody(remainingRoundMs),
    })
    return { browser, seen, counters }
  }

  it('a timeoutMs past the round budget (> 30s) is clamped to it, with truncation telemetry', async () => {
    const { browser, seen, counters } = api(1_500)
    await browser.visit('alice', '/home', { timeoutMs: 60_000 })
    await browser.session('alice', '/home', [{ kind: 'click', selector: '#go' }], {
      timeoutMs: 45_000,
    })
    assert.deepEqual(
      seen.map(o => o.timeoutMs),
      [1_500, 1_500],
    )
    assert.equal(counters.get('coding_prove.browser.timeout_clamped'), 2)
  })

  it('an absent timeoutMs gets the round budget when the port default would outlive it', async () => {
    const { browser, seen, counters } = api(2_000)
    await browser.visit('alice', '/home')
    assert.equal(seen[0]!.timeoutMs, 2_000)
    assert.equal(counters.get('coding_prove.browser.timeout_clamped'), 1)
  })

  it('a deadline inside the round budget, or no armed round clock, passes through untouched', async () => {
    const roomy = api(maxBrowserTimeoutMs + 10_000)
    await roomy.browser.visit('alice', '/home', { timeoutMs: 10_000 })
    await roomy.browser.visit('alice', '/home')
    assert.deepEqual(
      roomy.seen.map(o => o.timeoutMs),
      [10_000, undefined],
    )
    const unarmed = api(null)
    await unarmed.browser.visit('alice', '/home', { timeoutMs: 60_000 })
    assert.equal(unarmed.seen[0]!.timeoutMs, 60_000)
    assert.equal(roomy.counters.get('coding_prove.browser.timeout_clamped'), undefined)
    assert.equal(unarmed.counters.get('coding_prove.browser.timeout_clamped'), undefined)
  })

  it('the real host round clock clamps a 60s visit timeout to the round deadline', async () => {
    const { port, seen } = recordingPort()
    const { host, counters } = countingHost(port)
    const out = await host.runExploreScript({
      script:
        "const r = await kovo.browser.visit('alice', '/home', { timeoutMs: 60_000 })\nreturn r.title",
      timeoutMs: 5_000,
    })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.equal(seen.length, 1)
    const t = seen[0]!.timeoutMs ?? Infinity
    assert.ok(t > 0 && t <= 5_000, `visit timeout ${t} must fit the 5s round`)
    assert.equal(counters.get('coding_prove.browser.timeout_clamped'), 1)
  })
})
