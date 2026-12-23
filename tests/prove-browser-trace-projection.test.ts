/**
 * Every armed `kovo.browser` navigation projects a `HostBrowserTrace` into the bound run fact log under its
 * host-minted `navigationId`: the host-validated actor persona, `[navigationId, sha256(nonce)]` correlation ids (the
 * nonce plaintext never lands in the log), and `sinks: ['browser_exec']` only for a host-verified executing callback.
 * A clean twin whose markup was escaped or whose execution CSP blocked records `sinks: []`.
 */
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { describe, it } from 'node:test'
import type {
  RuntimeBrowserAttestedCallback,
  RuntimeBrowserVisitResult,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { HostMintedOracle } from '../src/server/proof-receipt.ts'
import { createProveBrowserApi } from '../src/server/verify/coding-prove/prove-browser.ts'
import {
  roundBrowserCustody,
  type BrowserTraceCustody,
} from '../src/server/verify/coding-prove/prove-browser-exec-settlement.ts'
import { ProveConsoleBuffer } from '../src/server/verify/coding-prove/prove-console.ts'
import { newProveRoundBindings } from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import { ProveRoundClock } from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import {
  newRoundExecLedgers,
  type RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'
import {
  openTestWriteSeal,
  recordedBrowserTraces,
  unboundBrowserTraces,
} from './helpers/prove-browser-custody.ts'
import { unexpectedRuntimeLivePage } from './helpers/live-page-test-fakes.ts'
import { QUIESCED_HYDRATION } from './helpers/browser-visit-outcome.ts'

const ORIGIN = 'https://app.fixture.test'
const NONCE = 'c82TraceNonce_q7Lm2Rk9Xw4p'
const NONCE_DIGEST = `sha256:${createHash('sha256').update(NONCE, 'utf8').digest('hex')}`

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
    session: 'c82:1',
    personaSessionOf: () => 'c82:1',
    caller: { kind: 'run_session' as const },
    bindings: newProveRoundBindings({}),
    ...newRoundExecLedgers(),
    settlementIntent: { kind: 'none', reason: 'non_tenancy_oracle' },
    retryAfter: 'honor',
  }
}

/** A port visit result: `executed` = the host attestor verified a nonce-carrying callback from an admitted frame. */
function visitResult(url: string, executed: boolean): RuntimeBrowserVisitResult {
  const callbacks: RuntimeBrowserAttestedCallback[] = executed
    ? [
        {
          frameUrl: url,
          runtimeOrigin: ORIGIN,
          attestedAtMs: 1_700_000_000_123,
          channel: 'isolated_binding',
        },
      ]
    : []
  return {
    ...{ status: 200, finalUrl: url, title: '', domText: '', domHtml: '<p>&lt;b&gt;</p>' },
    ...{ domHtmlTruncated: false, exchangesOmitted: 0, exchanges: [], console: [], steps: [] },
    c8Attested: executed,
    hydration: QUIESCED_HYDRATION,
    c8Attestation: {
      ...{ verified: executed, callbackCount: callbacks.length, rejectedAttempts: 0 },
      ...{ frameOrigin: executed ? ORIGIN : null, attestedAtMs: executed ? 1 : null },
      ...{
        callbacks,
        shortAlias: { status: 'unattached' },
        priorNonceCalls: { settled: 0, unsettled: 0, latestSettledAtMs: null },
      },
    },
  }
}

async function armedVisit(
  traces: BrowserTraceCustody,
  executed: boolean,
  role: 'probe' | 'control',
) {
  const state = newState()
  const url = `${ORIGIN}/notes/7`
  const api = createProveBrowserApi({
    browserPort: {
      openLivePage: unexpectedRuntimeLivePage,
      visitPage: async () => visitResult(url, executed),
      runSession: async () => visitResult(url, executed),
    },
    emitCounter: () => undefined,
    onCapturedExchange: () => undefined,
    allowedOrigins: [ORIGIN],
    personas: ['admin', 'bob'],
    custody: roundBrowserCustody(state, ORIGIN, traces, openTestWriteSeal),
  })
  await api.visit('admin', '/notes/7', { attestationNonce: NONCE, role })
  assert.equal(state.browserAttestations.length, 1)
  return state.browserAttestations[0]!
}

describe('armed kovo.browser navigations project HostBrowserTrace facts', () => {
  it('an executed admin visit records persona, digest correlation and the browser_exec sink', async () => {
    const traces = recordedBrowserTraces()
    const rec = await armedVisit(traces, true, 'probe')
    const trace = traces.factLog.getBrowserTrace(rec.navigationId)
    assert.ok(trace)
    assert.equal(trace.actorPersona, 'admin')
    assert.deepEqual(trace.sinks, ['browser_exec'])
    assert.deepEqual(trace.correlationIds, [rec.navigationId, NONCE_DIGEST])
    assert.equal(trace.origin, ORIGIN)
    assert.equal(trace.timestampMs, 1_700_000_000_123)
    assert.ok(!JSON.stringify(traces.factLog.listBrowserTraces()).includes(NONCE))
    assert.deepEqual(traces.counters, ['coding_prove.browser_trace_projected'])
  })

  it('a clean twin with escaped markup and no verified callback records zero trace sinks', async () => {
    const traces = recordedBrowserTraces()
    const rec = await armedVisit(traces, false, 'control')
    assert.equal(rec.callback, null)
    const trace = traces.factLog.getBrowserTrace(rec.navigationId)
    assert.ok(trace)
    assert.deepEqual(trace.sinks, [])
    assert.deepEqual(trace.correlationIds, [rec.navigationId, NONCE_DIGEST])
    assert.equal(trace.timestampMs, rec.endedAtMs)
    assert.ok(!JSON.stringify(traces.factLog.listBrowserTraces()).includes(NONCE))
  })

  it('an unbound evidence binding records nothing and names the unbound outcome', async () => {
    const counters: string[] = []
    const base = unboundBrowserTraces()
    const rec = await armedVisit(
      { ...base, emitCounter: n => void counters.push(n) },
      true,
      'probe',
    )
    assert.equal(rec.persona, 'admin')
    assert.deepEqual(counters, ['coding_prove.browser_trace_unbound'])
  })
})
