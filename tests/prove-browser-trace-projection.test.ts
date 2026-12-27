/**
 * Every armed navigation recorded in round custody (`recordNavigation`) projects a `HostBrowserTrace` into the bound run fact log under its
 * host-minted `navigationId`: the host-validated actor persona, `[navigationId, sha256(nonce)]` correlation ids (the
 * nonce plaintext never lands in the log), and `sinks: ['browser_exec']` only for a host-verified executing callback.
 * A clean twin whose markup was escaped or whose execution CSP blocked records `sinks: []`.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { describe, it } from 'node:test'
import type {
  RuntimeBrowserAttestedCallback,
  RuntimeBrowserVisitResult,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  roundBrowserCustody,
  type BrowserTraceCustody,
} from '../src/server/verify/coding-prove/prove-browser-exec-settlement.ts'
import { armedState, liveNavigation } from './helpers/armed-navigation-record.ts'
import { withRenderedLivePages } from './helpers/rendered-live-page.ts'
import {
  openTestWriteSeal,
  recordedBrowserTraces,
  unboundBrowserTraces,
} from './helpers/prove-browser-custody.ts'
import { QUIESCED_HYDRATION } from './helpers/browser-visit-outcome.ts'

const ORIGIN = 'https://app.fixture.test'
const NONCE = 'c82TraceNonce_q7Lm2Rk9Xw4p'
const NONCE_DIGEST = `sha256:${createHash('sha256').update(NONCE, 'utf8').digest('hex')}`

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
    documentLoad: { url, finalUrl: url, status: 200, hops: [{ url, status: 200 }] },
    ...{ domHtmlTruncated: false, exchangesOmitted: 0, exchanges: [], console: [], steps: [] },
    c8Attested: executed,
    hydration: QUIESCED_HYDRATION,
    c8Attestation: {
      ...{ verified: executed, callbackCount: callbacks.length, rejectedAttempts: 0 },
      ...{
        frameOrigin: executed ? ORIGIN : null,
        attestedAtMs: executed ? 1_700_000_000_123 : null,
      },
      ...{
        callbacks,
        shortAlias: { status: 'unattached' },
        binding: { kind: 'attached' },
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
  const state = armedState(NONCE)
  const url = `${ORIGIN}/notes/7`
  const render = async () => visitResult(url, executed)
  const runtime = withRenderedLivePages({ visitPage: render, runSession: render })
  const nav = await liveNavigation(runtime, { persona: 'admin', url, nonce: NONCE, role }, state)
  const custody = roundBrowserCustody(state, ORIGIN, traces, openTestWriteSeal)
  custody.recordNavigation({ ...nav, subresources: null })
  assert.equal(state.browserAttestations.length, 1)
  return state.browserAttestations[0]!
}

describe('armed navigations project HostBrowserTrace facts', () => {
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
