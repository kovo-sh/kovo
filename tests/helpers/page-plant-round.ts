/**
 * A real proof round (`openRoundSandbox` over `buildProveHostCore`) whose writer plants the round's `browserExecNonce`
 * through its own page: the write goes through the production round tap (`beforeSend` -> `commit`), and the round settles
 * through its own render sweep and the untouched kernel. Only the Chromium visit is a double (`visitPage`).
 */
import { liveHostRuntime } from '../../src/server/core/fx/host-runtime.ts'
import { asRawCallerHeaders } from '../../src/server/core/http/header-planes.ts'
import type { BrokerExchangeResult } from '../../src/server/boundary/transport/broker.ts'
import type { ScopedBrowserVisitOptions } from '../../src/server/boundary/browser/scoped-browser-grant.ts'
import type {
  RuntimeBrowserSubresources,
  RuntimeBrowserVisitResult,
} from '../../src/server/core/ports/kovo-scan-runtime.ts'
import { PROOF_ROUND_IO } from '../../src/server/verify/coding-prove/prove-explore.ts'
import {
  mintBrowserExecNonce,
  roundRenderSweepOf,
} from '../../src/server/verify/coding-prove/prove-browser-exec-settlement.ts'
import { CANONICAL_DIAL } from '../../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import { openRoundSandbox } from '../../src/server/verify/coding-prove/prove-host-sandbox.ts'
import { openPlaywrightRoundRecorder } from '../../src/server/verify/coding-prove/prove-playwright-round-recorder.ts'
import {
  browserExecTestHost,
  sealedLoad,
  settleBrowserExecRoundWithRenderSweep,
} from './browser-exec-causal-host.ts'
import { QUIESCED_HYDRATION } from './browser-visit-outcome.ts'
import { unexpectedRuntimeLivePage } from './live-page-test-fakes.ts'
import {
  attestedPersonas,
  testCredentialFingerprint,
  testProveHostCore,
} from './prove-host-test-ports.ts'

const ORIGIN = 'http://127.0.0.1:9'
const ROUND_BUDGET_MS = 120_000

export interface PagePlantOptions {
  /** Whether the viewer's page calls the binding, given how many planting writes were committed so far. */
  readonly fires: (plants: number) => boolean
  /** Pages both users read before the write (absent: `/feed`). */
  readonly reads?: readonly string[]
  /** `starved`: every visit waits out its whole timeout for a browser slot, on a clock that jumps by it. */
  readonly browser?: 'free' | 'starved'
  /** What every visit reports of its page's passive subresources (absent: nothing). */
  readonly subresources?: RuntimeBrowserSubresources
}

export function pagePlantRound(opts: PagePlantOptions) {
  const counters: string[] = []
  const visits: { persona: string; url: string; timeoutMs: number; plants: number }[] = []
  let plants = 0
  let skewMs = 0
  const visitPage = async (
    persona: string,
    url: string,
    { attestationNonce, timeoutMs }: ScopedBrowserVisitOptions,
  ): Promise<RuntimeBrowserVisitResult> => {
    visits.push({ persona, url, timeoutMs: timeoutMs ?? 0, plants })
    if (opts.browser === 'starved') {
      skewMs += timeoutMs ?? 0
      throw new DOMException('no browser slot before the timeout', 'TimeoutError')
    }
    // A render takes a while: a sibling write that did not wait for it would land meanwhile.
    await new Promise(resolve => setTimeout(resolve, 5))
    const at = Date.now()
    const fired = opts.fires(plants)
    const callback = { frameUrl: url, runtimeOrigin: ORIGIN, attestedAtMs: at }
    return {
      ...{
        status: 200,
        finalUrl: url,
        title: '',
        domText: '',
        domHtml: '',
        domHtmlTruncated: false,
      },
      ...{ exchangesOmitted: 0, exchanges: [], console: [], steps: [], c8Attested: fired },
      hydration: QUIESCED_HYDRATION,
      ...(opts.subresources === undefined ? {} : { subresources: opts.subresources }),
      c8Attestation: {
        verified: fired,
        callbackCount: fired ? 1 : 0,
        rejectedAttempts: 0,
        frameOrigin: fired ? ORIGIN : null,
        attestedAtMs: fired ? at : null,
        callbacks: fired ? [{ ...callback, channel: 'isolated_binding' as const }] : [],
        shortAlias: { status: 'intact' },
        binding: { kind: 'attached' },
        priorNonceCalls: { settled: 0, unsettled: 0, latestSettledAtMs: null },
      },
      documentLoad: sealedLoad(
        url,
        `visit-${attestationNonce ? 'armed' : 'bare'}-${visits.length}`,
      ),
    }
  }
  const user = { tenant: 'tenant-a', role: 'member', authenticated: true, routingHeaders: {} }
  const browser = {
    openLivePage: unexpectedRuntimeLivePage,
    visitPage,
    runSession: () => Promise.reject(new Error('page-plant: no session is driven')),
  }
  const core = testProveHostCore({
    runId: 'run-page-plant',
    targetOrigin: ORIGIN,
    personas: attestedPersonas([
      { id: 'alice', ...user },
      { id: 'bob', ...user },
    ]),
    onCounter: name => void counters.push(name),
    runtime: { ...liveHostRuntime, monotonicNow: () => liveHostRuntime.monotonicNow() + skewMs },
    browserPort: {
      kind: 'bound',
      forRound: () => browser,
      crossOriginRead: { kind: 'unavailable', reason: 'test_no_cors_reader' },
      crossSite: { kind: 'unavailable', reason: 'test_no_cross_site' },
    },
  })
  const { state } = openRoundSandbox(
    ...([core, 7, 1, { args: {}, oracle: 'xss_stored' }, new Set<string>(), new Map()] as const),
    [],
    PROOF_ROUND_IO,
    null,
  )
  state.clock.arm(ROUND_BUDGET_MS, () => undefined)
  const mint = mintBrowserExecNonce(state, 'run-page-plant', Date.now())
  const tap = openPlaywrightRoundRecorder(core, state, CANONICAL_DIAL)
  let hops = 0
  const commit = (persona: string, method: string, path: string, body: string | null): void => {
    const headers: Record<string, string> =
      body === null ? {} : { 'content-type': 'application/json' }
    const exchange = {
      ...{ origin: ORIGIN, finalOrigin: ORIGIN, redirectOrigins: [], method, pathAndQuery: path },
      ...{ personaHandle: persona, status: method === 'GET' ? 200 : 201, reqHeaders: {} },
      ...{ respHeaders: { 'content-type': 'application/json' }, setCookies: [], body: '{"id":1}' },
      ...{ bodyBytes: 8, bodyTruncated: false },
      credentialFingerprint: testCredentialFingerprint(persona),
    } as unknown as BrokerExchangeResult
    tap.commit({
      url: new URL(path, ORIGIN),
      request: {
        ...{ method, resourceType: 'fetch', headers: asRawCallerHeaders(headers) },
        body: body === null ? { kind: 'none' } : { kind: 'text', text: body },
      },
      ...{ exchange, wireView: null, exchangeRef: `hop-${++hops}`, redirectedFrom: null },
      ...{ sentOrder: tap.tick(), doneOrder: tap.tick() },
    })
  }
  for (const path of opts.reads ?? ['/feed'])
    for (const persona of ['alice', 'bob']) commit(persona, 'GET', path, null)
  /** Alice's page submits the payload: held at the tap's pre-send point, then answered and committed. */
  const plant = async (): Promise<void> => {
    const body = JSON.stringify({ text: `<script>${mint.nonce}</script>` })
    await tap.beforeSend({
      ...{ url: new URL('/comments', ORIGIN), persona: 'alice', method: 'POST' },
      headers: asRawCallerHeaders({ 'content-type': 'application/json' }),
      body: { kind: 'text', text: body },
    })
    plants += 1
    commit('alice', 'POST', '/comments', body)
  }
  const settle = () =>
    settleBrowserExecRoundWithRenderSweep(
      state,
      { oracle: 'xss_stored', script: '' },
      browserExecTestHost(testCredentialFingerprint),
      roundRenderSweepOf(core, state),
      () => 'low',
    )
  return { plant, settle, visits, counters, end: () => state.clock.end() }
}
