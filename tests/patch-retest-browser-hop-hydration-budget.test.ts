/**
 * Proof (P1 candidate, budget-outcome-dropped): a composite patch-retest pure-browser hop whose ScopedBrowser visit
 * closed its hydration budget before the page settled (requests still in flight, no binding callback observed) never
 * observed the terminal sink, so its silence proves nothing. The hop replay must fail closed (`inconclusive`), never
 * report `succeeded` with an empty-sink signed trace that the fixed gate later reads as "impact not reproduced".
 * Clean twin: the same silent visit that DID quiesce keeps replaying as `succeeded`.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { Grant, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import type {
  BrowserHydrationQuiescence,
  BrowserVisitResult,
} from '../src/server/boundary/browser/scoped-browser-types.ts'
import type { CompositeProofReceipt, HopReceipt } from '../src/server/composite-receipt.ts'
import type { HostSignedTranscript } from '../src/server/composite-receipt.ts'
import '../src/server/remediation/patch-workflow.ts'
import { replayBrokerCompositeHop } from '../src/server/remediation/patch-workflow-generate.ts'
import { createBrokerReplayRunnerState } from '../src/server/remediation/patch-workflow-replay-state.ts'

const origin = 'http://127.0.0.1:4593'

const grant = {
  origin,
  tier: 2,
  allowLocalLab: true,
  canRead: (o: string) => o === origin,
  audit: () => {},
  personas: new Map([
    [
      'bob',
      {
        id: 'p-bob',
        handle: 'bob',
        roleLabel: 'member (org-b)',
        originAllowlist: [origin],
        authKind: 'bearer',
        headerName: 'Authorization',
        secret: 'Bearer tok-bob',
        canaryMarkers: [],
      },
    ],
  ]),
} as unknown as Grant

const terminalHop = {
  hopId: 'hop-term',
  surface: 'browser',
  target: { origin, pathAndQuery: '/app/notes/n-1' },
  exchangeIds: [],
  oobEventIds: [],
  browserTraceIds: ['tr-orig'],
  canaryToken: 'kovo-canary-proof-1',
} as unknown as HopReceipt

const receipt = {
  chainId: 'chain-hydration-proof',
  hops: [terminalHop],
  causalEdges: [],
  terminalImpact: { terminalHopId: 'hop-term' },
} as unknown as CompositeProofReceipt

function silentVisit(quiescence: BrowserHydrationQuiescence): BrowserVisitResult {
  return {
    origin,
    finalUrl: `${origin}/app/notes/n-1`,
    title: 'notes',
    status: 200,
    domSnippet: '<div id="app"></div>',
    links: [],
    forms: [],
    xhrRequests: [],
    blockedOrigins: [],
    consoleMessages: [],
    postMessageListeners: { count: 0, listeners: [] },
    cookieNames: [],
    localStorageKeys: [],
    sessionStorageKeys: [],
    canaryCheck: { token: 'kovo-canary-proof-1', triggered: false, detail: null },
    attestedSinks: [],
    domSinkTraces: [],
    exchangeIds: [],
    exchanges: [],
    documentLoad: null,
    durationMs: 30_000,
    kind: quiescence.kind,
    hydration: { quiescence, csp: { kind: 'unarmed' } },
  } as unknown as BrowserVisitResult
}

async function replayTerminalBrowserHop(quiescence: BrowserHydrationQuiescence) {
  const browser = { visitPage: async () => silentVisit(quiescence) } as unknown as ScopedBrowser
  const s = createBrokerReplayRunnerState(
    { broker: {} as RequestBroker, grant, browser, hopActors: { 'hop-term': 'bob' } },
    'proof-signing-key',
    () => 1_800_000_000_000,
  )
  return replayBrokerCompositeHop(s, {
    receipt,
    hop: terminalHop,
    hopIndex: 0,
    topoOrder: ['hop-term'],
    incomingEdges: [],
    outgoingEdges: [],
    availableCapabilities: ['browser'],
    priorHopResults: {},
    transcriptSoFar: { entries: [] } as unknown as HostSignedTranscript,
  })
}

test('patch retest: a silent browser hop whose hydration budget closed first fails closed, never succeeded', async () => {
  const res = await replayTerminalBrowserHop({
    kind: 'budget_exhausted',
    cycles: 3,
    revealedDetails: 0,
    inflightRequests: 2,
    elapsedMs: 30_000,
  })
  assert.notEqual(
    res.outcome,
    'succeeded',
    `unsettled silent visit was signed as an empty-sink trace: ${JSON.stringify(res.browserTraces?.[0]?.sinks)}`,
  )
  assert.equal(res.outcome, 'inconclusive')
})

test('patch retest clean twin: a silent browser hop that quiesced still replays as succeeded', async () => {
  const res = await replayTerminalBrowserHop({
    kind: 'quiesced',
    cycles: 2,
    revealedDetails: 0,
    network: 'observed',
    elapsedMs: 1_200,
  })
  assert.equal(res.outcome, 'succeeded')
  assert.equal(res.browserTraces?.length, 1)
  assert.deepEqual(res.browserTraces?.[0]?.sinks, [])
})
