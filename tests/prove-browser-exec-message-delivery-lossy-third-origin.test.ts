/**
 * pmr-f8834ffeb96f: the Mode-2 message ledger may leave out only a third-origin request that never left the browser. A
 * request the session proxy did serve (a lab's virtual upstream) whose body CDP withheld could carry the sink nonce, so
 * the round must fail closed (`browser_exec_message_ledger_lossy`) instead of hiding it from the sole-delivery check.
 * The exchanges come from the real wire ledger, fed the CDP events of each case.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  CdpWireLedger,
  type CdpJson,
  type CdpWitnessSession,
} from '../src/server/boundary/browser/browser-witness-wire-ledger.ts'
import type { CrossSiteOriginPageSession } from '../src/server/boundary/browser/cross-site-origin-server.ts'
import { buildCrossSiteMessageDelivery } from '../src/server/verify/coding-prove/prove-browser-exec-message-delivery.ts'
import type { BrowserExecCausalPort } from '../src/server/verify/coding-prove/prove-causal-browser-exec-producer.ts'
import {
  recordCrossSitePage,
  type CrossSitePageRecord,
} from '../src/server/verify/coding-prove/prove-cross-site-round-records.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { losslessWire, rootWitness } from './helpers/cross-site-session-fake.ts'

const NONCE = 'kovo-nonce-0f1e2d3c4b5a69788796a5b4c3d2e1f0'
const TARGET = 'https://app.example.test'
const THIRD = 'https://vendor.example.test'

type Event = readonly [method: string, params: CdpJson]
const issue = (origin: string, request: CdpJson = {}, redirect: CdpJson = {}): Event => [
  'Network.requestWillBeSent',
  {
    frameId: 'F-1',
    type: 'Fetch',
    request: { url: `${origin}/collect`, method: 'POST', headers: {}, ...request },
    ...redirect,
  },
]
const SENT: Event = ['Network.requestWillBeSentExtraInfo', { headers: {}, associatedCookies: [] }]
const GOT: Event = ['Network.responseReceivedExtraInfo', { statusCode: 200, headers: {} }]
const ANSWER: Event = [
  'Network.responseReceived',
  { hasExtraInfo: true, response: { status: 200 } },
]
const FAILED: Event = ['Network.loadingFailed', {}]
/** CDP reports the request has a body but withholds it. */
const WITHHELD = { hasPostData: true }

/** The delivery built for one armed page whose verified callback ran after `events` crossed its wire. */
function deliveryAfter(events: readonly Event[]) {
  const ledger = new CdpWireLedger(
    'ctx-1',
    v => v,
    () => {},
  )
  const page = { target: 'page', key: 'page' } as unknown as CdpWitnessSession
  for (const [method, params] of events) ledger.onEvent(page, method, { requestId: 'R', ...params })
  const callbacks = [
    {
      frameUrl: `${TARGET}/embed`,
      runtimeOrigin: TARGET,
      attestedAt: 1_000,
      channel: 'isolated_binding',
      frameId: 'F-1',
      target: 'page',
    },
  ]
  const attestor = {
    nonce: NONCE,
    settle: async () => ({ kind: 'settled', callbacks, armedNonceRefused: 0 }),
    snapshot: () => ({
      callbackCount: 1,
      rejectedAttempts: 0,
      binding: { kind: 'attached' },
      priorNonceCalls: { settled: 0, unsettled: 0 },
    }),
  }
  const session = {
    browserContextId: 'ctx-1',
    attestation: { kind: 'armed', attestor },
    drain: async () => ({ kind: 'settled' }),
    wireLog: () => losslessWire(ledger.hops())(),
    witnesses: rootWitness({
      omitted: () => 0,
      messageLog: () => ({ kind: 'complete', messages: [] }),
    }),
  } as unknown as CrossSiteOriginPageSession
  const state = {
    browserExecNonces: [{ nonce: NONCE }],
    signal: new AbortController().signal,
    deferred: [],
  } as unknown as RoundState
  recordCrossSitePage(state, {
    origin: 'http://kovo-xs-0a1b2c3d.invalid',
    targetOrigin: TARGET,
    session,
  } as unknown as CrossSitePageRecord)
  const causal = { ledgerOf: () => [] } as unknown as BrowserExecCausalPort
  return buildCrossSiteMessageDelivery(state, causal)
}

const LOSSY = { kind: 'unarmed', reason: 'browser_exec_message_ledger_lossy' }
/** The ledger was accepted: the round goes on to look for the (here absent) message receipt. */
const PAST_LEDGER = { kind: 'unarmed', reason: 'browser_exec_message_unwitnessed' }

const redirected = {
  redirectResponse: { status: 302, headers: {} },
  redirectHasExtraInfo: false,
}
for (const [name, events] of [
  ['answered, its body withheld', [issue(THIRD, WITHHELD), SENT, GOT, ANSWER]],
  ['sent then failed, its body withheld', [issue(THIRD, WITHHELD), SENT, FAILED]],
  ['failed unsent, its body withheld', [issue(THIRD, WITHHELD), FAILED]],
  ['answered, its request headers unwitnessed', [issue(THIRD), GOT, ANSWER]],
  ['still open, its request headers unwitnessed', [issue(THIRD)]],
  [
    'a failed redirect follow-up whose sent headers cannot be paired',
    [issue(THIRD), issue(THIRD, {}, redirected), SENT, FAILED],
  ],
  ['refused, but to the target itself', [issue(TARGET), FAILED]],
] as const satisfies readonly (readonly [string, readonly Event[]])[])
  test(`a lossy request fails the ledger closed: ${name}`, async () => {
    assert.deepEqual(await deliveryAfter(events), LOSSY)
  })

test('a third-party request refused before any header was sent does not fail the ledger', async () => {
  assert.deepEqual(await deliveryAfter([issue(THIRD), FAILED]), PAST_LEDGER)
})

test('a lossless third-origin request stays in the ledger', async () => {
  assert.deepEqual(await deliveryAfter([issue(THIRD), SENT, GOT, ANSWER]), PAST_LEDGER)
})
