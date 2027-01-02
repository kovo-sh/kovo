/**
 * The Mode-2 message replay twin is silent evidence only on a page whose drain settled: one cut by the drain deadline may
 * still be about to call back, so the round stays unrun (`browser_exec_message_twin_unrun`). A settled twin is judged, and
 * so is one that only holds an answered XHR open.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { WitnessDrain } from '../src/server/boundary/browser/browser-witness-cdp.ts'
import { crossSiteHostNow } from '../src/server/boundary/browser/browser-witness-wire-ledger.ts'
import { buildCrossSiteMessageDelivery } from '../src/server/verify/coding-prove/prove-browser-exec-message-delivery.ts'
import {
  recordCrossSitePage,
  type CrossSiteReplayOrigin,
} from '../src/server/verify/coding-prove/prove-cross-site-round-records.ts'
import { CANONICAL_DIAL } from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { losslessWire, rootWitness } from './helpers/cross-site-session-fake.ts'
import {
  armedEmbedder,
  browserPageStandIn,
  crossSitePageOver,
  pageSessionStandIn,
  witnessStandIn,
} from './helpers/real-browser-ports.ts'

const NONCE = 'kovo-nonce-0f1e2d3c4b5a69788796a5b4c3d2e1f0'
const ORIGIN = 'http://kovo-xs-0a1b2c3d.invalid'
const TWIN_ORIGIN = 'http://kovo-xs-9f8e7d6c.invalid'
const TARGET = 'https://app.example.test'

const documentLoad = (url: string, frameId: string, at: number) => ({
  redirectFollowUp: false,
  exchange: {
    sealed: true,
    frameId,
    resourceType: 'document',
    method: 'GET',
    url,
    requestHeaders: { kind: 'lossless', lines: [] },
    requestEntity: { kind: 'lossless', mediaType: '', text: '' },
    status: 200,
    responseHeaders: { kind: 'lossless', lines: [] },
    responseEntity: { kind: 'lossless', mediaType: 'text/html', text: '' },
    hostSpan: { sent: at, done: at },
  },
})

const armed = (origin: string) =>
  armedEmbedder({ nonce: NONCE, origin, embed: `${TARGET}/embed`, frame: 'F-1' })

/** A round whose probe page executed on a witnessed message, and whose replay twin's drain ends as `twinDrain`. */
async function deliveryAfter(twinDrain: WitnessDrain) {
  // The page loads and the message of the probe lie just before the call that its frame makes now.
  const T0 = crossSiteHostNow() - 10
  let closed = 0
  const twinPage = browserPageStandIn({ url: () => `${TWIN_ORIGIN}/`, goto: async () => null })
  const twin = pageSessionStandIn({
    browserContextId: 'ctx-twin',
    attestation: { kind: 'armed', attestor: (await armed(TWIN_ORIGIN)).attestor },
    page: crossSitePageOver(TWIN_ORIGIN, twinPage),
    drain: async () => twinDrain,
    close: async () => void (closed += 1),
    wireLog: losslessWire([]),
    witnesses: rootWitness(
      witnessStandIn({
        omitted: () => 0,
        messageLog: () => ({ kind: 'complete', messages: [] }),
      }),
    ),
  })
  const { attestor, execute } = await armed(ORIGIN)
  execute(NONCE)
  const message = {
    isTrusted: true,
    origin: ORIGIN,
    frameUrl: `${TARGET}/embed`,
    dataType: 'string',
    data: { kind: 'text', text: NONCE } as const,
    receivedAt: T0 + 2,
    target: 'page' as const,
    receiver: {
      frameId: 'F-1',
      securityOrigin: TARGET,
      selfOrigin: TARGET,
      windowName: '',
    },
  }
  const session = pageSessionStandIn({
    attestation: { kind: 'armed', attestor },
    drain: async () => ({ kind: 'settled' }),
    wireLog: losslessWire([
      documentLoad(`${ORIGIN}/`, 'F-0', T0),
      documentLoad(`${TARGET}/embed`, 'F-1', T0 + 1),
    ]),
    witnesses: rootWitness(
      witnessStandIn({
        omitted: () => 0,
        messageLog: () => ({ kind: 'complete', messages: [message] }),
      }),
    ),
  })
  const replayPort: CrossSiteReplayOrigin = {
    origin: TWIN_ORIGIN,
    setRoutes: () => undefined,
    newPage: async () => twin,
  }
  const state = {
    browserExecNonces: [{ nonce: NONCE }],
    signal: new AbortController().signal,
    deferred: [],
  } as unknown as RoundState
  recordCrossSitePage(state, {
    ...{ origin: ORIGIN, targetOrigin: TARGET, dial: CANONICAL_DIAL, session, actions: () => [] },
    twinReplay: { routes: new Map(), replay: (_signal, run) => run(replayPort) },
  })
  const built = await buildCrossSiteMessageDelivery(state, { ledgerOf: () => [] })
  return { built, closed }
}

test('a replay twin whose drain hit its deadline is unrun, and its page still closes', async () => {
  const { built, closed } = await deliveryAfter({ kind: 'deadline', pending: ['wire'] })
  assert.deepEqual(built, { kind: 'unarmed', reason: 'browser_exec_message_twin_unrun' })
  assert.equal(closed, 1)
})

test('a settled replay twin is judged on what it recorded', async () => {
  const { built } = await deliveryAfter({ kind: 'settled' })
  assert.deepEqual(built, { kind: 'unarmed', reason: 'browser_exec_message_twin_vacuous' })
})

test('a replay twin that only holds an answered XHR open is judged like a settled one', async () => {
  const { built, closed } = await deliveryAfter({ kind: 'deadline', pending: ['stream'] })
  assert.deepEqual(built, { kind: 'unarmed', reason: 'browser_exec_message_twin_vacuous' })
  assert.equal(closed, 1)
})

test('an open XHR never excuses another part the twin was still waiting for', async () => {
  for (const other of ['attach', 'wire', 'websocket', 'body', 'attestation'] as const) {
    const { built } = await deliveryAfter({ kind: 'deadline', pending: ['stream', other] })
    assert.deepEqual(built, { kind: 'unarmed', reason: 'browser_exec_message_twin_unrun' }, other)
  }
})
