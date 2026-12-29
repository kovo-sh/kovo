/**
 * The Mode-2 message replay twin is silent evidence only on a page whose drain settled: one cut by the drain deadline may
 * still be about to call back, so the round stays unrun (`browser_exec_message_twin_unrun`). A settled twin is judged, and
 * so is one that only holds an answered XHR open.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { WitnessDrain } from '../src/server/boundary/browser/browser-witness-cdp.ts'
import { crossSiteHostNow } from '../src/server/boundary/browser/browser-witness-wire-ledger.ts'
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
const ORIGIN = 'http://kovo-xs-0a1b2c3d.invalid'
const TARGET = 'https://app.example.test'
const T0 = crossSiteHostNow()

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

const attestorOf = (callbacks: readonly unknown[]) => ({
  nonce: NONCE,
  settle: async () => ({ kind: 'settled', callbacks: callbacks, armedNonceRefused: 0 }),
  snapshot: () => ({
    callbackCount: callbacks.length,
    rejectedAttempts: 0,
    binding: { kind: 'attached' },
    priorNonceCalls: { settled: 0, unsettled: 0 },
  }),
})

/** A round whose probe page executed on a witnessed message, and whose replay twin's drain ends as `twinDrain`. */
async function deliveryAfter(twinDrain: WitnessDrain) {
  let closed = 0
  const twin = {
    browserContextId: 'ctx-twin',
    attestation: { kind: 'armed', attestor: attestorOf([]) },
    page: { goto: async () => null },
    drain: async () => twinDrain,
    close: async () => void (closed += 1),
    wireLog: losslessWire([]),
    witnesses: rootWitness({
      omitted: () => 0,
      messageLog: () => ({ kind: 'complete', messages: [] }),
    }),
  } as unknown as CrossSiteOriginPageSession
  const callback = {
    frameUrl: `${TARGET}/embed`,
    runtimeOrigin: TARGET,
    attestedAt: T0 + 3,
    channel: 'isolated_binding',
    frameId: 'F-1',
    target: 'page',
  }
  const message = {
    isTrusted: true,
    origin: ORIGIN,
    frameUrl: `${TARGET}/embed`,
    dataType: 'string',
    data: { kind: 'text', text: NONCE },
    receivedAt: T0 + 2,
    target: 'page',
    receiver: {
      frameId: 'F-1',
      securityOrigin: TARGET,
      selfOrigin: TARGET,
      windowName: '',
    },
  }
  const session = {
    ...twin,
    browserContextId: 'ctx-1',
    attestation: { kind: 'armed', attestor: attestorOf([callback]) },
    drain: async () => ({ kind: 'settled' }),
    wireLog: losslessWire([
      documentLoad(`${ORIGIN}/`, 'F-0', T0),
      documentLoad(`${TARGET}/embed`, 'F-1', T0 + 1),
    ]),
    witnesses: rootWitness({
      omitted: () => 0,
      messageLog: () => ({ kind: 'complete', messages: [message] }),
    }),
  }
  const replayPort = {
    origin: 'http://kovo-xs-9f8e7d6c.invalid',
    setRoutes: () => undefined,
    newPage: async () => twin,
  }
  const twinReplay = {
    routes: new Map(),
    replay: (_signal: AbortSignal, run: (r: typeof replayPort) => unknown) => run(replayPort),
  }
  const state = {
    browserExecNonces: [{ nonce: NONCE }],
    signal: new AbortController().signal,
    deferred: [],
  } as unknown as RoundState
  recordCrossSitePage(state, {
    origin: ORIGIN,
    targetOrigin: TARGET,
    session,
    twinReplay,
  } as unknown as CrossSitePageRecord)
  const causal = { ledgerOf: () => [] } as unknown as BrowserExecCausalPort
  return { built: await buildCrossSiteMessageDelivery(state, causal), closed }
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
