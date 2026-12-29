/**
 * W1-09: the frame witness's message log says whether it is complete. An OOPIF that ran uninstrumented, or a binding
 * event the host could not bind or read, makes it `partial`, and the Mode-2 message delivery then fails closed: a silent
 * twin nobody watched is not a silent twin. The real witness consumes CDP events here; only the CDP transport is faked.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { CdpWitnessBus } from '../src/server/boundary/browser/browser-witness-cdp.ts'
import {
  crossSiteHostNow,
  type CdpWitnessSession,
} from '../src/server/boundary/browser/browser-witness-wire-ledger.ts'
import {
  crossSiteFrameWitness,
  type CrossSiteCdpWitness,
  type WitnessFrameGap,
} from '../src/server/boundary/browser/cross-site-cdp-witness.ts'
import type { CrossSiteOriginPageSession } from '../src/server/boundary/browser/cross-site-origin-server.ts'
import { buildCrossSiteMessageDelivery } from '../src/server/verify/coding-prove/prove-browser-exec-message-delivery.ts'
import { inertMintOf } from '../src/server/verify/coding-prove/prove-browser-exec-twin-controls.ts'
import type { BrowserExecCausalPort } from '../src/server/verify/coding-prove/prove-causal-browser-exec-producer.ts'
import {
  recordCrossSitePage,
  type CrossSitePageRecord,
} from '../src/server/verify/coding-prove/prove-cross-site-round-records.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { losslessWire, rootWitness } from './helpers/cross-site-session-fake.ts'

const NONCE = 'kovo-nonce-0f1e2d3c4b5a69788796a5b4c3d2e1f0'
const ORIGIN = 'http://kovo-xs-0a1b2c3d.invalid'
const TWIN_ORIGIN = 'http://kovo-xs-9f8e7d6c.invalid'
const TARGET = 'https://app.example.test'
const WORLD = 'kovo-cross-site-witness'
const POST_MESSAGE = '__kovoCrossSitePostMessage'
const CLICK = '__kovoCrossSiteClick'
const CONTEXT = 7

const cdpSession = (over: Partial<CdpWitnessSession> = {}): CdpWitnessSession => ({
  target: 'oopif',
  key: 'oopif:S-1',
  targetId: 'T-1',
  url: `${TARGET}/embed`,
  frameId: 'F-1',
  run: 'paused',
  send: async () => ({}),
  on: () => undefined,
  ...over,
})
const refusing = cdpSession({
  send: async method => {
    if (method === 'Runtime.addBinding') throw new Error('binding refused')
    return {}
  },
})

const messageFrom = (origin: string, data: string) =>
  JSON.stringify({
    ...{ isTrusted: true, origin, frameUrl: `${TARGET}/embed`, selfOrigin: TARGET },
    ...{ windowName: '', dataType: 'string', data: { kind: 'text', text: data } },
  })
const GOOD_CLICK = JSON.stringify({ isTrusted: true, userActivation: true })

/** The real witness over a fake bus whose one OOPIF is `child`; its witness-world context is reported iff instrumented. */
async function witnessOf(child: CdpWitnessSession = cdpSession()) {
  const { consumer, over } = crossSiteFrameWitness({ kind: 'unarmed' })
  const bus = { page: cdpSession({ target: 'page', key: 'page' }), omitted: () => 0 }
  const witness = over(bus as unknown as CdpWitnessBus)
  await consumer.instrument(child)
  const emit = (method: string, params: Record<string, unknown>) =>
    consumer.onEvent(child, method, params, { origin: ORIGIN })
  emit('Runtime.executionContextCreated', {
    context: { id: CONTEXT, name: WORLD, origin: TARGET, auxData: { frameId: 'F-1' } },
  })
  const report = (name: string, payload: string, executionContextId = CONTEXT) =>
    emit('Runtime.bindingCalled', { name, payload, executionContextId })
  return { witness, report }
}

test('an instrumented OOPIF with valid binding events has a complete log', async () => {
  const { witness, report } = await witnessOf()
  assert.deepEqual(witness.messageLog(), { kind: 'complete', messages: [] })
  report(POST_MESSAGE, messageFrom(ORIGIN, 'hello'))
  report(CLICK, GOOD_CLICK)
  const log = witness.messageLog()
  assert.equal(log.kind, 'complete')
  assert.deepEqual(
    log.messages.map(m => [m.data, m.receiver]),
    [
      [
        { kind: 'text', text: 'hello' },
        { frameId: 'F-1', securityOrigin: TARGET, selfOrigin: TARGET, windowName: '' },
      ],
    ],
  )
  assert.equal(witness.omitted(), 0)
})

test('an OOPIF whose instrumentation failed is a frame_uninstrumented gap', async () => {
  const { witness } = await witnessOf(refusing)
  assert.deepEqual(witness.messageLog(), {
    kind: 'partial',
    messages: [],
    gaps: [
      {
        kind: 'frame_uninstrumented',
        targetId: 'T-1',
        url: `${TARGET}/embed`,
        detail: 'binding refused',
      },
    ],
    omitted: 0,
  })
})

const dropped: readonly (readonly [
  name: string,
  payload: string,
  context: number,
  gap: Omit<Extract<WitnessFrameGap, { kind: 'binding_event_dropped' }>, 'kind'>,
])[] = [
  [
    POST_MESSAGE,
    messageFrom(ORIGIN, 'x'),
    99,
    { binding: 'post_message', reason: 'context_unbound' },
  ],
  [POST_MESSAGE, '{', CONTEXT, { binding: 'post_message', reason: 'malformed_payload' }],
  [
    POST_MESSAGE,
    '{"isTrusted":true}',
    CONTEXT,
    { binding: 'post_message', reason: 'malformed_payload' },
  ],
  [
    POST_MESSAGE,
    messageFrom(ORIGIN, 'x').replace('"kind":"text"', '"kind":"other"'),
    CONTEXT,
    { binding: 'post_message', reason: 'malformed_payload' },
  ],
  [CLICK, GOOD_CLICK, 99, { binding: 'click', reason: 'context_unbound' }],
  [CLICK, '{', CONTEXT, { binding: 'click', reason: 'malformed_payload' }],
  [CLICK, '{"isTrusted":true}', CONTEXT, { binding: 'click', reason: 'malformed_payload' }],
]
for (const [name, payload, context, gap] of dropped)
  test(`a dropped ${gap.binding} event (${gap.reason}, ${payload.length} chars) is counted, and earlier messages stay`, async () => {
    const { witness, report } = await witnessOf()
    report(POST_MESSAGE, messageFrom(ORIGIN, 'kept'))
    report(name, payload, context)
    const log = witness.messageLog()
    assert.ok(log.kind === 'partial')
    assert.deepEqual(log.gaps, [{ kind: 'binding_event_dropped', ...gap }])
    assert.deepEqual([log.omitted, witness.omitted()], [1, 1])
    assert.deepEqual(
      log.messages.map(m => m.data),
      [{ kind: 'text', text: 'kept' }],
    )
  })

const documentLoad = (url: string, frameId: string, at: number) => ({
  redirectFollowUp: false,
  exchange: {
    ...{ sealed: true, frameId, resourceType: 'document', method: 'GET', url, status: 200 },
    requestHeaders: { kind: 'lossless', lines: [] },
    requestEntity: { kind: 'lossless', mediaType: '', text: '' },
    responseHeaders: { kind: 'lossless', lines: [] },
    responseEntity: { kind: 'lossless', mediaType: 'text/html', text: '' },
    hostSpan: { sent: at, done: at },
  },
})

function pageOver(
  origin: string,
  at: number,
  witness: CrossSiteCdpWitness,
  callbacks: readonly unknown[],
) {
  const attestor = {
    nonce: NONCE,
    settle: async () => ({ kind: 'settled', callbacks: callbacks, armedNonceRefused: 0 }),
    snapshot: () => ({
      ...{ callbackCount: callbacks.length, rejectedAttempts: 0, binding: { kind: 'attached' } },
      priorNonceCalls: { settled: 0, unsettled: 0 },
    }),
  }
  return {
    browserContextId: `ctx-${origin}`,
    attestation: { kind: 'armed', attestor },
    page: { goto: async () => null },
    drain: async () => ({ kind: 'settled' }),
    close: async () => undefined,
    wireLog: losslessWire([
      documentLoad(`${origin}/`, 'F-0', at),
      documentLoad(`${TARGET}/embed`, 'F-1', at),
    ]),
    witnesses: rootWitness(witness),
  } as unknown as CrossSiteOriginPageSession
}

type Witnessed = Awaited<ReturnType<typeof witnessOf>>
const nothing = (_: Witnessed): void => undefined

/** The delivery of a round whose probe executed on the nonce message and whose twin received the inert one in silence. */
async function deliveryWith(twinFault: (w: Witnessed) => void, probeFault = nothing) {
  const at = crossSiteHostNow()
  const [probe, twin] = [await witnessOf(), await witnessOf()]
  probe.report(POST_MESSAGE, messageFrom(ORIGIN, NONCE))
  twin.report(POST_MESSAGE, messageFrom(TWIN_ORIGIN, inertMintOf(NONCE)))
  probeFault(probe)
  twinFault(twin)
  const callback = {
    ...{ frameUrl: `${TARGET}/embed`, runtimeOrigin: TARGET, attestedAt: at + 1 },
    ...{ channel: 'isolated_binding', frameId: 'F-1', target: 'oopif' },
  }
  const replayPort = {
    origin: TWIN_ORIGIN,
    setRoutes: () => undefined,
    newPage: async () => pageOver(TWIN_ORIGIN, at, twin.witness, []),
  }
  const state = {
    browserExecNonces: [{ nonce: NONCE }],
    signal: new AbortController().signal,
    deferred: [],
  } as unknown as RoundState
  recordCrossSitePage(state, {
    origin: ORIGIN,
    targetOrigin: TARGET,
    session: pageOver(ORIGIN, at, probe.witness, [callback]),
    twinReplay: {
      routes: new Map(),
      replay: (_: AbortSignal, run: (r: typeof replayPort) => unknown) => run(replayPort),
    },
  } as unknown as CrossSitePageRecord)
  const causal = { ledgerOf: () => [] } as unknown as BrowserExecCausalPort
  return buildCrossSiteMessageDelivery(state, causal)
}

const LOSSY = { kind: 'unarmed', reason: 'browser_exec_message_ledger_lossy' }

test('complete probe and twin logs arm the kernel request', async () => {
  assert.equal((await deliveryWith(nothing)).kind, 'armed')
})

test('a dropped binding event on either page fails the delivery closed', async () => {
  const drop = ({ report }: Witnessed) => report(POST_MESSAGE, '{')
  assert.deepEqual(await deliveryWith(drop), LOSSY)
  assert.deepEqual(await deliveryWith(nothing, drop), LOSSY)
})

test('a twin with an uninstrumented OOPIF is not a silent twin', async () => {
  const { witness: unwatched } = await witnessOf(refusing)
  const swap = ({ witness }: Witnessed) => void Object.assign(witness, unwatched)
  assert.deepEqual(await deliveryWith(swap), LOSSY)
})
