/**
 * Who answered a cross-site read, over the real witness bus and a fake CDP session (<5s, no browser): the record of an
 * answer and the failure of its load come over two pipes, so each case is read in both orders.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { attachCdpWitnessBus } from '../src/server/boundary/browser/browser-witness-cdp.ts'
import { attachCrossSiteCdpWitness } from '../src/server/boundary/browser/cross-site-cdp-witness.ts'
import { failedReadOf } from '../src/server/boundary/browser/cross-site-origin-read.ts'
import { OWN_ANSWER_HEADER } from '../src/server/boundary/egress/gateway-headers.ts'

const URL_READ = 'http://app-a.example/api/me'
type Params = Record<string, unknown>

/** The witness of a page that sent one `fetch`, which Chromium reports nothing more about yet. */
async function sentRead() {
  const listeners = new Map<string, ((p: unknown) => void)[]>()
  const cdp = {
    send: async (method: string) =>
      method === 'Page.getFrameTree'
        ? { frameTree: { frame: { id: 'F', url: 'https://canary.invalid/' } } }
        : {},
    on: (event: string, listener: (p: unknown) => void) =>
      void listeners.set(event, [...(listeners.get(event) ?? []), listener]),
  }
  const bus = await attachCdpWitnessBus(cdp, 'ctx-1', v => v, [])
  const witness = await attachCrossSiteCdpWitness(bus, { kind: 'unarmed' })
  const emit = (event: string, params: Params): void => {
    for (const listener of listeners.get(event) ?? []) listener({ requestId: 'r', ...params })
  }
  const request = { url: URL_READ, method: 'GET', headers: {} }
  emit('Network.requestWillBeSent', { frameId: 'F', type: 'Fetch', request })
  emit('Network.requestWillBeSentExtraInfo', { headers: {}, associatedCookies: [] })
  return { emit, witness }
}

const FAILED_FETCH = { at: 'fetch', detail: 'TypeError: Failed to fetch' } as const
const CORS = { corsErrorStatus: { corsError: 'MissingAllowOriginHeader', failedParameter: '' } }

async function outcomeOf(events: readonly (readonly [string, Params])[]) {
  const { emit, witness } = await sentRead()
  for (const [event, params] of events) emit(event, params)
  const drained = await witness.drain(AbortSignal.timeout(1_000))
  assert.equal(drained.kind, 'settled', 'a failed load is not waited for')
  const [read, ...rest] = witness.requests()
  assert.ok(read !== undefined && rest.length === 0)
  return { responder: read.responder, outcome: failedReadOf(FAILED_FETCH, read.responder) }
}

const record = (statusCode: number, headers: Params = {}) =>
  ['Network.responseReceivedExtraInfo', { statusCode, headers }] as const
const failure = (named: Params) =>
  ['Network.loadingFailed', { type: 'Fetch', errorText: 'net::ERR_FAILED', ...named }] as const

const BLOCKED = { kind: 'blocked', detail: FAILED_FETCH.detail }

test('a CORS refusal is a refusal, whether its record comes before the failure, after it or never', async () => {
  const before = await outcomeOf([record(200), failure(CORS)])
  const after = await outcomeOf([failure(CORS), record(200)])
  const never = await outcomeOf([failure(CORS)])
  assert.deepEqual(before.responder, { kind: 'target', status: 200 })
  assert.deepEqual(after.responder, before.responder)
  assert.equal(never.responder.kind, 'nobody')
  for (const { outcome } of [before, after, never]) assert.deepEqual(outcome, BLOCKED)
})

test('a block of its own that Chromium names is a refusal without any record', async () => {
  const { outcome } = await outcomeOf([failure({ blockedReason: 'mixed-content' })])
  assert.deepEqual(outcome, BLOCKED)
})

test("the proxy's own answer is no refusal by the app, in either order", async () => {
  const own = record(502, { [OWN_ANSWER_HEADER]: 'connection_refused' })
  const expected = {
    kind: 'unanswered',
    cause: { kind: 'own_proxy', why: 'connection_refused' },
  }
  assert.deepEqual((await outcomeOf([own, failure(CORS)])).outcome, expected)
  assert.deepEqual((await outcomeOf([failure(CORS), own])).outcome, expected)
})

test('a load error is unanswered only while no answer of the app is recorded', async () => {
  const silent = await outcomeOf([failure({})])
  const chromium = { kind: 'load_error', errorText: 'net::ERR_FAILED' }
  assert.deepEqual(silent.outcome, {
    kind: 'unanswered',
    cause: { kind: 'no_answer', chromium },
  })
  // A redirect the read may not follow: Chromium names no cause, the record does.
  assert.deepEqual((await outcomeOf([record(302), failure({})])).outcome, BLOCKED)
  assert.deepEqual((await outcomeOf([failure({}), record(302)])).outcome, BLOCKED)
})
