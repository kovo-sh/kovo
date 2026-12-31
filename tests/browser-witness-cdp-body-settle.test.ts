/**
 * `CdpWitnessBus.settleBodies` (<5s, fake CDP): a script navigation discards the renderer that holds the finished
 * response bodies, so each one is read first, while a load that may never end holds nothing up.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { attachCdpWitnessBus } from '../src/server/boundary/browser/browser-witness-cdp.ts'

const TARGET = 'https://app-a.example'
type Params = Record<string, unknown>

/** The real bus over a fake page session: body reads and renderer round trips stay open until the test answers them. */
async function fakeBus() {
  const listeners = new Map<string, (p: unknown) => void>()
  const emit = (method: string, params: Params): void => listeners.get(method)?.(params)
  const sent: string[] = []
  const held = new Map<string, PromiseWithResolvers<unknown>>()
  const cdp = {
    send: async (method: string) => {
      sent.push(method)
      if (method === 'Page.getFrameTree')
        return { frameTree: { frame: { id: 'F', url: `${TARGET}/`, securityOrigin: TARGET } } }
      if (method !== 'Network.getResponseBody' && method !== 'Runtime.evaluate') return {}
      const answer = Promise.withResolvers<unknown>()
      held.set(method, answer)
      return answer.promise
    },
    on: (event: string, listener: (p: unknown) => void) => void listeners.set(event, listener),
  }
  const bus = await attachCdpWitnessBus(cdp, 'ctx-1', v => v, [])
  sent.length = 0
  const pendingAnswer = (method: string): PromiseWithResolvers<unknown> => {
    const answer = held.get(method)
    assert.ok(answer, `${method} was sent`)
    return answer
  }
  return {
    bus,
    sent,
    /** A request answered with its whole header record, its body not yet reported as ended. */
    answered: (type: string) => {
      const id = { requestId: 'r' }
      const request = { url: `${TARGET}/data`, method: 'GET', headers: {} }
      emit('Network.requestWillBeSent', { ...id, frameId: 'F', type, request })
      emit('Network.requestWillBeSentExtraInfo', { ...id, headers: {}, associatedCookies: [] })
      const headers = { 'Content-Type': 'text/plain' }
      emit('Network.responseReceivedExtraInfo', { ...id, statusCode: 200, headers })
      emit('Network.responseReceived', { ...id, hasExtraInfo: true, response: { status: 200 } })
    },
    finished: () => emit('Network.loadingFinished', { requestId: 'r' }),
    answerBody: () => pendingAnswer('Network.getResponseBody').resolve({ body: 'delivered' }),
    refuseBody: () =>
      pendingAnswer('Network.getResponseBody').reject(new Error('No resource with given id')),
    answerRenderer: () => pendingAnswer('Runtime.evaluate').resolve({}),
    entity: () => bus.hops()[0]?.exchange.responseEntity,
  }
}

const turn = () => new Promise<void>(resolve => setImmediate(resolve))

/** Settle under `signal`; the returned probe tells, a full turn later, whether it has returned. */
function watchSettle(
  bus: Awaited<ReturnType<typeof fakeBus>>['bus'],
  signal = new AbortController().signal,
) {
  let settled = false
  void bus.settleBodies(signal).then(() => (settled = true))
  return async () => {
    await turn()
    return settled
  }
}

const DELIVERED = { kind: 'lossless', mediaType: 'text/plain', text: 'delivered' }

test('an idle page settles without a CDP call', async () => {
  const { bus, sent } = await fakeBus()
  await bus.settleBodies(new AbortController().signal)
  assert.deepEqual(sent, [])
})

test('a body read in flight is awaited', async () => {
  const page = await fakeBus()
  page.answered('Document')
  page.finished()
  const settled = watchSettle(page.bus)
  assert.equal(await settled(), false)
  page.answerBody()
  assert.equal(await settled(), true)
  assert.deepEqual(page.entity(), DELIVERED)
  assert.deepEqual(
    page.sent,
    ['Network.getResponseBody'],
    'no load is open: no renderer round trip',
  )
})

test('an end still in transit is flushed by the renderer round trip, then its body is read', async () => {
  const page = await fakeBus()
  page.answered('Document')
  const settled = watchSettle(page.bus)
  assert.equal(await settled(), false)
  // One pipe: the end the renderer had already reported arrives ahead of its answer.
  page.finished()
  page.answerRenderer()
  assert.equal(await settled(), false, 'the body is still being read')
  page.answerBody()
  assert.equal(await settled(), true)
  assert.deepEqual(page.entity(), DELIVERED)
  assert.deepEqual(page.sent, ['Runtime.evaluate', 'Network.getResponseBody'])
})

for (const type of ['XHR', 'Fetch', 'EventSource'])
  test(`an open ${type} stream never holds the settle past the round trip`, async () => {
    const page = await fakeBus()
    page.answered(type)
    const settled = watchSettle(page.bus)
    page.answerRenderer()
    assert.equal(await settled(), true)
    assert.deepEqual(page.sent, ['Runtime.evaluate'])
    assert.deepEqual(page.entity(), { kind: 'truncated' })
  })

test('a refused body read settles, warned and truncated', async () => {
  const page = await fakeBus()
  const codes: unknown[] = []
  const onWarning = (warning: Error & { code?: unknown }): void => void codes.push(warning.code)
  process.on('warning', onWarning)
  try {
    page.answered('Document')
    page.finished()
    const settled = watchSettle(page.bus)
    page.refuseBody()
    assert.equal(await settled(), true)
    await turn()
  } finally {
    process.off('warning', onWarning)
  }
  assert.deepEqual(codes, ['KOVO_CROSS_SITE_RESPONSE_BODY_UNREAD'])
  assert.deepEqual(page.entity(), { kind: 'truncated' })
})

test('an aborted signal ends the settle at once, before or during the wait', async () => {
  const page = await fakeBus()
  page.answered('Document')
  await page.bus.settleBodies(AbortSignal.abort())
  assert.deepEqual(page.sent, [])
  const during = new AbortController()
  const settled = watchSettle(page.bus, during.signal)
  assert.equal(await settled(), false)
  during.abort()
  assert.equal(await settled(), true)
})
