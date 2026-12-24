/**
 * C91 M2 dual-horizon SSE capture over real 127.0.0.1 HTTP/1.1 streams through the broker: blank-line-dispatched
 * events are complete units even on an `idle_window` cut, a trailing fragment never credits as an event, and stream
 * absence is attested only by `complete_eof` with no trailing fragment. `BrokerExchangeResult.sseCapture` forwards the
 * secret-redacted events, the horizon (`linksTruncated` on every cut), and strictly increasing host ticks.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { test, type TestContext } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import {
  type HostTick,
  streamHorizonAttestsAbsence,
  type StreamHorizon,
} from '../src/server/core/http/stream-horizon.ts'
import { type Grant, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { SecondOrderStore } from '../src/server/boundary/transport/canary-broker.ts'
import { STREAM_CAPTURE_BUDGETS } from '../src/server/core/budgets/run-safety-budgets-transport.ts'
import { withEnv } from './helpers/with-env.ts'

const SSE = STREAM_CAPTURE_BUDGETS.sse
const PERSONA_TOKEN = 'sse-persona-bearer-token-4c19e7d2'
const HANDLE = 'sse_user'

async function sseOrigin(t: TestContext, handler: (res: ServerResponse) => void): Promise<string> {
  const server = createServer((req, res) => {
    req.resume()
    res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-cache' })
    handler(res)
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`
}

type SeenEvent = { kind: string; detail: Record<string, unknown> | undefined }

function grantFor(origin: string, seen: SeenEvent[] | null): Grant {
  const persona: ResolvedPersona = {
    id: 'persona-sse',
    handle: HANDLE,
    roleLabel: 'member',
    originAllowlist: [origin],
    authKind: 'bearer',
    headerName: null,
    secret: PERSONA_TOKEN,
    canaryMarkers: [],
  }
  const storage = seen
    ? ({
        event: (
          _runId: string | null,
          kind: string,
          _msg: string,
          detail?: Record<string, unknown>,
        ) => seen.push({ kind, detail }),
      } as unknown as SecondOrderStore)
    : undefined
  return {
    origin,
    tier: 3,
    allowLocalLab: true,
    maxRpsPerOrigin: 100,
    personas: new Map([[HANDLE, persona]]),
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    canRead: o => o === origin,
    audit: () => {},
    ...(storage ? { storage } : {}),
  }
}

async function fetchStream(origin: string, seen: SeenEvent[] | null) {
  return withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, async () => {
    const broker = new RequestBroker({
      resolve: async () => [{ address: '127.0.0.1', family: 4 }],
      transportConfig: { http2: false },
    })
    try {
      return await broker.executeHttp(
        {
          hopCustody: 'host_choreography',
          egress: { plane: 'script_http', roundId: null },
          origin,
          method: 'GET',
          pathAndQuery: '/stream',
          persona: HANDLE,
        },
        grantFor(origin, seen),
        AbortSignal.timeout(SSE.durationWindowMs + 5_000),
      )
    } finally {
      await broker.closeTransport()
    }
  })
}

function assertTicksIncrease(events: readonly { tick: HostTick }[], horizon: StreamHorizon): void {
  const ticks = [...events.map(e => e.tick), horizon.settledTick]
  for (let i = 1; i < ticks.length; i++) assert.ok(ticks[i]! > ticks[i - 1]!, `tick ${i} increases`)
}

test('idle_window cut: dispatched events are complete units, forwarded redacted; absence is declined', async t => {
  const origin = await sseOrigin(t, res => {
    res.write(`id: 1\ndata: hello\n\n: keep-alive\n\nevent: leak\ndata: token=${PERSONA_TOKEN}\n\n`)
  })
  const seen: SeenEvent[] = []
  const res = await fetchStream(origin, seen)
  const capture = res.sseCapture
  assert.ok(capture, 'sseCapture forwarded on the broker exchange result')
  assert.equal(capture.horizon.kind, 'idle_window')
  assert.equal(capture.horizon.linksTruncated, true)
  assert.equal(capture.horizon.trailingFragment, false)
  assert.equal(res.bodyTruncated, true)
  assert.deepEqual(
    capture.events.map(e => [e.type, e.lastEventId]),
    [
      ['message', '1'],
      ['leak', '1'],
    ],
  )
  assert.equal(capture.events[0]!.data, 'hello')
  assert.ok(
    !capture.events[1]!.data.includes(PERSONA_TOKEN),
    'event data scrubbed of the persona secret',
  )
  assert.ok(
    !JSON.stringify(res).includes(PERSONA_TOKEN),
    'no exchange field carries the persona secret',
  )
  assertTicksIncrease(capture.events, capture.horizon)
  assert.equal(
    streamHorizonAttestsAbsence(capture.horizon),
    false,
    'H1 idle-window absence is declined',
  )
  const telemetry = seen.filter(e => e.kind === 'broker.response.sse_capture')
  assert.equal(telemetry.length, 1)
  assert.equal(telemetry[0]!.detail?.['horizon'], 'idle_window')
  assert.equal(telemetry[0]!.detail?.['absenceAttested'], false)
  assert.equal(telemetry[0]!.detail?.['events'], 2)
})

test('trailing fragment never credits as an event and blocks absence even at eof', async t => {
  const origin = await sseOrigin(t, res => {
    res.end('data: done\n\nevent: late\ndata: half-written')
  })
  const res = await fetchStream(origin, null)
  const capture = res.sseCapture
  assert.ok(capture)
  assert.equal(capture.horizon.kind, 'complete_eof')
  assert.equal(capture.horizon.linksTruncated, false)
  assert.equal(capture.horizon.trailingFragment, true)
  assert.equal(res.bodyTruncated, false)
  assert.deepEqual(
    capture.events.map(e => e.data),
    ['done'],
    'the unterminated event is not dispatched',
  )
  assert.equal(streamHorizonAttestsAbsence(capture.horizon), false)
})

test('complete_eof with no trailing fragment is the only horizon that attests absence', async t => {
  const origin = await sseOrigin(t, res => {
    res.write('data: a\n\n')
    res.end('event: b\ndata: b\n\n')
  })
  const seen: SeenEvent[] = []
  const res = await fetchStream(origin, seen)
  const capture = res.sseCapture
  assert.ok(capture)
  assert.equal(capture.horizon.kind, 'complete_eof')
  assert.equal(capture.horizon.trailingFragment, false)
  assert.deepEqual(
    capture.events.map(e => e.type),
    ['message', 'b'],
  )
  assertTicksIncrease(capture.events, capture.horizon)
  assert.equal(streamHorizonAttestsAbsence(capture.horizon), true)
  const telemetry = seen.find(e => e.kind === 'broker.response.sse_capture')
  assert.equal(telemetry?.detail?.['absenceAttested'], true)
  assert.equal(telemetry?.detail?.['linksTruncated'], false)
})

test('absence allow-list: every cut kind declines regardless of trailing fragment', () => {
  const tick = 1 as HostTick
  for (const kind of ['event_budget', 'byte_budget', 'idle_window', 'duration_window'] as const) {
    for (const trailingFragment of [false, true]) {
      const horizon: StreamHorizon = {
        kind,
        trailingFragment,
        linksTruncated: true,
        settledTick: tick,
      }
      assert.equal(streamHorizonAttestsAbsence(horizon), false, `${kind}/${trailingFragment}`)
    }
  }
  const eof = (trailingFragment: boolean): StreamHorizon => ({
    kind: 'complete_eof',
    trailingFragment,
    linksTruncated: false,
    settledTick: tick,
  })
  assert.equal(streamHorizonAttestsAbsence(eof(false)), true)
  assert.equal(streamHorizonAttestsAbsence(eof(true)), false)
})

test('a non-SSE exchange carries no sseCapture', async t => {
  const server = createServer((req, res) => {
    req.resume()
    res.writeHead(200, { 'content-type': 'application/json' }).end('{"ok":true}')
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  const res = await fetchStream(`http://127.0.0.1:${(server.address() as AddressInfo).port}`, null)
  assert.equal(res.status, 200)
  assert.equal('sseCapture' in res, false)
})
