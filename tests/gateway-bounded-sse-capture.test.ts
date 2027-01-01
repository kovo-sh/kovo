/**
 * Bounded `text/event-stream` capture contract: the pure WHATWG parser (`core/http/sse-parser.ts`) and the shared
 * Layer-1 reader branch (`boundary/egress/gateway-sse.ts`) over real 127.0.0.1 HTTP/1.1 and h2c streams. A stream the
 * server ends settles horizon `complete_eof`; a stream left open settles on its budget cut with a
 * `linksTruncated` horizon (never hanging until the exchange deadline aborts the read).
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer, type ServerResponse } from 'node:http'
import {
  createServer as createH2Server,
  connect as h2Connect,
  type ServerHttp2Stream,
} from 'node:http2'
import type { AddressInfo } from 'node:net'
import { test, type TestContext } from 'node:test'
import { STREAM_CAPTURE_BUDGETS } from '../src/server/core/budgets/run-safety-budgets-transport.ts'
import { SseStreamParser } from '../src/server/core/http/sse-parser.ts'
import { egressRawHttp1 } from '../src/server/boundary/egress/gateway.ts'
import {
  emitSseCaptureEvent,
  type SseTelemetryPort,
  streamBodyCodecOf,
} from '../src/server/boundary/egress/gateway-sse.ts'
import type { HostTick } from '../src/server/core/http/stream-horizon.ts'
import { collectH2Body, watchH2EndStream } from '../src/server/boundary/transport/transport-h2.ts'
import { normalizeH2ResponseHeaders } from '../src/server/boundary/transport/transport-h2.ts'

const SSE = STREAM_CAPTURE_BUDGETS.sse
const SSE_HEADERS = {
  'content-type': 'text/event-stream; charset=utf-8',
  'cache-control': 'no-cache',
}

async function sseServer(
  t: TestContext,
  handler: (res: ServerResponse) => void,
): Promise<{ url: URL; closed: Promise<void> }> {
  let markClosed: () => void = () => {}
  const closed = new Promise<void>(resolve => {
    markClosed = resolve
  })
  const server = createServer((req, res) => {
    req.resume()
    res.once('close', markClosed)
    res.writeHead(200, SSE_HEADERS)
    handler(res)
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  const { port } = server.address() as AddressInfo
  return { url: new URL(`http://127.0.0.1:${port}/stream`), closed }
}

function dial(url: URL) {
  return egressRawHttp1(
    url,
    { address: '127.0.0.1', family: 4 },
    { readBody: true, maxBodyBytes: 1 << 20 },
  )
}

test('sse parser: CRLF/LF/CR terminators, a CR split across chunks, BOM, comments, id persistence', () => {
  const parser = new SseStreamParser()
  const events = [
    ...parser.push('\uFEFF: comment\r\nevent: tick\r\ndata: one\r'),
    ...parser.push('\ndata: two\r\n\r'),
    ...parser.push('\nid: 7\ndata: three\n\n'),
    ...parser.push('data:four\r\rretry: 3000\nid\nevent: x\n\n'),
    ...parser.push('data\n\n'),
  ]
  assert.deepEqual(events, [
    { type: 'tick', data: 'one\ntwo', lastEventId: '' },
    { type: 'message', data: 'three', lastEventId: '7' },
    { type: 'message', data: 'four', lastEventId: '7' },
    { type: 'message', data: '', lastEventId: '' },
  ])
  assert.equal(parser.hasTrailingFragment(), false)
})

test('sse parser: only one leading BOM is stripped, and a field-only block never dispatches', () => {
  const parser = new SseStreamParser()
  assert.deepEqual(parser.push('\uFEFF\uFEFFdata: a\n\nevent: only-type\n\n'), [])
  assert.equal(parser.hasTrailingFragment(), false)
  assert.deepEqual(parser.push('data: b\n\n'), [{ type: 'message', data: 'b', lastEventId: '' }])
})

test('sse parser: a partial line or an unclosed event is a trailing fragment, not an event', () => {
  const partialLine = new SseStreamParser()
  assert.deepEqual(partialLine.push('data: done\n\ndata: half'), [
    { type: 'message', data: 'done', lastEventId: '' },
  ])
  assert.equal(partialLine.hasTrailingFragment(), true)

  const unclosed = new SseStreamParser()
  assert.deepEqual(unclosed.push('data: pending\n'), [])
  assert.equal(unclosed.hasTrailingFragment(), true)
  assert.deepEqual(unclosed.push('\n'), [{ type: 'message', data: 'pending', lastEventId: '' }])
  assert.equal(unclosed.hasTrailingFragment(), false)
})

test('streamBodyCodecOf reads the media type, ignoring parameters and case', () => {
  assert.equal(streamBodyCodecOf({ 'content-type': 'Text/Event-Stream ; charset=utf-8' }), 'sse')
  assert.equal(streamBodyCodecOf({ 'content-type': 'text/event-streamx' }), null)
  assert.equal(streamBodyCodecOf({ 'content-type': 'application/json' }), null)
  assert.equal(streamBodyCodecOf({ 'content-type': 'Application/X-NDJSON' }), 'ndjson')
  assert.equal(streamBodyCodecOf({}), null)
})

test('H1: a server-ended stream settles complete_eof and its trailing fragment is flagged, never dispatched', async t => {
  const { url } = await sseServer(t, res => {
    res.write('id: 1\ndata: first\n\n')
    res.end('data: second\n\ndata: unfinished')
  })
  const res = await dial(url)
  assert.equal(res.status, 200)
  assert.equal(res.sseCapture?.horizon.kind, 'complete_eof')
  assert.equal(res.sseCapture?.horizon.linksTruncated, false)
  assert.equal(res.sseCapture?.horizon.trailingFragment, true)
  assert.deepEqual(
    res.sseCapture?.events.map(e => e.data),
    ['first', 'second'],
  )
  assert.equal(res.sseCapture?.bytes, Buffer.byteLength(res.body))
  assert.equal(res.bodyTruncated, false)
  assert.equal(res.body, 'id: 1\ndata: first\n\ndata: second\n\ndata: unfinished')
})

test('H1: an open busy stream has no event-count cut: every event is kept until the wire goes quiet', async t => {
  const { url, closed } = await sseServer(t, res => {
    for (let i = 0; i < 200; i++) res.write(`data: ${i}\n\n`)
  })
  const res = await dial(url)
  assert.equal(res.sseCapture?.horizon.kind, 'idle_window')
  assert.equal(res.sseCapture?.horizon.linksTruncated, true)
  assert.equal(res.sseCapture?.events.length, 200)
  assert.equal(res.bodyTruncated, true)
  await closed
})

test('H1: an open stream that goes quiet settles idle_window, not an abort error', async t => {
  const { url, closed } = await sseServer(t, res => {
    res.write(': keep-alive\n\ndata: only\n\ndata: tail')
  })
  const started = Date.now()
  const res = await dial(url)
  const elapsed = Date.now() - started
  assert.ok(elapsed >= SSE.idleWindowMs - 50, `settled after ${elapsed}ms`)
  assert.ok(elapsed < SSE.durationWindowMs, `settled after ${elapsed}ms`)
  assert.equal(res.sseCapture?.horizon.kind, 'idle_window')
  assert.equal(res.sseCapture?.horizon.linksTruncated, true)
  assert.equal(res.sseCapture?.horizon.trailingFragment, true)
  assert.deepEqual(
    res.sseCapture?.events.map(e => e.data),
    ['only'],
  )
  assert.equal(res.sseCapture?.bytes, Buffer.byteLength(res.body))
  assert.equal(res.bodyTruncated, true)
  await closed
})

test('H1: a stream past the byte budget settles byte_budget at exactly the cap', async t => {
  const { url } = await sseServer(t, res => {
    res.write(`data: ${'x'.repeat(4096)}\n\n`)
  })
  const res = await egressRawHttp1(
    url,
    { address: '127.0.0.1', family: 4 },
    { readBody: true, maxBodyBytes: 1024 },
  )
  assert.equal(res.sseCapture?.horizon.kind, 'byte_budget')
  assert.equal(res.sseCapture?.bytes, 1024)
  assert.equal(res.sseCapture?.horizon.trailingFragment, true)
  assert.equal(res.bodyBytes, 1024)
  assert.equal(res.bodyTruncated, true)
})

test('H2: the shared reader bounds an h2c event stream the same way', async t => {
  const server = createH2Server()
  server.on('stream', (stream: ServerHttp2Stream) => {
    stream.respond({ ':status': 200, ...SSE_HEADERS })
    for (let i = 0; i < 200; i++) stream.write(`event: n\ndata: ${i}\n\n`)
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const { port } = server.address() as AddressInfo
  const session = h2Connect(`http://127.0.0.1:${port}`)
  t.after(() => {
    session.destroy()
    server.close()
  })
  const stream = session.request({ ':path': '/stream' })
  const endStreamSeen = watchH2EndStream(stream)
  const [rawHeaders] = (await once(stream, 'response')) as [
    Parameters<typeof normalizeH2ResponseHeaders>[0],
  ]
  const body = await collectH2Body(
    stream,
    endStreamSeen,
    { method: 'GET', status: 200 },
    normalizeH2ResponseHeaders(rawHeaders),
    1 << 20,
    null,
  )
  assert.equal(body.sseCapture?.horizon.kind, 'idle_window')
  assert.equal(body.sseCapture?.events.length, 200)
  assert.equal(body.sseCapture?.horizon.trailingFragment, false)
  assert.equal(body.bodyTruncated, true)
})

test('emitSseCaptureEvent reports the capture through the required port and never throws on a failing sink', () => {
  const seen: unknown[][] = []
  const capture = {
    horizon: {
      kind: 'idle_window',
      trailingFragment: false,
      linksTruncated: true,
      settledTick: 9 as HostTick,
    },
    events: [{ type: 'message', data: 'a', lastEventId: '', tick: 8 as HostTick }],
    bytes: 42,
  } as const
  const sink: SseTelemetryPort = { kind: 'run_event_sink', emit: (...args) => seen.push(args) }
  emitSseCaptureEvent(sink, 'run_1', capture)
  emitSseCaptureEvent(sink, 'run_1', undefined)
  emitSseCaptureEvent(
    { kind: 'no_run_storage', reason: 'broker_without_storage' },
    'run_1',
    capture,
  )
  assert.equal(seen.length, 1)
  assert.equal(seen[0]![0], 'run_1')
  assert.equal(seen[0]![1], 'broker.response.sse_capture')
  assert.deepEqual(seen[0]![3], {
    runId: 'run_1',
    horizon: 'idle_window',
    trailingFragment: false,
    linksTruncated: true,
    absenceAttested: false,
    events: 1,
    bytes: 42,
  })
  assert.doesNotThrow(() =>
    emitSseCaptureEvent(
      {
        kind: 'run_event_sink',
        emit: () => {
          throw new Error('closed storage')
        },
      },
      'default',
      capture,
    ),
  )
})
