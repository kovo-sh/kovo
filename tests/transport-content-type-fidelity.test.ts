/**
 * Content-type fidelity on the RequestBroker Layer-1 transports (HTTP/2 + proxied HTTP/1.1):
 * the caller's body bytes and headers reach the wire unchanged. When the caller omits
 * content-type none is invented; when the caller supplies one it is passed through verbatim.
 * Observed on 127.0.0.1 loopback servers (h2c prior-knowledge + plain HTTP proxy, pinned-IP absolute-form).
 */
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer as createHttpServer } from 'node:http'
import type { IncomingHttpHeaders, Server as HttpServer } from 'node:http'
import { createServer as createH2Server } from 'node:http2'
import type { Http2Server } from 'node:http2'
import type { AddressInfo } from 'node:net'
import { test } from 'node:test'
import { createHttpTransport } from '../src/server/boundary/transport/transport.ts'
import type {
  HttpTransportOptions,
  TransportConfig,
} from '../src/server/boundary/transport/transport.ts'

type Seen = { headers: IncomingHttpHeaders; body: Buffer; url: string | undefined }

const loopbackAddress = { address: '127.0.0.1', family: 4 }

const unusedFallback = (async () => {
  throw new Error('fallback transport must not be used')
}) as never

function record(sink: Seen[]) {
  return (
    req: Pick<NodeJS.EventEmitter, 'on'> & { headers: IncomingHttpHeaders; url?: string },
    end: () => void,
  ) => {
    const chunks: Buffer[] = []
    req.on('data', (chunk: Buffer) => chunks.push(chunk))
    req.on('end', () => {
      sink.push({ headers: req.headers, body: Buffer.concat(chunks), url: req.url })
      end()
    })
  }
}

async function listen(server: HttpServer | Http2Server): Promise<number> {
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  return (server.address() as AddressInfo).port
}

async function h2Loopback(): Promise<{ port: number; seen: Seen[]; close: () => Promise<void> }> {
  const seen: Seen[] = []
  const capture = record(seen)
  const server = createH2Server()
  server.on('request', (req, res) => capture(req, () => res.writeHead(204).end()))
  const port = await listen(server)
  return { port, seen, close: () => new Promise(resolve => server.close(() => resolve())) }
}

async function proxyLoopback(): Promise<{
  port: number
  seen: Seen[]
  close: () => Promise<void>
}> {
  const seen: Seen[] = []
  const capture = record(seen)
  const server = createHttpServer((req, res) => capture(req, () => res.writeHead(204).end()))
  const port = await listen(server)
  return {
    port,
    seen,
    close: () =>
      new Promise(resolve => {
        server.closeAllConnections()
        server.close(() => resolve())
      }),
  }
}

const cases: Array<{
  name: string
  options: HttpTransportOptions
  contentType: string | undefined
}> = [
  {
    name: 'no caller content-type',
    options: { method: 'POST', body: '{"a":1}' },
    contentType: undefined,
  },
  {
    name: 'caller content-type',
    options: {
      method: 'POST',
      body: 'a=1&b=%7B',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
    },
    contentType: 'application/x-www-form-urlencoded',
  },
  {
    name: 'caller content-type with parameters',
    options: {
      method: 'PUT',
      body: 'rawé',
      headers: { 'content-type': 'text/plain; charset=ISO-8859-1' },
    },
    contentType: 'text/plain; charset=ISO-8859-1',
  },
]

for (const c of cases) {
  test(`HTTP/2 transport sends body bytes faithfully: ${c.name}`, async t => {
    const lb = await h2Loopback()
    const config: TransportConfig = { http2: true, http2MaxSessions: 2 }
    const transport = createHttpTransport(config, unusedFallback, liveHostRuntime)
    t.after(async () => {
      transport.close()
      await lb.close()
    })
    const res = await transport(
      new URL(`http://127.0.0.1:${lb.port}/x`),
      loopbackAddress,
      AbortSignal.timeout(4000),
      c.options,
    )
    assert.equal(res.status, 204)
    assert.equal(lb.seen.length, 1)
    const [got] = lb.seen
    assert.equal(got?.headers['content-type'], c.contentType)
    assert.deepEqual(got?.body, Buffer.from(c.options.body ?? ''))
  })

  test(`proxied HTTP/1.1 transport sends body bytes faithfully: ${c.name}`, async t => {
    const lb = await proxyLoopback()
    const config: TransportConfig = {
      http2: false,
      proxy: { protocol: 'http:', host: '127.0.0.1', port: lb.port },
    }
    const transport = createHttpTransport(config, unusedFallback, liveHostRuntime)
    t.after(async () => {
      transport.close()
      await lb.close()
    })
    const target = new URL('http://origin.test:8080/y?q=1')
    const res = await transport(target, loopbackAddress, AbortSignal.timeout(4000), c.options)
    assert.equal(res.status, 204)
    assert.equal(lb.seen.length, 1)
    const [got] = lb.seen
    // B5: the absolute-form names the PINNED IP (the proxy never re-resolves the hostname);
    // the real hostname rides the Host header.
    assert.equal(
      got?.url,
      `http://${loopbackAddress.address}:${target.port}${target.pathname}${target.search}`,
      'plain HTTP proxy receives the pinned-IP absolute-form target',
    )
    assert.equal(got?.headers.host, target.host, 'Host header keeps the real hostname')
    assert.equal(got?.headers['content-type'], c.contentType)
    const expected = Buffer.from(c.options.body ?? '')
    assert.equal(got?.headers['content-length'], String(expected.byteLength))
    assert.deepEqual(got?.body, expected)
  })
}
