/**
 * Shared pinned-dial primitives behind every `EgressGateway` transport (`egressFetch`,
 * `egressFetchStream`, `egressHttp2`, loopback proxy): one floor resolver, one `onAllow`
 * announcement, one pinned HTTP/1.1 request builder (pinned lookup + Host/Content-Length fill).
 */
import assert from 'node:assert/strict'
import { createServer, request as httpRequest } from 'node:http'
import type { IncomingHttpHeaders, IncomingMessage, Server } from 'node:http'
import { request as httpsRequest } from 'node:https'
import { connect as http2Connect } from 'node:http2'
import type { AddressInfo } from 'node:net'
import { after, before, describe, test } from 'node:test'
import {
  announcePinnedDial,
  requestPinnedHttp1,
  resolveEgressDialFloors,
  urlDialPort,
} from '../src/server/boundary/egress/gateway-http1.ts'
import type { EgressGatewayHost } from '../src/server/boundary/egress/gateway-types.ts'
import { egressFetch } from '../src/server/boundary/egress/gateway.ts'

const HOST: EgressGatewayHost = {
  httpRequest,
  httpsRequest,
  http2Connect,
  warnIfEnvProxyEnabled: () => {},
  constantTimeStringEqual: (a, b) => a === b,
  resolveEgressKillSwitch: () => {
    throw new Error('unused by requestPinnedHttp1')
  },
  collectAllowedPortsFromPolicy: () => new Set(),
  resolveDynamicLoopbackPolicy: () => {
    throw new Error('unused by requestPinnedHttp1')
  },
}

function drain(res: IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = []
    res.on('data', (c: Buffer) => chunks.push(c))
    res.once('end', () => resolve(Buffer.concat(chunks).toString('utf8')))
    res.once('error', reject)
  })
}

describe('egress dial floors', () => {
  test('timeout and response-size floors clamp tiny policy values; TLS verify defaults on', () => {
    assert.deepEqual(resolveEgressDialFloors({ timeoutMs: 1, maxResponseBytes: 1 }), {
      timeoutMs: 250,
      maxResponseBytes: 1024,
      rejectUnauthorized: true,
    })
    const defaults = resolveEgressDialFloors({})
    assert.equal(defaults.timeoutMs, 15_000)
    assert.equal(defaults.maxResponseBytes, 2 * 1024 * 1024)
    assert.equal(resolveEgressDialFloors({ rejectUnauthorized: false }).rejectUnauthorized, false)
  })

  test('urlDialPort uses the explicit port or the scheme default', () => {
    assert.equal(urlDialPort(new URL('https://a.example/')), 443)
    assert.equal(urlDialPort(new URL('http://a.example/')), 80)
    assert.equal(urlDialPort(new URL('http://a.example:8081/')), 8081)
  })

  test('announcePinnedDial reports url, origin, and pinned address to onAllow', () => {
    const seen: unknown[] = []
    announcePinnedDial({ onAllow: e => seen.push(e) }, new URL('https://a.example:8443/x?y=1'), {
      address: '203.0.113.7',
      family: 4,
    })
    assert.deepEqual(seen, [
      {
        url: 'https://a.example:8443/x?y=1',
        origin: 'https://a.example:8443',
        pinnedAddress: '203.0.113.7',
      },
    ])
  })
})

describe('requestPinnedHttp1 loopback', () => {
  let server: Server
  let port = 0
  const received: { headers: IncomingHttpHeaders; url: string; body: string }[] = []

  before(async () => {
    server = createServer(async (req, res) => {
      received.push({ headers: req.headers, url: req.url ?? '', body: await drain(req) })
      res.end('ok')
    })
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
    port = (server.address() as AddressInfo).port
  })
  after(
    () =>
      new Promise<void>(resolve => {
        server.closeAllConnections()
        server.close(() => resolve())
      }),
  )

  const dial = (headers: Record<string, string>, body: Buffer | undefined) =>
    new Promise<string>((resolve, reject) => {
      const url = new URL(`http://pinned-dial.test:${port}/p?q=1`)
      const req = requestPinnedHttp1(
        HOST,
        {
          url,
          hostname: 'pinned-dial.test',
          addresses: [{ address: '127.0.0.1', family: 4 }],
          method: body ? 'POST' : 'GET',
          headers,
          body,
          timeoutMs: 2_000,
          rejectUnauthorized: true,
        },
        res => void drain(res).then(resolve, reject),
      )
      req.on('error', reject)
      if (body) req.write(body)
      req.end()
    })

  test('dials the pinned IP for an unresolvable name and fills Host + Content-Length', async () => {
    received.length = 0
    assert.equal(await dial({ 'x-probe': '1' }, Buffer.from('hello')), 'ok')
    assert.equal(received.length, 1)
    assert.equal(received[0]!.url, '/p?q=1')
    assert.equal(received[0]!.headers.host, `pinned-dial.test:${port}`)
    assert.equal(received[0]!.headers['content-length'], '5')
    assert.equal(received[0]!.body, 'hello')
  })

  test('caller-supplied Host (any case) is preserved, never duplicated', async () => {
    received.length = 0
    assert.equal(await dial({ HOST: 'vhost.test' }, undefined), 'ok')
    assert.equal(received[0]!.headers.host, 'vhost.test')
    assert.equal(received[0]!.headers['content-length'], undefined)
  })

  test('egressFetch announces the pinned address and honours the floored size limit', async () => {
    const allowed: string[] = []
    const res = await egressFetch(
      `http://127.0.0.1:${port}/x`,
      {},
      {
        allowLoopbackOrigin: origin => origin === `http://127.0.0.1:${port}`,
        maxResponseBytes: 1,
        onAllow: e => allowed.push(e.pinnedAddress),
      },
    )
    assert.equal(await res.text(), 'ok')
    assert.deepEqual(allowed, ['127.0.0.1'])
  })
})
