/**
 * Shared pinned-dial primitives behind every `EgressGateway` transport (`egressFetch`,
 * `egressFetchStream`, loopback proxy): one floor resolver, one `onAllow`
 * announcement, one pinned HTTP/1.1 request builder (pinned lookup + Host/Content-Length fill).
 */
import assert from 'node:assert/strict'
import { createServer, request as httpRequest } from 'node:http'
import type { IncomingHttpHeaders, IncomingMessage, Server } from 'node:http'
import { request as httpsRequest } from 'node:https'
import type { AddressInfo } from 'node:net'
import { after, before, describe, test } from 'node:test'
import { setImmediate as turn } from 'node:timers/promises'
import { brotliCompressSync, deflateRawSync, deflateSync, gzipSync } from 'node:zlib'
import {
  announcePinnedDial,
  requestPinnedHttp1,
  resolveEgressDialFloors,
  urlDialPort,
} from '../src/server/boundary/egress/gateway-http1.ts'
import type { EgressGatewayHost } from '../src/server/boundary/egress/gateway-types.ts'
import { egressFetch, egressFetchStream } from '../src/server/boundary/egress/gateway.ts'
import { wireFailureOf } from '../src/server/boundary/egress/wire-stream.ts'
import { listenDisposable } from './helpers/disposable.ts'

const HOST: EgressGatewayHost = {
  httpRequest,
  httpsRequest,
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
    assert.equal(defaults.maxResponseBytes, 4 * 1024 * 1024)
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

test('an abort ends a request whose lookup does not answer', async () => {
  const policy = { resolveHost: () => new Promise<string[]>(() => {}) }
  for (const send of [egressFetch, egressFetchStream]) {
    const over = new AbortController()
    const sent = send('https://a.example/', { signal: over.signal }, policy)
    over.abort(new Error('the run is over'))
    await assert.rejects(sent, /the run is over/, send.name)
  }
})

test('a limit for the connection covers the lookup, and only for the caller that sets one', async t => {
  t.mock.timers.enable({ apis: ['setTimeout'] })
  const policy = { resolveHost: () => new Promise<string[]>(() => {}) }
  for (const send of [egressFetch, egressFetchStream]) {
    const over = new AbortController()
    const outcomes: string[] = []
    const start = (name: string, own: { connectTimeoutMs?: number }) =>
      send('https://a.example/', { signal: over.signal }, { ...policy, ...own }).catch(
        (err: Error) => void outcomes.push(`${name}: ${err.message}`),
      )
    const sent = [start('limited', { connectTimeoutMs: 10_000 }), start('other', {})]
    // The clock of a request starts once its body was read.
    await turn()
    t.mock.timers.tick(9_999)
    await turn()
    assert.deepEqual(outcomes, [])
    t.mock.timers.tick(1)
    await sent[0]
    t.mock.timers.tick(1_000_000)
    await turn()
    const limited = 'limited: Egress connection timed out after 10000ms.'
    assert.deepEqual(outcomes, [limited], send.name)
    over.abort(new Error('the run is over'))
    await sent[1]
    assert.deepEqual(outcomes, [limited, 'other: the run is over'])
  }
})

test('a status no `Response` can hold is a named failure that closes the connection; 200 and 599 are answers', async t => {
  let status = 0
  const closed: Promise<void>[] = []
  const { origin } = await listenDisposable(t, (req, res) => {
    closed.push(new Promise(resolve => req.socket.once('close', () => resolve())))
    // The body stays open: only Kovo can end this connection.
    res.writeHead(status).write('{')
  })
  const policy = { allowLocalLab: true, allowedOrigins: [origin] }
  for (const send of [egressFetch, egressFetchStream])
    for (status of [600, 999]) {
      await assert.rejects(send(origin, {}, policy), (err: Error) => {
        assert.equal(wireFailureOf(err), 'unusable_status', send.name)
        assert.match(err.message, new RegExp(`status ${status}`))
        return true
      })
      await closed.at(-1)
    }
  for (status of [200, 599]) {
    const answer = await egressFetchStream(origin, {}, policy)
    assert.equal(answer.status, status)
    await answer.body?.cancel()
  }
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

describe('fetch-shaped dials: bodiless statuses and content codings', () => {
  const TOKEN = JSON.stringify({ access_token: 'minted-token' })
  const DENIED = JSON.stringify({ error: 'invalid_credentials' })
  const RESPONSES: Record<string, { status: number; coding?: string; body?: Buffer }> = {
    '/204': { status: 204 },
    '/205': { status: 205 },
    '/205-coded': { status: 205, coding: 'gzip' },
    '/304': { status: 304 },
    '/gzip': { status: 200, coding: 'gzip', body: gzipSync(TOKEN) },
    '/stacked': { status: 200, coding: 'deflate, gzip', body: gzipSync(deflateSync(TOKEN)) },
    '/raw-deflate': { status: 200, coding: 'deflate', body: deflateRawSync(TOKEN) },
    '/denied': { status: 401, coding: 'br', body: brotliCompressSync(DENIED) },
    '/charset': { status: 200, coding: 'UTF-8', body: Buffer.from(TOKEN) },
    '/unknown': { status: 200, coding: 'gzip, x-unknown', body: gzipSync(TOKEN) },
    '/unknown-empty': { status: 200, coding: 'x-unknown', body: Buffer.alloc(0) },
    '/cut': { status: 200, coding: 'gzip', body: gzipSync(TOKEN).subarray(0, -6) },
    '/expands': { status: 200, coding: 'gzip', body: gzipSync('a'.repeat(64 * 1024)) },
  }
  let server: Server
  let origin = ''

  before(async () => {
    server = createServer((req, res) => {
      if (req.url === '/open-large') {
        // Never ended: the limit must cut a response whose wire is still open.
        res.writeHead(200, { 'content-encoding': 'gzip' })
        res.write(gzipSync('a'.repeat(64 * 1024)))
        return
      }
      const { status, coding, body } = RESPONSES[req.url ?? '']!
      res.writeHead(status, {
        'set-cookie': 'sid=1',
        ...(coding ? { 'content-encoding': coding } : {}),
        ...(body ? { 'content-length': body.byteLength } : {}),
      })
      res.end(body)
    })
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
    origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  })
  after(
    () =>
      new Promise<void>(resolve => {
        server.closeAllConnections()
        server.close(() => resolve())
      }),
  )

  for (const [name, dial] of [
    ['egressFetch', egressFetch],
    ['egressFetchStream', egressFetchStream],
  ] as const) {
    const get = (path: string, method = 'GET') =>
      dial(
        `${origin}${path}`,
        { method },
        { allowLoopbackOrigin: o => o === origin, maxResponseBytes: 2048, timeoutMs: 3_000 },
      )

    test(`${name}: 204, 205, 304 and HEAD settle a null body and keep their headers`, async () => {
      for (const path of ['/204', '/205', '/205-coded', '/304']) {
        const res = await get(path)
        assert.equal(res.status, RESPONSES[path]!.status)
        assert.equal(res.body, null, path)
        assert.equal(res.headers.get('set-cookie'), 'sid=1')
      }
      const head = await get('/gzip', 'HEAD')
      assert.equal(head.body, null)
      assert.equal(head.headers.get('content-encoding'), 'gzip')
    })

    test(`${name}: decodes single, stacked and raw-deflate bodies; a coded 401 stays a 401`, async () => {
      for (const path of ['/gzip', '/stacked', '/raw-deflate']) {
        const res = await get(path)
        assert.equal(await res.text(), TOKEN, path)
        assert.equal(res.headers.get('content-encoding'), null)
        assert.equal(res.headers.get('content-length'), null)
      }
      const denied = await get('/denied')
      assert.equal(denied.status, 401)
      assert.equal(await denied.text(), DENIED)
    })

    test(`${name}: a charset mislabeled as a content coding leaves the body as sent`, async () => {
      const res = await get('/charset')
      assert.equal(await res.text(), TOKEN)
      assert.equal(res.headers.get('content-encoding'), 'UTF-8')
    })

    test(`${name}: rejects unknown codings, cut streams and bodies that expand past the limit`, async () => {
      const read = async (path: string) => (await get(path)).text()
      await assert.rejects(read('/unknown'), /unsupported Content-Encoding: "gzip, x-unknown"/)
      await assert.rejects(read('/cut'), /unexpected end of file/)
      for (const path of ['/expands', '/open-large']) {
        await assert.rejects(read(path), /exceeded the 2048-byte size limit/, path)
      }
      assert.equal(await read('/unknown-empty'), '')
    })
  }
})
