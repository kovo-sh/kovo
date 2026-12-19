/**
 * One virtual-origin path: the route-serving origin server (`openCrossSiteOriginServer`) and the canary origin both run
 * on the shared `openCrossSiteOrigin` primitive and differ ONLY in the request handler it is given.
 */
import assert from 'node:assert/strict'
import { connect } from 'node:net'
import { describe, test } from 'node:test'
import { openCrossSiteOriginServer } from '../src/server/boundary/browser/cross-site-origin-server.ts'
import {
  crossSiteCanaryHandler,
  mintCrossSiteVirtualHost,
  openCrossSiteOrigin,
} from '../src/server/boundary/browser/cross-site-proxy.ts'
import type { EgressLoopbackProxy } from '../src/server/boundary/egress/gateway-types.ts'

const TARGET = new URL('http://app-a.test:8080/')
const NO_EXTRA = new Map()

/** One raw HTTP/1.1 exchange through the loopback proxy, read to connection close. */
function viaProxy(
  proxy: EgressLoopbackProxy,
  host: string,
  head: string,
  body = '',
): Promise<string> {
  return new Promise((resolve, reject) => {
    const socket = connect(proxy.port, '127.0.0.1')
    let buf = ''
    socket.on('data', chunk => {
      buf += chunk.toString('latin1')
    })
    socket.on('error', reject)
    socket.on('close', () => resolve(buf))
    const lines = [
      head,
      `Host: ${host}`,
      `Proxy-Authorization: ${proxy.authorizationHeader}`,
      'Connection: close',
      `Content-Length: ${Buffer.byteLength(body)}`,
      '',
      body,
    ]
    socket.write(lines.join('\r\n'))
  })
}

describe('cross-site virtual origin: one primitive, parameterized handler', () => {
  test('openCrossSiteOrigin serves the given handler for the lower-cased virtual host', async () => {
    const host = mintCrossSiteVirtualHost()
    const seenHosts: string[] = []
    const origin = await openCrossSiteOrigin(
      TARGET,
      host.toUpperCase(),
      { scheme: 'http:', extraUpstreams: NO_EXTRA },
      h => {
        seenHosts.push(h)
        return (_req, res) =>
          void res.writeHead(200, { 'content-type': 'text/plain' }).end('custom-handler')
      },
      AbortSignal.timeout(5000),
    )
    try {
      assert.deepEqual(seenHosts, [host])
      assert.equal(origin.origin, `http://${host}`)
      const res = await viaProxy(origin.proxy, host, `GET http://${host}/x HTTP/1.1`)
      assert.match(res, /^HTTP\/1\.1 200/)
      assert.match(res, /\r\ncustom-handler\r\n/)
    } finally {
      await origin.close()
    }
  })

  test('the canary handler keeps its GET/HEAD-only document contract', async () => {
    const host = mintCrossSiteVirtualHost()
    const origin = await openCrossSiteOrigin(
      TARGET,
      host,
      { scheme: 'http:', extraUpstreams: NO_EXTRA },
      crossSiteCanaryHandler,
      AbortSignal.timeout(5000),
    )
    try {
      assert.match(
        await viaProxy(origin.proxy, host, `GET http://${host}/ HTTP/1.1`),
        /^HTTP\/1\.1 200/,
      )
      assert.match(
        await viaProxy(origin.proxy, host, `POST http://${host}/ HTTP/1.1`, 'a=1'),
        /^HTTP\/1\.1 405/,
      )
    } finally {
      await origin.close()
    }
  })

  test('openCrossSiteOriginServer captures requests and serves routes through the shared primitive', async () => {
    const host = mintCrossSiteVirtualHost()
    const server = await openCrossSiteOriginServer(
      TARGET,
      host,
      { scheme: 'http:', extraUpstreams: NO_EXTRA },
      AbortSignal.timeout(5000),
    )
    try {
      assert.equal(server.origin, `http://${host}`)
      assert.deepEqual(server.tls, { scheme: 'http:' })
      server.setRoutes(
        new Map([['/page', { status: 201, headerEntries: [['X-Route', 'yes']], body: 'routed' }]]),
      )
      const routed = await viaProxy(
        server.proxy,
        host,
        `POST http://${host}/page?b=2&b=3 HTTP/1.1`,
        'k=v',
      )
      assert.match(routed, /^HTTP\/1\.1 201/)
      assert.match(routed, /x-route: yes/i)
      assert.match(routed, /\r\n\r\nrouted$/)
      const fallback = await viaProxy(
        server.proxy,
        host,
        `GET http://${host}/callback?code=c1 HTTP/1.1`,
      )
      assert.match(fallback, /^HTTP\/1\.1 200/)
      const [post, get] = server.requests()
      assert.equal(post?.method, 'POST')
      assert.equal(post?.path, '/page')
      assert.deepEqual(post?.searchParams, [
        ['b', '2'],
        ['b', '3'],
      ])
      assert.deepEqual(post?.capturedBody, { kind: 'complete', text: 'k=v' })
      assert.equal(get?.url, `http://${host}/callback?code=c1`)
    } finally {
      await server.close()
    }
  })

  test('virtual host validation is the shared primitive (fail closed before any listener opens)', async () => {
    await assert.rejects(
      openCrossSiteOriginServer(
        TARGET,
        'kovo-xs-1.example',
        { scheme: 'http:', extraUpstreams: NO_EXTRA },
        AbortSignal.timeout(5000),
      ),
      /cross_site_virtual_host_invalid/,
    )
  })
})
