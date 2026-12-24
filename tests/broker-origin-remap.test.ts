/**
 * Grant-scoped loopback origin remap (`broker-origin-remap.ts`): a retest grant pinned to a dead logical loopback
 * origin replays onto a restarted lab's physical port. Covers loopback/HTTP-only construction, `Host` / `Origin` /
 * `Referer` rewrite + `Location` reverse-mapping on a real redirect, the WebSocket upgrade, the dial-only physical
 * origin, and isolation from concurrent non-remapped grants on the same broker. Real 127.0.0.1 servers throughout.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { once } from 'node:events'
import { createServer, type IncomingHttpHeaders, type Server } from 'node:http'
import type { AddressInfo, Socket } from 'node:net'
import test, { after, before, describe } from 'node:test'
import { BrokerDenied, type Grant, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import {
  createGrantLoopbackOriginRemap,
  type GrantLoopbackOriginRemap,
} from '../src/server/boundary/transport/broker-origin-remap.ts'
import { withEnv } from './helpers/with-env.ts'

const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'

interface Lab {
  readonly origin: string
  readonly seen: { path: string; headers: IncomingHttpHeaders }[]
  readonly upgrades: IncomingHttpHeaders[]
  close(): Promise<void>
}

/** Loopback lab that refuses a cross-origin `Origin` (403) and redirects `/login` to its own absolute `/dashboard`. */
async function startLab(): Promise<Lab> {
  const seen: Lab['seen'] = []
  const upgrades: IncomingHttpHeaders[] = []
  let origin = ''
  const server = createServer((req, res) => {
    req.resume()
    req.on('end', () => {
      const path = req.url ?? '/'
      seen.push({ path, headers: req.headers })
      if (req.headers.origin !== undefined && req.headers.origin !== origin)
        return void res.writeHead(403).end()
      if (path === '/login')
        return void res.writeHead(302, { location: `${origin}/dashboard` }).end()
      res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ path }))
    })
  })
  server.on('upgrade', (req, socket: Socket) => {
    upgrades.push(req.headers)
    const accept = createHash('sha1')
      .update(`${String(req.headers['sec-websocket-key'])}${WS_GUID}`)
      .digest('base64')
    socket.on('error', () => socket.destroy())
    socket.write(
      [
        'HTTP/1.1 101 Switching Protocols',
        'Upgrade: websocket',
        'Connection: Upgrade',
        `Sec-WebSocket-Accept: ${accept}`,
      ]
        .join('\r\n')
        .concat('\r\n\r\n'),
    )
    socket.end(Buffer.from([0x88, 0x02, 0x03, 0xe8]))
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  return { origin, seen, upgrades, close: () => closeServer(server) }
}

async function closeServer(server: Server): Promise<void> {
  server.closeAllConnections()
  await new Promise<void>(resolve => server.close(() => resolve()))
}

/** A loopback origin nothing listens on (the pre-restart lab port of the recorded predicate). */
async function deadLoopbackOrigin(): Promise<string> {
  const server = createServer()
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const port = (server.address() as AddressInfo).port
  await closeServer(server)
  return `http://127.0.0.1:${port}`
}

function grantFor(
  origin: string,
  originRemap?: GrantLoopbackOriginRemap,
  readable: readonly string[] = [origin],
): Grant {
  return {
    origin,
    tier: 3,
    allowLocalLab: true,
    maxRpsPerOrigin: 100,
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    canRead: o => readable.includes(o),
    audit: () => {},
    ...(originRemap ? { originRemap } : {}),
  }
}

let lab: Lab
let otherLab: Lab
let logical = ''
let broker: RequestBroker

before(async () => {
  lab = await startLab()
  otherLab = await startLab()
  logical = await deadLoopbackOrigin()
  broker = new RequestBroker({
    resolve: async () => [{ address: '127.0.0.1', family: 4 }],
    transportConfig: { http2: false },
  })
})
after(async () => {
  await broker.closeTransport()
  await lab.close()
  await otherLab.close()
})

const withLocalLab = <T>(fn: () => Promise<T>): Promise<T> =>
  withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, fn)

describe('createGrantLoopbackOriginRemap', () => {
  test('accepts literal loopback HTTP origins on both families', () => {
    const v4 = createGrantLoopbackOriginRemap({
      logicalOrigin: 'http://127.0.0.1:4100',
      physicalOrigin: 'http://127.0.0.1:4200',
    })
    assert.equal(v4.logicalOrigin, 'http://127.0.0.1:4100')
    assert.equal(v4.physicalOrigin, 'http://127.0.0.1:4200')
    const v6 = createGrantLoopbackOriginRemap({
      logicalOrigin: 'http://[::1]:4100',
      physicalOrigin: 'http://[::1]:4200',
    })
    assert.equal(v6.physicalOrigin, 'http://[::1]:4200')
  })

  test('fails closed on non-loopback, non-HTTP, portless, non-bare, or identical origins', () => {
    const rejects = [
      ['http://10.0.0.7:4100', 'http://127.0.0.1:4200'],
      ['http://127.0.0.1:4100', 'http://192.168.1.4:4200'],
      ['http://localhost:4100', 'http://127.0.0.1:4200'],
      ['http://127.0.0.2:4100', 'http://127.0.0.1:4200'],
      ['https://127.0.0.1:4100', 'http://127.0.0.1:4200'],
      ['http://127.0.0.1:4100', 'ws://127.0.0.1:4200'],
      ['http://127.0.0.1', 'http://127.0.0.1:4200'],
      ['http://127.0.0.1:4100/app', 'http://127.0.0.1:4200'],
      ['http://user@127.0.0.1:4100', 'http://127.0.0.1:4200'],
      ['http://127.0.0.1:4100', 'http://127.0.0.1:4100'],
      ['not a url', 'http://127.0.0.1:4200'],
    ] as const
    for (const [logicalOrigin, physicalOrigin] of rejects) {
      assert.throws(
        () => createGrantLoopbackOriginRemap({ logicalOrigin, physicalOrigin }),
        BrokerDenied,
        logicalOrigin,
      )
    }
  })
})

describe('grant-scoped loopback origin remap on the broker', () => {
  test('H1: Host/Origin/Referer dial the physical lab; its absolute Location maps back to the logical origin', async () => {
    const remap = createGrantLoopbackOriginRemap({
      logicalOrigin: logical,
      physicalOrigin: lab.origin,
    })
    const before = lab.seen.length
    const res = await withLocalLab(() =>
      broker.executeHttp(
        {
          hopCustody: 'host_choreography',
          egress: { plane: 'script_http', roundId: null },
          origin: logical,
          method: 'POST',
          pathAndQuery: '/login',
          headers: {
            'Content-Type': 'application/json',
            Origin: logical,
            Referer: `${logical}/form?x=1`,
          },
          body: '{"user":"a"}',
        },
        grantFor(logical, remap),
        AbortSignal.timeout(5_000),
      ),
    )
    const hops = lab.seen.slice(before)
    assert.deepEqual(
      hops.map(h => h.path),
      ['/login', '/dashboard'],
    )
    assert.equal(hops[0]?.headers.host, new URL(lab.origin).host)
    assert.equal(
      hops[0]?.headers.origin,
      lab.origin,
      'Origin rewritten so the CSRF-checking lab does not 403',
    )
    assert.equal(hops[0]?.headers.referer, `${lab.origin}/form?x=1`)
    assert.equal(res.status, 200)
    // Every recorded view stays logical: the redirect target was reverse-mapped before scope re-admission read it.
    assert.equal(res.origin, logical)
    assert.equal(res.finalOrigin, logical)
    assert.deepEqual(res.redirectOrigins, [logical])
    assert.equal(res.finalPathAndQuery, '/dashboard')
  })

  test('H1: an unfollowed redirect exposes the reverse-mapped Location', async () => {
    const remap = createGrantLoopbackOriginRemap({
      logicalOrigin: logical,
      physicalOrigin: lab.origin,
    })
    const res = await withLocalLab(() =>
      broker.executeHttp(
        {
          hopCustody: 'host_choreography',
          egress: { plane: 'script_http', roundId: null },
          origin: logical,
          method: 'GET',
          pathAndQuery: '/login',
          followRedirects: false,
        },
        grantFor(logical, remap),
        AbortSignal.timeout(5_000),
      ),
    )
    assert.equal(res.status, 302)
    assert.equal(res.respHeaders.location, `${logical}/dashboard`)
  })

  test('WS: the upgrade dials the physical lab with a re-addressed Origin; the result stays logical', async () => {
    const remap = createGrantLoopbackOriginRemap({
      logicalOrigin: logical,
      physicalOrigin: lab.origin,
    })
    const before = lab.upgrades.length
    const res = await withLocalLab(() =>
      broker.probeWebsocket(
        { custody: { kind: 'grant' }, origin: logical, pathAndQuery: '/socket', timeoutMs: 1_500 },
        grantFor(logical, remap),
        AbortSignal.timeout(5_000),
      ),
    )
    const upgrades = lab.upgrades.slice(before)
    assert.equal(upgrades.length, 1)
    assert.equal(upgrades[0]?.host, new URL(lab.origin).host)
    assert.equal(upgrades[0]?.origin, lab.origin)
    assert.equal(res.upgradeStatus, 101)
    assert.equal(res.origin, logical)
    assert.equal(res.originHeader, logical)
  })

  test('the physical origin is dial-only: a remapped grant addressing it directly is denied before the wire', async () => {
    const remap = createGrantLoopbackOriginRemap({
      logicalOrigin: logical,
      physicalOrigin: lab.origin,
    })
    const before = lab.seen.length
    await assert.rejects(
      withLocalLab(() =>
        broker.executeHttp(
          {
            hopCustody: 'host_choreography',
            egress: { plane: 'script_http', roundId: null },
            origin: lab.origin,
            method: 'GET',
            pathAndQuery: '/direct',
          },
          grantFor(logical, remap, [logical, lab.origin]),
          AbortSignal.timeout(5_000),
        ),
      ),
      BrokerDenied,
    )
    assert.equal(lab.seen.length, before)
  })

  test('concurrent non-remapped grants on the same broker are untouched', async () => {
    const remap = createGrantLoopbackOriginRemap({
      logicalOrigin: logical,
      physicalOrigin: lab.origin,
    })
    const labBefore = lab.seen.length
    const otherBefore = otherLab.seen.length
    const [remapped, live, bareLogical] = await withLocalLab(() =>
      Promise.allSettled([
        broker.executeHttp(
          {
            hopCustody: 'host_choreography',
            egress: { plane: 'script_http', roundId: null },
            origin: logical,
            method: 'GET',
            pathAndQuery: '/retest',
            headers: { Origin: logical },
          },
          grantFor(logical, remap),
          AbortSignal.timeout(5_000),
        ),
        broker.executeHttp(
          {
            hopCustody: 'host_choreography',
            egress: { plane: 'script_http', roundId: null },
            origin: otherLab.origin,
            method: 'GET',
            pathAndQuery: '/live',
            headers: { Origin: otherLab.origin },
          },
          grantFor(otherLab.origin),
          AbortSignal.timeout(5_000),
        ),
        // Same logical origin, no remap: it dials the dead logical port and never reaches the physical lab.
        broker.executeHttp(
          {
            hopCustody: 'host_choreography',
            egress: { plane: 'script_http', roundId: null },
            origin: logical,
            method: 'GET',
            pathAndQuery: '/bare',
          },
          grantFor(logical),
          AbortSignal.timeout(5_000),
        ),
      ]),
    )
    assert.equal(remapped?.status, 'fulfilled')
    assert.equal(live?.status, 'fulfilled')
    assert.equal(bareLogical?.status, 'rejected')
    assert.deepEqual(
      lab.seen.slice(labBefore).map(h => h.path),
      ['/retest'],
    )
    const liveHops = otherLab.seen.slice(otherBefore)
    assert.deepEqual(
      liveHops.map(h => h.path),
      ['/live'],
    )
    assert.equal(liveHops[0]?.headers.host, new URL(otherLab.origin).host)
    assert.equal(liveHops[0]?.headers.origin, otherLab.origin)
  })
})
