/**
 * Per-hop lab fork dial (`broker-fork-dial.ts`) on the real broker: a hop stamped with a `forkDial` reaches the fork's
 * loopback forwarder while its `Host` / `Origin` / `Referer` stay canonical, an absolute `Location` naming the forwarder
 * is mapped back, the WebSocket upgrade follows, the forwarder is dial-only, and concurrent unstamped hops on the same
 * broker are untouched. Real 127.0.0.1 servers throughout.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { once } from 'node:events'
import { createServer, type IncomingHttpHeaders, type Server } from 'node:http'
import type { AddressInfo, Socket } from 'node:net'
import test, { after, before, describe } from 'node:test'
import { BrokerDenied, type Grant, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { withEnv } from './helpers/with-env.ts'

const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'

interface Lab {
  readonly origin: string
  readonly seen: { path: string; headers: IncomingHttpHeaders }[]
  readonly upgrades: IncomingHttpHeaders[]
  close(): Promise<void>
}

/** Lab that refuses an `Origin` other than its `Host` (403) and redirects `/login` to its own absolute `/dashboard`. */
async function startLab(): Promise<Lab> {
  const seen: Lab['seen'] = []
  const upgrades: IncomingHttpHeaders[] = []
  let origin = ''
  const server = createServer((req, res) => {
    req.resume()
    req.on('end', () => {
      const path = req.url ?? '/'
      seen.push({ path, headers: req.headers })
      if (req.headers.origin !== undefined && req.headers.origin !== `http://${req.headers.host}`)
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

/** A loopback origin nothing listens on (the canonical target: only a fork-dialed hop can be answered). */
async function deadLoopbackOrigin(): Promise<string> {
  const server = createServer()
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const port = (server.address() as AddressInfo).port
  await closeServer(server)
  return `http://127.0.0.1:${port}`
}

function grantFor(...readable: readonly string[]): Grant {
  return {
    origin: readable[0]!,
    tier: 3,
    allowLocalLab: true,
    maxRpsPerOrigin: 100,
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    canRead: o => readable.includes(o),
    audit: () => {},
  }
}

let lab: Lab
let otherLab: Lab
let logical = ''
let broker: RequestBroker

const dialOf = () => ({
  forkId: 'kovo_fork_00000000000000a1',
  loopbackOrigin: lab.origin,
  canonicalOrigin: logical,
  s0Epoch: null,
})

const HOP = {
  hopCustody: 'host_choreography',
  egress: { plane: 'script_http', roundId: null },
} as const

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

describe('per-hop fork dial on the broker', () => {
  test('H1: the forwarder is dialed with canonical headers; its absolute Location maps back to the canonical origin', async () => {
    const seenBefore = lab.seen.length
    const res = await withLocalLab(() =>
      broker.executeHttp(
        {
          ...HOP,
          origin: logical,
          method: 'POST',
          pathAndQuery: '/login',
          headers: {
            'Content-Type': 'application/json',
            Origin: logical,
            Referer: `${logical}/form?x=1`,
          },
          body: '{"user":"a"}',
          forkDial: dialOf(),
        },
        grantFor(logical),
        AbortSignal.timeout(5_000),
      ),
    )
    const hops = lab.seen.slice(seenBefore)
    assert.deepEqual(
      hops.map(h => h.path),
      ['/login', '/dashboard'],
    )
    for (const hop of hops) assert.equal(hop.headers.host, new URL(logical).host)
    assert.equal(hops[0]?.headers.origin, logical)
    assert.equal(hops[0]?.headers.referer, `${logical}/form?x=1`)
    assert.equal(res.status, 200)
    // Every recorded view stays canonical: the redirect target was mapped back before scope re-admission read it.
    assert.equal(res.origin, logical)
    assert.equal(res.finalOrigin, logical)
    assert.deepEqual(res.redirectOrigins, [logical])
    assert.equal(res.finalPathAndQuery, '/dashboard')
  })

  test('H1: a raw request-target reaches the fork verbatim', async () => {
    const seenBefore = lab.seen.length
    const raw = '/static/../../var/sentinel'
    await withLocalLab(() =>
      broker.executeHttp(
        {
          ...HOP,
          origin: logical,
          method: 'GET',
          pathAndQuery: raw,
          rawWirePath: true,
          followRedirects: false,
          forkDial: dialOf(),
        },
        grantFor(logical),
        AbortSignal.timeout(5_000),
      ),
    )
    assert.deepEqual(
      lab.seen.slice(seenBefore).map(h => h.path),
      [raw],
    )
  })

  test('H1: an unfollowed redirect exposes the mapped-back Location', async () => {
    const res = await withLocalLab(() =>
      broker.executeHttp(
        {
          ...HOP,
          origin: logical,
          method: 'GET',
          pathAndQuery: '/login',
          followRedirects: false,
          forkDial: dialOf(),
        },
        grantFor(logical),
        AbortSignal.timeout(5_000),
      ),
    )
    assert.equal(res.status, 302)
    assert.equal(res.respHeaders.location, `${logical}/dashboard`)
  })

  test('WS: the upgrade dials the forwarder with the canonical Host and Origin; the result stays canonical', async () => {
    const upgradesBefore = lab.upgrades.length
    // A run's sends are judged against its sealed live target: a fork-dialed one needs a forkable run.
    broker.bindRunEgressSeal('fork-dial-ws', {
      authority: 'run_session',
      approvedOrigins: [logical],
      sharedPersonas: new Set(),
      forkability: forkableAtS0,
    })
    const res = await withLocalLab(() =>
      broker.probeWebsocket(
        {
          custody: {
            kind: 'run',
            runId: 'fork-dial-ws',
            assignmentId: null,
            roundId: null,
            lane: null,
            allowSessionDestructive: false,
            forkDial: dialOf(),
          },
          origin: logical,
          pathAndQuery: '/socket',
          timeoutMs: 1_500,
        },
        grantFor(logical),
        AbortSignal.timeout(5_000),
      ),
    )
    const upgrades = lab.upgrades.slice(upgradesBefore)
    assert.equal(upgrades.length, 1)
    assert.equal(upgrades[0]?.host, new URL(logical).host)
    assert.equal(upgrades[0]?.origin, logical)
    assert.equal(res.upgradeStatus, 101)
    assert.equal(res.origin, logical)
    assert.equal(res.originHeader, logical)
  })

  test('the forwarder is dial-only: a fork-dialed hop addressed at it is denied before the wire', async () => {
    const seenBefore = lab.seen.length
    await assert.rejects(
      withLocalLab(() =>
        broker.executeHttp(
          {
            ...HOP,
            origin: lab.origin,
            method: 'GET',
            pathAndQuery: '/direct',
            forkDial: dialOf(),
          },
          grantFor(logical, lab.origin),
          AbortSignal.timeout(5_000),
        ),
      ),
      BrokerDenied,
    )
    assert.equal(lab.seen.length, seenBefore)
  })

  test('concurrent hops without a fork dial on the same broker are untouched', async () => {
    const labBefore = lab.seen.length
    const otherBefore = otherLab.seen.length
    const get = (origin: string, pathAndQuery: string, forked: boolean) =>
      broker.executeHttp(
        {
          ...HOP,
          origin,
          method: 'GET',
          pathAndQuery,
          headers: { Origin: origin },
          ...(forked ? { forkDial: dialOf() } : {}),
        },
        grantFor(origin),
        AbortSignal.timeout(5_000),
      )
    const [forked, live, bareCanonical] = await withLocalLab(() =>
      Promise.allSettled([
        get(logical, '/forked', true),
        get(otherLab.origin, '/live', false),
        // Same canonical origin, no fork dial: it dials the dead canonical port and never reaches the fork.
        get(logical, '/bare', false),
      ]),
    )
    assert.equal(forked?.status, 'fulfilled')
    assert.equal(live?.status, 'fulfilled')
    assert.equal(bareCanonical?.status, 'rejected')
    assert.deepEqual(
      lab.seen.slice(labBefore).map(h => h.path),
      ['/forked'],
    )
    const liveHops = otherLab.seen.slice(otherBefore)
    assert.deepEqual(
      liveHops.map(h => h.path),
      ['/live'],
    )
    assert.equal(liveHops[0]?.headers.host, new URL(otherLab.origin).host)
  })
})
