/**
 * `kovo.ws` connect `query` params and binary (opcode 0x2) frames, end to end through the real
 * `RequestBroker.probeWebsocket` against a framework-neutral loopback WebSocket server that admits the upgrade only
 * with `?token=valid` and echoes every binary frame back byte-for-byte:
 *   a. `query: { token: 'valid' }` upgrades and a `{ binaryBase64 }` message round-trips with exact bytes;
 *   b. a missing / wrong token is refused at the upgrade (no frames), reported cleanly to the script;
 *   c. malformed `query` / binary frames fail closed as `sandbox_api_misuse` before any dial, and a persona secret
 *      carried in the connect query is redacted from the recorded broker `pathAndQuery`.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { once } from 'node:events'
import { createServer } from 'node:http'
import type { AddressInfo, Socket } from 'node:net'
import { test } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import type {
  RuntimeHttpRequest,
  RuntimeHttpResponse,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import {
  normalizeProveWsCall,
  planProveWebsocket,
} from '../src/server/verify/coding-prove/prove-ws-external.ts'
import { withEnv } from './helpers/with-env.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { wsResolver } from './helpers/ws-handle-resolver.ts'
import { valueOf } from './helpers/result-arms.ts'

const GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'
const BEARER = 'tok-bearer-k3b-5c0e9a71d4'
const BINARY = Buffer.from([0x00, 0xff, 0x10, 0x80, 0x7f, 0x0a, 0x0d, 0xc3, 0x28])

function serverFrame(opcode: 0x1 | 0x2, payload: Buffer): Buffer {
  return Buffer.concat([Buffer.from([0x80 | opcode, payload.length]), payload])
}

function takeClientFrames(state: { buf: Buffer }): Array<{ opcode: number; data: Buffer }> {
  const out: Array<{ opcode: number; data: Buffer }> = []
  for (;;) {
    const { buf } = state
    if (buf.length < 2) return out
    const len = buf[1]! & 0x7f
    if (buf.length < 6 + len) return out
    const mask = buf.subarray(2, 6)
    const data = Buffer.alloc(len)
    for (let i = 0; i < len; i += 1) data[i] = buf[6 + i]! ^ mask[i % 4]!
    out.push({ opcode: buf[0]! & 0x0f, data })
    state.buf = buf.subarray(6 + len)
  }
}

/** Upgrades only `?token=valid`; echoes binary frames as binary and text frames as text. */
async function startTokenWsLoopback(): Promise<{
  origin: string
  upgradeUrls: string[]
  binaryReceived: Buffer[]
  close(): Promise<void>
}> {
  const upgradeUrls: string[] = []
  const binaryReceived: Buffer[] = []
  const sockets = new Set<Socket>()
  const server = createServer((_req, res) => res.writeHead(426).end())
  server.on('upgrade', (req, socket: Socket) => {
    upgradeUrls.push(String(req.url))
    sockets.add(socket)
    socket.once('close', () => sockets.delete(socket))
    socket.on('error', () => socket.destroy())
    if (new URL(String(req.url), 'http://x').searchParams.get('token') !== 'valid') {
      socket.end('HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
      return
    }
    const accept = createHash('sha1')
      .update(String(req.headers['sec-websocket-key']) + GUID)
      .digest('base64')
    socket.write(
      `HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`,
    )
    const state = { buf: Buffer.alloc(0) }
    socket.on('data', (chunk: Buffer) => {
      state.buf = Buffer.concat([state.buf, chunk])
      for (const frame of takeClientFrames(state)) {
        if (frame.opcode === 0x8) socket.end()
        else if (frame.opcode === 0x2) {
          binaryReceived.push(frame.data)
          socket.write(serverFrame(0x2, frame.data))
        } else if (frame.opcode === 0x1) socket.write(serverFrame(0x1, frame.data))
      }
    })
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const port = (server.address() as AddressInfo).port
  return {
    origin: `http://127.0.0.1:${port}`,
    upgradeUrls,
    binaryReceived,
    async close() {
      for (const s of sockets) s.destroy() // upgraded sockets leave the server's connection tracking
      server.closeAllConnections()
      server.close()
      await once(server, 'close')
    },
  }
}

function labGrant(origin: string): Grant {
  const persona: ResolvedPersona = {
    id: 'p-alice',
    handle: 'alice',
    roleLabel: 'Alice',
    authKind: 'bearer',
    headerName: 'Authorization',
    originAllowlist: [origin],
    secret: BEARER,
    canaryMarkers: [],
  }
  return {
    origin,
    tier: 2,
    maxRpsPerOrigin: 30,
    allowLocalLab: true,
    personas: new Map([['alice', persona]]),
    canRead: o => o === origin,
    audit: () => {},
  }
}

async function runScript(origin: string, script: string): Promise<Record<string, unknown>> {
  const reports: unknown[] = []
  const broker = new RequestBroker({ rejectUnauthorized: false })
  const send = async (_p: string, req: RuntimeHttpRequest): Promise<RuntimeHttpResponse> => {
    reports.push(JSON.parse(req.body ?? 'null'))
    return { status: 204, headers: {}, body: '' }
  }
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'run-k3b',
    targetOrigin: origin,
    send,
    personas: attestedPersonas([
      { id: 'alice', tenant: 't1', role: 'user', authenticated: true, routingHeaders: {} },
    ]),
    sendWebsocket: {
      kind: 'bound',
      send: (_persona, req) =>
        broker.probeWebsocket(
          { ...req, custody: { kind: 'grant' } },
          labGrant(origin),
          AbortSignal.timeout(5_000),
        ),
    },
  })
  await host.runProofScript({ oracle: 'tenancy_canary', script })
  assert.equal(reports.length, 1, 'the script reported exactly once')
  return reports[0] as Record<string, unknown>
}

test('kovo.ws query params open the upgrade and a { binaryBase64 } frame round-trips with exact bytes', async () => {
  using _env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const lb = await startTokenWsLoopback()
  try {
    const report = await runScript(
      lb.origin,
      `
      const r = await kovo.ws('alice', {
        url: '/socket/websocket?vsn=2.0.0',
        query: { token: 'valid', 'x y': 'a&b' },
        messages: [{ binaryBase64: '${BINARY.toString('base64')}' }, 'hello'],
        timeoutMs: 3000,
      })
      await kovo.user('alice').fetch('/report', { method: 'POST', json: {
        connected: r.connected,
        status: r.upgradeStatus,
        frames: r.frames.map(f => [f.direction, f.opcode, f.data]),
      } })`,
    )
    assert.equal(report.connected, true)
    assert.equal(report.status, 101)
    const url = new URL(lb.upgradeUrls[0]!, 'http://x')
    assert.equal(url.pathname, '/socket/websocket')
    assert.equal(url.searchParams.get('vsn'), '2.0.0', 'the url query survives')
    assert.equal(url.searchParams.get('token'), 'valid')
    assert.equal(url.searchParams.get('x y'), 'a&b', 'query keys and values are URL-encoded')
    assert.deepEqual(lb.binaryReceived, [BINARY], 'server got the exact binary bytes')
    const b64 = BINARY.toString('base64')
    assert.deepEqual(report.frames, [
      ['sent', 'binary', b64],
      ['sent', 'text', 'hello'],
      ['received', 'binary', b64],
      ['received', 'text', 'hello'],
    ])
  } finally {
    await lb.close()
  }
})

test('kovo.ws without the connect token (or a wrong one) is refused at the upgrade, cleanly', async () => {
  using _env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const lb = await startTokenWsLoopback()
  try {
    const report = await runScript(
      lb.origin,
      `
      const out = []
      for (const query of [undefined, { token: 'nope' }]) {
        const r = await kovo.ws('alice', { url: '/socket', ...(query ? { query } : {}),
          messages: [{ binaryBase64: 'AAE=' }], timeoutMs: 2000 })
        out.push({ connected: r.connected, status: r.upgradeStatus, frames: r.frames.length })
      }
      await kovo.user('alice').fetch('/report', { method: 'POST', json: { out } })`,
    )
    assert.deepEqual(report.out, [
      { connected: false, status: 403, frames: 0 },
      { connected: false, status: 403, frames: 0 },
    ])
    assert.deepEqual(lb.binaryReceived, [], 'no frame reaches a refused socket')
  } finally {
    await lb.close()
  }
})

test('malformed query / binary frames fail closed before planning; connect-query secrets are redacted in the record', async () => {
  for (const bad of [
    { url: '/s', query: { n: [1] } },
    { url: '/s', query: { n: null } },
    { url: '/s', query: ['token=valid'] },
    { url: '/s', messages: [{ binaryBase64: 'not base64!' }] },
    { url: '/s', messages: [{ binaryBase64: 'AAE=', extra: 1 }] },
    { url: '/s', initMessage: { binaryBase64: 42 } },
  ]) {
    assert.throws(() => normalizeProveWsCall('alice', bad), { name: 'ProveSandboxApiMisuseError' })
  }
  const scope = {
    targetOrigin: 'http://127.0.0.1:1',
    allowedOrigins: new Set(['http://127.0.0.1:1']),
    canaryOrigins: new Set<string>(),
    uncoveredOrigins: new Set<string>(),
  }
  const plan = valueOf(
    planProveWebsocket(
      { url: 'ws://127.0.0.1:1/s', query: { t: 'H' } },
      scope,
      wsResolver(t => (t === 'H' ? 'resolved' : t)),
    ),
  )
  assert.equal(plan.pathAndQuery, '/s?t=resolved', 'query values resolve mint handles')

  using _env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const lb = await startTokenWsLoopback()
  try {
    const broker = new RequestBroker({ rejectUnauthorized: false })
    const res = await broker.probeWebsocket(
      {
        custody: { kind: 'grant' },
        origin: lb.origin,
        pathAndQuery: `/s?token=valid&leak=${BEARER}`,
        persona: 'alice',
      },
      labGrant(lb.origin),
      AbortSignal.timeout(5_000),
    )
    assert.equal(res.connected, true)
    assert.ok(lb.upgradeUrls[0]!.includes(BEARER), 'the wire carries the real value')
    assert.ok(!res.pathAndQuery.includes(BEARER), 'the recorded pathAndQuery is redacted')
  } finally {
    await lb.close()
  }
})
