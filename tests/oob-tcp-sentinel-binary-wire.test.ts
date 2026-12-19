/**
 * Raw-TCP OOB callbacks without HTTP parsing (<5s, real `CanaryBroker` + 127.0.0.1 sockets only).
 *
 * A server-side dial of a minted `tcp://` carrier often speaks a binary protocol, never HTTP (a database client's
 * startup packet, a raw socket connect). The broker's internal TCP sentinel port reads the connection's raw wire bytes:
 * a binary PostgreSQL v3 startup packet naming the bound carrier (split across TCP segments mid-token) records the
 * sealed `internal_hit` receipt on the host ingest gate, while a binary packet naming a wrong token and an opaque
 * non-HTTP blob record nothing beyond the connect-time banner receipt (0 FP). Every connection closes cleanly, and run
 * unsubscribe releases the port.
 */
import assert from 'node:assert/strict'
import { connect } from 'node:net'
import { setTimeout as delay } from 'node:timers/promises'
import { after, before, describe, it } from 'node:test'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import '../src/server/storage/oob-relay.ts'

/** PostgreSQL v3 `StartupMessage`: Int32 length, Int32 protocol 196608, then NUL-terminated key/value pairs. */
function pgStartupPacket(user: string): Buffer {
  const params = Buffer.from(`user\0${user}\0database\0app\0application_name\0psql\0\0`, 'latin1')
  const head = Buffer.alloc(8)
  head.writeInt32BE(8 + params.length, 0)
  head.writeInt32BE(196_608, 4)
  return Buffer.concat([head, params])
}

/**
 * Dial `port`, write `chunks` as separate segments, half-close, and resolve once the socket fully closes. The sentinel
 * half-closes right after its banner; like a native (libpq / C socket) client, this one keeps writing after that FIN
 * (`allowHalfOpen`), where Node's default client would silently end its own write side.
 */
function dialBinary(
  port: number,
  chunks: readonly Buffer[],
): Promise<{ readonly banner: string; readonly closed: boolean }> {
  return new Promise(done => {
    let banner = ''
    const socket = connect({ port, host: '127.0.0.1', allowHalfOpen: true }, async () => {
      for (const chunk of chunks) {
        socket.write(chunk)
        await delay(15)
      }
      socket.end()
    })
    socket.setTimeout(2_000, () => socket.destroy())
    socket.on('data', chunk => (banner += chunk.toString('latin1')))
    socket.on('error', () => undefined)
    socket.on('close', hadError => done({ banner, closed: !hadError }))
  })
}

async function until(probe: () => boolean, ms = 2_000): Promise<void> {
  const deadline = Date.now() + ms
  while (!probe()) {
    if (Date.now() > deadline) throw new Error('condition not met in time')
    await delay(10)
  }
}

describe('internal TCP sentinel: binary (non-HTTP) wire callbacks', () => {
  let broker: CanaryBroker
  const run = 'oob-tcp-binary'

  before(async () => {
    broker = new CanaryBroker()
    await broker.startListener({ host: '127.0.0.1', port: 0 })
  })
  after(async () => {
    await broker.stopListener()
    broker.closeOob()
  })

  const sentinelPort = (base: string): number => Number(new URL(base).port)

  it('a PostgreSQL startup packet naming the carrier (split mid-token) records the sealed internal_hit', async () => {
    const carrier = broker.issueReadbackToken(run, 'tcp-bin-carrier')
    const s = broker.issueInternalTcpSentinel(run, 'tcp-bin', carrier.token)
    assert.ok(s)
    const packet = pgStartupPacket(carrier.token)
    const cut = packet.indexOf(carrier.token, 0, 'latin1') + Math.floor(carrier.token.length / 2)
    const res = await dialBinary(sentinelPort(s.sentinelBaseUrl), [
      packet.subarray(0, cut),
      packet.subarray(cut),
    ])
    assert.equal(res.closed, true, 'the connection closes cleanly')
    assert.equal(res.banner, `${s.responseSecret}\r\n`, 'server-first banner, no HTTP framing')
    await until(() =>
      broker.checkCanary(s.token, { runId: run }).hits.some(h => h.receiptKind === 'internal_hit'),
    )
    const hits = broker.checkCanary(s.token, { runId: run }).hits
    assert.deepEqual(hits.map(h => [h.protocol, h.method, h.receiptKind]).sort(), [
      ['tcp', 'TCP', 'internal_hit'],
      ['tcp', 'TCP', 'readback_served'],
    ])
    assert.ok(hits.every(h => h.remoteIp === '127.0.0.1' && h.responseSecretSha256))
  })

  it('a binary packet naming a wrong token, or an opaque non-HTTP blob, never records internal_hit', async () => {
    const carrier = broker.issueReadbackToken(run, 'tcp-bin-bound')
    const decoy = broker.issueReadbackToken(run, 'tcp-bin-decoy')
    const s = broker.issueInternalTcpSentinel(run, 'tcp-bin-neg', carrier.token)
    assert.ok(s)
    const port = sentinelPort(s.sentinelBaseUrl)
    const wrong = await dialBinary(port, [pgStartupPacket(decoy.token)])
    const opaque = await dialBinary(port, [
      Buffer.from([0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x00, 0x00, 0x01, 0x00]),
    ])
    assert.ok(wrong.closed && opaque.closed)
    await delay(50)
    const kinds = broker.checkCanary(s.token, { runId: run }).hits.map(h => h.receiptKind)
    assert.deepEqual(kinds, ['readback_served', 'readback_served'])
    assert.equal(broker.checkCanary(decoy.token, { runId: run }).hits.length, 0)
  })

  it('run unsubscribe closes the sentinel port', async () => {
    const r = 'oob-tcp-binary-dispose'
    const carrier = broker.issueReadbackToken(r, 'tcp-bin-dispose')
    const s = broker.issueInternalTcpSentinel(r, 'tcp-bin-dispose', carrier.token)
    assert.ok(s)
    broker.unsubscribeRun(r)
    const refused = await new Promise<boolean>(done => {
      const sock = connect(sentinelPort(s.sentinelBaseUrl), '127.0.0.1')
      sock.on('error', () => done(true))
      sock.on('connect', () => (sock.destroy(), done(false)))
    })
    assert.equal(refused, true)
  })
})
