/**
 * Streaming capture and DNS out-of-band custody at the boundary, over real loopback wires:
 *   - a stream has no event-count cut: only bytes, silence after the first unit, and duration bound it;
 *   - a slow first event is awaited; a stream that never sends one settles `duration_window` and attests nothing;
 *   - a wire drop keeps the units already dispatched as a `transport_error` cut; a drop before any unit, a corrupt body
 *     and a caller abort still fail the exchange;
 *   - a DNS query name is scanned as spelled and without its dots; a lab container's lookup reaches the broker through
 *     the real sinkhole host stream with its container attested, and one with no watched value echoes nothing.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { once } from 'node:events'
import { createServer, type ServerResponse } from 'node:http'
import { createServer as createH2Server, type ServerHttp2Stream } from 'node:http2'
import type { AddressInfo, Socket } from 'node:net'
import { describe, test, type TestContext } from 'node:test'
import { createGzip, constants as zlib } from 'node:zlib'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { egressRawHttp1 } from '../src/server/boundary/egress/gateway.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import {
  dnsCallbackTokenOf,
  parseDnsQuery,
} from '../src/server/boundary/transport/canary-broker-dns.ts'
import {
  captureDnsQueryEvidence,
  registerWatchedRunSecret,
} from '../src/server/boundary/transport/canary-broker-egress-capture.ts'
import { createHttpTransport } from '../src/server/boundary/transport/transport.ts'
import { resolveTransportConfig } from '../src/server/boundary/transport/transport.ts'
import { STREAM_CAPTURE_BUDGETS } from '../src/server/core/budgets/run-safety-budgets-transport.ts'
import { streamHorizonAttestsAbsence } from '../src/server/core/http/stream-horizon.ts'
import '../src/server/storage/oob-relay.ts'
import { egressHitsOf } from '../src/server/verify/coding-prove/oob/outbound-canary-assembly.ts'
import { bindBrokerOobCustody } from '../src/server/verify/coding-prove/oob/carrier-mint.ts'
import type { OobTargetScope } from '../src/server/verify/coding-prove/oob/custody-snapshot.ts'
import { dnsQueryMessage, startTestLabSinkhole } from './helpers/lab-dns-sinkhole.ts'

const SSE = STREAM_CAPTURE_BUDGETS.sse
const EVENT_STREAM = { 'content-type': 'text/event-stream' }

async function origin(
  t: TestContext,
  handler: (res: ServerResponse, socket: Socket) => void,
): Promise<URL> {
  const server = createServer((req, res) => {
    req.resume()
    handler(res, req.socket)
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  return new URL(`http://127.0.0.1:${(server.address() as AddressInfo).port}/stream`)
}

const dial = (url: URL, signal?: AbortSignal) =>
  egressRawHttp1(
    url,
    { address: '127.0.0.1', family: 4 },
    { readBody: true, maxBodyBytes: 1 << 20, ...(signal ? { signal } : {}) },
  )

describe('streaming capture', () => {
  test('a busy stream is read past 64 units to the end the server gives it', async t => {
    const url = await origin(t, res => {
      res.writeHead(200, EVENT_STREAM)
      for (let i = 0; i < 300; i++) res.write(`data: ${i}\n\n`)
      res.end()
    })
    const res = await dial(url)
    assert.equal(res.sseCapture?.events.length, 300)
    assert.equal(res.sseCapture?.horizon.kind, 'complete_eof')
    assert.equal(res.bodyTruncated, false)

    const ndjson = await origin(t, r => {
      r.writeHead(200, { 'content-type': 'application/x-ndjson' })
      for (let i = 0; i < 300; i++) r.write(`{"i":${i}}\n`)
      r.end()
    })
    const lines = await dial(ndjson)
    assert.equal(lines.body.trim().split('\n').length, 300)
    assert.equal(lines.bodyTruncated, false)
  })

  test('a first event slower than the idle window is captured; keep-alive comments do not arm the cut', async t => {
    const url = await origin(t, res => {
      res.writeHead(200, EVENT_STREAM)
      res.write(': keep-alive\n\n')
      setTimeout(() => res.write('data: late\n\n'), SSE.idleWindowMs + 400)
    })
    const res = await dial(url)
    assert.deepEqual(
      res.sseCapture?.events.map(e => e.data),
      ['late'],
    )
    assert.equal(res.sseCapture?.horizon.kind, 'idle_window')
  })

  test('clean twin: a stream that never sends a unit settles duration_window and attests no absence', async t => {
    t.mock.timers.enable({ apis: ['setTimeout'] })
    const arrived = Promise.withResolvers<void>()
    const url = await origin(t, res => {
      res.writeHead(200, EVENT_STREAM)
      res.write(': quiet\n\n', () => arrived.resolve())
    })
    const pending = dial(url)
    let settled = false
    void pending.finally(() => (settled = true))
    await arrived.promise
    const turns = async () => {
      for (let i = 0; i < 20; i++) await new Promise(resolve => setImmediate(resolve))
    }
    await turns()
    t.mock.timers.tick(SSE.durationWindowMs - 1)
    await turns()
    assert.equal(
      settled,
      false,
      'the idle window never cuts a stream still awaiting its first unit',
    )
    t.mock.timers.tick(1)
    const res = await pending
    const horizon = res.sseCapture!.horizon
    assert.equal(horizon.kind, 'duration_window')
    assert.equal(horizon.linksTruncated, true)
    assert.equal(streamHorizonAttestsAbsence(horizon), false)
    assert.deepEqual(res.sseCapture?.events, [])
  })

  for (const drop of ['reset', 'close'] as const) {
    test(`H1 wire ${drop} after a unit keeps it as a transport_error cut; before any unit it fails`, async t => {
      const cut = (socket: Socket) =>
        drop === 'reset' ? socket.resetAndDestroy() : socket.destroy()
      const url = await origin(t, (res, socket) => {
        res.writeHead(200, EVENT_STREAM)
        res.write('data: kept\n\ndata: half', () => setTimeout(cut, 50, socket))
      })
      const res = await dial(url)
      const { events, horizon } = res.sseCapture!
      assert.deepEqual(
        events.map(e => e.data),
        ['kept'],
      )
      assert.equal(horizon.kind, 'transport_error')
      assert.equal(horizon.linksTruncated, true)
      assert.equal(streamHorizonAttestsAbsence(horizon), false)
      assert.equal(res.status, 200)
      assert.equal(res.bodyTruncated, true)

      const empty = await origin(t, (r, socket) => {
        r.writeHead(200, EVENT_STREAM)
        r.write(': none\n\n', () => setTimeout(cut, 50, socket))
      })
      await assert.rejects(dial(empty))
    })
  }

  for (const drop of ['reset', 'connection_lost'] as const) {
    test(`H2 ${drop} after a unit keeps it as a transport_error cut, never a whole stream`, async t => {
      const server = createH2Server()
      server.on('session', session => session.on('error', () => {}))
      server.on('stream', (stream: ServerHttp2Stream) => {
        stream.on('error', () => {})
        stream.respond({ ':status': 200, ...EVENT_STREAM })
        stream.write('data: kept\n\n', () =>
          setTimeout(() => {
            if (drop === 'reset') stream.destroy(new Error('reset'))
            else stream.session?.destroy()
          }, 50),
        )
      })
      server.listen(0, '127.0.0.1')
      await once(server, 'listening')
      const transport = createHttpTransport(
        resolveTransportConfig({}, { http2: true }),
        async () => assert.fail('the h2 exchange fell back to HTTP/1.1'),
        liveHostRuntime,
      )
      t.after(async () => {
        await transport.close()
        server.close()
      })
      const res = await transport(
        new URL(`http://127.0.0.1:${(server.address() as AddressInfo).port}/`),
        { address: '127.0.0.1', family: 4 },
        AbortSignal.timeout(4_000),
        { method: 'GET', readBody: true, maxBodyBytes: 1 << 20 },
      )
      assert.equal(res.sseCapture?.horizon.kind, 'transport_error')
      assert.equal(res.sseCapture?.events.length, 1)
      assert.equal(res.bodyTruncated, true)
    })
  }

  test('a corrupt coded body and a caller abort after a unit still fail the exchange', async t => {
    for (const coding of ['gzip', 'gzip, gzip']) {
      const url = await origin(t, res => {
        res.writeHead(200, { ...EVENT_STREAM, 'content-encoding': coding })
        const inner = createGzip()
        const outer = coding === 'gzip' ? inner : inner.pipe(createGzip())
        outer.on('data', (chunk: Buffer) => res.write(chunk))
        inner.write('data: one\n\n')
        inner.flush(zlib.Z_SYNC_FLUSH, () => {
          if (outer !== inner) outer.flush(zlib.Z_SYNC_FLUSH)
          setTimeout(() => res.write(Buffer.alloc(64, 0xff)), 100)
        })
      })
      await assert.rejects(dial(url))
    }
    const url = await origin(t, res => {
      res.writeHead(200, EVENT_STREAM)
      res.write('data: one\n\n')
    })
    await assert.rejects(dial(url, AbortSignal.timeout(300)))
  })
})

describe('DNS callback custody', () => {
  const RUN = 'run-dns-custody'
  const sha = (v: string) => createHash('sha256').update(v).digest('hex')
  /** 64 hex digits: longer than one DNS label may be. */
  const SECRET = sha('fn6-nk6')
  const MIXED = 'QmFzZTY0U2VjcmV0VmFsdWU'
  const split = `${SECRET.slice(0, 40)}.${SECRET.slice(40)}`
  const scope: OobTargetScope = {
    kind: 'lab',
    origins: new Set(['http://127.0.0.1:1']),
    targetContainers: () => new Set(['c-app']),
    relay: 'absent',
  }
  const watch = (t: TestContext, value: string) =>
    t.after(registerWatchedRunSecret(RUN, { secretKind: 'principal_b_canary', value }))
  const brokerFor = (t: TestContext) => {
    const broker = new CanaryBroker()
    t.after(() => broker.closeOob())
    return broker
  }
  const sinkholeFor = async (t: TestContext, labelRunId = RUN, containerId = 'c-app') => {
    const sinkhole = await startTestLabSinkhole({ runId: RUN, labelRunId, containerId })
    t.after(() => sinkhole.close())
    return sinkhole
  }
  /** The kernel hits of one token, through the production drain. */
  const kernelHits = async (broker: CanaryBroker, token: string) => {
    const port = bindBrokerOobCustody(broker, RUN, undefined, scope)
    assert.equal(port.kind, 'bound')
    if (port.kind !== 'bound') return []
    const callbacks = await port.drainOobEvents([token], {
      deadlineMs: Date.now(),
      signal: AbortSignal.timeout(1_000),
    })
    return egressHitsOf({ runId: RUN, targetScope: scope, callbacks })
  }

  test('the parser keeps the spelled name beside its folded form; tokens match on the folded one', () => {
    const token = `kovo-canary-${'ab'.repeat(16)}`
    const parsed = parseDnsQuery(dnsQueryMessage(`${MIXED}.${token.toUpperCase()}.Example`))
    assert.equal(parsed?.rawQname, `${MIXED}.${token.toUpperCase()}.Example`)
    assert.equal(parsed?.canonicalQname, `${MIXED}.${token}.Example`.toLowerCase())
    assert.equal(dnsCallbackTokenOf(parsed!.canonicalQname), token)
  })

  test('case-sensitive and label-split values echo on dns_qname and never reach the stored name', t => {
    watch(t, MIXED)
    watch(t, SECRET)
    const read = (name: string, runId: string | null = RUN) => {
      const { rawQname } = parseDnsQuery(dnsQueryMessage(name))!
      return captureDnsQueryEvidence({ rawQname, plans: [], runId })
    }
    for (const [name, value] of [
      [`${MIXED}.x.example`, MIXED],
      [`${split}.x.example`, SECRET],
    ] as const) {
      const seen = read(name)
      assert.deepEqual(seen.watchedSecretEchoes, [
        { secretKind: 'principal_b_canary', secretSha256: sha(value), plane: 'dns_qname' },
      ])
      assert.ok(!seen.displayQname.includes(value.slice(0, 16)), 'redacted, split or not')
    }
    assert.equal(read(`${MIXED.toLowerCase()}.x.example`).watchedSecretEchoes, undefined)
    assert.equal(read('static.x.example').watchedSecretEchoes, undefined)
    assert.equal(read('static.x.example').displayQname, 'static.x.example')
    assert.equal(read(`${split}.x.example`, 'run-other').watchedSecretEchoes, undefined)
  })

  test('a target container lookup is an attested kernel hit; without the secret it echoes nothing', async t => {
    watch(t, SECRET)
    const broker = brokerFor(t)
    const sinkhole = await sinkholeFor(t)
    const leak = broker.mintCanary(RUN, 'probe').token
    const clean = broker.mintCanary(RUN, 'twin').token
    await sinkhole.resolve(`${split}.${leak}.example`)
    await sinkhole.resolve(`static.${clean}.example`)

    const [hit, ...more] = await kernelHits(broker, leak)
    assert.equal(more.length, 0)
    assert.equal(hit?.hmacVerified, true)
    assert.equal(hit?.echoScan, 'whole')
    assert.deepEqual(
      hit?.echoes.map(e => e.secretSha256),
      [sha(SECRET)],
    )
    const [twin] = await kernelHits(broker, clean)
    assert.equal(twin?.hmacVerified, true)
    assert.deepEqual(twin?.echoes, [])
    const stored = broker.checkCanary(leak, { runId: RUN }).hits[0]
    assert.equal(stored?.protocol, 'dns')
    assert.ok(!JSON.stringify(stored).includes(SECRET.slice(0, 40)))
    assert.ok(!sinkhole.events.includes('lab.net_sinkhole.dns_bridge_failed'))
  })

  test('0 FP: foreign-run peers and tokens, inert controls and non-target containers never verify', async t => {
    watch(t, SECRET)
    const broker = brokerFor(t)
    const token = broker.mintCanary(RUN, 'probe').token
    const name = `${split}.${token}.example`

    const foreignPeer = await sinkholeFor(t, 'run-other')
    await foreignPeer.resolve(name)
    assert.equal(foreignPeer.witnesses[0]?.peer.kind, 'rejected')
    assert.deepEqual(await kernelHits(broker, token), [], 'an unattested peer is never bridged')

    const own = await sinkholeFor(t)
    const foreignToken = broker.mintCanary('run-other', 'probe').token
    await own.resolve(`${split}.${foreignToken}.example`)
    assert.equal(broker.checkCanary(foreignToken).hits.length, 0)
    const inert = broker.issueInertToken(RUN, 'control')
    await own.resolve(new URL(inert.url).hostname)
    assert.equal(broker.checkCanary(inert.token).hits.length, 0, 'an inert lookup is no callback')

    const proxy = await sinkholeFor(t, RUN, 'c-proxy')
    await proxy.resolve(name)
    const hits = await kernelHits(broker, token)
    assert.deepEqual(
      hits.map(h => h.hmacVerified),
      [false],
    )
  })

  test('a query on the broker own DNS listener echoes but stays unattested', async t => {
    watch(t, MIXED)
    const broker = brokerFor(t)
    t.after(() => broker.stopListener())
    const { dnsPort } = await broker.startDnsListener({ dnsHost: '127.0.0.1', dnsPort: 0 })
    const { createSocket } = await import('node:dgram')
    const client = createSocket('udp4')
    t.after(() => client.close())
    const canary = broker.mintCanary(RUN, 'probe')
    client.send(dnsQueryMessage(`${MIXED}.${canary.dnsHost}`), dnsPort!, '127.0.0.1')
    await once(client, 'message')
    const [hit] = await kernelHits(broker, canary.token)
    assert.equal(hit?.hmacVerified, false)
    assert.equal(hit?.echoes.length, 1)
  })
})
