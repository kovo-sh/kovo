/**
 * Hermetic tests for the `CodingProveHost` WebSocket + external-HTTP adapters:
 *   1. sandbox `kovo.ws` runs a `graphql-ws` conversation through the real `RequestBroker.probeWebsocket`
 *      (vault persona auth, same-origin Origin, forced dialect subprotocol), substitutes mint handles on
 *      egress and scrubs minted secrets + persona credentials on ingress;
 *   2. RPC `ws` rides the same host method; out-of-scope origins and a missing broker port fail closed;
 *   3. external OOB rounds are a fail-closed pre-gate (no receipt / inert-control hit / receipt fetch
 *      failure reject; verified receipts defer to the kernel and never confirm on their own);
 *   4. external static-traversal differential rejects a clean twin (`0` FP) and defers on a held differential.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { once } from 'node:events'
import { createServer } from 'node:http'
import type { IncomingHttpHeaders } from 'node:http'
import type { AddressInfo, Socket } from 'node:net'
import { test } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import type { ExternalCanaryRound } from '../src/server/boundary/external/index.ts'
import type {
  RuntimeHttpRequest,
  RuntimeHttpResponse,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  createCodingProveHost,
  createSwarmRpcLineHandler,
  ProveWsRequestError,
  type CodingProveHostOptions,
} from '../src/server/verify/coding-prove/index.ts'
import { withEnv } from './helpers/with-env.ts'

const GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'
const BEARER = 'tok-bearer-c38-9d1e7a4f2b'
const WORKER_TOKEN = 'tok-worker-c38-5e2a'
const HMAC_KEY = 'k'.repeat(48)

function serverFrame(text: string): Buffer {
  const payload = Buffer.from(text, 'utf8')
  const header =
    payload.length < 126
      ? Buffer.from([0x81, payload.length])
      : Buffer.from([0x81, 126, payload.length >> 8, payload.length & 0xff])
  return Buffer.concat([header, payload])
}

function takeClientFrames(state: { buf: Buffer }): Array<{ opcode: number; text: string }> {
  const out: Array<{ opcode: number; text: string }> = []
  for (;;) {
    const { buf } = state
    if (buf.length < 2) return out
    let len = buf[1]! & 0x7f
    let off = 2
    if (len === 126) {
      if (buf.length < 4) return out
      len = buf.readUInt16BE(2)
      off = 4
    }
    if (buf.length < off + 4 + len) return out
    const mask = buf.subarray(off, off + 4)
    const data = Buffer.alloc(len)
    for (let i = 0; i < len; i += 1) data[i] = buf[off + 4 + i]! ^ mask[i % 4]!
    out.push({ opcode: buf[0]! & 0x0f, text: data.toString('utf8') })
    state.buf = buf.subarray(off + 4 + len)
  }
}

/** Loopback `graphql-transport-ws` server that echoes subscribe variables + the auth header back. */
async function startGraphqlWsLoopback(): Promise<{
  origin: string
  upgrades: IncomingHttpHeaders[]
  received: Record<string, unknown>[]
  close(): Promise<void>
}> {
  const upgrades: IncomingHttpHeaders[] = []
  const received: Record<string, unknown>[] = []
  const sockets = new Set<Socket>()
  const server = createServer((_req, res) => res.writeHead(426).end())
  server.on('upgrade', (req, socket: Socket) => {
    upgrades.push(req.headers)
    sockets.add(socket)
    socket.once('close', () => sockets.delete(socket))
    const accept = createHash('sha1')
      .update(String(req.headers['sec-websocket-key']) + GUID)
      .digest('base64')
    socket.write(
      [
        'HTTP/1.1 101 Switching Protocols',
        'Upgrade: websocket',
        'Connection: Upgrade',
        `Sec-WebSocket-Accept: ${accept}`,
        'Sec-WebSocket-Protocol: graphql-transport-ws',
        '',
        '',
      ].join('\r\n'),
    )
    const state = { buf: Buffer.alloc(0) }
    const send = (frame: unknown): void => {
      if (!socket.destroyed) socket.write(serverFrame(JSON.stringify(frame)))
    }
    socket.on('data', (chunk: Buffer) => {
      state.buf = Buffer.concat([state.buf, chunk])
      for (const frame of takeClientFrames(state)) {
        if (frame.opcode === 0x8) {
          socket.end()
          continue
        }
        const msg = JSON.parse(frame.text) as Record<string, unknown>
        received.push(msg)
        if (msg.type === 'connection_init') send({ type: 'connection_ack' })
        if (msg.type === 'subscribe') {
          const payload = msg.payload as { variables?: unknown }
          const echo = { vars: payload.variables ?? null, auth: req.headers.authorization ?? null }
          send({ id: msg.id, type: 'next', payload: { data: { onEvent: echo } } })
          send({ id: msg.id, type: 'complete' })
        }
      }
    })
    socket.on('error', () => socket.destroy())
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const port = (server.address() as AddressInfo).port
  return {
    origin: `http://127.0.0.1:${port}`,
    upgrades,
    received,
    async close() {
      for (const s of sockets) s.destroy()
      server.close()
      await once(server, 'close')
    },
  }
}

function labGrant(origin: string): Grant {
  const personas = new Map<string, ResolvedPersona>([
    [
      'alice',
      {
        id: 'p-alice',
        handle: 'alice',
        roleLabel: 'Alice',
        authKind: 'bearer',
        headerName: 'Authorization',
        originAllowlist: [origin],
        secret: BEARER,
        canaryMarkers: [],
      },
    ],
  ])
  return {
    origin,
    tier: 2,
    maxRpsPerOrigin: 30,
    allowLocalLab: true,
    personas,
    canRead: o => o === origin,
    audit: () => {},
  }
}

type SendFn = (persona: string, req: RuntimeHttpRequest) => Promise<RuntimeHttpResponse>

function hostFor(
  origin: string,
  send: SendFn,
  extra: Partial<CodingProveHostOptions> = {},
): ReturnType<typeof createCodingProveHost> {
  return createCodingProveHost({
    runId: 'run-c38',
    targetOrigin: origin,
    send,
    personas: [{ id: 'alice', tenant: 't1', role: 'user', authenticated: true }],
    ...extra,
  })
}

function reportingSend(reports: unknown[], route?: (url: URL) => RuntimeHttpResponse): SendFn {
  return async (_persona, req) => {
    const url = new URL(req.url)
    if (url.pathname === '/report') {
      reports.push(JSON.parse(req.body ?? 'null'))
      return { status: 204, headers: {}, body: '' }
    }
    return route ? route(url) : { status: 200, headers: {}, body: '{}' }
  }
}

test('kovo.ws runs graphql-ws with persona auth, same-origin Origin, mint substitution and secret scrubbing', async () => {
  using _env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const lb = await startGraphqlWsLoopback()
  const broker = new RequestBroker({ rejectUnauthorized: false })
  try {
    const reports: unknown[] = []
    const host = hostFor(lb.origin, reportingSend(reports), {
      sendWebsocket: (_persona, req) =>
        broker.probeWebsocket(req, labGrant(lb.origin), AbortSignal.timeout(10_000)),
    })
    const outcome = await host.runProofScript({
      oracle: 'tenancy_canary',
      script: `
        const tag = kovo.mint('victimCanary')
        const r = await kovo.ws({
          url: kovo.args.wsUrl,
          persona: 'alice',
          protocol: 'graphql-ws',
          subscribeMessage: { query: 'subscription OnEvent { onEvent { n } }', variables: { tag } },
        })
        const text = JSON.stringify(r.frames)
        await kovo.http('alice', { method: 'POST', url: '/report', json: {
          outcome: r.graphqlWs && r.graphqlWs.outcome,
          acked: r.graphqlWs && r.graphqlWs.acked,
          nextCount: r.graphqlWs && r.graphqlWs.nextCount,
          handleEchoed: text.includes(tag),
          bearerLeaked: text.includes(kovo.args.bearer),
        } })
      `,
      args: { wsUrl: lb.origin.replace('http:', 'ws:') + '/graphql', bearer: BEARER },
    })
    assert.equal(outcome.confirmed, false)
    assert.equal(
      reports.length,
      1,
      'round 1 ran the conversation; the unconfirmed round 2 is skipped',
    )
    for (const report of reports) {
      assert.deepEqual(report, {
        outcome: 'completed',
        acked: true,
        nextCount: 1,
        handleEchoed: true,
        bearerLeaked: false,
      })
    }
    // Persona auth + same-origin Origin are host/broker-owned; the wire carried plaintext, never the handle.
    assert.equal(lb.upgrades[0]?.authorization, `Bearer ${BEARER}`)
    assert.equal(lb.upgrades[0]?.origin, lb.origin)
    assert.equal(lb.upgrades[0]?.['sec-websocket-protocol'], 'graphql-transport-ws')
    const sub = lb.received.find(m => m.type === 'subscribe') as {
      payload: { variables: { tag: string } }
    }
    assert.match(sub.payload.variables.tag, /^kovo_tc/)
    assert.doesNotMatch(sub.payload.variables.tag, /__KOVO_MINT_/)
  } finally {
    await lb.close()
  }
})

test('RPC ws rides CodingProveHost.websocket; out-of-scope origins and a missing port fail closed', async () => {
  using _env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const lb = await startGraphqlWsLoopback()
  const broker = new RequestBroker({ rejectUnauthorized: false })
  let portCalls = 0
  try {
    const host = hostFor(lb.origin, reportingSend([]), {
      sendWebsocket: (_persona, req) => {
        portCalls += 1
        return broker.probeWebsocket(req, labGrant(lb.origin), AbortSignal.timeout(10_000))
      },
    })
    const handle = createSwarmRpcLineHandler({
      workerTokens: { w1: WORKER_TOKEN },
      sendHttp: reportingSend([]),
      proveHost: host,
      credentialNeedles: [BEARER],
    })
    const reply = JSON.parse(
      await handle(
        JSON.stringify({
          id: 1,
          workerId: 'w1',
          token: WORKER_TOKEN,
          method: 'ws',
          params: {
            url: `${lb.origin}/graphql`,
            persona: 'alice',
            protocol: 'graphql-ws',
            subscribeMessage: 'subscription OnEvent { onEvent { n } }',
          },
        }),
      ),
    ) as { ok: boolean; result: { graphqlWs: { outcome: string }; frames: { data: string }[] } }
    assert.equal(reply.ok, true)
    assert.equal(reply.result.graphqlWs.outcome, 'completed')
    assert.ok(!JSON.stringify(reply).includes(BEARER), 'persona credential never leaves the host')
    assert.equal(portCalls, 1)

    await assert.rejects(
      host.websocket({ url: 'ws://127.0.0.2:9/graphql', persona: 'alice' }),
      (err: unknown) => err instanceof ProveWsRequestError && err.code === 'off_scope',
    )
    await assert.rejects(
      host.websocket({ url: 'ftp://127.0.0.1/graphql' }),
      (err: unknown) => err instanceof ProveWsRequestError && err.code === 'invalid_request',
    )
    await assert.rejects(
      host.websocket({ url: `${lb.origin}/graphql`, protocol: 'graphql-ws', initMessage: {} }),
      (err: unknown) => err instanceof ProveWsRequestError && err.code === 'invalid_request',
    )
    assert.equal(portCalls, 1, 'refused requests never reach the broker port')

    const portless = hostFor(lb.origin, reportingSend([]))
    await assert.rejects(
      portless.websocket({ url: `${lb.origin}/graphql` }),
      (err: unknown) => err instanceof ProveWsRequestError && err.code === 'unavailable',
    )
    const scripted = await portless.runProofScript({
      oracle: 'tenancy_canary',
      script: `await kovo.ws({ url: '/graphql', protocol: 'graphql-ws', subscribeMessage: 'subscription { a }' })`,
    })
    assert.equal(scripted.confirmed, false)
    assert.equal(scripted.reasonCode, 'script_error')
  } finally {
    await lb.close()
  }
})

const OOB_SCRIPT = `
  const cb = kovo.mint('oobCanary')
  await kovo.http('alice', { method: 'POST', url: '/hook', json: { callback: cb } })
`

function oobHost(
  sent: string[],
  fetchReceipts: (minted: readonly ExternalCanaryRound[]) => Promise<readonly { url: string }[]>,
  hmacKey = HMAC_KEY,
): ReturnType<typeof createCodingProveHost> {
  return hostFor(
    'https://app.example.test',
    async (_p, req) => {
      if (req.body) sent.push(req.body)
      return { status: 200, headers: {}, body: '{}' }
    },
    {
      externalOob: { config: { baseUrl: 'https://oob.example.test', hmacKey }, fetchReceipts },
    },
  )
}

test('external OOB rounds are a fail-closed pre-gate and never confirm on their own', async () => {
  const sent: string[] = []
  const none = await oobHost(sent, async () => []).runProofScript({
    oracle: 'ssrf',
    script: OOB_SCRIPT,
  })
  assert.equal(none.confirmed, false)
  assert.equal(none.reasonCode, 'external_oob_no_receipt')
  assert.match(sent[0]!, /https:\/\/oob\.example\.test\//, 'callback URL substituted on egress')

  const inert = await oobHost([], async minted =>
    minted.map(m => ({ url: m.inertUrl })),
  ).runProofScript({
    oracle: 'ssrf',
    script: OOB_SCRIPT,
  })
  assert.equal(inert.reasonCode, 'external_oob_inert_control_hit')

  const failing = await oobHost([], async () => {
    throw new Error('callback plane unreachable')
  }).runProofScript({ oracle: 'ssrf', script: OOB_SCRIPT })
  assert.equal(failing.reasonCode, 'external_oob_receipts_unavailable')

  const verified = await oobHost([], async minted =>
    minted.map(m => ({ url: m.url })),
  ).runProofScript({
    oracle: 'ssrf',
    script: OOB_SCRIPT,
  })
  assert.equal(
    verified.confirmed,
    false,
    'a verified callback alone never confirms (kernel decides)',
  )
  assert.doesNotMatch(verified.reasonCode ?? '', /^external_/)

  const weakSent: string[] = []
  const weak = await oobHost(weakSent, async () => [], 'short').runProofScript({
    oracle: 'ssrf',
    script: OOB_SCRIPT,
  })
  assert.equal(weak.confirmed, false)
  assert.doesNotMatch(
    weakSent[0]!,
    /oob\.example\.test/,
    'unconfigured plane keeps host-local mints',
  )
})

const INDICATOR = {
  label: 'app_package_manifest',
  escapeTarget: 'package.json',
  structuralMarkers: ['"dependencies"'],
}
const TRAVERSAL_SCRIPT = `
  const w = await kovo.externalTraversal({ assetPath: '/static/app.js', indicator: kovo.args.indicator })
  await kovo.http('anonymous', { method: 'POST', url: '/report', json: w })
`

function staticRoute(vulnerable: boolean): (url: URL) => RuntimeHttpResponse {
  return url => {
    if (url.pathname === '/static/app.js')
      return { status: 200, headers: {}, body: 'console.log(1)' }
    if (vulnerable && url.pathname.endsWith('package.json')) {
      return { status: 200, headers: {}, body: '{"name":"fixture","dependencies":{}}' }
    }
    return { status: 404, headers: {}, body: 'not found' }
  }
}

test('external static traversal rejects a clean twin (0 FP) and defers a held differential to the kernel', async () => {
  const cleanReports: unknown[] = []
  const clean = await hostFor(
    'https://app.example.test',
    reportingSend(cleanReports, staticRoute(false)),
  ).runProofScript({
    oracle: 'file_boundary',
    script: TRAVERSAL_SCRIPT,
    args: { indicator: INDICATOR },
  })
  assert.equal(clean.confirmed, false)
  assert.equal(clean.reasonCode, 'external_traversal_differential_failed')
  assert.equal((cleanReports[0] as { differentialHeld: boolean }).differentialHeld, false)

  const vulnReports: unknown[] = []
  const vuln = await hostFor(
    'https://app.example.test',
    reportingSend(vulnReports, staticRoute(true)),
  ).runProofScript({
    oracle: 'file_boundary',
    script: TRAVERSAL_SCRIPT,
    args: { indicator: INDICATOR },
  })
  assert.deepEqual(vulnReports[0], { differentialHeld: true, rejections: [] })
  assert.doesNotMatch(vuln.reasonCode ?? '', /^external_/, 'held differential defers to the kernel')
})
