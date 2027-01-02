/**
 * Two personas that hold one server session: whichever transport the second one uses, the broker refuses it before the
 * wire, so no frame served from the first persona's session is ever recorded as the second's.
 *
 * Defensive QA verification only: a loopback server and host-minted fixture values.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { createServer } from 'node:http'
import type { Socket } from 'node:net'
import { test, type TestContext } from 'node:test'

import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { BrokerDenied, type Grant } from '../src/server/boundary/transport/broker.ts'
import { brokerPersonaScopeMismatches } from './helpers/broker-run-state.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { withEnv } from './helpers/with-env.ts'

const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'
const OPTS = { timeout: 15_000 }
const RUN = 'run-ws-sharing'
const SESSION_A = 'a3f9c2e17b4d8f60e5a1c9d3b7f2e8a4c6d0b9e3f7a1c5d8e2b6f0a4c8d3e7b1'
const SESSION_B = '7e2b9d4f1a6c3e8b0d5f2a7c4e9b1d6f3a8c5e0b2d7f4a9c6e1b3d8f5a0c7e2b'

type Via = 'http' | 'ws'

async function openRun(t: TestContext, cookies: Readonly<Record<'alice' | 'bob', string>>) {
  const seen: { readonly via: Via; readonly cookie: string | undefined }[] = []
  const server = createServer((req, res) => {
    seen.push({ via: 'http', cookie: req.headers.cookie })
    res.writeHead(200).end('{}')
  })
  server.on('upgrade', (req, socket: Socket) => {
    seen.push({ via: 'ws', cookie: req.headers.cookie })
    socket.on('error', () => socket.destroy())
    const key = `${String(req.headers['sec-websocket-key'])}${WS_GUID}`
    socket.write(
      'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n' +
        `Sec-WebSocket-Accept: ${createHash('sha1').update(key).digest('base64')}\r\n\r\n`,
    )
    socket.end(Buffer.from([0x88, 0x02, 0x03, 0xe8]))
  })
  t.after(() => server.closeAllConnections())
  const { origin } = await listenDisposable(t, server)
  const broker = new SealedRunBroker({
    resolve: async () => [{ address: '127.0.0.1', family: 4 }],
  })
  t.after(() => broker.closeTransport())
  broker.bindRunEgressSeal(RUN, {
    ...{ authority: 'run_session', approvedOrigins: [origin], sharedPersonas: new Set() },
    forkability: forkableAtS0,
  })
  const persona = (handle: 'alice' | 'bob'): ResolvedPersona => ({
    ...{ id: `p-${handle}`, handle, roleLabel: 'member', originAllowlist: [origin] },
    ...{ authKind: 'cookie', headerName: null, secret: cookies[handle], canaryMarkers: [] },
  })
  const audits: string[] = []
  const grant: Grant = {
    ...{ origin, tier: 2, allowLocalLab: true, maxRpsPerOrigin: 100 },
    canRead: o => o === origin,
    audit: (...args: unknown[]) => void audits.push(JSON.stringify(args)),
    personas: new Map([
      ['alice', persona('alice')],
      ['bob', persona('bob')],
    ]),
  }
  const lab = <T>(send: () => Promise<T>) => withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, send)
  const send = {
    http: (handle: string) =>
      lab(async () => {
        const res = await broker.executeHttp(
          {
            ...{ origin, method: 'GET', pathAndQuery: '/api/items', persona: handle, runId: RUN },
            hopCustody: 'host_choreography',
            egress: { plane: 'script_http', roundId: null },
          },
          grant,
          AbortSignal.timeout(5_000),
        )
        return res.status
      }),
    ws: (handle: string) =>
      lab(async () => {
        const res = await broker.probeWebsocket(
          {
            ...{ origin, pathAndQuery: '/socket', timeoutMs: 1_500, persona: handle },
            custody: {
              ...{ kind: 'run', runId: RUN, assignmentId: null, lane: null, forkDial: null },
              ...{ roundId: null, allowSessionDestructive: false },
            },
          },
          grant,
          AbortSignal.timeout(5_000),
        )
        return res.upgradeStatus
      }),
  }
  return { seen, send, audits, mismatches: () => brokerPersonaScopeMismatches(broker, RUN), origin }
}

const LANDED = { http: 200, ws: 101 } as const

async function refusalOf(sent: Promise<unknown>): Promise<BrokerDenied> {
  const err = await sent.then(
    status => assert.fail(`the request was sent (status ${String(status)})`),
    (cause: unknown) => cause,
  )
  assert.ok(err instanceof BrokerDenied, String(err))
  return err
}

for (const [first, second] of [
  ['http', 'http'],
  ['ws', 'ws'],
  ['http', 'ws'],
  ['ws', 'http'],
] as const) {
  test(
    `one session, two personas: the second is refused (${first}, then ${second})`,
    OPTS,
    async t => {
      const run = await openRun(t, { alice: `sid=${SESSION_A}`, bob: `sid=${SESSION_A}` })
      assert.equal(await run.send[first]('alice'), LANDED[first])

      const refusal = await refusalOf(run.send[second]('bob'))
      assert.match(refusal.message, /^Persona scope mismatch: .*"bob".*no request was sent/)
      assert.equal(refusal.reasonCode, 'exchange_hop_refused')
      assert.equal(run.seen.length, 1, 'only the first persona reached the server')
      assert.deepEqual(run.mismatches(), [
        {
          ...{ origin: run.origin, expected: 'bob', observed: 'alice' },
          source: 'vault_session:sid',
        },
      ])
      assert.ok(run.audits.some(entry => entry.includes('Persona scope mismatch')))

      assert.equal(await run.send[second]('alice'), LANDED[second], 'the owner keeps its session')
    },
  )
}

test('clean twin: personas with their own sessions both open a socket', OPTS, async t => {
  const aux = `locale=en-US; build=${'c1e5a9d3f7b2e6a0'.repeat(4)}`
  const run = await openRun(t, {
    alice: `sid=${SESSION_A}; ${aux}`,
    bob: `sid=${SESSION_B}; ${aux}`,
  })
  for (const handle of ['alice', 'bob', 'alice']) assert.equal(await run.send.ws(handle), 101)
  assert.deepEqual(
    run.seen.map(({ cookie }) => /sid=([^;]+)/.exec(cookie ?? '')?.[1]),
    [SESSION_A, SESSION_B, SESSION_A],
  )
  assert.deepEqual(run.mismatches(), [])
})
