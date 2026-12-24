/**
 * The broker's live egress judge over real loopback wires (`<5s`, `$0`, zero LLM): real `RequestBroker`, real
 * self-principal ledger fed by the personas' own reads, `S_0` readings minted by the real `attestS0Forkability`. What
 * reached the live target is read off the target.
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage } from 'node:http'
import type { Socket } from 'node:net'
import { after, before, describe, test, type TestContext } from 'node:test'
import type { ForkabilityResolver } from '../src/server/core/ports/target-forkability.ts'
import {
  BrokerDenied,
  type BrokerHttpRequest,
  type BrokerWebsocketSend,
  type Grant,
  RequestBroker,
} from '../src/server/boundary/transport/broker.ts'
import type { BrokerWsCustody } from '../src/server/boundary/transport/broker-ws-prewire.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { refusedAtS0, forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { acceptWsUpgrade, onWsText, wsFrame } from './helpers/quirk-kit/quirks-wire.ts'
import { withEnv } from './helpers/with-env.ts'

const RUN = 'run-sealed'
const ADMIN = '6f0c1b52-3f0e-4c1a-9a55-0d2f3a7b1c01'
const BOB = '6f0c1b52-3f0e-4c1a-9a55-0d2f3a7b1c02'
/** An account the round provisioned for itself: attested like the others, shared with nobody. */
const POOL = '6f0c1b52-3f0e-4c1a-9a55-0d2f3a7b1c03'
const IDS = { admin: ADMIN, bob: BOB, pool: POOL } as const
const BOB_PATH = `/api/users/${BOB}`
const PROMOTE = '{"role":"admin"}'

interface App {
  readonly origin: string
  /** `METHOD path` of every request and upgrade that arrived. */
  readonly seen: string[]
  readonly writes: string[]
  readonly hosts: (string | undefined)[]
  readonly origins: (string | undefined)[]
  readonly frames: string[]
}

/** `app-a`: `/api/me` answers the caller, any other method writes, `/bounce` repeats the write at `?to=`. */
async function startApp(t: TestContext): Promise<App> {
  const seen: string[] = []
  const writes: string[] = []
  const hosts: App['hosts'] = []
  const origins: App['origins'] = []
  const frames: string[] = []
  const arrived = (req: IncomingMessage) => {
    seen.push(`${req.method} ${req.url}`)
    hosts.push(req.headers.host)
    origins.push(req.headers.origin)
  }
  const server = createServer((req, res) => {
    arrived(req)
    req.resume()
    const url = new URL(req.url ?? '/', 'http://app-a.test')
    if (url.pathname === '/bounce')
      return void res.writeHead(307, { location: url.searchParams.get('to') ?? '/' }).end()
    if (req.method !== 'GET') writes.push(`${req.method} ${url.pathname}`)
    const who = String(req.headers.authorization ?? '').slice(
      'Bearer tok-'.length,
    ) as keyof typeof IDS
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(JSON.stringify(url.pathname === '/api/me' ? { id: IDS[who], name: who } : { ok: true }))
  })
  server.on('upgrade', (req, socket: Socket, head: Buffer) => {
    arrived(req)
    if (req.url === BOB_PATH) return void socket.end('HTTP/1.1 404 Not Found\r\n\r\n')
    // `/generic` ignores the offer: its socket speaks no named protocol.
    const offer = req.url === '/generic' ? undefined : req.headers['sec-websocket-protocol']
    acceptWsUpgrade(req, socket, offer ?? null)
    onWsText(socket, head, text => {
      frames.push(text)
      socket.write(wsFrame(1, Buffer.from('{"ok":true}')))
    })
  })
  t.after(() => server.closeAllConnections())
  const { origin } = await listenDisposable(t, server)
  return { origin, seen, writes, hosts, origins, frames }
}

const personaOf = (handle: string, origin: string): ResolvedPersona =>
  ({
    id: `persona-${handle}`,
    handle,
    roleLabel: handle,
    originAllowlist: [origin],
    authKind: 'header',
    headerName: 'Authorization',
    secret: `Bearer tok-${handle}`,
    canaryMarkers: [],
  }) as unknown as ResolvedPersona

const grantOf = (origins: readonly string[]): Grant => ({
  tier: 3,
  allowLocalLab: true,
  maxRpsPerOrigin: 1_000,
  canRead: origin => origins.includes(origin),
  isStateChangeApproved: () => ({ kind: 'approved' }),
  audit: () => {},
  personas: new Map(Object.keys(IDS).map(h => [h, personaOf(h, origins[0]!)])),
})

const signal = () => AbortSignal.timeout(5_000)

/** A run whose three accounts already read `/api/me`; only admin and bob are shared with other rounds. */
async function openRun(t: TestContext, forkability: ForkabilityResolver) {
  const [live, fork] = [await startApp(t), await startApp(t)]
  const alias = live.origin.replace('127.0.0.1', 'localhost')
  const grant = grantOf([live.origin, alias])
  const broker = new RequestBroker({})
  t.after(() => broker.closeTransport())
  const http = (
    roundId: string | null,
    method: BrokerHttpRequest['method'],
    pathAndQuery: string,
    over: Partial<BrokerHttpRequest> = {},
  ) =>
    broker.executeHttp(
      {
        hopCustody: 'isolated_prove',
        egress: { plane: 'script_http', roundId },
        ...{ origin: live.origin, method, pathAndQuery, runId: RUN },
        ...(method === 'GET' ? {} : { body: PROMOTE }),
        ...over,
      },
      grant,
      signal(),
    )
  const ws = (
    roundId: string | null,
    pathAndQuery: string,
    over: Partial<BrokerWebsocketSend> = {},
    forkDial: Extract<BrokerWsCustody, { kind: 'run' }>['forkDial'] = null,
  ) =>
    broker.probeWebsocket(
      {
        ...{ origin: live.origin, pathAndQuery, timeoutMs: 1_500, maxFrames: 1 },
        custody: {
          ...{ kind: 'run', runId: RUN, roundId, lane: null },
          ...{ allowSessionDestructive: false, forkDial },
        },
        ...over,
      },
      grant,
      signal(),
    )
  /** Each account reads who it is, which is all the run's ledger ever learns from; then forget those hits. */
  const attest = async () => {
    for (const persona of Object.keys(IDS))
      assert.equal((await http(null, 'GET', '/api/me', { persona })).status, 200)
    live.seen.length = 0
  }
  broker.bindRunEgressSeal(RUN, {
    targetOrigin: live.origin,
    sharedPersonas: () => new Set(['admin', 'bob']),
    forkability,
  })
  const dial = { forkId: 'f1', loopbackOrigin: fork.origin, canonicalOrigin: live.origin }
  return { live, fork, alias, broker, http, ws, attest, dial }
}

const refusedAs = (reasonCode: string) => (err: unknown) => {
  assert.ok(err instanceof BrokerDenied, String(err))
  assert.equal(err.reasonCode, reasonCode, err.message)
  return true
}
const SEALED = refusedAs('fork_scope_unsupported')

describe('live egress judge', () => {
  let env: Disposable
  before(() => {
    env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  })
  after(() => env[Symbol.dispose]())

  test('G1: a shared-principal write and every unproven kovo.ws message stop before a forkable live target', async t => {
    const run = await openRun(t, forkableAtS0)
    await run.attest()
    await assert.rejects(run.http('r1', 'PATCH', BOB_PATH), SEALED)
    // The other spelling of the loopback host is the same machine.
    await assert.rejects(run.http('r1', 'PATCH', BOB_PATH, { origin: run.alias }), SEALED)
    await assert.rejects(run.ws('r1', '/socket', { sendMessages: [PROMOTE] }), SEALED)
    await assert.rejects(run.ws('r1', BOB_PATH, { sendMessages: [PROMOTE] }), SEALED)
    await assert.rejects(
      run.ws('r1', '/socket', { origin: run.alias, sendMessages: [PROMOTE] }),
      SEALED,
    )
    await assert.rejects(
      run.ws('r1', '/socket', { sendMessages: [{ binaryBase64: 'AAEC' }] }),
      SEALED,
    )
    // A proven opener never carries the message behind it, sent or past the frame budget.
    await assert.rejects(
      run.ws('r1', '/socket', { sendMessages: ['{"type":"connection_init"}', PROMOTE] }),
      SEALED,
    )
    const mutation = { dialect: 'graphql-ws', query: 'mutation { promote(id: 2) { id } }' } as const
    await assert.rejects(run.ws('r1', '/graphql', { graphqlSubscription: mutation }), SEALED)
    // The same grammar on a socket that offers none, or asks for no Phoenix serializer, proves nothing.
    for (const message of ['{"type":"stop","id":"vm-7"}', '[null,"1","lv:1","phx_join",{}]'])
      await assert.rejects(run.ws('r1', '/socket', { sendMessages: [message] }), SEALED)
    assert.deepEqual(run.live.seen, [], 'zero live bytes')
  })

  test('G1: a frame is judged by the subprotocol the server selected, not by the one offered', async t => {
    const run = await openRun(t, forkableAtS0)
    await run.attest()
    const stop = { subprotocols: ['graphql-ws'], sendMessages: ['{"type":"stop","id":"vm-7"}'] }
    const res = await run.ws('r1', '/generic', stop)
    assert.match(res.error ?? '', /cannot prove the message/)
    assert.deepEqual(run.live.frames, [])
    assert.equal((await run.ws('r1', '/socket', stop)).error, null)
    assert.deepEqual(run.live.frames, stop.sendMessages)
  })

  test('G1: a followed 307 is judged where it lands, a fork-to-live one included', async t => {
    const run = await openRun(t, forkableAtS0)
    await run.attest()
    const bounce = (to: string) => `/bounce?to=${encodeURIComponent(to)}`
    await assert.rejects(run.http('r1', 'PATCH', bounce(BOB_PATH)), SEALED)
    assert.deepEqual(run.live.writes, [])
    const before = run.live.seen.length
    await assert.rejects(
      run.http('r1', 'PATCH', bounce(`${run.alias}${BOB_PATH}`), { forkDial: run.dial }),
      SEALED,
    )
    assert.equal(run.live.seen.length, before)
    assert.equal(run.fork.seen.length, 1, 'only the first hop reached the fork')
  })

  test('G1: an unsettled or unreadable forkability keeps the live target closed', async t => {
    const readings: ForkabilityResolver[] = [
      refusedAtS0('fork_mounts_unattested'),
      () => Promise.reject(new Error('docker inspect: permanently_unforkable')),
    ]
    for (const forkability of readings) {
      const run = await openRun(t, forkability)
      await run.attest()
      const closed = refusedAs('fork_unavailable')
      await assert.rejects(run.http('r1', 'PATCH', BOB_PATH), closed)
      await assert.rejects(run.ws('r1', '/socket', { sendMessages: [PROMOTE] }), closed)
      assert.deepEqual(run.live.seen, [])
    }
  })

  test('G1: the custody vetoes of an HTTP write reach kovo.ws', async t => {
    // An unforkable target: only the persona custody can refuse here.
    const run = await openRun(t, refusedAtS0('no_lab_db'))
    await run.attest()
    const close = run.broker.openSessionEndingRound(RUN, new Set(['bob']))
    await assert.rejects(
      run.ws('r1', BOB_PATH, { sendMessages: [PROMOTE] }),
      refusedAs('persona_custody_shield'),
    )
    assert.deepEqual(run.live.seen, [])
    close()
    assert.equal((await run.ws('r1', BOB_PATH, { sendMessages: [PROMOTE] })).upgradeStatus, 404)
  })

  test('G2: a refusal and a revert exemption stay in their own (run, round)', async t => {
    const run = await openRun(t, forkableAtS0)
    const latch = (roundId: string, runId = RUN) =>
      run.broker.openRoundEgressJudge(runId, roundId).firstRefusal()
    // Worker A writes before the ledger knows bob, so A alone may still revert on live.
    await run.http('a', 'PATCH', BOB_PATH)
    await run.http(null, 'PATCH', BOB_PATH)
    await run.attest()
    const [revert, other, outside] = await Promise.allSettled([
      run.http('a', 'PATCH', BOB_PATH),
      run.http('b', 'PATCH', BOB_PATH),
      run.http(null, 'PATCH', BOB_PATH),
    ])
    assert.deepEqual(
      [revert.status, other.status, outside.status],
      ['fulfilled', 'rejected', 'rejected'],
    )
    assert.equal(run.live.writes.length, 3)
    assert.equal(latch('a'), null)
    assert.equal(latch('b')?.code, 'live_principal_write')
    assert.equal(latch('b')?.voidsRound, true)
    assert.equal(latch('c'), null)
    assert.equal(latch('b', 'run-other'), null)

    const held = run.broker.openRoundEgressJudge(RUN, 'b')
    run.broker.releaseRoundSessionJar(RUN, 'b')
    assert.equal(held.firstRefusal()?.code, 'live_principal_write', 'settlement still reads it')
    assert.equal(latch('b'), null, 'a later round of the same id starts clean')
    // A's exemption ends with A.
    run.broker.releaseRoundSessionJar(RUN, 'a')
    await assert.rejects(run.http('a', 'PATCH', BOB_PATH), SEALED)
  })

  test('G2: a kovo.ws upgrade never opens its path to a later HTTP write', async t => {
    const run = await openRun(t, forkableAtS0)
    await run.attest()
    assert.equal((await run.ws('r1', BOB_PATH)).upgradeStatus, 404)
    await assert.rejects(run.http('r1', 'PATCH', BOB_PATH), SEALED)
    assert.deepEqual(run.live.writes, [])
  })

  test('a disposed run stays closed to a late hop', async t => {
    const run = await openRun(t, refusedAtS0('no_lab_db'))
    run.broker.disposeRun(RUN)
    await assert.rejects(
      run.ws('r1', '/socket', { sendMessages: [PROMOTE] }),
      refusedAs('fork_unavailable'),
    )
    assert.deepEqual(run.live.seen, [])
  })

  test('G5: kovo.ws on a fork dials the fork under the logical Host and Origin, never the live target', async t => {
    const run = await openRun(t, forkableAtS0)
    await run.attest()
    const res = await run.ws('r1', '/socket', { sendMessages: [PROMOTE] }, run.dial)
    assert.equal(res.upgradeStatus, 101)
    assert.equal(res.origin, run.live.origin)
    assert.deepEqual(run.fork.frames, [PROMOTE])
    assert.deepEqual(run.fork.hosts, [new URL(run.live.origin).host])
    assert.deepEqual(run.fork.origins, [run.live.origin])
    assert.deepEqual(run.live.seen, [])
    // A caller's own Host never survives, on the fork or off it.
    await assert.rejects(run.ws('r1', '/socket', { headers: { host: 'evil.test' } }, run.dial))
    // The dial serves its own canonical origin alone.
    const elsewhere = { ...run.dial, canonicalOrigin: 'http://127.0.0.1:9' }
    await assert.rejects(run.ws('r1', '/socket', {}, elsewhere), /canonical target origin/)
    assert.deepEqual(run.live.seen, [])
  })

  test('zero false positives: reads, proven messages, unshared accounts and unforkable targets pass', async t => {
    const run = await openRun(t, forkableAtS0)
    await run.attest()
    assert.equal((await run.http('r1', 'GET', BOB_PATH)).status, 200)
    assert.equal((await run.http('r1', 'PATCH', `/api/users/${POOL}`)).status, 200)
    assert.equal((await run.http('r1', 'POST', '/api/notes')).status, 200)
    assert.equal((await run.http('r1', 'PATCH', BOB_PATH, { forkDial: run.dial })).status, 200)
    const readOnly = [
      '{"type":"connection_init"}',
      '{"id":"1","type":"subscribe","payload":{"query":"subscription { ticks }"}}',
    ]
    const messages = [...readOnly, '[null,"1","lv:1","phx_join",{}]', 'ping']
    const subprotocols = ['graphql-transport-ws']
    const sent = await Promise.all([
      ...readOnly.map(m => run.ws('r1', '/socket', { subprotocols, sendMessages: [m] })),
      ...messages
        .slice(readOnly.length)
        .map(m => run.ws('r1', '/socket?vsn=2.0.0', { sendMessages: [m] })),
    ])
    assert.deepEqual(
      sent.map(res => res.upgradeStatus),
      messages.map(() => 101),
    )
    assert.deepEqual(run.live.frames.toSorted(), messages.toSorted())
    assert.equal((await run.ws('r1', '/socket', { timeoutMs: 200 })).upgradeStatus, 101)
    assert.equal(run.broker.openRoundEgressJudge(RUN, 'r1').firstRefusal(), null)

    const unforkable = await openRun(t, refusedAtS0('fork_peers_unreachable'))
    await unforkable.attest()
    assert.equal((await unforkable.http('r1', 'PATCH', BOB_PATH)).status, 200)
    await unforkable.ws('r1', '/socket', { sendMessages: [PROMOTE] })
    assert.deepEqual(unforkable.live.frames, [PROMOTE])
  })
})
