/**
 * The broker's live egress judge over real loopback wires (`<5s`, `$0`, zero LLM): real `RequestBroker`, real
 * self-principal ledger fed by the personas' own reads, `S_0` readings minted by the real `attestS0Forkability`. What
 * reached the live target is read off the target.
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage } from 'node:http'
import type { Socket } from 'node:net'
import { after, before, describe, test, type TestContext } from 'node:test'
import type { RuntimeHttpRequest } from '../src/server/core/ports/kovo-scan-runtime.ts'
import type { ForkabilityResolver } from '../src/server/core/ports/target-forkability.ts'
import {
  BrokerDenied,
  type BrokerHttpRequest,
  type BrokerWebsocketSend,
  type Grant,
  RequestBroker,
} from '../src/server/boundary/transport/broker.ts'
import {
  admitWsFrame,
  type BrokerWsCustody,
} from '../src/server/boundary/transport/broker-ws-prewire.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import {
  roundEphemeralJarSessionKey,
  roundReadbackJarSessionKey,
  roundSessionBrokerHandle,
  upstreamLoginSessionKey,
} from '../src/server/broker-session-isolation.ts'
import type { EgressForwardJudge } from '../src/server/core/ports/egress-judge.ts'
import { tier3ApprovalRequired } from '../src/server/boundary/transport/request-admission.ts'
import { scanChangeTurns } from '../src/server/boundary/browser/lab-data-turns.ts'
import { HOP_LEASE_ONLY } from '../src/server/boundary/browser/wire-tap.ts'
import { toBrokerRequest } from '../src/server/engine/live-egress.ts'
import { Execution } from '../src/server/execution.ts'
import type { ExecReconPlanner } from '../src/server/orchestration/planner/exec-recon-planner.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { refusedAtS0, forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { openLiveTestSession } from './helpers/live-run-graph.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { acceptWsUpgrade, onWsText, wsFrame } from './helpers/quirk-kit/quirks-wire.ts'
import { UNGUARDED_REQUESTS } from './helpers/unguarded-requests.ts'
import { withEnv } from './helpers/with-env.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'
import { placeRun } from './helpers/place-run.ts'
import { approvedOriginsSet } from '../src/server/orchestration/execution-grants.ts'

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

const wsCustodyOf = (runId: string): BrokerWsCustody => ({
  kind: 'run',
  runId,
  assignmentId: null,
  roundId: 'r1',
  lane: null,
  allowSessionDestructive: false,
  forkDial: null,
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
          ...{ assignmentId: null, allowSessionDestructive: false, forkDial },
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
  const bind = (runId: string) =>
    broker.bindRunEgressSeal(runId, {
      authority: 'run_session',
      approvedOrigins: [live.origin],
      sharedPersonas: new Set(['admin', 'bob']),
      forkability,
    })
  bind(RUN)
  const dial = {
    forkId: 'f1',
    loopbackOrigin: fork.origin,
    canonicalOrigin: live.origin,
    s0Epoch: null,
    templateId: null,
  }
  return { live, fork, alias, broker, bind, grant, http, ws, attest, dial }
}

const refusedAs = (reasonCode: string) => (err: unknown) => {
  assert.ok(err instanceof BrokerDenied, String(err))
  assert.equal(err.reasonCode, reasonCode, err.message)
  return true
}
const SEALED = refusedAs('fork_scope_unsupported')
const SHUT = refusedAs('fork_unavailable')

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

  test("G1: a fork's redirect to the target's other loopback name never reads the live target", async t => {
    const run = await openRun(t, forkableAtS0)
    await run.attest()
    const bounce = (to: string) => `/bounce?to=${encodeURIComponent(to)}`
    const escape = bounce(`${run.alias}/api/me`)
    await assert.rejects(run.http('r1', 'GET', escape, { forkDial: run.dial }), SEALED)
    assert.equal(run.broker.openRoundEgressJudge(RUN, 'r1')?.firstRefusal()?.code, 'fork_escape')
    assert.deepEqual(run.live.seen, [])
    // TP twins: a redirect inside the fork is followed there, and the same escape on the live target is a plain read.
    const inside = await run.http('r2', 'GET', bounce(`${run.live.origin}/api/me`), {
      forkDial: run.dial,
    })
    assert.equal(inside.status, 200)
    assert.deepEqual(run.live.seen, [])
    assert.equal((await run.http('r3', 'GET', escape)).status, 200)
    assert.equal(run.live.seen.at(-1), 'GET /api/me')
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
    const run = await openRun(t, refusedAtS0('engine_unforkable'))
    await run.attest()
    const close = run.broker.openSessionEndingRound(RUN, new Set(['bob']))
    await assert.rejects(
      run.ws('r1', BOB_PATH, { sendMessages: [PROMOTE] }),
      refusedAs('session_ending_shared_principal'),
    )
    assert.deepEqual(run.live.seen, [])
    close()
    assert.equal((await run.ws('r1', BOB_PATH, { sendMessages: [PROMOTE] })).upgradeStatus, 404)
  })

  test('G1: the live custody vetoes never judge a hop inside a fork, and still judge one that left it', async t => {
    const run = await openRun(t, forkableAtS0)
    await run.attest()
    const close = run.broker.openSessionEndingRound(RUN, new Set(['bob']))
    t.after(close)
    const shielded = refusedAs('session_ending_shared_principal')
    const fork = { forkDial: run.dial }
    assert.equal((await run.http('r1', 'PATCH', BOB_PATH, fork)).status, 200)
    assert.deepEqual(run.fork.writes, [`PATCH ${BOB_PATH}`])
    // The upgrade reaches the fork, whose app serves no socket on that path.
    const ws = await run.ws('r1', BOB_PATH, { sendMessages: [PROMOTE] }, run.dial)
    assert.equal(ws.upgradeStatus, 404)
    assert.deepEqual(run.fork.seen, [`PATCH ${BOB_PATH}`, `GET ${BOB_PATH}`])
    // Negative twins: the same write on the live target, and a fork redirect that lands on it, stay shielded.
    await assert.rejects(run.http('r1', 'PATCH', BOB_PATH), shielded)
    const escape = `/bounce?to=${encodeURIComponent(`${run.alias}${BOB_PATH}`)}`
    await assert.rejects(run.http('r1', 'PATCH', escape, fork), shielded)
    assert.deepEqual(run.live.seen, [])
  })

  test("G1: a page's change at the lab's Firestore is judged by the documents it changes, though its address names none", async t => {
    const withData = (grant: Grant): Grant => ({
      ...grant,
      labGateway: {
        ...{ kind: 'gateway', origin: run.live.origin, publicHeaders: [] },
        tokens: { kind: 'as_sent' },
        calledAs: { kind: 'other', origin: 'https://firestore.googleapis.com', dataPath: '/api' },
      },
    })
    const run = await openRun(t, forkableAtS0)
    await run.attest()
    let left = 0
    const begin = async (grant: Grant, ...documents: string[][]) => {
      const turns = scanChangeTurns({
        ...{ broker: run.broker, grant: withData(grant), persona: 'admin', runId: RUN },
        ...{ assignmentId: undefined, requestGuard: UNGUARDED_REQUESTS, secrets: [] },
        ...{ quiesceOf: HOP_LEASE_ONLY, onLeaving: () => void left++ },
      })
      const turn = await turns.begin({ writes: [], documents, told: '' }, signal(), () => undefined)
      if (turn.kind === 'begun') turn.over()
      return turn.kind === 'begun' ? turn.kind : turn.why
    }
    const [note, bob] = [
      ['notes', '1'],
      ['users', BOB],
    ]
    assert.equal(await begin(run.grant, note, bob), 'shared_account')
    const unapproved: Grant = {
      ...run.grant,
      isStateChangeApproved: (...asked) => tier3ApprovalRequired(...asked),
    }
    assert.equal(await begin(unapproved, note), 'not_allowed')
    assert.equal(await begin({ ...run.grant, canRead: () => false }, note), 'not_allowed')
    assert.equal(left, 0)
    // Another document, and the account of nobody else.
    assert.equal(await begin(run.grant, note), 'begun')
    assert.equal(await begin(run.grant, ['users', POOL]), 'begun')
    assert.equal(left, 2)
    assert.deepEqual(run.live.seen, [], 'the broker itself sends none of them')
  })

  test('G2: a refusal and a revert exemption stay in their own (run, round)', async t => {
    const run = await openRun(t, forkableAtS0)
    const latch = (roundId: string, runId = RUN) =>
      run.broker.openRoundEgressJudge(runId, roundId)?.firstRefusal() ?? null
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
    assert.equal(held?.firstRefusal()?.code, 'live_principal_write', 'settlement still reads it')
    assert.equal(latch('b')?.code, 'live_principal_write', 'so does a reader that held no judge')
    // An id is one round's alone, so a hop after its release is a late one: even a read, even A's exempt revert.
    await assert.rejects(run.http('b', 'GET', '/api/me'), SHUT)
    assert.equal(latch('b')?.code, 'live_principal_write', 'a late hop replaces no latch')
    run.broker.releaseRoundSessionJar(RUN, 'a')
    await assert.rejects(run.http('a', 'PATCH', BOB_PATH), SHUT)
  })

  test('G2: a kovo.ws upgrade never opens its path to a later HTTP write', async t => {
    const run = await openRun(t, forkableAtS0)
    await run.attest()
    assert.equal((await run.ws('r1', BOB_PATH)).upgradeStatus, 404)
    await assert.rejects(run.http('r1', 'PATCH', BOB_PATH), SEALED)
    assert.deepEqual(run.live.writes, [])
  })

  test('a disposed run stays closed to a late hop', async t => {
    const run = await openRun(t, refusedAtS0('engine_unforkable'))
    run.broker.disposeRun(RUN)
    const late = [
      () => run.ws('r1', '/socket', { sendMessages: [PROMOTE] }),
      () => run.ws('r1', '/socket'),
      () => run.http('r1', 'GET', '/api/me'),
      () => run.http(null, 'POST', '/api/notes'),
    ]
    for (const hop of late) await assert.rejects(hop(), SHUT)
    // A run that was never sealed is not opened by its disposal either, and holds no judge afterwards.
    run.broker.disposeRun('run-unbound')
    await assert.rejects(run.http(null, 'GET', '/', { runId: 'run-unbound' }), SHUT)
    await assert.rejects(run.http('r1', 'GET', '/', { runId: 'run-unbound' }), SHUT)
    assert.equal(run.broker.openRoundEgressJudge('run-unbound', 'r1'), null)
    assert.deepEqual(run.live.seen, [])
  })

  test('an unsealed run sends nothing, to the live target or a fork; a flow that names no run keeps its own admission', async t => {
    // The target could never fork: only the missing seal refuses.
    const run = await openRun(t, refusedAtS0('engine_unforkable'))
    const runId = 'run-unbound'
    const custody = wsCustodyOf(runId)
    const hops = [
      () => run.http('r1', 'GET', '/api/me', { runId }),
      () => run.http(null, 'PATCH', BOB_PATH, { runId }),
      () => run.http('r1', 'PATCH', BOB_PATH, { runId, forkDial: run.dial }),
      () => run.ws('r1', '/socket', { custody }),
      () => run.ws('r1', '/socket', { custody, sendMessages: [PROMOTE] }),
    ]
    for (const hop of hops) await assert.rejects(hop(), SHUT)
    assert.deepEqual([...run.live.seen, ...run.fork.seen], [], 'zero wire bytes')
    const latched = run.broker.openRoundEgressJudge(runId, 'r1')
    assert.equal(latched?.fence, 'live_principal_seal')

    // The refusal of a round that ran ahead of its seal outlives the binding, for a holder and for a new reader.
    run.bind(runId)
    assert.equal((await run.http('r1', 'GET', '/api/me', { runId })).status, 200)
    assert.equal(latched?.firstRefusal()?.voidsRound, true)
    assert.equal(run.broker.openRoundEgressJudge(runId, 'r1'), latched)

    run.live.seen.length = 0
    assert.equal((await run.http(null, 'GET', '/login', { runId: undefined })).status, 200)
    assert.deepEqual(run.live.seen, ['GET /login'])
  })

  test('a released round sends nothing more on a socket still open, and its latch stays readable', async t => {
    const run = await openRun(t, refusedAtS0('engine_unforkable'))
    // The upgrade is judged; the round ends before its first message is.
    const res = await run.ws('r1', '/socket', {
      sendMessages: [PROMOTE],
      onQuiesceAdmitted: () => void run.broker.releaseRoundSessionJar(RUN, 'r1'),
    })
    assert.equal(res.upgradeStatus, 101)
    assert.match(res.error ?? '', /round this hop belongs to already ended/)
    assert.deepEqual(run.live.frames, [])
    const latched = run.broker.openRoundEgressJudge(RUN, 'r1')?.firstRefusal()
    assert.equal(latched?.plane, 'broker_ws_session')
  })

  test('a verdict that is not an admission never reaches the wire', async () => {
    const judge = {
      judge: async () => ({ kind: 'undecided', code: 'forkability_unsettled', message: 'n/a' }),
    } as unknown as EgressForwardJudge
    const dial = { kind: 'logical_unpinned', origin: 'http://app-a.test', port: 80 } as const
    const socket = { url: new URL('http://app-a.test/ws'), dial, negotiatedSubprotocol: null }
    const message = { opcode: 'text', payload: Buffer.from(PROMOTE) } as const
    await assert.rejects(admitWsFrame(judge, socket, message, signal()), SHUT)
  })

  test('every jar of a round shares the round latch', async t => {
    const run = await openRun(t, forkableAtS0)
    await run.attest()
    const round = 'r1:7'
    const jars = [
      round,
      roundEphemeralJarSessionKey(round, 'control'),
      roundReadbackJarSessionKey(round),
      `${round}:auth-jar:jar-1`,
      upstreamLoginSessionKey(`${round}:auth-handshake:bob#g1`),
    ]
    const ctx = {
      ...{ run: { id: RUN, scopeRevision: 1 }, assignmentId: 'asg-1' },
      ...{ grant: run.grant, secrets: [] },
    } as unknown as Parameters<typeof toBrokerRequest>[0]
    const wireOf = (session: string) =>
      toBrokerRequest(
        ctx,
        {
          round: { kind: 'round', session: round },
          ...{ origin: run.live.origin, method: 'PATCH', path: BOB_PATH, headers: {} },
          ...{ body: PROMOTE, session, hopCustody: 'isolated_prove' },
        },
        () => {},
      ).brokerReq
    const latch = roundSessionBrokerHandle(round)
    assert.deepEqual(
      jars.map(jar => wireOf(jar).egress.roundId),
      jars.map(() => latch),
    )
    assert.equal(new Set(jars.map(jar => wireOf(jar).session)).size, jars.length)
    await assert.rejects(run.broker.executeHttp(wireOf(jars[1]!), run.grant, signal()), SEALED)
    // Ending one jar mid-round (a finished login, a control jar) neither ends the round nor drops its latch.
    run.broker.releaseRoundSessionJar(RUN, roundSessionBrokerHandle(jars[1]!))
    const judge = run.broker.openRoundEgressJudge(RUN, latch)
    assert.equal(judge?.firstRefusal()?.code, 'live_principal_write')
  })

  test('the prove host stamps one round on every hop, whichever jar it rides', async () => {
    const sent: Pick<RuntimeHttpRequest, 'session' | 'round'>[] = []
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      ...{ runId: RUN, targetOrigin: 'http://app-a.test' },
      send: async (_persona, req) => {
        sent.push({ session: req.session, round: req.round })
        return { status: 200, headers: {}, body: '{}' }
      },
      personas: attestedPersonas([
        { id: 'bob', tenant: 't1', role: 'user', authenticated: true, routingHeaders: {} },
      ]),
    })
    const out = await host.runExploreScript({
      script: `
        await kovo.user('bob').fetch('/api/me')
        await kovo.jar().fetch('/login')
      `,
    })
    assert.equal(sent.length, 2, JSON.stringify(out))
    assert.equal(new Set(sent.map(s => s.session)).size, 2)
    const round = { kind: 'round', session: sent[0]!.session }
    assert.deepEqual(
      sent.map(s => s.round),
      [round, round],
    )
  })

  test('production seals a run before its first hop: Phase 0 and the run session', async t => {
    const app = await startApp(t)
    const { storage } = makeStore(t)
    const target = { seeds: [app.origin], environment: 'local-lab' as const }
    const { run } = await setupApprovedRun(storage, { ...target, tier: 1 })
    const execution = new Execution(storage)
    const { reconPlanner: planner, broker } = execution as unknown as {
      readonly reconPlanner: ExecReconPlanner
      readonly broker: RequestBroker
    }
    t.after(() => broker.closeTransport())
    const get = () =>
      broker.executeHttp(
        {
          ...{ origin: app.origin, method: 'GET', pathAndQuery: '/api/me', runId: run.id },
          ...{ hopCustody: 'isolated_prove', egress: { plane: 'script_http', roundId: null } },
        },
        grantOf([app.origin]),
        signal(),
      )
    await assert.rejects(get(), SHUT)
    assert.equal(app.seen.length, 0)
    const { goalRevision, scopeRevision } = storage.run(run.id)
    const task = { controller: new AbortController(), goalRevision, scopeRevision }
    await planner.runPhase0IfNeeded(
      storage.run(run.id),
      task,
      approvedOriginsSet(storage.run(run.id)),
    )
    assert.ok(app.seen.includes('GET /'), 'the Phase-0 root probe reached the target')

    broker.disposeRun(run.id)
    await assert.rejects(get(), SHUT)
    placeRun(storage, run.id, { status: 'running' })
    const session = openLiveTestSession(
      {
        ...{ storage, broker, personaAuth: execution.personaAuth, profiles: [] },
        ...{ canaryBroker: execution.canaryBroker, signal: new AbortController().signal },
        ...{ maxDurationMs: 60_000, permitted: () => true },
      },
      storage.run(run.id),
    )
    try {
      assert.equal((await get()).status, 200)
    } finally {
      await session.dispose()
    }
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
    assert.equal(run.broker.openRoundEgressJudge(RUN, 'r1')?.firstRefusal(), null)

    const unforkable = await openRun(t, refusedAtS0('fork_peers_unreachable'))
    await unforkable.attest()
    assert.equal((await unforkable.http('r1', 'PATCH', BOB_PATH)).status, 200)
    await unforkable.ws('r1', '/socket', { sendMessages: [PROMOTE] })
    assert.deepEqual(unforkable.live.frames, [PROMOTE])
  })
})
