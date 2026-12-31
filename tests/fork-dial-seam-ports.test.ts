/**
 * One fork dial through the seam ports: a forked proof round's `kovo.ws` conversation, its anonymous control and a vault
 * login all reach the round's lab fork, on the fork's own quiesce lane, and nothing of them touches the live target.
 *
 * Unmocked: prove host -> live WebSocket egress -> run broker -> real loopback sockets, onto one host fact log. The lab's
 * fork checkout (the container boundary) is the one scripted edge.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { describe, it, type TestContext } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import {
  OriginBudgetBreaker,
  resolveHostTimeoutConfig,
} from '../src/server/boundary/transport/origin-budget-breaker.ts'
import { UNTRACKED_DISPOSABLE_OBJECTS } from '../src/server/boundary/transport/run-disposable-objects.ts'
import {
  roundSessionBrokerHandle,
  upstreamLoginSessionKey,
  type LoginUniverse,
} from '../src/server/broker-session-isolation.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import type { RuntimeForkDial } from '../src/server/core/ports/kovo-scan-runtime-http.ts'
import {
  createV9BrokerWebSocketTransport,
  type V9EgressCtx,
} from '../src/server/engine/live-egress.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import { runInFork } from '../src/server/verify/coding-prove/prove-fork-universe.ts'
import { buildProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import type { ProveForkUniversePort } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import { originDispatchLedgerOf } from '../src/server/verify/coding-prove/prove-origin-dispatch-ledger.ts'
import { ensureAnonControl } from '../src/server/verify/coding-prove/prove-host-dispatch.ts'
import { runProveWebsocket } from '../src/server/verify/coding-prove/prove-ws-dispatch.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { FORK_IDLE, FRESH_FORK_POD } from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { acceptWsUpgrade } from './helpers/quirk-kit/quirks-wire.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { mintedLogin } from './helpers/isolated-mint.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const SECRET = 'fd_ada_0123456789abcdef'
const FORK_ID = 'kovo_fork_0000000000000001'
/** An unmasked RFC 6455 close frame: the conversation ends at once. */
const CLOSE_FRAME = Buffer.from([0x88, 0x00])

/** One copy of the app: every upgrade is accepted, logged with its `Host`, and closed. */
async function startCopy(t: TestContext) {
  const upgrades: { host: string | undefined; authenticated: boolean }[] = []
  const { origin, server } = await listenDisposable(t, (_req, res) => void res.end('{}'))
  server.on('upgrade', (req, socket) => {
    const authenticated = req.headers.authorization === `Bearer ${SECRET}`
    upgrades.push({ host: req.headers.host, authenticated })
    acceptWsUpgrade(req, socket, null)
    socket.write(CLOSE_FRAME)
    t.after(() => socket.destroy())
  })
  return { origin, upgrades }
}

async function harness(t: TestContext) {
  const [live, fork] = await Promise.all([startCopy(t), startCopy(t)])
  const { origin } = live
  const runId = `fd-${randomUUID()}`
  const ada: ResolvedPersona = {
    ...{ id: 'p-ada', handle: 'ada', roleLabel: 'member', tenantRef: 'acme' },
    ...{ originAllowlist: [origin], authKind: 'bearer', headerName: null, secret: SECRET },
    canaryMarkers: [],
  }
  const grant = {
    ...{ origin, tier: 3, maxRpsPerOrigin: 1000, allowLocalLab: true },
    canRead: (o: string) => o === origin,
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    audit: () => {},
    personas: new Map([['ada', ada]]),
    scopePolicy: { mode: 'ephemeral_lab', targetOrigins: [origin], runId },
  } as unknown as Grant
  const broker = new SealedRunBroker({ rejectUnauthorized: false })
  t.after(() => broker.closeTransport())
  const factLog = new HostFactLog()
  const send = createV9BrokerWebSocketTransport({
    host: {
      ...{ runtime: liveHostRuntime, signal: new AbortController().signal, broker },
      storage: { checkBudgetExceeded: () => false, noteEndpointProbe: () => {}, event: () => {} },
    },
    ...{ run: { id: runId, scopeRevision: 1 }, assignmentId: 'a1', grant, secrets: [] },
    metrics: { terminationReason: 'completed', probesSent: 0 },
    ...{ recordedExchanges: [], exchangeMeta: new Map(), principalTiers: new Map() },
    disposableObjects: UNTRACKED_DISPOSABLE_OBJECTS,
    deadlineMs: Date.now() + 60_000,
    breaker: new OriginBudgetBreaker(resolveHostTimeoutConfig()),
    factLog,
  } as unknown as V9EgressCtx)
  const unavailable = { kind: 'unavailable', reason: 'test_no_fork_db' } as const
  const forkUniverse: ProveForkUniversePort = {
    kind: 'bound',
    port: {
      forkability: forkableAtS0,
      fork: async () => ({
        kind: 'forked',
        fork: {
          ...{ forkId: FORK_ID, origin: fork.origin, dbSnapshots: unavailable },
          ...{ ...FRESH_FORK_POD, fsSentinel: { kind: 'not_armed' } },
          ...FORK_IDLE,
          dispose: async () => undefined,
        },
      }),
    },
  }
  const counters: string[] = []
  const lanes: string[] = []
  const core = buildProveHostCore({
    ...proveHostTestPorts(),
    ...{ runId, targetOrigin: origin, forkUniverse },
    personas: attestedPersonas([
      { id: 'ada', tenant: 'acme', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    send: async () => assert.fail('no HTTP hop in this round'),
    onCounter: name => void counters.push(name),
    originQuiesce: {
      kind: 'bound',
      acquire: (lane, signal, hold) => {
        lanes.push(lane)
        return broker.acquireQuiesceHold({ runId, assignmentId: 'r', origin: lane }, signal, hold)
      },
      release: token => broker.releaseQuiesceLease(runId, token),
      snapshot: token => broker.snapshotQuiesceLease(runId, token),
      holdDeadline: token => broker.quiesceHoldDeadline(runId, token),
      renewHold: token => broker.renewQuiesceHold(runId, token),
      assignmentOf: () => 'r',
    },
    sendWebsocket: {
      kind: 'bound',
      send: (persona, req, quiesce, exchangeId, round, forkDial, caller) =>
        send(
          persona,
          req,
          quiesce.kind === 'round_lease'
            ? { kind: 'round_lease', hold: { workerId: 'r', leaseToken: quiesce.leaseToken } }
            : quiesce,
          exchangeId,
          round,
          forkDial,
          caller,
        ),
    },
  })
  const io = { args: {} }
  const { state } = openRoundSandbox(core, 1, 1, io, new Set(), new Map(), [], PROOF_ROUND_IO, null)
  const ws = () => runProveWebsocket(core, ['ada', { url: '/socket' }], state)
  const holdLive = () =>
    broker.acquireQuiesceHold({ runId, assignmentId: 'holder', origin }, null, 'exclusive_prove')
  const universes = () => {
    const seen = originDispatchLedgerOf(factLog).universesOf(factLog.orderedExchanges())
    return seen.kind === 'only' ? [...seen.ids] : seen.kind
  }
  return {
    ...{ live, fork, runId, broker, core, state, counters, lanes },
    ...{ ws, holdLive, universes },
  }
}

describe('kovo.ws dials the universe its round is on', () => {
  it('a forked round: probe and anonymous control reach the fork beside a live exclusive hold', async t => {
    const h = await harness(t)
    const held = await h.holdLive()
    await runInFork(h.core, h.state, h.ws, async fn => await (fn() as Promise<unknown>))
    await ensureAnonControl(h.core, h.state, h.state.exchanges.at(-1)!)

    const host = new URL(h.live.origin).host
    assert.deepEqual(h.fork.upgrades, [
      { host, authenticated: true },
      { host, authenticated: false },
    ])
    assert.deepEqual(h.live.upgrades, [])
    assert.deepEqual(h.lanes, [h.fork.origin], 'one hold, on the fork lane alone')
    assert.deepEqual(h.universes(), [FORK_ID], 'both run facts name the fork')
    const ids = h.state.exchanges.map(e => e.exchangeId)
    assert.equal(ids.length, 2)
    const s0Epoch = h.state.fork.scopes[0]?.s0Epoch
    assert.equal(typeof s0Epoch, 'string', 'the scope names the attested S_0 of its fork')
    assert.deepEqual(
      h.state.fork.scopes,
      ids.map(exchangeId => ({
        ...{ exchangeId, forkId: FORK_ID, s0Epoch, role: 'probe' },
        session: { kind: 'unattested', reason: 'channel_unread' },
      })),
    )
    for (const e of h.state.exchanges) assert.equal(e.origin, h.live.origin)
    const dialed = h.counters.filter(c => c === 'coding_prove.fork.ws_hop_dialed')
    assert.equal(dialed.length, 2)
    assert.equal(h.broker.releaseQuiesceLease(h.runId, held).foreignMutationsInWindow, 0)
  })

  it('a round pinned live: the same conversation stays on the live target and its lane', async t => {
    const h = await harness(t)
    h.state.fork.explore = { kind: 'shared_recon_readonly', unforkable: null }
    await h.ws()
    await ensureAnonControl(h.core, h.state, h.state.exchanges.at(-1)!)
    assert.deepEqual([h.live.upgrades.length, h.fork.upgrades.length], [2, 0])
    assert.deepEqual(h.lanes, [h.live.origin])
    assert.deepEqual(h.universes(), ['canonical'])
    assert.deepEqual(h.state.fork.scopes, [])
    assert.ok(!h.counters.includes('coding_prove.fork.ws_hop_dialed'))
  })
})

describe('a round vault login signs in to its own universe', () => {
  it('one session key on the live target and on a fork is two logins, each cached apart', async t => {
    const { broker, live, fork, runId } = await harness(t)
    const minted: LoginUniverse[] = []
    broker.setMintIsolatedSession(async ({ universe }) => {
      minted.push(universe)
      return mintedLogin({
        headers: { Authorization: `Bearer gen-${minted.length}-0123456789abcdef` },
      })
    })
    const dial: RuntimeForkDial = {
      ...{
        forkId: FORK_ID,
        loopbackOrigin: fork.origin,
        canonicalOrigin: live.origin,
        s0Epoch: null,
        templateId: null,
      },
    }
    const login = async (forkDial: RuntimeForkDial | null): Promise<string> => {
      const out = await broker.mintRoundPersonaLogin({
        ...{ runId, personaHandle: 'ada', assignmentId: 'a1', origin: live.origin, forkDial },
        ...{ session: roundSessionBrokerHandle(upstreamLoginSessionKey('r1:1')), round: 'r1:1' },
        signal: new AbortController().signal,
      })
      assert.ok(out.kind === 'minted')
      return out.headers['Authorization']!
    }
    const [onLive, onFork] = [await login(null), await login(dial)]
    assert.notEqual(onLive, onFork)
    assert.deepEqual([await login(null), await login(dial)], [onLive, onFork])
    assert.deepEqual(minted, [{ kind: 'canonical' }, { kind: 'fork', dial }])
  })
})
