/**
 * Rung-1 (<5s): a proof round's `kovo.ws` hops ride the round's own `EXCLUSIVE_PROVE` origin quiesce lease exactly like
 * its `kovo.http` hops (`prove-host-dispatch.ts` -> `CodingProveWsSend` quiesce -> `BrokerWebsocketRequest.quiesceHold`
 * -> the broker's barrier re-entry), so a mixed HTTP+WS round never waits out its own hold. Clean twin: an explore WS
 * hop still enters on a broker-owned hop lease and yields to a foreign exclusive hold until it is released.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { runSessionAssignment } from '../src/server/core/ids/broker-assignment.ts'
import {
  type Grant,
  type PublicAddress,
  RequestBroker,
} from '../src/server/boundary/transport/broker.ts'
import type { RuntimeHttpRequest } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  dispatchExchange,
  ensureAnonControl,
} from '../src/server/verify/coding-prove/prove-host-dispatch.ts'
import { runProveWebsocket } from '../src/server/verify/coding-prove/prove-ws-dispatch.ts'
import { buildProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import type { ProveHopQuiesce } from '../src/server/verify/coding-prove/prove-round-quiesce.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const ORIGIN = 'https://app.prove-ws-lease.example'
const PUBLIC_ADDR: PublicAddress = { address: '93.184.216.34', family: 4 }
const RUN = 'default'
const ROUND_WORKER = runSessionAssignment('prove-round-worker')

const grant = (): Grant => ({
  origin: ORIGIN,
  tier: 3,
  allowLocalLab: false,
  isStateChangeApproved: () => ({ kind: 'approved' as const }),
  canRead: origin => origin === ORIGIN,
  audit: () => {},
})

const tick = (ms = 60) => new Promise(resolve => setTimeout(resolve, ms))

/** Settles with `'pending'` when `p` has not settled within `ms` (the barrier's wait ceiling is far longer). */
const settledWithin = <T>(p: Promise<T>, ms: number): Promise<T | 'pending'> =>
  Promise.race([p, tick(ms).then(() => 'pending' as const)])

/** A prove host core over a real broker barrier: its quiesce port is the broker's, `kovo.ws` rides `probeWebsocket`. */
function harness(round: 0 | 1) {
  const wire: string[] = []
  const quiesces: ProveHopQuiesce[] = []
  const httpLeases: Array<string | undefined> = []
  const broker = new RequestBroker({
    resolve: async () => [PUBLIC_ADDR],
    wsTransport: async () => {
      wire.push('ws')
      return {
        connected: true,
        upgradeStatus: 101,
        upgradeHeaders: {},
        upgradeHeaderLines: [],
        subprotocol: null,
        frames: [],
        truncatedFrames: 0,
        truncatedBytes: 0,
        captureTruncated: false,
        closeFrameReceived: false,
        closeCode: null,
        closeReason: null,
        error: null,
      }
    },
  })
  const core = buildProveHostCore({
    ...proveHostTestPorts(),
    runId: 'run-ws-lease',
    targetOrigin: ORIGIN,
    send: async (_persona, req: RuntimeHttpRequest) => {
      httpLeases.push(req.leaseToken)
      return { status: 200, headers: {}, body: '{}' }
    },
    personas: attestedPersonas([
      { id: 'alice', tenant: 't1', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    originQuiesce: {
      kind: 'bound',
      acquire: (origin, signal) =>
        broker.acquireQuiesceHold(
          { runId: RUN, assignmentId: ROUND_WORKER, origin },
          signal,
          'exclusive_prove',
        ),
      release: leaseToken => broker.releaseQuiesceLease(RUN, leaseToken),
      snapshot: leaseToken => broker.snapshotQuiesceLease(RUN, leaseToken),
      holdDeadline: leaseToken => broker.quiesceHoldDeadline(RUN, leaseToken),
      renewHold: leaseToken => broker.renewQuiesceHold(RUN, leaseToken),
      assignmentOf: () => ROUND_WORKER,
    },
    sendWebsocket: {
      kind: 'bound',
      // The seam binding: a round lease rides the round broker's worker into the broker's WS barrier entry (persona
      // auth is out of scope here: the grant holds no vault, so the conversation goes out unauthenticated).
      send: (_persona, { persona: _planned, ...req }, quiesce) => {
        quiesces.push(quiesce)
        const hold =
          quiesce.kind === 'round_lease'
            ? { quiesceHold: { workerId: ROUND_WORKER, leaseToken: quiesce.leaseToken } }
            : {}
        return broker.probeWebsocket(
          { custody: { kind: 'grant' }, ...req, ...hold },
          grant(),
          AbortSignal.timeout(4_000),
        )
      },
    },
  })
  const { state } = openRoundSandbox(
    core,
    1,
    round,
    { args: {} },
    new Set(),
    new Map(),
    [],
    PROOF_ROUND_IO,
    null,
  )
  return { broker, core, state, wire, quiesces, httpLeases }
}

describe('kovo.ws proof hops ride the round quiesce lease', () => {
  test('a proof round doing HTTP then WS on one origin completes without waiting on its own hold', async t => {
    const h = harness(1)
    t.after(() => h.broker.closeTransport())
    await dispatchExchange(h.core, h.state, 'alice', { url: `${ORIGIN}/notes`, method: 'POST' })
    const roundLease = h.httpLeases[0]
    assert.ok(roundLease, 'the HTTP proof hop carried the round lease')

    const ws = runProveWebsocket(h.core, ['alice', { url: '/socket' }], h.state)
    const out = await settledWithin(ws, 1_000)
    assert.notEqual(out, 'pending', 'the WS hop never waits out its own round hold')
    assert.equal(out !== 'pending' && out.connected, true)
    assert.deepEqual(h.quiesces, [{ kind: 'round_lease', leaseToken: roundLease }])
    assert.deepEqual(h.wire, ['ws'])

    // The WS probe's anonymous control re-enters the same round lease.
    const probe = h.state.exchanges.at(-1)!
    assert.equal(probe.method, 'WS')
    assert.equal(await settledWithin(ensureAnonControl(h.core, h.state, probe), 1_000), undefined)
    assert.deepEqual(h.quiesces.at(-1), { kind: 'round_lease', leaseToken: roundLease })
    assert.deepEqual(h.wire, ['ws', 'ws'])
    assert.equal(h.state.exchanges.at(-1)?.actorPersona, 'anonymous')
    h.broker.releaseQuiesceLease(RUN, roundLease)
  })

  test('clean twin: an explore WS hop still yields to a foreign exclusive hold until it is released', async t => {
    const h = harness(0)
    t.after(() => h.broker.closeTransport())
    const foreign = await h.broker.acquireQuiesceLease(
      { runId: RUN, assignmentId: 'foreign-round', origin: ORIGIN },
      AbortSignal.timeout(2_000),
    )
    const ws = runProveWebsocket(h.core, ['alice', { url: '/socket' }], h.state)
    assert.equal(await settledWithin(ws, 150), 'pending', 'the explore hop waits')
    assert.deepEqual(h.wire, [], 'no WS byte leaves while a foreign round holds the origin')
    assert.deepEqual(h.quiesces, [{ kind: 'hop_lease' }])

    h.broker.releaseQuiesceLease(RUN, foreign)
    assert.equal((await ws).connected, true)
    assert.deepEqual(h.wire, ['ws'])
  })
})
