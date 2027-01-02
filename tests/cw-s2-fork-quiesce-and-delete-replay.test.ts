/**
 * A write proof on a lab fork and the sign-ins and writes around it (Rung 1, < 5s, $0).
 *
 *  1. Two rounds write at once, each on its own fork of one origin: neither counts the other's write. A sign-in on the
 *     round's own fork that ended before the owner's first read does not cost the round its window.
 *  2. A write of somebody else on the same fork, one whose universe nobody attested, and a sign-in that may explain the
 *     difference between the owner's two reads each still reject `foreign_mutations_in_window`. So does a sign-in when
 *     the owner's two reads reached different forks.
 *
 * Real parts: the run fact log, the dispatch ledger, the sign-in marks of the server, and the window mint of the host with
 * the kernel's own verdict on it. The answers of the app are written by hand; nothing is sent.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { describe, it, type TestContext } from 'node:test'
import {
  ASKED_BY_HOST,
  serverSignInMarks,
  type SignInAsker,
  type SignInEnd,
} from '../src/server/boundary/auth/sign-in-marks.ts'
import { OriginQuiesceBarrierRegistry } from '../src/server/boundary/transport/origin-quiesce-barrier.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { egressUniverseOf } from '../src/server/core/ids/exchange-universe.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { newRoundChoreographyState } from '../src/server/verify/coding-prove/choreography/round-choreography-state.ts'
import { buildProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import {
  type OriginDispatch,
  originDispatchLedgerOf,
} from '../src/server/verify/coding-prove/prove-origin-dispatch-ledger.ts'
import { quiesceWindowReject } from '../src/server/verify/coding-prove/prove-prior-run-grants.ts'
import { roundQuiesceWindowOf } from '../src/server/verify/coding-prove/prove-quiet-window.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { listSignIns } from '../src/server/verify/scan-sign-in-marks.ts'
import { barrierQuiescePort, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { valueOf } from './helpers/result-arms.ts'

const ORIGIN = 'http://127.0.0.1:4100'
const LANE_OF_FORK = 'http://127.0.0.1:4101'
const NOTE = '/api/notes/n1'
const RACED = 'foreign_mutations_in_window'
const CREDITED = 'coding_prove.quiesce.fork_sign_in_before_baseline'
type Fork = 'fork-a' | 'fork-b' | null

interface Hop {
  readonly fork: Fork
  readonly actor: string
  readonly method: string
  readonly path: string
  readonly status: number
  readonly body: string
}

/** One run's list, watched by the server's sign-in marks as a live scan is. */
function runOf(t: TestContext) {
  const factLog = new HostFactLog()
  const ledger = originDispatchLedgerOf(factLog)
  const runId = `cw-s2-${randomUUID()}`
  t.after(listSignIns(runId, { canRead: origin => origin === ORIGIN }, factLog))
  const barrier = new OriginQuiesceBarrierRegistry(liveHostRuntime).forRun(runId)
  t.after(() => barrier.dispose())
  let n = 0

  const land = (hop: Hop, dispatch: OriginDispatch | null): RecordedProveExchange => {
    const fact = factLog.recordExchange({
      ...{ exchangeId: `x${++n}`, method: hop.method, origin: ORIGIN, pathAndQuery: hop.path },
      ...{ status: hop.status, rawResponseBody: hop.body, actor: hop.actor },
      responseHeaders: { 'content-type': 'application/json' },
    })
    dispatch?.recorded(fact)
    const { exchangeId, seq } = fact
    return { exchangeId, seq, method: hop.method, origin: ORIGIN, path: hop.path } as never
  }
  /** The request leaves now; the returned call lands its answer. */
  const leaves = (hop: Hop) => {
    const dispatch = ledger.dispatch(
      ORIGIN,
      hop.method,
      egressUniverseOf(hop.fork && { forkId: hop.fork }),
    )
    dispatch.admitted()
    return () => land(hop, dispatch)
  }
  const sends = (hop: Hop) => leaves(hop)()
  const signIn = (fork: Fork, askedBy: SignInAsker, end: SignInEnd = 'answered') =>
    serverSignInMarks().begin([ORIGIN], egressUniverseOf(fork && { forkId: fork }), askedBy)(end)

  /** The host's window over one round's exchanges. `holds`: the fork whose lane the round holds. */
  const windowOf = async (
    session: string,
    round: readonly RecordedProveExchange[],
    holds: Fork = null,
  ) => {
    const counters: string[] = []
    const core = buildProveHostCore({
      ...proveHostTestPorts({
        ...{ kind: 'recorded', factLog },
        recordedIds: new Set(round.map(e => e.exchangeId)),
      }),
      ...{ runId, targetOrigin: ORIGIN, personas: [] },
      originQuiesce: barrierQuiescePort(barrier, session),
      send: async () => assert.fail('nothing is sent in this window'),
      onCounter: name => void counters.push(name),
    })
    if (holds) {
      const lane = { origin: LANE_OF_FORK, workerId: session, signal: null }
      const pending = barrier.acquireHoldLease({ ...lane, hold: 'exclusive_prove' })
      const state = { kind: 'held', leaseToken: valueOf(await pending) } as const
      const hold = { pending, state, forkId: holds }
      core.roundLeases.set(session, new Map([[LANE_OF_FORK, hold]]))
    }
    const w = roundQuiesceWindowOf(
      core,
      {
        choreography: newRoundChoreographyState(),
        exchanges: [...round],
        notes: new Map(),
        session,
      },
      round,
      'delete',
      'rbac',
      [],
    )
    return { reject: quiesceWindowReject(w, 'delete'), counters }
  }
  const askedBy = (session: string): SignInAsker => ({ kind: 'round', runId, session })
  return { factLog, land, leaves, sends, signIn, windowOf, askedBy }
}

const plant = (fork: Fork): Hop => ({
  ...{ fork, actor: 'owner', method: 'POST', path: '/api/notes', status: 201 },
  body: '{"id":"n1"}',
})
const present = (fork: Fork): Hop => ({
  ...{ fork, actor: 'owner', method: 'GET', path: NOTE, status: 200, body: '{"id":"n1"}' },
})
const gone = (fork: Fork): Hop => ({
  ...{ fork, actor: 'owner', method: 'GET', path: NOTE, status: 404, body: '{"error":"gone"}' },
})
const removal = (fork: Fork): Hop => ({
  ...{ fork, actor: 'member', method: 'DELETE', path: NOTE, status: 200, body: '{}' },
})

describe('a write round on its own fork keeps its window', () => {
  it('two rounds write at once on two forks of one origin: neither counts the other', async t => {
    const run = runOf(t)
    const a = [run.sends(plant('fork-a'))]
    const b = [run.sends(plant('fork-b'))]
    a.push(run.sends(present('fork-a')))
    b.push(run.sends(present('fork-b')))
    const [landA, landB] = [run.leaves(removal('fork-a')), run.leaves(removal('fork-b'))]
    b.push(landB())
    a.push(landA())
    // Fork B still has a write under way, which no fact covers yet, while A's window is minted.
    const late = run.leaves(removal('fork-b'))
    a.push(run.sends(gone('fork-a')))
    const inA = await run.windowOf('round-a', a)
    assert.equal(inA.reject, null)
    assert.ok(inA.counters.includes('coding_prove.quiesce.fork_universe_isolated'))
    b.push(late())
    b.push(run.sends(gone('fork-b')))
    assert.equal((await run.windowOf('round-b', b)).reject, null)
  })

  for (const who of ['its script', 'the host, for a hop on the fork the round holds'] as const)
    it(`a sign-in that ended before the owner's first read, asked for by ${who}`, async t => {
      const run = runOf(t)
      const round = [run.sends(plant('fork-a'))]
      run.signIn('fork-a', who === 'its script' ? run.askedBy('round-a') : ASKED_BY_HOST)
      round.push(run.sends(present('fork-a')), run.sends(removal('fork-a')))
      round.push(run.sends(gone('fork-a')))
      const w = await run.windowOf('round-a', round, who === 'its script' ? null : 'fork-a')
      assert.equal(w.reject, null)
      assert.ok(w.counters.includes(CREDITED), 'the sign-in stood in the window and was credited')
    })

  it('a read of another fork between the two reads of its own does not cost it the sign-in', async t => {
    const run = runOf(t)
    const round = [run.sends(plant('fork-a'))]
    run.signIn('fork-a', run.askedBy('round-a'))
    round.push(run.sends(present('fork-a')), run.sends(gone('fork-b')))
    round.push(run.sends(removal('fork-a')), run.sends(gone('fork-a')))
    const w = await run.windowOf('round-a', round)
    assert.equal(w.reject, null)
    assert.ok(w.counters.includes(CREDITED))
  })
})

describe('what may have changed the app itself still rejects the window', () => {
  /** The owner's round on fork A; `meddle` runs right after the plant or right before the delete. */
  const rejectOf = async (
    t: TestContext,
    at: 'after the plant' | 'before the delete',
    meddle: (run: ReturnType<typeof runOf>) => void,
    { holds = null as Fork, on = 'fork-a' as Fork, first = present(on), last = gone(on) } = {},
  ) => {
    const run = runOf(t)
    const round = [run.sends(plant(on))]
    if (at === 'after the plant') meddle(run)
    round.push(run.sends(first))
    if (at === 'before the delete') meddle(run)
    round.push(run.sends(removal(on)), run.sends(last))
    const w = await run.windowOf('round-a', round, holds)
    assert.ok(!w.counters.includes(CREDITED))
    return w.reject
  }

  it('a write of somebody else on the same fork', async t => {
    const reject = await rejectOf(t, 'before the delete', run => run.sends(removal('fork-a')))
    assert.equal(reject, RACED)
  })

  it('a write on the same fork that is still under way', async t => {
    const reject = await rejectOf(t, 'before the delete', run => void run.leaves(removal('fork-a')))
    assert.equal(reject, RACED)
  })

  it('a write whose universe nobody attested', async t => {
    const reject = await rejectOf(t, 'before the delete', run => run.land(removal(null), null))
    assert.equal(reject, RACED)
  })

  it('a read of the round itself whose universe nobody attested: every fork counts', async t => {
    const run = runOf(t)
    const round = [run.sends(plant('fork-a')), run.land(present('fork-a'), null)]
    run.sends(removal('fork-b'))
    round.push(run.sends(removal('fork-a')), run.sends(gone('fork-a')))
    assert.equal((await run.windowOf('round-a', round)).reject, RACED)
  })

  it('a sign-in between the two reads, whoever asked: it may have removed the note', async t => {
    const own = (run: ReturnType<typeof runOf>) => run.signIn('fork-a', run.askedBy('round-a'))
    assert.equal(await rejectOf(t, 'before the delete', own, { holds: 'fork-a' }), RACED)
    const hosts = (run: ReturnType<typeof runOf>) => run.signIn('fork-a', ASKED_BY_HOST)
    assert.equal(await rejectOf(t, 'before the delete', hosts, { holds: 'fork-a' }), RACED)
  })

  it('a sign-in before the first read that may still take effect later', async t => {
    const unanswered = (run: ReturnType<typeof runOf>) =>
      run.signIn('fork-a', run.askedBy('round-a'), 'unknown')
    assert.equal(await rejectOf(t, 'after the plant', unanswered), RACED)
  })

  it('a sign-in before two reads that agree: the change came before both', async t => {
    const own = (run: ReturnType<typeof runOf>) => run.signIn('fork-a', run.askedBy('round-a'))
    assert.equal(await rejectOf(t, 'after the plant', own, { last: present('fork-a') }), RACED)
  })

  it('a sign-in before two reads that reached different forks: they compare two apps', async t => {
    const own = (run: ReturnType<typeof runOf>) => run.signIn('fork-a', run.askedBy('round-a'))
    assert.equal(await rejectOf(t, 'after the plant', own, { first: present('fork-b') }), RACED)
  })

  it('a sign-in of another round, or of the host on a fork the round does not hold', async t => {
    const others = (run: ReturnType<typeof runOf>) => run.signIn('fork-a', run.askedBy('round-b'))
    assert.equal(await rejectOf(t, 'after the plant', others), RACED)
    const hosts = (run: ReturnType<typeof runOf>) => run.signIn('fork-a', ASKED_BY_HOST)
    assert.equal(await rejectOf(t, 'after the plant', hosts), RACED)
  })

  it('a sign-in on the live target, which every round shares', async t => {
    const own = (run: ReturnType<typeof runOf>) => run.signIn(null, run.askedBy('round-a'))
    assert.equal(await rejectOf(t, 'after the plant', own, { on: null }), RACED)
  })
})
