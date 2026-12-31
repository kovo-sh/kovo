/**
 * P47: proof rounds on separate lab forks quiesce separately. Each fork is its own state plane, so a round's exclusive
 * hold covers its fork's own barrier lane, and its proof window counts only hops that could touch that fork.
 *   - two forked rounds and a live write are on the wire together (a shared lane would deadlock the gated apps), and each
 *     round's window still holds (0 foreign mutations);
 *   - a foreign write on the SAME fork, or one no dispatch attests a universe for, still voids the window;
 *   - a dial that attests no separate universe falls back to the shared plane and serializes on the target origin.
 * Real live egress transport, broker, quiesce barrier, fact log and dispatch ledger over loopback apps.
 *
 * The owner-create pre read stays live: an app writes to its own fork without any host hop (boot jobs, timers), so a key
 * set kept from an earlier read would seal such a row as absent before the create.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { describe, it, type TestContext } from 'node:test'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import {
  OriginBudgetBreaker,
  resolveHostTimeoutConfig,
} from '../src/server/boundary/transport/origin-budget-breaker.ts'
import { UNTRACKED_DISPOSABLE_OBJECTS } from '../src/server/boundary/transport/run-disposable-objects.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import type { RuntimeForkDial } from '../src/server/core/ports/kovo-scan-runtime-http.ts'
import { createSeamTrace } from '../src/server/core/ports/run-graph.ts'
import { createV9BrokerTransport, type V9EgressCtx } from '../src/server/engine/live-egress.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { originQuiesceReject } from '../src/server/kernel/support/tenancy-window-soundness.ts'
import { bindLabDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import {
  CANONICAL_DIAL,
  type HopDial,
} from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import {
  judgedQuiesceSpan,
  proveOriginQuiesceWindow,
  roundQuiesceScopeOf,
} from '../src/server/verify/coding-prove/prove-prior-run-grants.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { UNPLANTED_HOP } from '../src/server/verify/coding-prove/prove-quiet-window.ts'
import { releaseRoundQuiesce } from '../src/server/verify/coding-prove/prove-round-origin-lease.ts'
import { roundHopQuiesceOf } from '../src/server/verify/coding-prove/prove-round-quiesce.ts'
import { ProveRoundClock } from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import {
  forkIsolatedPlaneOf,
  roundPlaneLanesOf,
} from '../src/server/verify/coding-prove/prove-state-plane-domain.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { printedRows, runFakeSqlite3Cli } from './helpers/fake-sqlite3-cli.ts'
import { testProveHostCore } from './helpers/prove-host-test-ports.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const settledWithin = (p: Promise<unknown>, ms: number): Promise<'settled' | 'pending'> =>
  Promise.race([
    p.then(() => 'settled' as const),
    new Promise<'pending'>(resolve => setTimeout(() => resolve('pending'), ms).unref()),
  ])

/** A live target and two forks of it, each app answering a gated write only once `gate` writes are on the wire. */
async function harness(t: TestContext, gate: number) {
  let arrived = 0
  const all = Promise.withResolvers<void>()
  const hits: string[] = []
  const app = (name: string) =>
    listenDisposable(t, (req, res) => {
      req.resume()
      req.on('end', () => {
        hits.push(`${name} ${req.method}`)
        const answer = () => res.writeHead(200, { 'content-type': 'application/json' }).end('{}')
        if (req.url !== '/gated') return void answer()
        if (++arrived === gate) all.resolve()
        void all.promise.then(answer)
      })
    })
  const live = await app('live')
  const forks = [await app('fork-0'), await app('fork-1')]
  const { origin } = live
  const runId = `p47-${randomUUID()}`
  const factLog = new HostFactLog()
  const broker = new SealedRunBroker({ rejectUnauthorized: false })
  const grant: Grant = {
    ...{ origin, tier: 3, maxRpsPerOrigin: 1000, allowLocalLab: true },
    canRead: o => o === origin,
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    audit: () => {},
  }
  let n = 0
  const transport = createV9BrokerTransport({
    host: {
      runtime: liveHostRuntime,
      signal: new AbortController().signal,
      broker,
      storage: { checkBudgetExceeded: () => false, noteEndpointProbe: () => {}, event: () => {} },
      exchangeRecorder: { record: () => ({ id: `bx-${++n}` }) },
      trace: createSeamTrace(),
    },
    run: { id: runId, scopeRevision: 1 },
    assignmentId: 'explorer',
    grant,
    secrets: [],
    metrics: { terminationReason: 'completed', probesSent: 0 },
    recordedExchanges: [],
    exchangeMeta: new Map(),
    disposableObjects: UNTRACKED_DISPOSABLE_OBJECTS,
    principalTiers: new Map(),
    deadlineMs: Date.now() + 60_000,
    breaker: new OriginBudgetBreaker(resolveHostTimeoutConfig()),
    factLog,
  } as unknown as V9EgressCtx)
  const forkDials = forks.map((f, i): RuntimeForkDial => ({
    ...{
      forkId: `kovo_fork_${i}`,
      loopbackOrigin: f.origin,
      canonicalOrigin: origin,
      s0Epoch: null,
      templateId: null,
    },
  }))
  const dialOf = (fork: number | null): HopDial =>
    fork === null ? CANONICAL_DIAL : { kind: 'fork', role: 'probe', fork: forkDials[fork]! }

  /** Send one hop and return its recorded fact as a round exchange. */
  const send = async (
    method: 'GET' | 'POST',
    path: string,
    fork: number | null,
    quiesce?: { readonly workerId: string; readonly leaseToken: string },
  ): Promise<RecordedProveExchange> => {
    const res = await transport({
      ...{ origin, method, path, headers: {} },
      ...{ hopCustody: 'isolated_prove', round: { kind: 'no_round', reason: 'test' } },
      ...(fork === null ? {} : { forkDial: forkDials[fork]! }),
      ...(quiesce ? { quiesce } : {}),
    })
    assert.equal(res.status, 200)
    const { exchangeId } = res
    return { exchangeId, seq: 0, origin, method, path, pathAndQuery: path } as never
  }

  /** One proof round's admission over the run's broker barrier. */
  const round = (name: string, fork: number | null) => {
    const core = testProveHostCore({
      targetOrigin: origin,
      allowedOrigins: [origin],
      evidence: { kind: 'recorded', factLog, recordedIds: new Set() },
      originQuiesce: {
        kind: 'bound',
        acquire: (lane, signal, hold) =>
          broker.acquireQuiesceHold({ runId, assignmentId: name, origin: lane }, signal, hold),
        release: token => broker.releaseQuiesceLease(runId, token),
        snapshot: token => broker.snapshotQuiesceLease(runId, token),
        holdDeadline: token => broker.quiesceHoldDeadline(runId, token),
        renewHold: token => broker.renewQuiesceHold(runId, token),
        assignmentOf: () => name,
      },
    })
    const signal = AbortSignal.timeout(5_000)
    const clock = new ProveRoundClock(liveHostRuntime)
    const state = { explore: false, session: name, clock, caller: { kind: 'run_session' } } as const
    const admit = async () => {
      const a = await roundHopQuiesceOf(core, state, origin, signal, UNPLANTED_HOP, dialOf(fork))
      assert.ok(a.kind === 'round_lease')
      return { workerId: name, leaseToken: a.leaseToken }
    }
    const windowOf = (own: readonly RecordedProveExchange[]) => {
      const scope = roundQuiesceScopeOf(core, name, 'none')
      const w = proveOriginQuiesceWindow(core.evidence, own, judgedQuiesceSpan(own), scope)
      assert.ok(w.kind === 'run_window' && w.proof.kind === 'broker_origin_quiesced')
      return w.proof
    }
    const scope = () => roundQuiesceScopeOf(core, name, 'none')
    return { admit, windowOf, scope, end: () => releaseRoundQuiesce(core, name) }
  }
  return { origin, factLog, forkDials, hits, send, round }
}

describe('fork-isolated state plane', () => {
  it('two forked rounds and a live write overlap on the wire; every window holds at 0 foreign', async t => {
    const h = await harness(t, 3)
    const rounds = [h.round('r0', 0), h.round('r1', 1)]
    const holds = await Promise.all(rounds.map(r => r.admit()))
    const before = await Promise.all(holds.map((hold, i) => h.send('GET', '/open', i, hold)))
    // Every app answers only once all three writes are in flight.
    const writes = Promise.all([
      h.send('POST', '/gated', 0, holds[0]),
      h.send('POST', '/gated', 1, holds[1]),
      h.send('POST', '/gated', null),
    ])
    assert.equal(await settledWithin(writes, 5_000), 'settled', 'a forked round parked another')
    const written = await writes
    assert.deepEqual(h.hits.filter(x => x.endsWith('POST')).sort(), [
      'fork-0 POST',
      'fork-1 POST',
      'live POST',
    ])
    const after = await Promise.all(holds.map((hold, i) => h.send('GET', '/open', i, hold)))
    for (const [i, r] of rounds.entries()) {
      const proof = r.windowOf([before[i]!, written[i]!, after[i]!])
      assert.equal(proof.foreignMutationsInWindow, 0)
      assert.equal(proof.ownMutatingExchanges, 1)
      assert.equal(originQuiesceReject(proof, 'write'), null)
      r.end()
    }
  })

  it('a foreign write on the same fork, or one no dispatch attests, still voids the window', async t => {
    const h = await harness(t, 1)
    const r = h.round('r0', 0)
    const hold = await r.admit()
    const opened = await h.send('POST', '/open', 0, hold)
    r.end()
    await h.send('POST', '/open', 0) // another writer of this very fork, once the hold is gone
    await h.send('POST', '/open', 1) // a sibling fork: never counted
    const own = [opened, await h.send('GET', '/open', 0)]
    assert.equal(r.windowOf(own).foreignMutationsInWindow, 1)
    h.factLog.recordExchange({
      ...{ exchangeId: 'unstamped', method: 'POST', origin: h.origin },
      ...{ pathAndQuery: '/open', status: 200 },
    })
    own.push(await h.send('GET', '/open', 0))
    const proof = r.windowOf(own)
    assert.equal(proof.foreignMutationsInWindow, 2)
    assert.equal(originQuiesceReject(proof, 'write'), 'foreign_mutations_in_window')
  })

  it('a window on the fork reads the fork lane hold; a live or sibling-fork window does not', async t => {
    const h = await harness(t, 1)
    const r = h.round('r0', 0)
    const { leaseToken } = await r.admit()
    const read = (id: string) =>
      r.scope().leaseWindowOf([h.origin], { kind: 'only', ids: new Set([id]) })
    assert.deepEqual(read('kovo_fork_0'), {
      ...{ kind: 'round_lease', uncertainEpoch: false, heldTokens: [leaseToken] },
    })
    for (const other of ['kovo_fork_1', 'canonical'])
      assert.deepEqual(read(other), { kind: 'hop_lease' })
    r.end()
  })

  it('a dial that names no fork never reaches the wire', async t => {
    const h = await harness(t, 1)
    h.forkDials[0] = { ...h.forkDials[0]!, forkId: ' ' }
    await assert.rejects(h.send('POST', '/open', 0), /Fork dial refused/)
    assert.deepEqual(h.hits, [])
  })

  it('a same-fork write waits for the round that holds the fork', async t => {
    const h = await harness(t, 1)
    const r = h.round('r0', 0)
    await r.admit()
    const foreign = h.send('POST', '/open', 0)
    assert.equal(await settledWithin(foreign, 100), 'pending')
    assert.deepEqual(h.hits, [])
    r.end()
    await foreign
    assert.deepEqual(h.hits, ['fork-0 POST'])
  })

  it('an unattested dial is the shared plane: its lane is the target origin', () => {
    const origin = 'http://127.0.0.1:4100'
    const sibling = 'http://localhost:4100'
    const core = testProveHostCore({ targetOrigin: origin, allowedOrigins: [origin, sibling] })
    const good = {
      forkId: 'f',
      loopbackOrigin: 'http://127.0.0.1:4200',
      canonicalOrigin: origin,
      s0Epoch: null,
      templateId: null,
    }
    const lanes = (fork: RuntimeForkDial) =>
      roundPlaneLanesOf(core, origin, { kind: 'fork', role: 'probe', fork })
    assert.equal(forkIsolatedPlaneOf(good).kind, 'fork_isolated_plane')
    assert.deepEqual(lanes(good), {
      ...{ lane: good.loopbackOrigin, domain: [good.loopbackOrigin], forkId: 'f' },
    })
    const shared = { lane: origin, domain: [origin, sibling].sort(), forkId: null }
    assert.deepEqual(roundPlaneLanesOf(core, origin, CANONICAL_DIAL), shared)
    for (const bad of [
      { ...good, forkId: '' },
      { ...good, loopbackOrigin: origin },
      { ...good, loopbackOrigin: 'not an origin' },
      { ...good, loopbackOrigin: sibling }, // an approved target origin isolates nothing
      { ...good, canonicalOrigin: sibling }, // the fork does not serve this hop's origin
    ])
      assert.deepEqual(lanes(bad), shared, JSON.stringify(bad))
  })
})

describe('whole-lab scope read', () => {
  it('reads a row the app wrote on its own between two reads (no host hop to invalidate on)', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'p47-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const file = join(dir, 'fork.sqlite')
    const db = new DatabaseSync(file)
    t.after(() => db.close())
    db.exec(
      `CREATE TABLE notes (id TEXT PRIMARY KEY, body TEXT); INSERT INTO notes VALUES ('n1', 'seed')`,
    )
    const port = bindLabDbSnapshotPort({
      exec: {
        run: async argv =>
          runFakeSqlite3Cli(argv, dir, (d, sql) => {
            return printedRows(d, sql)
          }),
        listSqliteFiles: noSqliteSearch,
        readSession: HERMETIC_READS,
      },
      connections: async () => ({
        conns: [{ engine: 'sqlite', container: 'lab-db', file }],
        gaps: [],
      }),
    })
    assert.ok(port.kind === 'bound')
    const keys = async () => {
      const read = await port.captureScope(AbortSignal.timeout(5_000))
      assert.ok(read.kind === 'complete', JSON.stringify(read))
      const { capture } = read.byPlant.get(0)!
      assert.ok(capture.kind === 'complete', JSON.stringify(capture))
      return capture.rows.map(r => r.pk).sort()
    }
    assert.deepEqual(await keys(), ['n1'])
    db.exec(`INSERT INTO notes VALUES ('n2', 'written by an app timer')`)
    assert.deepEqual(await keys(), ['n1', 'n2'])
  })
})
