/**
 * C93 M1 / SE-C93-08 (Rung-1, < 5s): per-worker broker identity of concurrent coding-swarm workers.
 *
 * - `withWorkerIdentity` stamps each pool worker's sends / proof / explore rounds with its own caller, and
 *   `workerAssignmentIdOf` mints distinct `${session}::w:${workerId}` assignments (the run session keeps its own id);
 * - the prove host threads a round's caller into its origin-lease acquisition and every round hop;
 * - over a real `RequestBroker` (seam send -> `live-egress` -> broker): two concurrent workers each stay within
 *   `MAX_JARS_PER_ASSIGNMENT` cookie-holding round jars and never trip `jar_budget_exhausted`, while the same traffic
 *   under the ONE shared session assignment does (negative control); the run-wide `persona_base` jar key stays shared;
 * - round leases open under each caller's worker, their hops re-enter as that worker, and
 *   `broker.quiesce.distinct_worker_buckets` counts >= 2 barrier worker buckets.
 *
 * Defensive QA verification only: benign in-process transport fixtures.
 */
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { Grant, PublicAddress } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest } from '../src/server/boundary/transport/broker-types.ts'
import { resolveJarKey } from '../src/server/boundary/transport/broker-jar.ts'
import type {
  RuntimeHttpRequest,
  RuntimeRoundCaller,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { createSeamRoundCustody } from '../src/server/engine/coding-swarm/seam-kernel-port.ts'
import {
  createSeamSend,
  type SeamBridgeState,
} from '../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import {
  withWorkerIdentity,
  workerAssignmentIdOf,
} from '../src/server/engine/coding-swarm/seam-worker-identity.ts'
import type { MinimalSwarmRuntime } from '../src/server/engine/coding-swarm/worker-loop.ts'
import type { V9Option7ExecutionSeam } from '../src/server/engine/index.ts'
import { toBrokerRequest, type V9EngineHttpRequest } from '../src/server/engine/live-egress.ts'
import { MAX_JARS_PER_ASSIGNMENT } from '../src/server/run-safety-budgets.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { OriginQuiesceBarrierRegistry } from '../src/server/boundary/transport/origin-quiesce-barrier.ts'
import {
  attestedPersonas,
  barrierQuiescePort,
  proveHostTestPorts,
} from './helpers/prove-host-test-ports.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

/** Direct kernel explore calls with no engine stop gate (auto-matrix proofs always admitted). */
const UNGATED_AUTO_MATRIX = { kind: 'ungated', reason: 'no_engine_stop_gate' } as const

const ORIGIN = 'https://app.worker-attribution.example'
const PUBLIC_ADDR: PublicAddress = { address: '93.184.216.34', family: 4 }
const RUN = 'run-c93-worker-id'
const SESSION = 'asg-session'
const cast = <T>(value: object): T => value as unknown as T
const LIVE = new AbortController().signal
const NO_REFUSED_WRITES = { refusedWrite: () => {} }
const worker = (workerId: string): RuntimeRoundCaller => ({
  kind: 'swarm_worker',
  workerId,
  signal: LIVE,
  sessionEnd: new AbortController().signal,
  refusedWrites: NO_REFUSED_WRITES,
})

const grant: Grant = {
  origin: ORIGIN,
  tier: 3,
  maxRpsPerOrigin: 10_000,
  allowLocalLab: false,
  canRead: o => o === ORIGIN,
  isStateChangeApproved: () => ({ kind: 'approved' as const }),
  audit: () => {},
  personas: new Map(),
}

/** A real broker whose wire answers every hop with a fresh session cookie (each round jar holds live custody). */
function seamHarness() {
  const events: string[] = []
  let served = 0
  const broker = new SealedRunBroker({
    resolve: async () => [PUBLIC_ADDR],
    transport: async () => ({
      status: 200,
      headers: { 'content-type': 'application/json', 'set-cookie': [`sid=s${++served}; Path=/`] },
      body: '{"ok":true}',
    }),
    storage: cast({ event: (_run: string | null, kind: string) => void events.push(kind) }),
  })
  const sent: BrokerHttpRequest[] = []
  const egress = cast<Parameters<typeof toBrokerRequest>[0]>({
    run: { id: RUN, scopeRevision: 1 },
    assignmentId: SESSION,
    grant,
    secrets: [],
  })
  const counters = new Map<string, number>()
  const st: SeamBridgeState = {
    runId: RUN,
    seam: cast<V9Option7ExecutionSeam>({
      hostRuntime: liveHostRuntime,
      storage: { event: () => {} },
      v9Transport: async (req: V9EngineHttpRequest) => {
        const { brokerReq } = toBrokerRequest(egress, req, () => {})
        sent.push(brokerReq)
        const res = await broker.executeHttp(brokerReq, grant, AbortSignal.timeout(4_000))
        return { status: res.status, exchangeId: `ex-${sent.length}`, headers: {}, bodyText: '' }
      },
      v9ProveRoundBroker: { workerId: SESSION, broker },
    }),
    counters,
    refusals: new Map(),
    visited: new Set(),
    bump: (name, delta = 1) => void counters.set(name, (counters.get(name) ?? 0) + delta),
  }
  const { proveSend } = createSeamSend(st, new Set(), () => {}, st.seam.v9Transport!)
  const rounds = createSeamRoundCustody(st, proveSend)
  const close = () => (broker.disposeRun(RUN), broker.closeTransport())
  return { broker, st, counters, sent, events, rounds, close }
}

/** `n` cookie-setting explore hops of `caller`, each in its own round jar (`explore:<tag>-<i>`), never released. */
function exploreHops(
  h: ReturnType<typeof seamHarness>,
  tag: string,
  n: number,
  caller: RuntimeRoundCaller | undefined,
) {
  return Array.from({ length: n }, (_, i) => {
    const req: RuntimeHttpRequest = {
      method: 'GET',
      url: `${ORIGIN}/api/items?i=${i}`,
      session: `explore:${tag}-${i}`,
      round: { kind: 'round', session: `explore:${tag}-${i}` },
      ...(caller ? { caller } : {}),
    }
    return h.rounds.send(
      'anonymous',
      { ...req, hopCustody: 'isolated_prove' },
      AbortSignal.timeout(4_000),
    )
  })
}

describe('C93 M1 per-worker assignment identity', () => {
  test('withWorkerIdentity stamps each worker caller; assignments are distinct per worker', async () => {
    const seen: Array<{ api: string; caller: RuntimeRoundCaller | undefined }> = []
    const rt = cast<MinimalSwarmRuntime>({
      broker: {
        send: async (_p: string, req: RuntimeHttpRequest) => (
          seen.push({ api: 'send', caller: req.caller }),
          { status: 200, headers: {}, body: '' }
        ),
        factLogCount: () => 0,
      },
      kernel: {
        runProofScript: async (input: { caller?: RuntimeRoundCaller }) => (
          seen.push({ api: 'prove', caller: input.caller }),
          { confirmed: false, oracle: 'x', round: 1 }
        ),
        runExploreScript: async (input: { caller?: RuntimeRoundCaller }) => (
          seen.push({ api: 'explore', caller: input.caller }),
          { exchanges: [] }
        ),
      },
    })
    const [a, b] = [
      withWorkerIdentity(rt, 'w-1', LIVE, LIVE, NO_REFUSED_WRITES),
      withWorkerIdentity(rt, 'w-2', LIVE, LIVE, NO_REFUSED_WRITES),
    ]
    await Promise.all([
      a.broker.send('anonymous', {
        method: 'GET',
        url: `${ORIGIN}/`,
        round: { kind: 'no_round', reason: 'test' },
      }),
      b.kernel.runProofScript({ oracle: 'x', script: '', caller: worker('forged') }),
      a.kernel.runExploreScript({ autoMatrix: UNGATED_AUTO_MATRIX, script: '' }),
    ])
    assert.deepEqual(seen, [
      { api: 'send', caller: worker('w-1') },
      { api: 'prove', caller: worker('w-2') }, // the host stamp wins over any caller-supplied value
      { api: 'explore', caller: worker('w-1') },
    ])
    const ids = ['w-1', 'w-2'].map(w => workerAssignmentIdOf(SESSION, worker(w)))
    assert.deepEqual(ids, [`${SESSION}::w:w-1`, `${SESSION}::w:w-2`])
    assert.equal(workerAssignmentIdOf(SESSION, { kind: 'run_session' }), SESSION)
    assert.equal(workerAssignmentIdOf(SESSION, undefined), SESSION)
  })

  test('the prove host threads a round caller into its lease acquisition and every round hop', async () => {
    const barrier = new OriginQuiesceBarrierRegistry(liveHostRuntime).forRun('prove-host-caller')
    const port = barrierQuiescePort(barrier, SESSION)
    if (port.kind !== 'bound') throw new Error('bound port expected')
    const acquired: RuntimeRoundCaller[] = []
    const hops: Array<RuntimeRoundCaller | undefined> = []
    const prove = createCodingProveHost({
      ...proveHostTestPorts(),
      runId: 'prove-host-caller',
      targetOrigin: ORIGIN,
      allowedOrigins: [ORIGIN],
      personas: attestedPersonas([]),
      originQuiesce: {
        ...port,
        acquire: (origin, signal, hold, caller) => (
          acquired.push(caller),
          port.acquire(origin, signal, hold, caller)
        ),
      },
      send: async (_persona, req) => (
        hops.push(req.caller),
        { status: 200, headers: {}, body: '{}' }
      ),
    })
    const script = `await kovo.http('anonymous', { method: 'POST', url: '/api/items', json: {} })`
    await prove.runProofScript({
      // An origin-bound claim (C100 M3): its hops hold the origin, so the lease acquisition is attributed too.
      oracle: 'query_differential',
      timeoutMs: 2_000,
      script,
      caller: worker('w-1'),
    })
    assert.ok(
      acquired.length >= 1 &&
        acquired.every(c => c.kind === 'swarm_worker' && c.workerId === 'w-1'),
    )
    assert.ok(hops.length >= 1, 'the round sent')
    assert.ok(
      hops.every(c => c?.kind === 'swarm_worker' && c.workerId === 'w-1'),
      JSON.stringify(hops),
    )

    hops.length = 0
    await prove.runExploreScript({ script, timeoutMs: 2_000, caller: worker('w-2') })
    assert.deepEqual(hops, [worker('w-2')])
    hops.length = 0
    await prove.runExploreScript({ script, timeoutMs: 2_000 })
    assert.deepEqual(hops, [{ kind: 'run_session' }], 'an unstamped round is the run session')
  })

  test('concurrent workers get their own jar budgets; the shared session assignment exhausts', async () => {
    const perWorker = MAX_JARS_PER_ASSIGNMENT - 1
    const h = seamHarness()
    try {
      const results = await Promise.allSettled([
        ...exploreHops(h, 'a', perWorker, worker('w-1')),
        ...exploreHops(h, 'b', perWorker, worker('w-2')),
      ])
      assert.ok(results.length >= 15, 'at least 15 cookie-setting worker requests')
      const failed = results.filter(r => r.status === 'rejected')
      assert.deepEqual(failed, [], 'no false jar_budget_exhausted across workers')
      assert.ok(!h.events.includes('broker.session_jar.budget_exhausted'))
      const assignments = new Set(h.sent.map(r => r.assignmentId))
      assert.deepEqual([...assignments].sort(), [`${SESSION}::w:w-1`, `${SESSION}::w:w-2`])
    } finally {
      h.close()
    }

    // Negative control: the same traffic under the ONE run-session assignment shares one budget and fails closed.
    const shared = seamHarness()
    try {
      const results = await Promise.allSettled([
        ...exploreHops(shared, 'a', perWorker, undefined),
        ...exploreHops(shared, 'b', perWorker, undefined),
      ])
      const exhausted = results.filter(
        r =>
          r.status === 'rejected' &&
          /jar_budget_exhausted/i.test(String(r.reason?.message ?? r.reason)),
      )
      assert.ok(exhausted.length > 0, 'a shared assignment trips the jar ceiling')
    } finally {
      shared.close()
    }
  })

  test('the baseline persona jar stays run-wide across worker assignments; round jars do not', () => {
    const [a, b] = ['w-1', 'w-2'].map(w => workerAssignmentIdOf(SESSION, worker(w)))
    const base = (assignmentId: string) =>
      resolveJarKey({ runId: RUN, assignmentId, persona: 'alice' })
    assert.equal(
      base(a!).jarKey,
      base(b!).jarKey,
      'persona_base is shared by every worker of the run',
    )
    assert.equal(base(a!).runScoped, true)
    const round = (assignmentId: string) =>
      resolveJarKey({ runId: RUN, assignmentId, persona: 'alice', session: 'r1:1' })
    assert.notEqual(
      round(a!).assignmentKey,
      round(b!).assignmentKey,
      'round jars budget per worker',
    )
  })

  test('round leases attribute to each worker; distinct_worker_buckets counts >= 2', async () => {
    const h = seamHarness()
    try {
      const quiesce = h.rounds.originQuiesce
      if (quiesce.kind !== 'bound') throw new Error('bound port expected')
      const signal = AbortSignal.timeout(4_000)
      for (const w of ['w-1', 'w-2']) {
        const leaseToken = await quiesce.acquire(ORIGIN, signal, 'exclusive_prove', worker(w))
        const post = { method: 'POST', url: `${ORIGIN}/api/items`, body: '{}', session: `r1:${w}` }
        await h.rounds.send(
          'anonymous',
          {
            ...post,
            leaseToken,
            hopCustody: 'isolated_prove',
            round: { kind: 'no_round', reason: 'test' },
          },
          signal,
        )
        assert.equal(
          h.sent.at(-1)?.assignmentId,
          `${SESSION}::w:${w}`,
          'the hop re-enters as its worker',
        )
        assert.equal(h.sent.at(-1)?.leaseToken, leaseToken)
        quiesce.release(leaseToken, 'round_end')
        h.rounds.endSession(`r1:${w}`)
      }
      // A token this seam never granted is counted and presented under the session (the barrier refuses it).
      await assert.rejects(
        h.rounds.send(
          'anonymous',
          {
            method: 'GET',
            url: `${ORIGIN}/x`,
            leaseToken: 'forged',
            hopCustody: 'isolated_prove',
            round: { kind: 'no_round', reason: 'test' },
          },
          signal,
        ),
      )
      assert.equal(h.counters.get('kernel.round_lease_unattributed'), 1)

      const buckets = Object.keys(h.broker.quiesceTelemetry(RUN).workers).sort()
      assert.deepEqual(buckets, [`${SESSION}::w:w-1`, `${SESSION}::w:w-2`])
      h.rounds.reportQuiesceTelemetry()
      assert.ok((h.counters.get('broker.quiesce.distinct_worker_buckets') ?? 0) >= 2)
    } finally {
      h.close()
    }
  })
})
