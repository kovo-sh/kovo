/**
 * C47-MWPI W1-S5 (Rung-1, < 5s): live-seam topology + prove-round quiesce custody.
 *
 * - SE-01: the seam's `concurrencyTopology` (operator `workerConcurrencyOverride` -> `explicitOverride`) reaches the
 *   engine config and the bridge counts `coding_swarm.concurrency_topology_resolved`.
 * - Prove rounds: a custody-stamped hop holds an `EXCLUSIVE_PROVE` lease on the run broker; every hop of that round
 *   session carries `workerId` + `leaseToken` through `seam-runtime-assembly` -> `live-egress` -> `RequestBroker`, a
 *   foreign mutation waits out the hold, explore hops hold nothing, and the real `endSession` releases the lease AND
 *   the round's broker session jar.
 * - `pre_swarm`: the pre-swarm session view's broker hops enter the barrier as worker `pre_swarm` (gated by a foreign
 *   exclusive hold like any other worker).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { setImmediate as tick } from 'node:timers/promises'
import { after, test } from 'node:test'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant, PublicAddress } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest } from '../src/server/boundary/transport/broker-types.ts'
import { buildCodingSwarmRuntimeFromSeam } from '../src/server/engine/coding-swarm/index.ts'
import { createSeamRoundCustody } from '../src/server/engine/coding-swarm/seam-kernel-port.ts'
import {
  createSeamSend,
  type SeamBridgeState,
} from '../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import type { V9Option7ExecutionSeam } from '../src/server/engine/index.ts'
import { toBrokerRequest, type V9EngineHttpRequest } from '../src/server/engine/live-egress.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  PRE_SWARM_QUIESCE_WORKER,
  preSwarmQuiesceSession,
  sessionSeamRunFields,
} from '../src/server/orchestration/run-session-turn-sources.ts'
import type { RunSession } from '../src/server/orchestration/run-session.ts'
import type { Run } from '../src/server/store.ts'
import type { ProveExchangeStamper } from '../src/server/verify/coding-prove/prove-exchange-custody.ts'

const ORIGIN = 'https://app.topology-quiesce.example'
const PUBLIC_ADDR: PublicAddress = { address: '93.184.216.34', family: 4 }
const RUN = 'run-w1s5'
const ASSIGNMENT = 'asg-swarm'
const cast = <T>(value: object): T => value as unknown as T
const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

const grant: Grant = {
  origin: ORIGIN,
  tier: 3,
  maxRpsPerOrigin: 100,
  allowLocalLab: false,
  canRead: o => o === ORIGIN,
  isStateChangeApproved: () => true,
  audit: () => {},
  personas: new Map(),
}

/** A broker whose wire answers every hop with a session cookie, logging `METHOD path`. */
function wireBroker(wire: string[]): RequestBroker {
  return new RequestBroker({
    resolve: async () => [PUBLIC_ADDR],
    transport: async (url, _address, _signal, options) => {
      wire.push(`${options?.method} ${url.pathname}`)
      return {
        status: 200,
        headers: { 'content-type': 'application/json', 'set-cookie': ['sid=round-cookie; Path=/'] },
        body: '{"ok":true}',
      }
    },
  })
}

const foreignPatch = (assignmentId: string): BrokerHttpRequest => ({
  origin: ORIGIN,
  method: 'PATCH',
  pathAndQuery: '/api/items/1',
  headers: { 'content-type': 'application/json' },
  body: '{"note":"foreign"}',
  runId: RUN,
  assignmentId,
})

function stateOf(seam: object): SeamBridgeState {
  const counters = new Map<string, number>()
  return {
    runId: RUN,
    seam: cast<V9Option7ExecutionSeam>(seam),
    counters,
    refusals: new Map(),
    visited: new Set(),
    bump: (name, delta = 1) => void counters.set(name, (counters.get(name) ?? 0) + delta),
  }
}

test('SE-01: the seam topology reaches the engine config and is counted', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'w1s5-topology-'))
  dirs.push(dir)
  const fields = sessionSeamRunFields(
    cast<Pick<RunSession, 'graph' | 'assignment'>>({
      graph: { broker: {} },
      assignment: { id: ASSIGNMENT },
    }),
    { approvedHosts: () => 1, mountedRepos: () => 0, explicitOverride: 3 },
  )
  assert.deepEqual(fields.concurrencyTopology, { explicitOverride: 3 })
  assert.equal(fields.v9ProveRoundBroker?.workerId, ASSIGNMENT)
  const seam = cast<V9Option7ExecutionSeam>({
    storage: {
      event: () => {},
      listEndpoints: () => [],
      run: (id: string) => ({ id, approvedPersonaIds: [], budgetUsd: 5, spentUsd: 0 }),
    },
    v9Transport: async () => ({ status: 200, exchangeId: 'ex-1', headers: {}, bodyText: '' }),
    allowedOrigins: [ORIGIN],
    hostRolePremises: [],
    browser: null,
    swarmRuntime: {
      factLog: new HostFactLog(),
      verifyFinding: async () => ({ verified: false }),
    },
    transcript: { directory: dir, sessionId: 'session-1' },
    concurrencyTopology: fields.concurrencyTopology,
  })
  const bridge = buildCodingSwarmRuntimeFromSeam(seam, { id: RUN })
  try {
    assert.deepEqual(bridge.config.concurrencyTopology, { explicitOverride: 3 })
    const counters = bridge.snapshot().counters
    assert.ok((counters['coding_swarm.concurrency_topology_resolved'] ?? 0) > 0)
    assert.equal(counters['coding_swarm.concurrency_topology.explicit_override'], 1)
  } finally {
    await bridge.close()
  }
})

test('prove rounds hold + re-enter an exclusive lease; endSession releases the lease and the round jar', async t => {
  const wire: string[] = []
  const broker = wireBroker(wire)
  t.after(() => (broker.disposeRun(RUN), broker.closeTransport()))
  const sentReqs: BrokerHttpRequest[] = []
  const egress = cast<Parameters<typeof toBrokerRequest>[0]>({
    run: { id: RUN, scopeRevision: 1 },
    assignmentId: ASSIGNMENT,
    grant,
    secrets: [],
  })
  const st = stateOf({
    storage: { event: () => {} },
    v9Transport: async (req: V9EngineHttpRequest) => {
      const { brokerReq } = toBrokerRequest(egress, req, () => {})
      sentReqs.push(brokerReq)
      const res = await broker.executeHttp(brokerReq, grant, AbortSignal.timeout(4_000))
      return { status: res.status, exchangeId: `ex-${sentReqs.length}`, headers: {}, bodyText: '' }
    },
    v9ProveRoundBroker: { workerId: ASSIGNMENT, broker },
  })
  const { proveSend } = createSeamSend(st, new Set(), () => {})
  const rounds = createSeamRoundCustody(st, proveSend)
  const signal = AbortSignal.timeout(4_000)
  const custody = cast<ProveExchangeStamper>(() => undefined)
  const post = { method: 'POST', url: `${ORIGIN}/api/items`, body: '{}', session: 'r1:1' }

  await rounds.send('anonymous', post, signal, custody)
  // A non-custody hop of the same round session (settlement / `kovo.defer`) re-enters the SAME hold.
  await rounds.send(
    'anonymous',
    { method: 'DELETE', url: `${ORIGIN}/api/items/1`, session: 'r1:1' },
    signal,
  )
  const [first, second] = sentReqs
  assert.ok(first?.leaseToken, 'the proof hop carries its explicit lease token')
  assert.equal(second?.leaseToken, first.leaseToken)
  assert.equal(first.assignmentId, ASSIGNMENT)
  assert.equal(st.counters.get('kernel.round_lease_requested'), 1)
  assert.ok(broker.getRunStateCounts(RUN).sessionJars >= 1, 'the round minted its session jar')

  // A foreign worker's mutation waits out the round's exclusive hold.
  const foreign = broker.executeHttp(foreignPatch('w-foreign'), grant, AbortSignal.timeout(4_000))
  await tick()
  await tick()
  assert.equal(wire.filter(w => w.startsWith('PATCH')).length, 0, 'foreign mutation held')

  rounds.endSession('r1:1')
  await foreign
  assert.equal(wire.filter(w => w.startsWith('PATCH')).length, 1)
  assert.equal(st.counters.get('kernel.round_lease_released'), 1)
  assert.equal(st.counters.get('kernel.round_session_jars_released'), 1)
  assert.equal(broker.getRunStateCounts(RUN).sessionJars, 0, 'round jar disposed at round end')

  // Explore hops carry no custody: no hold, no lease token.
  await rounds.send('anonymous', { ...post, session: 'explore:2' }, signal)
  assert.equal(sentReqs.at(-1)?.leaseToken, undefined)
  assert.equal(st.counters.get('kernel.round_lease_requested'), 1)
  rounds.endSession('explore:2')
  assert.equal(broker.getRunStateCounts(RUN).sessionJars, 0)
})

test('a seam without the round broker port is counted, never a silent hold', () => {
  const st = stateOf({ storage: { event: () => {} } })
  const rounds = createSeamRoundCustody(st, async () => ({ status: 200, headers: {}, body: '' }))
  rounds.endSession('r1:1')
  assert.equal(st.counters.get('kernel.round_custody_unbound'), 1)
  assert.equal(st.counters.get('kernel.round_session_unreleased'), 1)
})

test('the seam kernel port binds the real round disposal (NO_SESSION_JARS deleted)', () => {
  const source = readFileSync('src/server/engine/coding-swarm/seam-kernel-port.ts', 'utf8')
  assert.doesNotMatch(source, /NO_SESSION_JARS/)
  assert.match(source, /endSession: rounds\.endSession/)
})

test('pre_swarm hops enter the barrier as their own worker and wait out a foreign exclusive hold', async t => {
  const wire: string[] = []
  const broker = wireBroker(wire)
  t.after(() => (broker.disposeRun(RUN), broker.closeTransport()))
  const run = cast<Run>({ id: RUN })
  const session = cast<RunSession>({ run, graph: { broker }, assignment: { id: ASSIGNMENT } })
  const view = preSwarmQuiesceSession(session)
  assert.equal(view.run, run, 'the view delegates to the live session')
  assert.notEqual(view.graph.broker, broker)
  assert.equal(
    view.graph.broker.getRunStateCounts(RUN).sessionJars,
    0,
    'other members pass through',
  )

  const leaseToken = await broker.acquireQuiesceLease(
    { runId: RUN, assignmentId: 'seam-prove', origin: ORIGIN },
    null,
  )
  const gated = view.graph.broker.executeHttp(
    foreignPatch(ASSIGNMENT),
    grant,
    AbortSignal.timeout(4_000),
  )
  await tick()
  await tick()
  assert.equal(wire.length, 0, 'pre_swarm mutation waits out the exclusive prove hold')
  broker.releaseQuiesceLease(RUN, leaseToken)
  const res = await gated
  assert.equal(res.status, 200)
  assert.equal(wire.length, 1)

  // The barrier rejects a token presented under another worker: the hop's identity IS `pre_swarm`.
  const preSwarmLease = await broker.acquireQuiesceLease(
    { runId: RUN, assignmentId: PRE_SWARM_QUIESCE_WORKER, origin: ORIGIN },
    null,
  )
  const reentered = await view.graph.broker.executeHttp(
    { ...foreignPatch(ASSIGNMENT), leaseToken: preSwarmLease },
    grant,
    AbortSignal.timeout(4_000),
  )
  assert.equal(reentered.originQuiesce?.leaseMode, 'exclusive')
  broker.releaseQuiesceLease(RUN, preSwarmLease)
})
