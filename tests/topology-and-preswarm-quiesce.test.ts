/**
 * C47-MWPI W1-S5 (Rung-1, < 5s): live-seam topology + prove-round quiesce custody.
 *
 * - SE-01: the seam's `concurrencyTopology` (operator `workerConcurrencyOverride` -> `explicitOverride`) reaches the
 *   engine config (the Root orchestrator resolves it through `resolveMaxSubWorkers`).
 * - Prove rounds: the seam's prove-host quiesce port acquires an `EXCLUSIVE_PROVE` lease on the run broker; every hop
 *   carrying the round's `leaseToken` forwards `workerId` + token through `seam-runtime-assembly` -> `live-egress` ->
 *   `RequestBroker`, a foreign mutation waits out the hold, explore hops hold nothing, the port's `release` closes the
 *   window and the real `endSession` releases the round's broker session jar.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { setImmediate as tick } from 'node:timers/promises'
import { after, test } from 'node:test'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import type { RequestBroker } from '../src/server/boundary/transport/broker.ts'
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
import { sessionSeamRunFields } from '../src/server/orchestration/run-session-turn-sources.ts'
import type { RunSession } from '../src/server/orchestration/run-session.ts'
import type { Run } from '../src/server/store.ts'
import type { ProveExchangeStamper } from '../src/server/verify/coding-prove/prove-exchange-custody.ts'
import { brokerRunStateCounts } from './helpers/broker-run-state.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { NO_FRONTIER_STORE, ZERO_SEAM_METRICS } from './helpers/seam-test-factory.ts'
import { SOURCE_REPO_DIR } from './helpers/source-repo.ts'
import { valueOf } from './helpers/result-arms.ts'
import { ok as served } from '../src/server/core/fx/result.ts'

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
  isStateChangeApproved: () => ({ kind: 'approved' as const }),
  audit: () => {},
  personas: new Map(),
}

/** A broker whose wire answers every hop with a session cookie, logging `METHOD path`. */
function wireBroker(wire: string[]): RequestBroker {
  return new SealedRunBroker({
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
  hopCustody: 'host_choreography',
  egress: { plane: 'script_http', roundId: null },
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
    hostRuntime: liveHostRuntime,
    v9FsSentinel: { kind: 'host_local_tmp', reason: 'loopback_fixture' },
    frontierStore: NO_FRONTIER_STORE,
    getMetrics: ZERO_SEAM_METRICS,
    storage: {
      event: () => {},
      run: (id: string) => ({ id, approvedPersonaIds: [], budgetUsd: 5, spentUsd: 0 }),
    },
    v9Transport: async () => served({ status: 200, exchangeId: 'ex-1', headers: {}, bodyText: '' }),
    allowedOrigins: [ORIGIN],
    v9RepoDir: SOURCE_REPO_DIR,
    browser: null,
    swarmRuntime: {
      persistSwarmLead: () => {}, // no durable run board in this harness
      factLog: new HostFactLog(),
    },
    transcript: { directory: dir, sessionId: 'session-1' },
    concurrencyTopology: fields.concurrencyTopology,
  })
  const bridge = buildCodingSwarmRuntimeFromSeam(seam, { id: RUN })
  try {
    assert.deepEqual(bridge.config.concurrencyTopology, { explicitOverride: 3 })
  } finally {
    await bridge.close()
  }
})

test('prove rounds hold + re-enter an exclusive lease; release closes it, endSession the round jar', async t => {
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
    hostRuntime: liveHostRuntime,
    v9FsSentinel: { kind: 'host_local_tmp', reason: 'loopback_fixture' },
    frontierStore: NO_FRONTIER_STORE,
    getMetrics: ZERO_SEAM_METRICS,
    storage: { event: () => {} },
    v9Transport: async (req: V9EngineHttpRequest) => {
      const { brokerReq } = toBrokerRequest(egress, req, () => {})
      sentReqs.push(brokerReq)
      const res = await broker.executeHttp(brokerReq, grant, AbortSignal.timeout(4_000))
      return served({
        ...{ status: res.status, exchangeId: `ex-${sentReqs.length}` },
        ...{ headers: {}, bodyText: '' },
      })
    },
    v9ProveRoundBroker: { workerId: ASSIGNMENT, broker },
  })
  const { proveSend } = createSeamSend(st, new Set(), () => {}, st.seam.v9Transport!)
  const rounds = createSeamRoundCustody(st, proveSend)
  const quiesce = rounds.originQuiesce
  assert.equal(quiesce.kind, 'bound')
  if (quiesce.kind !== 'bound') return
  const signal = AbortSignal.timeout(4_000)
  const custody = cast<ProveExchangeStamper>(() => undefined)
  const leaseToken = valueOf(
    await quiesce.acquire(ORIGIN, signal, 'exclusive_prove', { kind: 'run_session' }),
  )
  const post = {
    method: 'POST',
    url: `${ORIGIN}/api/items`,
    body: '{}',
    session: 'r1:1',
    hopCustody: 'isolated_prove' as const,
  }

  await rounds.send(
    'anonymous',
    { ...post, leaseToken, round: { kind: 'no_round', reason: 'test' } },
    signal,
    custody,
  )
  // A non-custody hop of the same round (settlement / `afterEach`) re-enters the SAME hold.
  await rounds.send(
    'anonymous',
    {
      round: { kind: 'no_round', reason: 'test' },
      method: 'DELETE',
      url: `${ORIGIN}/api/items/1`,
      session: 'r1:1',
      leaseToken,
      hopCustody: 'isolated_prove',
    },
    signal,
  )
  const [first, second] = sentReqs
  assert.equal(first?.leaseToken, leaseToken, 'the proof hop carries its explicit lease token')
  assert.equal(second?.leaseToken, leaseToken)
  assert.equal(first.assignmentId, ASSIGNMENT)
  assert.ok(brokerRunStateCounts(broker, RUN).sessionJars >= 1, 'the round minted its session jar')

  // A foreign worker's mutation waits out the round's exclusive hold.
  const foreign = broker.executeHttp(foreignPatch('w-foreign'), grant, AbortSignal.timeout(4_000))
  await tick()
  await tick()
  assert.equal(wire.filter(w => w.startsWith('PATCH')).length, 0, 'foreign mutation held')

  const window = valueOf(quiesce.release(leaseToken, 'round_end'))
  assert.equal(window.ownMutatingExchanges, 2)
  assert.equal(window.uncertainEpoch, false, 'a drained round retires nothing')
  rounds.endSession('r1:1')
  await foreign
  assert.equal(wire.filter(w => w.startsWith('PATCH')).length, 1)
  assert.equal(st.counters.get('kernel.round_session_jars_released'), 1)
  assert.equal(brokerRunStateCounts(broker, RUN).sessionJars, 0, 'round jar disposed at round end')

  // Explore hops carry no custody: no hold, no lease token.
  await rounds.send(
    'anonymous',
    { ...post, session: 'explore:2', round: { kind: 'no_round', reason: 'test' } },
    signal,
  )
  assert.equal(sentReqs.at(-1)?.leaseToken, undefined)
  rounds.endSession('explore:2')
  assert.equal(brokerRunStateCounts(broker, RUN).sessionJars, 0)
})

test('a seam without the round broker port is counted, never a silent hold', () => {
  const st = stateOf({ storage: { event: () => {} } })
  const rounds = createSeamRoundCustody(st, async () => ({ status: 200, headers: {}, body: '' }))
  rounds.endSession('r1:1')
  assert.equal(rounds.originQuiesce.kind, 'unavailable')
  assert.equal(st.counters.get('kernel.round_custody_unbound'), 1)
  assert.equal(st.counters.get('kernel.round_session_unreleased'), 1)
})
