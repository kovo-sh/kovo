/**
 * Runtime contracts of the swarm, discovery and the judge buffer: each broken host state trips its contract in the
 * run's scope, a breach inside a worker session or a parser thread reaches the run, and healthy paths stay clean.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'

import {
  ContractViolationError,
  createContractScope,
  withContractScope,
  type ContractScope,
} from '../src/server/core/contracts/index.ts'
import { openParsePool, runWorker } from '../src/server/discovery/code-graph/builder.ts'
import { routeTemplateOf } from '../src/server/discovery/route-ir/declared-spec-routes.ts'
import type { RouteGuardIRRecord } from '../src/server/discovery/route-ir/types.ts'
import { buildStage1StructuralIndex } from '../src/server/discovery/stage1-structural-index.ts'
import { stageCodeGraph } from '../src/server/engine/coding-swarm/code-graph-plane.ts'
import {
  RootOrchestrator,
  type RootOrchestrationHost,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { stoppedWorkerHoldsNoClaim } from '../src/server/engine/coding-swarm/swarm-contracts.ts'
import { SwarmWorkerPool } from '../src/server/engine/coding-swarm/swarm-worker-loop.ts'
import { RefusedWriteFrontier } from '../src/server/engine/coding-swarm/refused-write-lead.ts'
import {
  createSwarmRunLedger,
  type MinimalSwarmRuntime,
  type SwarmLlmPort,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import type { ContextMessage } from '../src/server/engine/engine-contracts.ts'
import { createKvPrefixGuard } from '../src/server/engine/live-turn-kv-prefix.ts'
import { UNRECORDED_TURN0 } from '../src/server/observability/turn0-timeline.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import { promiseHooksActive } from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import type { RoundExecutionResult } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { openJudgeBuffer } from '../src/server/verify/coding-prove/projector/judge-buffer.ts'
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import { testKernelPort } from './helpers/kernel-port-test-factory.ts'
import { emptySurfaceHost } from './helpers/root-surface-host.ts'
import { FINISHED, boardLeadHost, factBoundBoard } from './helpers/swarm-board-test-factory.ts'
import { liveRuntimeAtWall } from './helpers/virtual-host-runtime.ts'

const enforce = () => createContractScope({ kind: 'enforce', expectDiagnostics: [] })
const tripsOf = (scope: ContractScope) => scope.trips().map(t => [t.first.id, t.count])

/** `run` breaks the contract `id`: recorded in the scope, then thrown. */
function assertTrips(id: string, run: () => unknown): ContractScope {
  const scope = enforce()
  withContractScope(scope, () => assert.throws(run, ContractViolationError))
  assert.deepEqual(tripsOf(scope), [[id, 1]])
  return scope
}

const dirs: string[] = []
const tmp = (): string => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-w2c-'))
  dirs.push(dir)
  return dir
}
after(() => {
  for (const dir of dirs) rmSync(dir, { recursive: true, force: true })
})

describe('KV prefix', () => {
  const sys: ContextMessage = { role: 'system', content: 'rules' }

  it('absorbed drift and a re-frozen head stay clean', () => {
    const scope = enforce()
    withContractScope(scope, () => {
      const guard = createKvPrefixGuard()
      guard.apply('k', 0, [sys, { role: 'user', content: 'v1' }])
      guard.apply('k', 1, [sys, { role: 'user', content: 'v2' }])
      guard.apply('k', 2, [sys, { role: 'assistant', content: 'v2' }])
      assert.equal(guard.telemetry().kvPrefixMutations, 1, 'the re-freeze is counted, not a breach')
    })
    scope.assertClean()
  })

  it('a head that changes between the freeze and the send trips', () => {
    let reads = 0
    const unstable: ContextMessage = {
      role: 'user',
      get content() {
        return `v${++reads}`
      },
    }
    const guard = createKvPrefixGuard()
    assertTrips('engine.kv.frozen_head_sent', () => guard.apply('k', 0, [sys, unstable]))
    assert.equal(guard.telemetry().kvPrefixStable, false)
  })
})

describe('board leads', () => {
  it('a host step naming a lead the board does not hold trips', () => {
    const { board } = factBoundBoard()
    assertTrips('engine.board.lead_on_board', () => board.leads.bindWireFact(7, 'principal_split'))
    const { seq } = board.postLead('w1', 'src', 'owner check skipped', {
      kind: 'model_authored',
    }).event
    assertTrips('engine.board.lead_on_board', () =>
      board.leads.attachRoute(seq, 'w1', () => ({ seq: 99 })),
    )
  })

  it('a stopped worker that still holds a claim trips; its board stop event releases it', () => {
    const { board } = factBoundBoard()
    const { seq } = board.postLead('w1', 'src', 'owner check skipped', {
      kind: 'model_authored',
    }).event
    board.leads.claim(seq, 'w2', boardLeadHost())
    const check = () => stoppedWorkerHoldsNoClaim(board.leads.rows(), 'w2')
    const scope = assertTrips('engine.board.lead_claim_conservation', check)
    assert.deepEqual(scope.trips()[0]?.first.facts, { held: 1, first: seq })
    stoppedWorkerHoldsNoClaim(board.leads.rows(), 'w3')
    board.recordWorkerLifecycle('w2', { phase: 'stopped', cause: FINISHED })
    check()
  })
})

/** A Root over the real board; `state` is what its worker pool reports. */
function rootHarness(maxChildren: number) {
  const board = new SwarmBoard(() => assert.fail('no truncation expected'))
  const state = { finders: 0, provers: 0, uncollected: 0, onCounter: (_name: string): void => {} }
  const host: RootOrchestrationHost = {
    launch: spec => void (spec.mode === 'prover' ? state.provers++ : state.finders++),
    isRunning: () => false,
    stopWorker: () => 'not_running',
    activeChildren: () => state.finders + state.provers,
    activeModes: () => ({ finder: state.finders, prover: state.provers }),
    uncollectedReports: () => state.uncollected,
    waitForWorkers: async () => ({ text: '{}', reports: 0, openLeads: 0 }),
    provesRun: () => ({ authz: 0, nonAuthz: 0 }),
    confirmed: () => ({ authz: 0, nonAuthz: 0 }),
    unresolvedTransportErrorProves: () => 0,
    repeatedRejectClasses: () => [],
    proveRejects: () => ({
      split: { notApplicable: 0, noRound: 0, hostUnarmed: 0, kernelOpen: 0, transient: 0 },
    }),
    forbiddenShare: () => ({ forbidden: 0, sends: 0 }),
    authenticatedPersonaSends: () => [],
    personaExchanges: () => [],
    ...emptySurfaceHost(),
    spendUsd: () => 0,
    elapsedSec: () => 1,
    counter: name => state.onCounter(name),
  }
  const root = new RootOrchestrator({
    cfg: {
      budgetUsd: 20,
      concurrencyTopology: { explicitOverride: maxChildren },
      deadlineMs: undefined,
    },
    ...{ board, host, rootId: 'root', leadPacket: () => null, now: () => 0 },
    hostMemory: { memAvailableBytes: 64 * 1024 ** 3, standbyReserveBytes: 0 },
  })
  const finish = () => {
    const args = JSON.stringify({ disposition: 'inconclusive', summary: 'done' })
    return root.dispatch({
      id: 'c',
      type: 'function',
      function: { name: 'finish_scan', arguments: args },
    })
  }
  return { board, root, state, finish }
}

describe('Root orchestration', () => {
  it('leads waiting behind finders are recorded once per episode, never thrown', () => {
    const { board, root, state } = rootHarness(2)
    const scope = enforce()
    withContractScope(scope, () => {
      board.postLead('w9', 'src', 'first', { kind: 'model_authored' })
      root.dispatchQueued()
      scope.assertClean()
      Object.assign(state, { finders: 2, provers: 0 })
      board.postLead('w9', 'src', 'second', { kind: 'model_authored' })
      root.dispatchQueued()
      root.dispatchQueued()
      assert.deepEqual(tripsOf(scope), [['engine.swarm.prover_starved_with_open_leads', 1]])
      state.finders = 0
      root.dispatchQueued()
      assert.equal(state.provers, 1, 'the freed slot still starts the waiting prover')
      Object.assign(state, { finders: 2, provers: 0 })
      board.postLead('w9', 'src', 'third', { kind: 'model_authored' })
      root.dispatchQueued()
    })
    const [trip] = scope.trips()
    assert.deepEqual([trip?.first.severity, trip?.count], ['diagnostic', 2])
    assert.deepEqual(trip?.first.facts, { queued: 1, finders: 2 })
  })

  it('a finish accepted over an undelivered report trips; a drained one is clean', async () => {
    const clean = rootHarness(2)
    const healthy = enforce()
    const out = await withContractScope(healthy, () => clean.finish())
    assert.equal(out.kind, 'finished')
    healthy.assertClean()

    const { root, state, finish } = rootHarness(2)
    // The report appears between the hold check and the acceptance.
    state.onCounter = name => {
      if (name === 'root.finish.facts_plane_unbound') state.uncollected = 1
    }
    const scope = enforce()
    await assert.rejects(withContractScope(scope, finish), ContractViolationError)
    assert.deepEqual(tripsOf(scope), [['engine.swarm.finish_scan_drain_conservation', 1]])
    assert.equal(root.disposition, null, 'the finish is not accepted')
  })

  it('a child a queued wake would start never slips under an accepted finish', async () => {
    const { board, root, state, finish } = rootHarness(2)
    const scope = enforce()
    const out = await withContractScope(scope, () => {
      board.postLead('w9', 'src', 'late lead', { kind: 'model_authored' })
      queueMicrotask(() => root.dispatchQueued())
      return finish()
    })
    assert.equal(out.kind, 'finished')
    assert.equal(state.provers, 0)
    scope.assertClean()
  })
})

describe('worker sessions', () => {
  it('a soundness breach in a prove round fails the run, not only the call the model reads', async () => {
    const TARGET = 'http://app.test'
    const { board } = factBoundBoard()
    const failures: unknown[] = []
    const counters: string[] = []
    const rt: MinimalSwarmRuntime = {
      ...inertScanRuntimePorts(),
      hostRuntime: liveRuntimeAtWall(() => 0),
      allowedOrigins: [TARGET],
      personas: [{ id: 'alice', authenticated: true, tenant: null, role: null }],
      broker: { send: async () => assert.fail('no send expected'), factLogCount: () => 0 },
      kernel: testKernelPort({
        listOracles: () => ['bola'],
        runProofScript: async () => {
          const port = { kernel: createKernel(), kernelSnapshots: UNBOUND, onCounter: () => {} }
          const unbacked = { confirmed: true, reasonCode: 'x' } as unknown as RoundExecutionResult
          openJudgeBuffer(port).seal(unbacked)
          return assert.fail('an unbacked confirmation was sealed')
        },
      }),
      vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
      surface: { read: () => null },
      repo: null,
      sandbox: { execBash: async () => assert.fail('no shell expected') },
      transcript: { recordTurn: () => {}, flush: async () => {} },
      telemetry: {
        recordEvent: () => undefined,
        recordCounter: name => void counters.push(name),
        spendUsd: () => 0,
        elapsedSec: () => 0,
      },
    }
    let turns = 0
    const command = "kovo-run <<'EOF'\nawait kovo.prove('bola', async () => {})\nEOF"
    const llm: SwarmLlmPort = {
      model: 'mock',
      calls: () => turns,
      spendUsd: () => 0,
      complete: async () => {
        turns += 1
        const call = { name: 'bash', arguments: JSON.stringify({ command }) }
        return {
          text: '',
          toolCalls: [{ id: `c${turns}`, type: 'function', function: call }],
          finishReason: 'tool_calls',
          usage: { inputTokens: 1, cachedInputTokens: 0, outputTokens: 1, costUsd: 0 },
          model: 'mock',
        }
      },
    }
    const pool = new SwarmWorkerPool({
      rt,
      llm,
      board,
      refusedWrites: new RefusedWriteFrontier(),
      ledger: createSwarmRunLedger(),
      target: TARGET,
      sessionPrefix: 's',
      signal: new AbortController().signal,
      admitTurn: () => true,
      budgetUsd: 1,
      deadlineMs: () => null,
      contextWindow: 64_000,
      toolOutputMaxBytes: 16_384,
      scratchRoot: tmp(),
      counter: () => {},
      failRun: err => void failures.push(err),
      wakeDispatch: () => {},
    })
    const lead = { origin: null, route: null, oracle: null }
    const scope = enforce()
    await withContractScope(scope, async () => {
      pool.launch({
        ...{ workerId: 'w1', area: 'src', mode: 'finder', brief: 'b', lead },
        start: { by: 'root', toolCallId: 'call_1', lead: null },
      })
      await pool.drain()
    })
    assert.equal(turns, 1, 'the session ends on the turn that hit the breach')
    assert.ok(counters.includes('coding_swarm_minimal.prove.error'))
    assert.deepEqual(tripsOf(scope), [['verify.prove.pre_kernel_never_confirmed', 1]])
    assert.equal(failures.length, 1)
    assert.ok(failures[0] instanceof ContractViolationError)
    pool.dispose()
  })
})

const UNBOUND = { kind: 'unavailable', reason: 'test_live' } as const

describe('discovery', () => {
  const record = (path: string, line: number): RouteGuardIRRecord => ({
    opKey: `http:GET ${path}`,
    protocol: 'http',
    framework: 'openapi',
    method: 'GET',
    pathTemplate: routeTemplateOf(path),
    multiplex: { kind: 'none' },
    rawPath: path,
    mounts: [{ kind: 'relative', basePrefix: '' }],
    sourceFile: 'spec.json',
    line,
    mountChain: [],
    security: { kind: 'undeclared' },
    paramSlots: [],
    handler: undefined,
    provenance: 'proven',
    confidence: 1,
  })

  it('a repeated structural-index row trips; one operation declared twice does not', () => {
    const scope = enforce()
    withContractScope(scope, () =>
      buildStage1StructuralIndex({
        declaredRoutes: [record('/a', 9), record('/a', 2)],
        runtimeRoutes: [],
      }),
    )
    scope.assertClean()
    const declaredRoutes = [record('/a', 2), record('/b', 5), record('/a', 2)]
    assertTrips('discovery.structural_index.sorted_unique_bijection', () =>
      buildStage1StructuralIndex({ declaredRoutes, runtimeRoutes: [] }),
    )
  })

  it('a trip in a real parser thread reaches the run scope and fails the build of its shard', async () => {
    const scope = enforce()
    // An empty shard settles no file: the builder would restart it forever.
    const pool = withContractScope(scope, openParsePool)
    await assert.rejects(runWorker([], pool), ContractViolationError)
    assert.deepEqual(tripsOf(scope), [['discovery.code_graph.worker_shard_conserved', 1]])
    assert.deepEqual(scope.trips()[0]?.first.facts, { settled: 0, given: 0 })
    assert.deepEqual([pool.conserved, pool.live.size], [0, 0])
  })

  it('a staged graph counts its conserved shards and trips nothing', async () => {
    const [root, plane] = [tmp(), tmp()]
    mkdirSync(join(root, 'src'))
    writeFileSync(join(root, 'src', 'a.ts'), 'export const a = () => 1\n')
    const counts = new Map<string, number>()
    const scope = enforce()
    await withContractScope(scope, async () => {
      const bump = (name: string, n = 1) => void counts.set(name, (counts.get(name) ?? 0) + n)
      await stageCodeGraph(root, plane, bump, new AbortController().signal, UNRECORDED_TURN0)
      assert.equal(await promiseHooksActive(), false)
    })
    assert.equal(counts.get('surface.code_graph.worker_shards_conserved'), 1)
    scope.assertClean()
  })
})
