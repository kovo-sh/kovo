/**
 * Host-isolation M3 (`<5s`, `$0`): operator-configured disjoint tenant lanes on every swarm worker's caller.
 *   1. `createTenantLanePool` pairs the roster's tenants into floor(n / 2) disjoint lanes; overflow degrades to
 *      `shared_fallback` (no worker-count cap: 40 concurrent workers never throw), a settled lane is reusable.
 *   2. `withWorkerIdentity` stamps the lane on Round 0 (`runExploreScript`, broker sends) and Rounds 1-2
 *      (`runProofScript`) alike; `laneHopOf` classifies each hop's persona tenant against it.
 *   3. The real `SwarmWorkerPool`: every child's system prompt (static head + `Run facts` roster) is byte-identical,
 *      and only its opening brief carries `Your lane: X/Y`.
 *   4. A `WorkerSession` checkpoint reset re-opens with the same brief, so the lane line survives it.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'

import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import type {
  KernelExploreInput,
  ProofScriptInput,
  RuntimeHttpRequest,
  RuntimeRoundCaller,
  WorkerTenantLane,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { WorkerScratch } from '../src/server/engine/coding-swarm/run-artifacts.ts'
import {
  createTenantLanePool,
  laneHopOf,
  withWorkerIdentity,
  workerLaneBriefLine,
} from '../src/server/engine/coding-swarm/seam-worker-identity.ts'
import { RefusedWriteFrontier } from '../src/server/engine/coding-swarm/refused-write-lead.ts'
import { SwarmBoard, UNANCHORED_LEAD } from '../src/server/engine/coding-swarm/swarm-board.ts'
import type {
  SwarmLlmPort,
  SwarmLlmRequest,
  SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/swarm-llm-types.ts'
import { SwarmWorkerPool } from '../src/server/engine/coding-swarm/swarm-worker-loop.ts'
import { WorkerSession } from '../src/server/engine/coding-swarm/worker-checkpoint.ts'
import {
  createSwarmRunLedger,
  type MinimalSwarmRuntime,
} from '../src/server/engine/coding-swarm/worker-loop.ts'

const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})
const tmp = (prefix: string): string => {
  const d = mkdtempSync(join(tmpdir(), prefix))
  dirs.push(d)
  return d
}

const persona = (id: string, tenant: string | null) => ({
  id,
  authenticated: true,
  tenant,
  role: 'member',
})
/** Five configured tenants (two disjoint pairs + one odd tenant), an untenanted persona and the anonymous one. */
const ROSTER = [
  { id: 'anonymous', authenticated: false, tenant: null, role: null },
  persona('e-user', 'tenant-e'),
  persona('a-user', 'tenant-a'),
  persona('b-user', 'tenant-b'),
  persona('a-admin', 'tenant-a'),
  persona('c-user', 'tenant-c'),
  persona('d-user', 'tenant-d'),
  persona('loose', null),
]

const pairOf = (lane: WorkerTenantLane): string =>
  lane.kind === 'tenant_pair' ? lane.tenants.join('/') : `shared:${lane.reason}`

describe('createTenantLanePool: disjoint operator-configured pairs, no K cap', () => {
  it('pairs sorted tenants, degrades overflow to shared_fallback and frees a settled lane', () => {
    const pool = createTenantLanePool(ROSTER)
    const [w1, w2, w3] = [pool.acquire(), pool.acquire(), pool.acquire()]
    assert.deepEqual([w1, w2, w3].map(pairOf), [
      'tenant-a/tenant-b',
      'tenant-c/tenant-d',
      'shared:lanes_exhausted',
    ])
    assert.equal(w1.kind === 'tenant_pair' && w1.laneCount, 2)
    const held = [w1, w2].flatMap(l => (l.kind === 'tenant_pair' ? [...l.tenants] : []))
    assert.equal(new Set(held).size, held.length, 'no tenant rides two running lanes')
    pool.release(w3)
    pool.release(w1)
    assert.equal(pairOf(pool.acquire()), 'tenant-a/tenant-b', 'a settled lane is free again')
  })

  it('never refuses: 40 concurrent workers over 2 lanes all start, 38 on shared_fallback', () => {
    const pool = createTenantLanePool(ROSTER)
    const lanes = Array.from({ length: 40 }, () => pool.acquire())
    assert.equal(lanes.filter(l => l.kind === 'tenant_pair').length, 2)
    assert.equal(lanes.filter(l => pairOf(l) === 'shared:lanes_exhausted').length, 38)
  })

  it('a roster with < 2 tenants has no lane and its brief stays unchanged', () => {
    const lane = createTenantLanePool([persona('solo', 'tenant-a'), persona('x', null)]).acquire()
    assert.deepEqual(lane, { kind: 'shared_fallback', reason: 'no_tenant_pair' })
    assert.equal(workerLaneBriefLine(lane), null)
  })
})

describe('withWorkerIdentity: the lane rides Round 0 and Rounds 1-2', () => {
  it('stamps one caller with its lane on broker sends, explore rounds and proof rounds', async () => {
    const seen: { path: string; caller: RuntimeRoundCaller | undefined }[] = []
    const rt = {
      broker: {
        send: async (_p: string, req: RuntimeHttpRequest) => {
          seen.push({ path: 'broker.send', caller: req.caller })
          return { status: 200, headers: {}, body: '' }
        },
      },
      kernel: {
        runExploreScript: async (input: KernelExploreInput) => {
          seen.push({ path: 'round0.explore', caller: input.caller })
          return {}
        },
        runProofScript: async (input: ProofScriptInput) => {
          seen.push({ path: 'round12.prove', caller: input.caller })
          return { confirmed: false }
        },
      },
    } as unknown as MinimalSwarmRuntime
    const lane = createTenantLanePool(ROSTER).acquire()
    const w = withWorkerIdentity(rt, 'w1', new AbortController().signal, lane, {
      refusedWrite: () => {},
    })
    await w.broker.send('a-user', { method: 'GET', url: 'http://127.0.0.1:9/' })
    await w.kernel.runExploreScript!({} as KernelExploreInput)
    await w.kernel.runProofScript({} as ProofScriptInput)
    assert.deepEqual(
      seen.map(s => s.path),
      ['broker.send', 'round0.explore', 'round12.prove'],
    )
    for (const s of seen) {
      assert.equal(s.caller?.kind, 'swarm_worker')
      assert.equal(s.caller?.kind === 'swarm_worker' && pairOf(s.caller.lane), 'tenant-a/tenant-b')
    }
  })

  it('laneHopOf: in-lane, foreign, untenanted, shared and unlaned hops', () => {
    const signal = new AbortController().signal
    const lane = createTenantLanePool(ROSTER).acquire()
    const refusedWrites = { refusedWrite: () => {} }
    const laned: RuntimeRoundCaller = {
      kind: 'swarm_worker',
      workerId: 'w1',
      signal,
      lane,
      refusedWrites,
    }
    const shared: RuntimeRoundCaller = {
      kind: 'swarm_worker',
      workerId: 'w9',
      signal,
      lane: { kind: 'shared_fallback', reason: 'lanes_exhausted' },
      refusedWrites,
    }
    assert.equal(laneHopOf(laned, 'tenant-b'), 'in_lane')
    assert.equal(laneHopOf(laned, 'tenant-c'), 'foreign_tenant')
    assert.equal(laneHopOf(laned, null), 'untenanted')
    assert.equal(laneHopOf(shared, 'tenant-a'), 'shared_fallback')
    assert.equal(laneHopOf({ kind: 'run_session' }, 'tenant-a'), 'unlaned')
    assert.equal(laneHopOf(undefined, 'tenant-a'), 'unlaned')
  })
})

describe('SwarmWorkerPool: byte-identical prefix, per-worker lane brief', () => {
  it('three children share one system prompt; only their briefs name lanes', async () => {
    const dir = tmp('kovo-m3-pool-')
    const controller = new AbortController()
    const firstRequests = new Map<string, SwarmLlmRequest>()
    const usage = { inputTokens: 1, cachedInputTokens: 0, outputTokens: 1, costUsd: 0 }
    const llm: SwarmLlmPort = {
      model: 'fixture',
      calls: () => 0,
      spendUsd: () => 0,
      complete: async req => {
        const id = req.conversation?.id ?? '?'
        if (!firstRequests.has(id)) firstRequests.set(id, req)
        return {
          text: 'done',
          toolCalls: [],
          finishReason: 'stop',
          model: 'fixture',
          usage,
        } satisfies SwarmLlmResponse
      },
    }
    const rt = {
      allowedOrigins: ['http://127.0.0.1:9'],
      hostRuntime: liveHostRuntime,
      personas: ROSTER,
      repo: null,
      kernel: {
        postSourceLead: () => {},
        listOracles: () => [],
        prove: async () => ({ confirmed: false, oracle: 'none', reasonCode: 'none' }),
        runProofScript: async () => ({ confirmed: false }),
      },
      broker: {
        send: async () => ({ status: 200, headers: {}, body: '{}' }),
        factLogCount: () => 0,
      },
      vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
      surface: { read: () => null },
      transcript: { recordTurn: () => {}, flush: async () => {} },
      telemetry: { recordCounter: () => {}, spendUsd: () => 0, elapsedSec: () => 0 },
    } as unknown as MinimalSwarmRuntime
    const board = new SwarmBoard(() => {})
    const counters: string[] = []
    const pool = new SwarmWorkerPool({
      rt,
      llm,
      board,
      refusedWrites: new RefusedWriteFrontier(),
      ledger: createSwarmRunLedger(),
      target: 'http://127.0.0.1:9/',
      sessionPrefix: 'm3-test',
      signal: controller.signal,
      admitTurn: () => !controller.signal.aborted,
      budgetUsd: 1,
      deadlineMs: () => null,
      contextWindow: 200_000,
      toolOutputMaxBytes: 64_000,
      scratchRoot: dir,
      counter: name => void counters.push(name),
      failRun: err => {
        throw err
      },
    })
    for (const id of ['w1', 'w2', 'w3']) {
      assert.equal(board.claimArea(id, `area-${id}`), true)
      board.recordWorkerLifecycle(id, { phase: 'spawned', mode: 'verify', area: `area-${id}` })
      pool.launch({
        workerId: id,
        mode: 'verify',
        area: `area-${id}`,
        brief: `verify ${id}`,
        lead: UNANCHORED_LEAD,
      })
    }
    await pool.drain()
    pool.dispose()
    board.dispose()
    controller.abort()

    const reqs = ['w1', 'w2', 'w3'].map(id => firstRequests.get(id))
    assert.ok(
      reqs.every(r => r !== undefined),
      'every child served its first turn',
    )
    const system = reqs.map(r => r!.messages[0]!.content)
    assert.equal(new Set(system).size, 1, 'byte-identical static head + Run facts across workers')
    assert.doesNotMatch(system[0] ?? '', /Your lane/)
    assert.match(system[0] ?? '', /Run facts:/)
    const opening = reqs.map(r => r!.messages[1]!.content ?? '')
    assert.match(opening[0]!, /^Your lane: tenant-a\/tenant-b$/m)
    assert.match(opening[1]!, /^Your lane: tenant-c\/tenant-d$/m)
    assert.match(opening[2]!, /^Your lane: shared_fallback \(/m)
    assert.deepEqual(
      counters.filter(c => c.startsWith('worker.lane.')),
      ['worker.lane.tenant_pair', 'worker.lane.tenant_pair', 'worker.lane.lanes_exhausted'],
    )
  })
})

describe('WorkerSession: the lane line survives a checkpoint reset', () => {
  it('the fresh conversation re-opens with the same lane-bearing brief and system prompt', async () => {
    const scratchDir = tmp('kovo-m3-checkpoint-')
    const rt = {
      transcript: { recordTurn: () => {}, flush: async () => {} },
      telemetry: { recordCounter: () => {}, spendUsd: () => 0, elapsedSec: () => 0 },
      surface: { read: () => null },
      vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
      repo: null,
    } as unknown as MinimalSwarmRuntime
    const lane = workerLaneBriefLine(createTenantLanePool(ROSTER).acquire())
    const s = new WorkerSession({
      o: {
        rt,
        board: new SwarmBoard(() => {}),
        workerId: 'w1',
        area: 'src/api',
        sessionId: 'run:w1',
        scratchDir,
        contextWindow: 10_000,
        role: { kind: 'child', mode: 'verify', brief: `[root brief for w1]\nverify\n${lane}` },
      },
      scratch: new WorkerScratch(scratchDir, undefined),
      systemPrompt: 'SYSTEM',
      outputsDir: join(scratchDir, 'outputs'),
      now: () => 0,
      counter: () => {},
      swarmCounter: () => {},
      stats: () => ({ turns: 4, toolCalls: 2, spills: 0 }),
    })
    await s.open()
    assert.match(s.snapshot()[1]!.content ?? '', /^Your lane: tenant-a\/tenant-b$/m)
    s.noteResponse({
      usage: { inputTokens: 9_000, outputTokens: 0, cachedInputTokens: 0, costUsd: 0 },
    })
    await s.checkpointIfOverflowing()
    assert.equal(s.checkpointResets, 1)
    const fresh = s.snapshot()
    assert.equal(fresh[0]!.content, 'SYSTEM')
    assert.match(fresh[1]!.content ?? '', /Resuming from checkpoint 1/)
    assert.match(fresh[1]!.content ?? '', /^Your lane: tenant-a\/tenant-b$/m)
  })
})
