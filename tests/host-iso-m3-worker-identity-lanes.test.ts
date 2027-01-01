/**
 * Host-isolation M3 (`<5s`, `$0`): every swarm worker's caller identity, with no tenant-lane partition.
 *   1. `withWorkerIdentity` stamps one caller on Round 0 (`runExploreScript`, broker sends) and Rounds 1-2
 *      (`runProofScript`) alike.
 *   2. The real `SwarmWorkerPool`: every child's system prompt (static head + `Run facts` roster) is byte-identical and
 *      its opening brief is the Root's own, whatever the roster's tenant count.
 *   3. A `WorkerSession` checkpoint reset re-opens with the same brief.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'

import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import type {
  ExploreScriptInput,
  ProofScriptInput,
  RuntimeHttpRequest,
  RuntimeRoundCaller,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { WorkerScratch } from '../src/server/engine/coding-swarm/run-artifacts.ts'
import { withWorkerIdentity } from '../src/server/engine/coding-swarm/seam-worker-identity.ts'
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
import { HOST_ONLY_TEST_WORKSPACES, UNRECORDED_LOOP } from './helpers/inert-scan-runtime-ports.ts'
import { UNMETERED_OUTAGE } from './helpers/outage-account.ts'
import { endsByTask } from './helpers/ends-by-task.ts'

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
/** Five configured tenants, an untenanted persona and the anonymous one. */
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

describe('withWorkerIdentity: one caller rides Round 0 and Rounds 1-2', () => {
  it('stamps the worker caller on broker sends, explore rounds and proof rounds', async () => {
    const seen: { path: string; caller: RuntimeRoundCaller | undefined }[] = []
    const rt = {
      broker: {
        send: async (_p: string, req: RuntimeHttpRequest) => {
          seen.push({ path: 'broker.send', caller: req.caller })
          return { status: 200, headers: {}, body: '' }
        },
      },
      kernel: {
        runExploreScript: async (input: ExploreScriptInput) => {
          seen.push({ path: 'round0.explore', caller: input.caller })
          return {}
        },
        runProofScript: async (input: ProofScriptInput) => {
          seen.push({ path: 'round12.prove', caller: input.caller })
          return { confirmed: false }
        },
      },
      workspaces: HOST_ONLY_TEST_WORKSPACES,
    } as unknown as MinimalSwarmRuntime
    const w = withWorkerIdentity(
      rt,
      'w1',
      new AbortController().signal,
      new AbortController().signal,
      {
        refusedWrite: () => {},
      },
    )
    await w.broker.send('a-user', {
      method: 'GET',
      url: 'http://127.0.0.1:9/',
      round: { kind: 'no_round', reason: 'test' },
    })
    await w.kernel.runExploreScript!({} as ExploreScriptInput)
    await w.kernel.runProofScript({} as ProofScriptInput)
    assert.deepEqual(
      seen.map(s => s.path),
      ['broker.send', 'round0.explore', 'round12.prove'],
    )
    for (const s of seen) {
      assert.equal(s.caller?.kind, 'swarm_worker')
      assert.equal(s.caller?.kind === 'swarm_worker' && s.caller.workerId, 'w1')
    }
  })
})

describe('SwarmWorkerPool: byte-identical prefix, no lane line', () => {
  it('three children share one system prompt; no brief partitions the roster', async () => {
    const dir = tmp('kovo-m3-pool-')
    const controller = new AbortController()
    const firstRequests = new Map<string, SwarmLlmRequest>()
    const usage = { inputTokens: 1, cachedInputTokens: 0, outputTokens: 1, costUsd: 0 }
    const llm = endsByTask({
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
    })
    const rt = {
      allowedOrigins: ['http://127.0.0.1:9'],
      hostRuntime: liveHostRuntime,
      personas: ROSTER,
      repo: null,
      kernel: {
        postSourceLead: () => {},
        listOracles: () => [],
        runProofScript: async () => ({ confirmed: false }),
      },
      broker: {
        send: async () => ({ status: 200, headers: {}, body: '{}' }),
        factLogCount: () => 0,
      },
      vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
      surface: { read: () => null },
      transcript: { recordTurn: () => {}, flush: async () => {} },
      loopTimeline: UNRECORDED_LOOP,
      telemetry: { recordCounter: () => {}, spendUsd: () => 0, elapsedSec: () => 0 },
      workspaces: HOST_ONLY_TEST_WORKSPACES,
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
      outage: UNMETERED_OUTAGE,
      contextWindow: 200_000,
      toolOutputMaxBytes: 64_000,
      scratchRoot: dir,
      counter: name => void counters.push(name),
      failRun: err => {
        throw err
      },
    })
    for (const id of ['w1', 'w2', 'w3']) {
      board.recordWorkerLifecycle(id, { phase: 'spawned', area: `area-${id}` })
      pool.launch({
        workerId: id,
        area: `area-${id}`,
        brief: `verify ${id}`,
        lead: UNANCHORED_LEAD,
        duty: 'prover',
        start: { toolCallId: 'call_1', lead: null },
        context: { kind: 'fresh' },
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
    const shared = reqs.map(r => r!.messages[1]!.content)
    assert.equal(new Set(shared).size, 1, 'byte-identical shared head across workers')
    const opening = reqs.map(r => r!.messages[2]!.content ?? '')
    for (const [i, text] of opening.entries()) {
      assert.ok(text.includes(`verify w${i + 1}`))
      assert.doesNotMatch(text, /Your lane/)
    }
    assert.ok(!counters.some(c => c.startsWith('worker.lane.')))
  })
})

describe('WorkerSession: the Root brief survives a checkpoint reset', () => {
  it('the fresh conversation re-opens with the same brief and system prompt', async () => {
    const scratchDir = tmp('kovo-m3-checkpoint-')
    const rt = {
      transcript: { recordTurn: () => {}, flush: async () => {} },
      telemetry: { recordCounter: () => {}, spendUsd: () => 0, elapsedSec: () => 0 },
      surface: { read: () => null },
      vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
      repo: null,
      workspaces: HOST_ONLY_TEST_WORKSPACES,
    } as unknown as MinimalSwarmRuntime
    const s = new WorkerSession({
      o: {
        rt,
        board: new SwarmBoard(() => {}),
        ledger: createSwarmRunLedger(),
        workerId: 'w1',
        area: 'src/api',
        sessionId: 'run:w1',
        scratchDir,
        contextWindow: 10_000,
        role: { kind: 'subworker', duty: 'prover', brief: '[root brief for w1]\nverify owners' },
      },
      scratch: new WorkerScratch(scratchDir, undefined),
      systemPrompt: 'SYSTEM',
      outputsDir: join(scratchDir, 'outputs'),
      now: () => 0,
      counter: () => {},
      swarmCounter: () => {},
      stats: () => ({ turns: 4, toolCalls: 2, spills: 0 }),
      observeRestart: (_reason, restart) => restart(),
    })
    await s.open()
    assert.match(s.snapshot()[2]!.content ?? '', /^verify owners$/m)
    s.noteResponse({
      usage: { inputTokens: 9_000, outputTokens: 0, cachedInputTokens: 0, costUsd: 0 },
    })
    await s.checkpointIfOverflowing()
    assert.equal(s.checkpointResets, 1)
    const fresh = s.snapshot()
    assert.equal(fresh[0]!.content, 'SYSTEM')
    assert.match(fresh[2]!.content ?? '', /Resuming from checkpoint 1/)
    assert.match(fresh[2]!.content ?? '', /^verify owners$/m)
  })
})
