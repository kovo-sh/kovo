/**
 * Permit-queue stall isolation + stopped-run settlement (loopback / in-process, < 5s):
 *   - a turn queued behind its profile's process-wide AIMD permit longer than `turnTimeouts.total` is NOT aborted as a
 *     provider stall: the hard guard arms at the permit grant, the healthy stream serves the turn, and the run circuit
 *     never opens;
 *   - a run stopped before the Root (pre-aborted upstream, floor-exhausted USD budget) skips the agentic phase cleanly
 *     with its gate stop reason (`stop.upstream_aborted` / `stop.usd_budget`), never an `engine_failure` throw;
 *   - a Root that exhausts its empty-turn retries records `stop.root_empty_response`, never a silent `stop.finished`.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { describe, test } from 'node:test'

import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import type {
  MinimalSwarmRuntime,
  SwarmLlmPort,
  SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import type { Option7TurnRequest } from '../src/server/engine/engine-contracts.ts'
import { createV9TurnDriver } from '../src/server/engine/live-turn-driver.ts'
import { runProviderCircuit } from '../src/server/engine/run-provider-circuit.ts'
import { runAllRunDisposers } from '../src/server/run-disposers.ts'
import {
  llmConcurrencyGovernorFor,
  type ReleaseLlmPermit,
} from '../src/server/runtime/llm/llm-concurrency-governor.ts'
import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import { testKernelPort } from './helpers/kernel-port-test-factory.ts'
import { testRunHorizon } from './helpers/synth-turn-driver.ts'
import { withEnv } from './helpers/with-env.ts'
import { createMockResponsesServer } from './sim/mock-provider.ts'

const TARGET = 'http://app.test'

function profile(baseUrl: string, id: string): ResolvedModelProfile {
  return {
    id,
    name: id,
    endpoint: baseUrl,
    model: 'permit-fixture',
    protocol: 'responses',
    key: `sk-permit-${randomUUID().replace(/-/g, '')}`,
    enabled: true,
    priority: 100,
    contextWindow: 128_000,
    maxTokens: 2048,
    thinkingLevel: 'off',
    roleAffinity: 'any',
    inputCostPerMtok: 0,
    cachedInputCostPerMtok: 0,
    outputCostPerMtok: 0,
    healthState: 'closed',
    cooldownUntil: null,
    lastError: null,
  }
}

const workerTurn = (): Option7TurnRequest =>
  ({
    asset: {
      assetId: 'asset_permit',
      title: 'asset_permit',
      score: 50,
      routes: [],
      invariants: [],
      signals: [],
    },
    branchId: 'b_permit',
    turn: 1,
    toolNames: ['bash'],
    messages: [
      { role: 'system', content: 'Verify.' },
      { role: 'user', content: 'Go.' },
    ],
  }) as unknown as Option7TurnRequest

describe('local AIMD permit queueing is never a provider stall', () => {
  test('a permit held past turnTimeouts.total still serves the healthy stream; the circuit stays closed', async () => {
    using _env = withEnv({ KOVO_ALLOW_LOCAL_MODEL: '1', KOVO_OFFLINE: undefined })
    let calls = 0
    const server = await createMockResponsesServer({
      strategy: () => {
        calls += 1
        return {
          kind: 'tool_calls',
          calls: [{ name: 'complete', arguments: { summary: 'served' } }],
        }
      },
    })
    const profileId = `permit-held-${randomUUID()}`
    const runId = `run-permit-${randomUUID()}`
    const governor = llmConcurrencyGovernorFor(profileId)
    const held: ReleaseLlmPermit[] = []
    for (let i = governor.snapshot().limit; i > 0; i--) held.push(await governor.acquire())
    const events: { kind: string; detail: Record<string, unknown> | undefined }[] = []
    try {
      const driver = createV9TurnDriver({
        storage: {
          event: (_r: string, kind: string, _m: string, detail?: Record<string, unknown>) => {
            events.push({ kind, detail })
          },
          recordLlmSpend: () => undefined,
        } as never,
        signal: new AbortController().signal,
        run: { id: runId, projectId: 'p', budgetUsd: 5, candidates: [], approved: [] } as never,
        pool: [profile(server.baseUrl, profileId)],
        secrets: [],
        metrics: { costUsd: 0, tokens: 0, terminationReason: 'completed' },
        horizon: testRunHorizon(Date.now() + 30_000),
        turnTimeouts: { firstEventTimeoutMs: 300, idleTimeoutMs: 300, totalTimeoutMs: 300 },
        checkRunLimit: () => null,
        assertRunLimit: () => undefined,
      })
      // Hold the permit well past the hard guard (total + 500ms): the old guard armed before the queue would trip.
      const release = setTimeout(() => {
        for (const r of held) r()
      }, 1_200)
      const startedAt = Date.now()
      const actions = await driver(workerTurn()).finally(() => clearTimeout(release))
      assert.ok(Date.now() - startedAt >= 1_150, 'the turn really queued behind the held permit')
      assert.equal(actions[0]?.tool, 'complete', 'the healthy stream served the turn')
      assert.equal(calls, 1, 'one provider request: no stall abort, no re-send')
      assert.equal(runProviderCircuit(runId).getProviderState(profileId), 'CLOSED')
      assert.deepEqual(
        events.filter(
          e =>
            e.kind === 'v9.option7.provider_retry_after' ||
            e.kind === 'v9.option7.provider_failover',
        ),
        [],
      )
    } finally {
      for (const r of held) r()
      runAllRunDisposers(runId)
      await server.close()
    }
  })
})

/** A Root LLM port answering `reply` every turn (counts its calls). */
function scriptedLlm(reply: () => SwarmLlmResponse): SwarmLlmPort & { readonly n: () => number } {
  let n = 0
  return {
    model: 'mock',
    calls: () => n,
    spendUsd: () => 0,
    n: () => n,
    complete: async () => {
      n += 1
      return reply()
    },
  }
}

const EMPTY: SwarmLlmResponse = {
  text: '',
  toolCalls: [],
  finishReason: 'stop',
  usage: { inputTokens: 1, cachedInputTokens: 0, outputTokens: 0, costUsd: 0 },
  model: 'mock',
}

function swarmRuntime(
  llm: SwarmLlmPort,
  spendUsd: () => number,
  openWorkspace?: MinimalSwarmRuntime['openWorkspace'],
) {
  const counters = new Map<string, number>()
  const rt: MinimalSwarmRuntime = {
    ...inertScanRuntimePorts(),
    allowedOrigins: [TARGET],
    llm,
    personas: [{ id: 'anonymous', authenticated: false, tenant: null, role: null }],
    broker: {
      send: async () => ({ status: 200, headers: { 'x-kovo-exchange-id': 'ex-1' }, body: '{}' }),
      factLogCount: () => 0,
    },
    kernel: testKernelPort({
      prove: async i => ({
        confirmed: false,
        oracle: i.oracle,
        reasonCode: 'insufficient_evidence',
      }),
      listOracles: () => ['bola'],
    }),
    vault: { listTemplates: () => [], roleDenialCount: () => 0 },
    browser: { navigate: async () => ({ status: 200 }) },
    transcript: { recordTurn: () => {}, flush: async () => {} },
    telemetry: {
      recordCounter: (name, delta = 1) =>
        void counters.set(name, (counters.get(name) ?? 0) + delta),
      spendUsd,
      elapsedSec: () => 1,
    },
    surface: { read: () => null },
    repo: null,
    ...(openWorkspace ? { openWorkspace } : {}),
  }
  return { rt, c: (k: string) => counters.get(`coding_swarm.${k}`) }
}

/** A sandbox provisioner that fails once its signal is aborted (the pre-fix `engine_failure` trigger). */
const abortingWorkspace: MinimalSwarmRuntime['openWorkspace'] = async (_id, signal) => {
  signal.throwIfAborted()
  throw new Error('workspace fixture must never provision in this suite')
}

describe('a run stopped before the Root settles cleanly', () => {
  test('a pre-aborted upstream skips the Root and stops upstream_aborted (no engine_failure)', async () => {
    const llm = scriptedLlm(() => EMPTY)
    const { rt, c } = swarmRuntime(llm, () => 0, abortingWorkspace)
    const controller = new AbortController()
    controller.abort(new Error('upstream gone'))
    await withEnv({ KOVO_WORKER_CONCURRENCY: '1' }, () =>
      codingSwarmEngine.run(rt, { target: TARGET, budgetUsd: 1, signal: controller.signal }),
    )
    assert.equal(c('stop.upstream_aborted'), 1)
    assert.equal(c('stop.engine_error'), undefined)
    assert.equal(c('agentic.skipped_stopped'), 1)
    assert.equal(llm.n(), 0, 'the Root never ran')
  })

  test('a floor-exhausted USD budget skips the Root and stops usd_budget (no engine_failure)', async () => {
    const llm = scriptedLlm(() => EMPTY)
    let spend = 0
    const { rt, c } = swarmRuntime(llm, () => spend, abortingWorkspace)
    // The floor spends the whole budget after its last stop check: the post-floor gate read trips `usd_budget`.
    const floorSend = rt.broker.send
    rt.broker.send = async (...a) => {
      spend = 5
      return floorSend(...a)
    }
    await withEnv({ KOVO_WORKER_CONCURRENCY: '1' }, () =>
      codingSwarmEngine.run(rt, {
        target: TARGET,
        budgetUsd: 1,
        signal: AbortSignal.timeout(10_000),
      }),
    )
    assert.equal(c('stop.usd_budget'), 1)
    assert.equal(c('stop.engine_error'), undefined)
    assert.equal(llm.n(), 0, 'the Root never ran')
  })

  test('a workspace provisioning throw while the gate is stopped is a clean stop', async () => {
    const llm = scriptedLlm(() => EMPTY)
    const controller = new AbortController()
    const { rt, c } = swarmRuntime(
      llm,
      () => 0,
      async (_id, signal) => {
        controller.abort(new Error('upstream gone mid-provisioning'))
        signal.throwIfAborted()
        throw new Error('unreachable: the gate aborts with the upstream')
      },
    )
    await withEnv({ KOVO_WORKER_CONCURRENCY: '1' }, () =>
      codingSwarmEngine.run(rt, { target: TARGET, budgetUsd: 1, signal: controller.signal }),
    )
    assert.equal(c('stop.upstream_aborted'), 1)
    assert.equal(c('agentic.skipped_stopped'), 1)
    assert.equal(llm.n(), 0)
  })

  test('clean twin: a workspace throw on an open gate still fails the run closed', async () => {
    const llm = scriptedLlm(() => EMPTY)
    const { rt, c } = swarmRuntime(
      llm,
      () => 0,
      async () => {
        throw new Error('sandbox daemon down')
      },
    )
    await assert.rejects(
      withEnv({ KOVO_WORKER_CONCURRENCY: '1' }, () =>
        codingSwarmEngine.run(rt, {
          target: TARGET,
          budgetUsd: 1,
          signal: AbortSignal.timeout(10_000),
        }),
      ),
      /sandbox daemon down/,
    )
    assert.equal(c('stop.engine_error'), 1)
    assert.equal(c('agentic.skipped_stopped'), undefined)
  })
})

describe('an empty-response Root exit is never a silent finish', () => {
  test('3 empty Root turns record stop.root_empty_response', async () => {
    const llm = scriptedLlm(() => EMPTY)
    const { rt, c } = swarmRuntime(llm, () => 0)
    await withEnv({ KOVO_WORKER_CONCURRENCY: '1' }, () =>
      codingSwarmEngine.run(rt, {
        target: TARGET,
        budgetUsd: 1,
        signal: AbortSignal.timeout(10_000),
      }),
    )
    assert.equal(llm.n(), 3, 'one empty turn + two glitch re-asks')
    assert.equal(c('root.stop.empty_response'), 1)
    assert.equal(c('stop.root_empty_response'), 1)
    assert.equal(c('stop.finished'), undefined)
  })
})
