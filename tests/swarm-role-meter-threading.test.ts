/**
 * One role meter per run: the seam entry threads its meter (already wrapping `llm`) into the engine, which reads that
 * meter instead of wrapping the port again; a standalone engine run meters its own port. Both report the same cost.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import type { CoordinatorEngineResult } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import type { SwarmLlmPort } from '../src/server/engine/coding-swarm/swarm-llm-types.ts'
import { createSwarmRoleMeter } from '../src/server/engine/coding-swarm/types.ts'
import type { MinimalSwarmRuntime } from '../src/server/engine/coding-swarm/worker-loop.ts'
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import { testKernelPort } from './helpers/kernel-port-test-factory.ts'
import { moneyLeft } from './helpers/main-part-money.ts'
import { sourceRepoPort } from './helpers/source-repo.ts'

const TARGET = 'http://app.test'

const finishingLlm = (): SwarmLlmPort => ({
  model: 'mock',
  contextWindow: 200_000,
  calls: () => 0,
  spendUsd: () => 0,
  complete: async () => ({
    text: '',
    toolCalls: [
      {
        id: 'c1',
        type: 'function',
        function: {
          name: 'finish_scan',
          arguments: '{"disposition":"inconclusive","summary":"x"}',
        },
      },
    ],
    finishReason: 'tool_calls',
    usage: { inputTokens: 10, cachedInputTokens: 4, outputTokens: 5, costUsd: 0.25 },
    model: 'mock',
  }),
})

async function runEngine(ports: Pick<MinimalSwarmRuntime, 'llm' | 'roleMeter'>) {
  const counters = new Map<string, number>()
  const rt: MinimalSwarmRuntime = {
    ...inertScanRuntimePorts(),
    ...ports,
    allowedOrigins: [TARGET],
    personas: [],
    broker: { send: async () => ({ status: 200, headers: {}, body: '{}' }), factLogCount: () => 0 },
    kernel: testKernelPort({}),
    vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
    repo: sourceRepoPort(),
    transcript: { recordTurn: () => {}, flush: async () => {} },
    telemetry: {
      recordEvent: () => undefined,
      recordCounter: (n, d = 1) => void counters.set(n, (counters.get(n) ?? 0) + d),
      spendUsd: () => 0,
      mainPartMoney: () => moneyLeft(5, 0),
      elapsedSec: () => 1,
    },
    surface: { read: () => null },
  }
  const result = await codingSwarmEngine.run(rt, {
    target: TARGET,
    budgetUsd: 5,
    deadlineMs: undefined,
    signal: undefined,
  })
  return { result: result as CoordinatorEngineResult, counters }
}

test('a threaded role meter and a standalone run report the same role cost, each turn once', async () => {
  const roleMeter = createSwarmRoleMeter()
  const threaded = await runEngine({ llm: roleMeter.wrap(finishingLlm()), roleMeter })
  const standalone = await runEngine({ llm: finishingLlm() })
  const turns = threaded.result.turnsUsed
  assert.ok(turns > 0)
  assert.equal(roleMeter.snapshot().roleBreakdown.coordinatorCalls, turns, 'no turn metered twice')
  for (const { result, counters } of [threaded, standalone]) {
    assert.equal(result.coordinatorSpendUsd, 0.25 * turns)
    assert.equal(result.workerSpendUsd, 0)
    assert.equal(result.coordinatorCachedInputShare, 0.4)
    assert.equal(counters.get('coding_swarm.role.coordinator_calls'), turns)
    assert.equal(
      counters.get('coding_swarm.role.coordinator_spend_micro_usd'),
      Math.round(0.25e6 * turns),
    )
  }
})
