/**
 * Coordinator tool surface on the live turn driver: `OPTION7_PI_TOOLS` registers every `COORDINATOR_SWARM_TOOLS`
 * schema, a Coordinator session receives its tools on the provider wire (never silently stripped), worker sessions keep
 * a byte-identical `[bash]` tool list, and a requested-but-undeclared tool name is counted (never dropped silently).
 * Loopback only: the driver streams to a local mock Responses server.
 */
import { testRunHorizon } from './helpers/synth-turn-driver.ts'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'

import type { Option7TurnRequest } from '../src/server/engine/engine-contracts.ts'
import {
  COORDINATOR_TURN_COUNTER,
  createV9TurnDriver,
  OPTION7_PI_TOOLS,
  option7ActiveTools,
  UNDECLARED_TOOL_DROPPED_COUNTER,
  type V9TurnDriverMetrics,
} from '../src/server/engine/live-turn-driver.ts'
import {
  COORDINATOR_SWARM_TOOLS,
  requestsCoordinatorTools,
  SPAWN_WORKER_PI_TOOL,
  WAIT_FOR_WORKERS_PI_TOOL,
} from '../src/server/engine/coding-swarm/coordinator-tool-surface.ts'
import type { SwarmWakeReason } from '../src/server/engine/coding-swarm/swarm-worker-loop.ts'
import { CODING_SWARM_BASH_PI_TOOL } from '../src/server/engine/coding-swarm/tool-surface.ts'
import { runAllRunDisposers } from '../src/server/run-disposers.ts'
import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { createMockResponsesServer } from './sim/mock-provider.ts'
import { withEnv } from './helpers/with-env.ts'

const dataDir = mkdtempSync(join(tmpdir(), 'kovo-coordinator-tools-'))
process.env.KOVO_ALLOW_LOCAL_LAB = '1'
process.env.KOVO_ALLOW_LOCAL_MODEL = '1'
const env = withEnv({ KOVO_DATA_DIR: dataDir, KOVO_OFFLINE: undefined })
after(() => {
  env[Symbol.dispose]()
  rmSync(dataDir, { recursive: true, force: true })
})

const COORDINATOR_NAMES = [
  'spawn_worker',
  'wait_for_workers',
  'message_worker',
  'stop_worker',
  'finish_scan',
]

function profile(endpoint: string): ResolvedModelProfile {
  return {
    id: 'coord-fixture',
    name: 'coord-fixture',
    endpoint,
    model: 'coord-fixture-model',
    protocol: 'responses',
    key: 'sk-coord-fixture-0123456789abcdef',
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

function turn(branchId: string, toolNames: readonly string[]): Option7TurnRequest {
  return {
    asset: { assetId: 'coding-swarm', title: 'coding-swarm', routes: [], invariants: [] } as never,
    branchId,
    turn: 0,
    toolNames: [...toolNames],
    messages: [
      { role: 'system', content: 'Verify.' },
      { role: 'user', content: 'Go.' },
    ],
  } as Option7TurnRequest
}

test('OPTION7_PI_TOOLS registers every Coordinator schema; worker surfaces stay exactly [bash]', () => {
  assert.deepEqual(
    COORDINATOR_SWARM_TOOLS.map(t => t.name),
    COORDINATOR_NAMES,
  )
  for (const tool of COORDINATOR_SWARM_TOOLS) assert.ok(OPTION7_PI_TOOLS.includes(tool), tool.name)
  assert.deepEqual(option7ActiveTools(['bash']), [CODING_SWARM_BASH_PI_TOOL])
  assert.deepEqual(
    option7ActiveTools(['bash', ...COORDINATOR_NAMES]).map(t => t.name),
    ['bash', ...COORDINATOR_NAMES],
  )
  assert.equal(requestsCoordinatorTools(['bash']), false)
  assert.equal(requestsCoordinatorTools(['bash', 'spawn_worker']), true)
})

test('the live driver puts Coordinator tools on the provider wire and counts undeclared names', async t => {
  const server = await createMockResponsesServer({
    strategy: () => ({
      kind: 'tool_calls',
      calls: [{ name: 'bash', arguments: { command: 'ls' } }],
    }),
  })
  const runId = `coord-tools-${process.pid}`
  t.after(async () => {
    await server.close()
    await runAllRunDisposers(runId)
  })
  const metrics: V9TurnDriverMetrics = { costUsd: 0, tokens: 0, terminationReason: 'completed' }
  const driver = createV9TurnDriver({
    storage: { event: () => undefined, recordLlmSpend: () => undefined } as never,
    signal: new AbortController().signal,
    run: { id: runId, projectId: 'p', budgetUsd: 5, candidates: [], approved: [] } as never,
    pool: [profile(server.baseUrl)],
    secrets: [],
    metrics,
    horizon: testRunHorizon(Date.now() + 30_000),
    turnTimeouts: { firstEventTimeoutMs: 2_000, idleTimeoutMs: 2_000, totalTimeoutMs: 4_000 },
    checkRunLimit: () => null,
    assertRunLimit: () => undefined,
  })

  await driver(turn('w1', ['bash']))
  await driver(turn('coordinator', ['bash', ...COORDINATOR_NAMES]))
  await driver(turn('legacy', ['bash', 'wait_workers']))
  const [worker, coordinator, legacy] = server.telemetry.requests
  assert.deepEqual(worker!.toolNames, ['bash'])
  assert.deepEqual(coordinator!.toolNames, ['bash', ...COORDINATOR_NAMES])
  assert.deepEqual(legacy!.toolNames, ['bash'])
  // Worker KV prefix: the worker tool list serializes byte-identically to a bash-only surface.
  assert.equal(
    JSON.stringify((worker!.body as { tools?: unknown }).tools),
    JSON.stringify((legacy!.body as { tools?: unknown }).tools),
  )
  const spawn = (
    coordinator!.body as { tools: { name: string; parameters: unknown }[] }
  ).tools.find(x => x.name === 'spawn_worker')
  // `mode` is optional (omitted = verify): only the lease area and the brief are required.
  assert.deepEqual((spawn!.parameters as { required: string[] }).required, ['area', 'brief'])
  assert.equal(metrics.traceCounters?.[COORDINATOR_TURN_COUNTER], 1)
  assert.equal(metrics.traceCounters?.[UNDECLARED_TOOL_DROPPED_COUNTER], 1)
})

test('wait_for_workers names exactly the SwarmWaitResult fields and wake reasons; spawn_worker brief carries no recipe', () => {
  const wakeReasons: readonly SwarmWakeReason[] = [
    'worker_exit',
    'board_post',
    'confirmed',
    'heartbeat',
  ]
  const wait = WAIT_FOR_WORKERS_PI_TOOL.description
  for (const reason of wakeReasons) assert.ok(wait.includes(reason), reason)
  for (const field of ['wokeOn', 'reports', 'workers']) assert.ok(wait.includes(field), field)
  assert.doesNotMatch(wait, /slot_unlocked|board events|cursor/)
  const brief = (
    SPAWN_WORKER_PI_TOOL.parameters as { properties: { brief: { description: string } } }
  ).properties.brief.description
  assert.doesNotMatch(brief, /control_arm|variant_arm|persona|role contrast/)
})

test('spawn_worker states the raw audit-mode host mechanics instead of discouraging audit workers', () => {
  const desc = SPAWN_WORKER_PI_TOOL.description
  assert.equal(desc.includes('(opt-in, rare)'), false)
  assert.doesNotMatch(desc, /opt-in|rare\b|pure-static/)
  assert.ok(desc.includes('An audit worker takes no lease'), desc)
  assert.ok(desc.includes('overlap running verify areas and it runs beside them in parallel'), desc)
  assert.ok(desc.includes('posts leads to the board for verify workers to prove'), desc)
  const props = (
    SPAWN_WORKER_PI_TOOL.parameters as {
      properties: { mode: { description: string }; area: { description: string } }
    }
  ).properties
  assert.doesNotMatch(props.mode.description, /pure-static|opt-in|rare\b/)
  assert.ok(props.mode.description.includes('rides the reasoning pool when the run binds one'))
  assert.ok(props.area.description.includes('audit takes none'))
})
