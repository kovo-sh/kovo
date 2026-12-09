import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'

import { WAIT_FOR_WORKERS_PI_TOOL } from '../src/server/engine/coding-swarm/coordinator-tool-surface.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import {
  buildWorkerSystemPrompt,
  NON_DESTRUCTIVE_SAFETY_RULES,
  SWARM_IMPACT_GOAL,
  WORKER_TOOL_DOCS,
  WORKER_WORKFLOW_LINE,
} from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import {
  CoordinatedSwarmBoard,
  SwarmWorkerPool,
} from '../src/server/engine/coding-swarm/swarm-worker-loop.ts'
import { WorkerActivity } from '../src/server/engine/coding-swarm/worker-activity.ts'
import {
  createSwarmRunLedger,
  type MinimalSwarmRuntime,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import type {
  SwarmLlmPort,
  SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/swarm-llm-types.ts'
import type { AdaptiveWorkerConcurrency } from '../src/server/run-safety-budgets.ts'

test('worker prompt contains the universal four-part doctrine in a stable prefix', () => {
  const rt = {
    allowedOrigins: ['http://127.0.0.1:9'],
    personas: [{ id: 'reader', authenticated: true }],
    repo: null,
    kernel: { listOracles: () => ['oracle'], runProofScript: undefined },
  } as unknown as MinimalSwarmRuntime
  const prompt = buildWorkerSystemPrompt(rt, 'http://127.0.0.1:9/')
  assert.equal(buildWorkerSystemPrompt(rt, 'http://127.0.0.1:9/'), prompt)
  for (const part of [
    SWARM_IMPACT_GOAL,
    NON_DESTRUCTIVE_SAFETY_RULES,
    WORKER_TOOL_DOCS,
    WORKER_WORKFLOW_LINE,
  ])
    assert.ok(prompt.includes(part))
  assert.ok(prompt.includes('arbitrary file read / write'))
  assert.ok(prompt.includes('before reading transitive helpers'))
  assert.ok(prompt.includes('Configured personas'))
})

test('regex-free board keeps exclusive leases and renders a lead without parsing it', () => {
  const board = new SwarmBoard(() => assert.fail('unexpected truncation'))
  assert.equal(board.claimArea('w1', 'area'), true)
  assert.equal(board.claimArea('w2', 'area'), false)
  board.releaseArea('w2', 'area')
  assert.equal(board.areaOwner('area'), 'w1')
  assert.equal(board.postLead('w1', 'area-2', 'inspect concrete boundary').kind, 'note')
  assert.equal(board.readDeltaSince(0).events[0]?.kind, 'note')
  board.releaseArea('w1', 'area')
  assert.equal(board.claimArea('w2', 'area'), true)
  board.dispose()
  assert.throws(() => board.areaOwner('area'))
})

test('activity records read streaks, HTTP classes and browser exchanges from host facts', () => {
  const activity = new WorkerActivity()
  activity.sourceReads += 2
  assert.equal(activity.readsSinceLiveProbe, 2)
  activity.noteExplore([{ status: 204 }, { status: 302 }, { status: 404 }], 1)
  activity.liveProbes += 4
  assert.equal(activity.readsSinceLiveProbe, 0)
  assert.deepEqual(
    [activity.browserExchanges, activity.live2xx, activity.live3xx, activity.live4xx],
    [1, 1, 1, 1],
  )
  activity.sourceReads += 1
  assert.ok(activity.progressFacts().includes('reads_since_live_probe 1'))
})

test(
  'wait_for_workers wakes on the physical heartbeat with live facts',
  { timeout: 2000 },
  async () => {
    const properties = (
      WAIT_FOR_WORKERS_PI_TOOL.parameters as { properties: Record<string, unknown> }
    ).properties
    assert.ok(properties.waitSec)
    assert.ok(properties.timeoutSec)
    const dir = mkdtempSync(join(tmpdir(), 'kovo-c44-heartbeat-'))
    const controller = new AbortController()
    let release!: (value: SwarmLlmResponse) => void
    const pending = new Promise<SwarmLlmResponse>(resolve => {
      release = resolve
    })
    const llm: SwarmLlmPort = {
      model: 'fixture',
      calls: () => 0,
      spendUsd: () => 0,
      complete: () => pending,
    }
    const rt = {
      allowedOrigins: ['http://127.0.0.1:9'],
      personas: [],
      repo: null,
      kernel: {
        listOracles: () => [],
        prove: async () => ({ confirmed: false, oracle: 'none', reasonCode: 'none' }),
      },
      broker: {
        send: async () => ({ status: 200, headers: {}, body: '{}' }),
        factLogCount: () => 0,
      },
      vault: { listTemplates: () => [], roleDenialCount: () => 0 },
      surface: { read: () => null },
      browser: { navigate: async () => ({ status: 200 }) },
      transcript: { recordTurn: () => {}, flush: async () => {} },
      telemetry: { recordCounter: () => {}, spendUsd: () => 0, elapsedSec: () => 0 },
    } as unknown as MinimalSwarmRuntime
    const factsBoard = new SwarmBoard(() => {})
    const board = new CoordinatedSwarmBoard(() => {}, factsBoard)
    const concurrency = {
      target: 1,
      maxConcurrency: 1,
      tryRamp: () => false,
      noteActive: () => {},
    } as unknown as AdaptiveWorkerConcurrency
    const pool = new SwarmWorkerPool({
      rt,
      llm,
      board,
      factsBoard,
      ledger: createSwarmRunLedger(),
      target: 'http://127.0.0.1:9/',
      sessionPrefix: 'c44-test',
      signal: controller.signal,
      admitTurn: () => !controller.signal.aborted,
      concurrency,
      budgetUsd: 1,
      deadlineMs: Date.now() + 180,
      contextWindow: 200_000,
      toolOutputMaxBytes: 64_000,
      scratchRoot: dir,
      counter: () => {},
      failRun: err => {
        throw err
      },
      now: Date.now,
    })
    try {
      assert.equal(pool.spawn('area', () => 'verify').kind, 'started')
      const result = await pool.wait(controller.signal)
      assert.deepEqual(result.wokeOn, ['heartbeat'])
      assert.equal(result.workers[0]?.status, 'running')
      assert.equal(result.workers[0]?.readsSinceLiveProbe, 0)
      const early = await pool.wait(controller.signal, 0.01)
      assert.deepEqual(early.wokeOn, ['heartbeat'])
      const alias = await pool.wait(controller.signal, undefined, 0.01)
      assert.deepEqual(alias.wokeOn, ['heartbeat'])
      await assert.rejects(pool.wait(controller.signal, 0.01, 0.01), /not both/)
    } finally {
      controller.abort()
      release({
        text: 'done',
        toolCalls: [],
        finishReason: 'stop',
        model: 'fixture',
        usage: { inputTokens: 1, cachedInputTokens: 0, outputTokens: 1, costUsd: 0 },
      })
      await pool.drain()
      pool.dispose()
      board.dispose()
      factsBoard.dispose()
      rmSync(dir, { recursive: true, force: true })
    }
  },
)
