import { renderRootProgressLegend } from '../src/server/engine/coding-swarm/host-facts.ts'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'

import { WAIT_FOR_WORKERS_PI_TOOL } from '../src/server/engine/coding-swarm/coordinator-tool-surface.ts'
import { renderRootWorkerBrief } from '../src/server/engine/coding-swarm/coordinator-prompts.ts'
import { RefusedWriteFrontier } from '../src/server/engine/coding-swarm/refused-write-lead.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import {
  buildWorkerSystemPrompt,
  SWARM_IMPACT_GOAL,
  WORKER_WORKFLOW_LINE,
} from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import { SwarmWorkerPool } from '../src/server/engine/coding-swarm/swarm-worker-loop.ts'
import { WorkerActivity } from '../src/server/engine/coding-swarm/worker-activity.ts'
import {
  createSwarmRunLedger,
  type MinimalSwarmRuntime,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import type {
  SwarmLlmPort,
  SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/swarm-llm-types.ts'

test('the Root prompt carries progress facts (no solo probe workflow); a sub-worker brief carries its assignment', () => {
  const rt = {
    allowedOrigins: ['http://127.0.0.1:9'],
    personas: [],
    repo: null,
    kernel: { listOracles: () => ['cross_tenant_read'] },
    telemetry: { recordCounter: () => {} },
  }
  const prompt = buildWorkerSystemPrompt(rt, 'http://127.0.0.1:9/', 'root')
  assert.equal(buildWorkerSystemPrompt(rt, 'http://127.0.0.1:9/', 'root'), prompt)
  assert.ok(prompt.includes(SWARM_IMPACT_GOAL))
  // The probe-first workflow line is a verify worker's; the Root fans areas out instead of probing solo.
  assert.ok(!prompt.includes(WORKER_WORKFLOW_LINE))
  assert.ok(
    buildWorkerSystemPrompt(rt, 'http://127.0.0.1:9/', 'child_verify').includes(
      WORKER_WORKFLOW_LINE,
    ),
  )
  assert.ok(prompt.includes(renderRootProgressLegend()))
  assert.ok(prompt.includes('source_modules: <inspected>/<total>'))
  for (const kind of ['child_audit', 'child_verify'] as const) {
    const child = buildWorkerSystemPrompt(rt, 'http://127.0.0.1:9/', kind)
    assert.equal(child.includes(renderRootProgressLegend()), false, kind)
  }
  const brief = renderRootWorkerBrief('worker-1', {
    mode: 'verify',
    area: 'area',
    brief: 'verify a concrete boundary',
  })
  assert.match(WORKER_WORKFLOW_LINE, /before reading transitive helpers/)
  assert.equal(
    brief.includes(WORKER_WORKFLOW_LINE),
    false,
    'the workflow line lives in the worker system prompt',
  )
})

test('regex-free board keeps exclusive leases and renders a lead without parsing it', () => {
  const board = new SwarmBoard(() => assert.fail('unexpected truncation'))
  assert.equal(board.claimArea('w1', 'area'), true)
  assert.equal(board.claimArea('w2', 'area'), false)
  board.releaseArea('w2', 'area')
  assert.equal(board.areaOwner('area'), 'w1')
  assert.equal(board.postLead('w1', 'area-2', 'inspect concrete boundary').kind, 'posted')
  assert.equal(board.readDeltaSince(0).events[0]?.kind, 'note')
  board.releaseArea('w1', 'area')
  assert.equal(board.claimArea('w2', 'area'), true)
  board.dispose()
  assert.throws(() => board.areaOwner('area'))
})

test('activity records read streaks, HTTP classes and browser exchanges from host facts', () => {
  const activity = new WorkerActivity()
  activity.noteCommand()
  activity.noteCommand()
  assert.equal(activity.readsSinceLiveProbe, 2)
  const ex = (status: number) => ({ method: 'GET', path: '/x', status, bytes: 1 })
  activity.noteExplore([ex(204), ex(302), ex(404)], 1)
  assert.equal(activity.liveProbes, 4)
  assert.equal(activity.readsSinceLiveProbe, 0)
  assert.deepEqual(
    [activity.browserExchanges, activity.live2xx, activity.live3xx, activity.live4xx],
    [1, 1, 1, 1],
  )
  activity.noteCommand()
  assert.ok(activity.progressFacts().includes('reads_since_live_probe 1'))
})

test(
  'wait_for_workers wakes on the physical heartbeat with live facts',
  { timeout: 2000 },
  async () => {
    const properties = (
      WAIT_FOR_WORKERS_PI_TOOL.parameters as { properties: Record<string, unknown> }
    ).properties
    assert.deepEqual(Object.keys(properties), ['waitSec'])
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
        postSourceLead: () => {}, // no durable run board in this harness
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
    const deadline = Date.now() + 180
    const pool = new SwarmWorkerPool({
      rt,
      llm,
      board,
      refusedWrites: new RefusedWriteFrontier(),
      ledger: createSwarmRunLedger(),
      target: 'http://127.0.0.1:9/',
      sessionPrefix: 'c44-test',
      signal: controller.signal,
      admitTurn: () => !controller.signal.aborted,
      budgetUsd: 1,
      deadlineMs: () => deadline,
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
      // The Root's orchestrator admits a launch: lease claimed + `spawned` recorded before the pool starts it.
      assert.equal(board.claimArea('w1', 'area'), true)
      board.recordWorkerLifecycle('w1', { phase: 'spawned', mode: 'verify', area: 'area' })
      pool.launch({ workerId: 'w1', mode: 'verify', area: 'area', brief: 'verify' })
      const result = await pool.wait(controller.signal)
      assert.deepEqual(result.wokeOn, ['heartbeat'])
      assert.equal(result.workers[0]?.status, 'running')
      assert.equal(result.workers[0]?.readsSinceLiveProbe, 0)
      const early = await pool.wait(controller.signal, 0.01)
      assert.deepEqual(early.wokeOn, ['heartbeat'])
      const raw = JSON.parse((await pool.waitForWorkers(0.01, () => null)).text) as {
        wokeOn: string[]
      }
      assert.deepEqual(raw.wokeOn, ['heartbeat'])
      await assert.rejects(pool.wait(controller.signal, 0), /positive finite/)
      assert.match(
        (await pool.waitForWorkers(-1, () => null)).text,
        /waitSec must be a positive finite number/,
      )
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
      rmSync(dir, { recursive: true, force: true })
    }
  },
)
