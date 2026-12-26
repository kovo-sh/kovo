import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { renderRootProgressLegend } from '../src/server/engine/coding-swarm/host-facts.ts'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { inlineSandboxExecResult } from './helpers/sandbox-exec-result.ts'

import { NO_AUTO_SETTLE } from '../src/server/core/ports/explore-auto-settle.ts'
import type { ProofScriptInput } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  inertScanRuntimePorts,
  HOST_ONLY_TEST_WORKSPACES,
  UNRECORDED_LOOP,
} from './helpers/inert-scan-runtime-ports.ts'
import {
  noForkBoot,
  noOpenRounds,
  unwiredPremiseQuery,
} from './helpers/kernel-port-test-factory.ts'

import { WAIT_FOR_WORKERS_PI_TOOL } from '../src/server/engine/coding-swarm/coordinator-tool-surface.ts'
import { renderRootWorkerBrief } from '../src/server/engine/coding-swarm/coordinator-prompts.ts'
import { RefusedWriteFrontier } from '../src/server/engine/coding-swarm/refused-write-lead.ts'
import { SwarmBoard, UNANCHORED_LEAD } from '../src/server/engine/coding-swarm/swarm-board.ts'
import {
  buildWorkerSystemPrompt,
  SWARM_IMPACT_GOAL,
  WORKER_WORKFLOW_LINE,
} from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import { SwarmWorkerPool } from '../src/server/engine/coding-swarm/swarm-worker-loop.ts'
import {
  createSwarmRunLedger,
  type MinimalSwarmRuntime,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import type {
  SwarmLlmPort,
  SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/swarm-llm-types.ts'
import { noHostSummary } from './helpers/host-summary.ts'

test('the Root prompt carries progress facts (no solo probe workflow); a sub-worker brief carries its assignment', () => {
  const rt = {
    hostRuntime: liveHostRuntime,
    allowedOrigins: ['http://127.0.0.1:9'],
    personas: [],
    repo: null,
    kernel: { listOracles: () => ['cross_tenant_read'] },
    telemetry: { recordCounter: () => {} },
  }
  const prompt = buildWorkerSystemPrompt(rt, 'http://127.0.0.1:9/', 'root')
  assert.equal(buildWorkerSystemPrompt(rt, 'http://127.0.0.1:9/', 'root'), prompt)
  assert.ok(prompt.includes(SWARM_IMPACT_GOAL))
  // The sub-worker workflow line is a verify worker's; the Root fans areas out instead of probing solo.
  assert.ok(!prompt.includes(WORKER_WORKFLOW_LINE))
  assert.ok(
    buildWorkerSystemPrompt(rt, 'http://127.0.0.1:9/', 'child_verify').includes(
      WORKER_WORKFLOW_LINE,
    ),
  )
  assert.ok(prompt.includes(renderRootProgressLegend()))
  assert.ok(prompt.includes('unsent_operations: discovered operations'))
  for (const kind of ['child_verify'] as const) {
    const child = buildWorkerSystemPrompt(rt, 'http://127.0.0.1:9/', kind)
    assert.equal(child.includes(renderRootProgressLegend()), false, kind)
  }
  const brief = renderRootWorkerBrief('worker-1', {
    area: 'area',
    brief: 'verify a concrete boundary',
  })
  assert.match(WORKER_WORKFLOW_LINE, /a suspect check is ruled out only on the wire/)
  assert.equal(
    brief.includes(WORKER_WORKFLOW_LINE),
    false,
    'the workflow line lives in the worker system prompt',
  )
})

test('regex-free board renders a lead without parsing it and refuses use after dispose', () => {
  const board = new SwarmBoard(() => assert.fail('unexpected truncation'))
  assert.equal(
    board.postLead('w1', 'area-2', 'inspect concrete boundary', { kind: 'model_authored' }).kind,
    'posted',
  )
  assert.equal(board.readDeltaSince(0).events[0]?.kind, 'note')
  board.dispose()
  assert.throws(() => board.releaseAttempt('w1'))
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
      hostRuntime: liveHostRuntime,
      allowedOrigins: ['http://127.0.0.1:9'],
      personas: [],
      repo: null,
      kernel: {
        postSourceLead: () => {}, // no durable run board in this harness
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
    const deadline = Date.now() + 180
    const counters = new Map<string, number>()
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
      counter: (name, delta = 1) => void counters.set(name, (counters.get(name) ?? 0) + delta),
      wakeDispatch: () => undefined,
      failRun: err => {
        throw err
      },
    })
    try {
      // The Root's orchestrator admits a launch: `spawned` recorded before the pool starts it.
      board.recordWorkerLifecycle('w1', { phase: 'spawned', area: 'area' })
      pool.launch({
        workerId: 'w1',
        area: 'area',
        mode: 'prover',
        brief: 'verify',
        lead: UNANCHORED_LEAD,
        start: { by: 'root', toolCallId: 'call_1', lead: null },
      })
      const result = await pool.wait(controller.signal)
      assert.deepEqual(result.wokeOn, ['heartbeat'])
      assert.equal(result.workers[0]?.status, 'running')
      assert.equal(result.workers[0]?.turns, 0)
      assert.equal(counters.get('worker.prover_started'), 1)
      assert.equal(counters.get('worker.prover_settled'), undefined)
      const early = await pool.wait(controller.signal, 0.01)
      assert.deepEqual(early.wokeOn, ['heartbeat'])
      const raw = JSON.parse((await pool.waitForWorkers(0.01, noHostSummary)).text) as {
        wokeOn: string[]
      }
      assert.deepEqual(raw.wokeOn, ['heartbeat'])
      await assert.rejects(pool.wait(controller.signal, 0), /positive finite/)
      assert.match(
        (await pool.waitForWorkers(-1, noHostSummary)).text,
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
      assert.equal(counters.get('worker.prover_settled'), 1)
      pool.dispose()
      board.dispose()
      rmSync(dir, { recursive: true, force: true })
    }
  },
)

test(
  'wait_for_workers carries live host-counted wireHops / proves / confirmed on running and settled workers',
  { timeout: 5000 },
  async () => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-p27-counters-'))
    const ORIGIN = 'http://127.0.0.1:9'
    let seq = 0
    const reply = (text: string, calls: readonly [string, unknown][] = []): SwarmLlmResponse => ({
      text,
      toolCalls: calls.map(([name, args]) => ({
        id: `c${++seq}`,
        type: 'function' as const,
        function: { name, arguments: JSON.stringify(args) },
      })),
      finishReason: calls.length > 0 ? 'tool_calls' : 'stop',
      usage: { inputTokens: 20, cachedInputTokens: 10, outputTokens: 5, costUsd: 0.01 },
      model: 'fixture',
    })
    const bash = (command: string, stdin?: string): [string, unknown] => [
      'bash',
      stdin === undefined ? { command } : { command, stdin },
    ]
    let release = (): void => {}
    const gate = new Promise<void>(r => (release = r))
    const llm: SwarmLlmPort = {
      model: 'fixture',
      contextWindow: 200_000,
      calls: () => 0,
      spendUsd: () => 0,
      async complete(req) {
        const { turn } = req.conversation!
        await new Promise(r => setImmediate(r))
        if (turn === 0) return reply('', [bash('kovo-run', "await fetch('/api/items/7')")])
        if (turn === 1)
          return reply('', [bash('kovo-run --prove cross_tenant_read --op "GET /x" --dry-run')])
        if (turn === 2)
          return reply('', [bash('kovo-run --prove cross_tenant_read --op "GET /x"', 'script')])
        await gate
        return reply('worker done')
      },
    }
    const hop = (i: number) => ({
      exchangeId: `p${i}`,
      persona: 'alice',
      method: 'GET',
      path: `/x/${i}`,
      wireRoute: '/x/:id',
      status: 200,
    })
    const proofInputs: ProofScriptInput[] = []
    const rt: MinimalSwarmRuntime = {
      ...inertScanRuntimePorts(),
      runId: 'run-p27-counters',
      allowedOrigins: [ORIGIN],
      llm,
      personas: [{ id: 'alice', authenticated: true, tenant: null, role: null }],
      broker: {
        send: async () => ({ status: 200, headers: {}, body: '{}' }),
        factLogCount: () => 0,
      },
      kernel: {
        drainProofs: noOpenRounds,
        observedForkBootMs: noForkBoot,
        queryRbacPremise: unwiredPremiseQuery,
        postSourceLead: () => {}, // no durable run board in this harness
        listOracles: () => ['cross_tenant_read'],
        // Both a dry run and a real round report a timeline: only the real round is a prove + wire hops.
        runProofScript: async (input: ProofScriptInput) => {
          proofInputs.push(input)
          return {
            confirmed: false,
            oracle: input.oracle,
            round: 1,
            reasonCode: 'no_differential',
            timeline: [hop(0), hop(1), hop(2)],
          }
        },
        runExploreScript: async () => ({
          ok: true,
          exitCode: 0 as const,
          consoleLines: [],
          notes: [],
          exchanges: [200, 404].map((status, i) => ({
            exchangeId: `x${i}`,
            persona: 'alice',
            method: 'GET',
            path: `/api/items/${i}`,
            status,
            bytes: 2,
            preview: '{}',
            bodyDigest: 'sha256:0',
            foreignCanaryHits: [],
          })),
          browserExchanges: 3,
          autoSettle: NO_AUTO_SETTLE,
        }),
      },
      vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
      surface: { read: () => null },
      repo: null,
      sandbox: { execBash: async () => inlineSandboxExecResult() },
      telemetry: {
        recordEvent: () => undefined,
        recordCounter: () => {},
        spendUsd: () => 0,
        elapsedSec: () => 1,
      },
    }
    const board = new SwarmBoard(() => {})
    const controller = new AbortController()
    const pool = new SwarmWorkerPool({
      rt,
      llm,
      board,
      refusedWrites: new RefusedWriteFrontier(),
      ledger: createSwarmRunLedger(),
      target: `${ORIGIN}/`,
      sessionPrefix: 'run-p27-counters',
      signal: controller.signal,
      admitTurn: () => !controller.signal.aborted,
      budgetUsd: 50,
      deadlineMs: () => null,
      contextWindow: 200_000,
      toolOutputMaxBytes: 64_000,
      scratchRoot: dir,
      counter: () => {},
      wakeDispatch: () => undefined,
      failRun: err => assert.fail(String(err)),
    })
    type Facts = { workerId: string; wireHops: number; proves: number; confirmed: number }
    try {
      board.recordWorkerLifecycle('w1', { phase: 'spawned', area: 'items' })
      pool.launch({
        workerId: 'w1',
        area: 'items',
        mode: 'prover',
        brief: 'brief',
        lead: UNANCHORED_LEAD,
        start: { by: 'root', toolCallId: 'call_1', lead: null },
      })
      const until = Date.now() + 4000
      while ((pool.activeFacts()[0]?.proves ?? 0) < 1 && Date.now() < until)
        await new Promise(r => setImmediate(r))
      assert.deepEqual(
        proofInputs.map(i => i.dryRun === true),
        [true, false],
      )
      // A board confirmation attributed to w1 (and one to another worker) lands while w1 is still running.
      board.markConfirmed({
        kind: 'floor',
        workerId: 'w1',
        oracle: 'cross_tenant_read',
        receiptId: 'r1',
        operationKey: 'GET /x',
        origin: null,
      })
      board.markConfirmed({
        kind: 'floor',
        workerId: 'floor',
        oracle: 'cross_tenant_read',
        receiptId: 'r2',
        operationKey: 'GET /y',
        origin: null,
      })
      const live = JSON.parse((await pool.waitForWorkers(0.01, noHostSummary)).text) as {
        workers: Facts[]
      }
      // explore: 2 exchanges + 3 browser exchanges; one real prove: 3 timeline hops; the dry run counts nothing.
      assert.deepEqual(
        live.workers.map(({ workerId, wireHops, proves, confirmed }) => ({
          workerId,
          wireHops,
          proves,
          confirmed,
        })),
        [{ workerId: 'w1', wireHops: 8, proves: 1, confirmed: 1 }],
      )
      release()
      await pool.drain()
      const settled = JSON.parse((await pool.waitForWorkers(0.01, noHostSummary)).text) as {
        reports: (Facts & { status: string })[]
        workers: Facts[]
      }
      assert.deepEqual(settled.workers, [])
      const [report] = settled.reports
      assert.ok(report)
      // Settling never re-adds the worker's own confirmation tally on top of the live board count.
      assert.deepEqual(
        [report.workerId, report.status, report.wireHops, report.proves, report.confirmed],
        ['w1', 'finished', 8, 1, 1],
      )
    } finally {
      controller.abort()
      release()
      await pool.drain()
      pool.dispose()
      board.dispose()
      rmSync(dir, { recursive: true, force: true })
    }
  },
)
