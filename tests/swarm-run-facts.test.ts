/**
 * Raw run-facts primitives of the Coordinator + Dynamic Workers spine:
 *   - `SwarmBoard`: append-only events, `readDeltaSince(cursor)` returns only new events (earlier ones byte-stable),
 *     confirmations dedup strictly by kernel receipt id / `oracle` + `operationKey` (no route parsing), fail-closed
 *     cursors and disposal;
 *   - `PassiveRunFactsLedger`: counts kernel requests through a forwarding decorator + board events by cursor, and
 *     emits a verified host summary (`telemetry.host_summary_emitted`) or, when inconsistent, the violations instead.
 */
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import {
  HOST_SUMMARY_EMITTED_COUNTER,
  HOST_SUMMARY_INVALID_COUNTER,
  PassiveRunFactsLedger,
} from '../src/server/core/coverage/host-run-telemetry.ts'
import { SWARM_BOARD_ENTRY_TEXT_MAX_BYTES } from '../src/server/core/budgets/run-safety-budgets-swarm.ts'
import type { KovoScanRuntime } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import type {
  MinimalSwarmRuntime,
  SwarmLlmPort,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { withEnv } from './helpers/with-env.ts'
import { testKernelPort } from './helpers/kernel-port-test-factory.ts'
import { FINISHED } from './helpers/swarm-board-test-factory.ts'

function telemetry(spendUsd = 0.25, elapsedSec = 12.5) {
  const counters: Record<string, number> = {}
  return {
    counters,
    port: {
      recordEvent: () => undefined,
      recordCounter: (name: string, delta = 1) =>
        void (counters[name] = (counters[name] ?? 0) + delta),
      spendUsd: () => spendUsd,
      elapsedSec: () => elapsedSec,
    },
  }
}

function runtime(confirmed: boolean): { rt: KovoScanRuntime; calls: string[] } {
  const calls: string[] = []
  const rt = {
    kernel: testKernelPort({
      runProofScript: async () => (calls.push('script'), { confirmed } as never),
    }),
    telemetry: telemetry().port,
    marker: 'kept',
  } as unknown as KovoScanRuntime
  return { rt, calls }
}

describe('SwarmBoard', () => {
  test('readDeltaSince returns only events after the cursor; earlier events never change', () => {
    const board = new SwarmBoard(() => assert.fail('no truncation expected'))
    board.recordWorkerLifecycle('w1', { phase: 'spawned', area: 'repo:src/api' })
    board.postNote('w1', 'first note')
    const first = board.readDeltaSince(0)
    assert.equal(first.cursor, 2)
    const firstBytes = JSON.stringify(first.events)
    board.postNote('w2', 'second note')
    board.recordWorkerLifecycle('w1', { phase: 'stopped', cause: FINISHED })
    const second = board.readDeltaSince(first.cursor)
    assert.deepEqual(
      second.events.map(e => [e.seq, e.kind]),
      [
        [3, 'note'],
        [4, 'lifecycle'],
      ],
    )
    assert.equal(JSON.stringify(board.readDeltaSince(0).events.slice(0, 2)), firstBytes)
    assert.deepEqual(board.readDeltaSince(second.cursor).events, [])
    assert.ok(Object.isFrozen(second.events[0]))
    for (const bad of [-1, 5, 1.5]) assert.throws(() => board.readDeltaSince(bad), RangeError)
  })

  test('markConfirmed dedups by kernel receipt id and by oracle + operationKey only', () => {
    const board = new SwarmBoard(() => undefined)
    const a = board.markConfirmed({
      kind: 'floor',
      workerId: 'w1',
      oracle: 'bola',
      receiptId: 'r1',
      operationKey: 'GET /a/:id',
      origin: null,
    })
    assert.ok(a)
    // Same receipt under another oracle alias: one evidence set scores once.
    assert.equal(
      board.markConfirmed({
        kind: 'floor',
        workerId: 'w2',
        oracle: 'idor',
        receiptId: 'r1',
        operationKey: null,
        origin: null,
      }),
      null,
    )
    // Same oracle + kernel operation key, new receipt: still one finding.
    assert.equal(
      board.markConfirmed({
        kind: 'floor',
        workerId: 'w2',
        oracle: 'bola',
        receiptId: 'r2',
        operationKey: 'GET /a/:id',
        origin: null,
      }),
      null,
    )
    // Paths that look alike but are distinct kernel operation keys are NOT bucketed together.
    assert.ok(
      board.markConfirmed({
        kind: 'floor',
        workerId: 'w2',
        oracle: 'bola',
        receiptId: 'r3',
        operationKey: 'GET /a/:id/b',
        origin: null,
      }),
    )
    assert.ok(
      board.markConfirmed({
        kind: 'floor',
        workerId: 'w3',
        oracle: 'idor',
        receiptId: 'r4',
        operationKey: 'GET /a/:id',
        origin: null,
      }),
    )
    assert.throws(
      () =>
        board.markConfirmed({
          kind: 'floor',
          workerId: 'w3',
          oracle: 'x',
          receiptId: '',
          operationKey: null,
          origin: null,
        }),
      /receipt id is required/,
    )
    assert.equal(board.readDeltaSince(0).events.filter(e => e.kind === 'confirmed').length, 3)
  })

  test('notes are bounded at the registered ceiling with telemetry; dispose drops state and refuses use', () => {
    const cuts: number[] = []
    const board = new SwarmBoard(n => cuts.push(n))
    const e = board.postNote('w1', 'x'.repeat(SWARM_BOARD_ENTRY_TEXT_MAX_BYTES + 10))
    assert.deepEqual(cuts, [10])
    assert.ok(e.kind === 'note' && e.text.includes('[10 bytes omitted'))
    assert.throws(() => board.postNote('w1', '   '), /non-empty/)
    board.dispose()
    assert.equal(board.head, 0)
    assert.throws(() => board.readDeltaSince(0), /after dispose/)
  })
})

describe('PassiveRunFactsLedger', () => {
  test('observes kernel calls + board events and emits a verified host summary', async () => {
    const facts = new PassiveRunFactsLedger()
    const { rt, calls } = runtime(true)
    const observed = facts.observeRuntime(rt)
    assert.equal((observed as unknown as { marker: string }).marker, 'kept')
    const board = new SwarmBoard(() => undefined)
    facts.observeBoard(board)
    board.recordWorkerLifecycle('w1', { phase: 'spawned', area: 'a' })
    board.recordWorkerLifecycle('w2', { phase: 'spawned', area: 'b' })
    await observed.kernel.runProofScript({} as never)
    await observed.kernel.runProofScript({} as never)
    board.markConfirmed({
      kind: 'floor',
      workerId: 'w1',
      oracle: 'bola',
      receiptId: 'r1',
      operationKey: null,
      origin: null,
    })
    board.recordWorkerLifecycle('w1', { phase: 'stopped', cause: FINISHED })
    assert.deepEqual(calls, ['script', 'script'])
    const tel = telemetry(0.5, 3.25)
    const summary = facts.emitHostSummary(tel.port, {
      distinct2xxOps: 7,
      stopReason: 'usd_budget',
      terminal: {
        provesAuthz: 0,
        provesNonAuthz: 0,
        refusedWritesOpen: 0,
        unsentOperations: 0,
        personaAuthDegradedActive: 0,
        wireIndexFrames: 0,
      },
    })
    assert.deepEqual(summary, {
      distinct2xxOps: 7,
      proveCalls: 2,
      confirmedCount: 1,
      spendUsd: 0.5,
      elapsedMs: 3250,
      workersSpawned: 2,
      workersStopped: 1,
      stopReason: 'usd_budget',
      verified: true,
      violations: [],
    })
    assert.ok((tel.counters[HOST_SUMMARY_EMITTED_COUNTER] ?? 0) > 0)
    assert.equal(tel.counters['host_summary.prove_calls'], 2)
    assert.equal(tel.counters['host_summary.distinct_2xx_ops'], 7)
    assert.equal(tel.counters['host_summary.stop_reason.usd_budget'], 1)
    // Raw fact counters never look like an engine `*.stop.<reason>` counter to the arena fairness gate.
    assert.ok(Object.keys(tel.counters).every(k => k.split('.').at(-2) !== 'stop'))
  })

  test('an inconsistent summary is never emitted as verified (fail closed, violations surfaced)', () => {
    const facts = new PassiveRunFactsLedger()
    const board = new SwarmBoard(() => undefined)
    facts.observeBoard(board)
    board.markConfirmed({
      kind: 'floor',
      workerId: 'w1',
      oracle: 'bola',
      receiptId: 'r1',
      operationKey: null,
      origin: null,
    })
    board.recordWorkerLifecycle('ghost', { phase: 'stopped', cause: FINISHED })
    const tel = telemetry()
    const summary = facts.emitHostSummary(tel.port, {
      distinct2xxOps: 0,
      stopReason: '',
      terminal: {
        provesAuthz: 0,
        provesNonAuthz: 0,
        refusedWritesOpen: 0,
        unsentOperations: 0,
        personaAuthDegradedActive: 0,
        wireIndexFrames: 0,
      },
    })
    assert.equal(summary.verified, false)
    assert.deepEqual([...summary.violations].sort(), [
      'confirmed_without_kernel_call',
      'stop_reason_missing',
      'worker_stopped_without_spawn',
    ])
    assert.equal(tel.counters[HOST_SUMMARY_EMITTED_COUNTER], undefined)
    assert.equal(tel.counters[HOST_SUMMARY_INVALID_COUNTER], 1)
    assert.equal(tel.counters['host_summary.violation.confirmed_without_kernel_call'], 1)
  })
})

describe('production coding swarm emits the passive host summary', () => {
  function engineRuntime(llm: SwarmLlmPort | null) {
    const tel = telemetry(0, 2)
    const rt: MinimalSwarmRuntime = {
      ...inertScanRuntimePorts(),
      allowedOrigins: ['http://127.0.0.1:9'],
      llm,
      personas: [],
      broker: { send: async () => ({ status: 200, headers: {}, body: '' }), factLogCount: () => 0 },
      kernel: testKernelPort({
        listOracles: () => ['bola'],
      }),
      vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
      repo: {
        rootDir: '/repo',
        readSlice: async () => '',
        listFiles: async () => ['svc/api/a.ts', 'svc/web/b.ts'],
      },
      telemetry: tel.port,
      surface: { read: () => null },
    }
    return { rt, counters: tel.counters }
  }

  test('a run without a model fails closed, sends nothing and still emits the summary', async () => {
    const { rt, counters } = engineRuntime(null)
    const sent: string[] = []
    const send: typeof rt.broker.send = async (_persona, req) => {
      sent.push(req.url)
      return { status: 200, headers: {}, body: '' }
    }
    await assert.rejects(
      codingSwarmEngine.run(
        { ...rt, broker: { ...rt.broker, send } },
        { target: 'http://127.0.0.1:9', budgetUsd: 1, deadlineMs: undefined, signal: undefined },
      ),
      /NO_LLM_RETIRED/,
    )
    assert.deepEqual(sent, [])
    assert.equal(counters['coding_swarm.no_llm_retired'], 1)
    assert.equal(counters[HOST_SUMMARY_EMITTED_COUNTER], 1)
    assert.equal(counters['host_summary.workers_spawned'], 0)
    assert.equal(counters['host_summary.stop_reason.engine_error'], 1)
  })

  test('agentic mode: every spawned worker lifecycle reaches the summary', async () => {
    const usage = { inputTokens: 1, cachedInputTokens: 0, outputTokens: 1, costUsd: 0 }
    const tool = (name: string, args: unknown) => ({
      text: '',
      toolCalls: [
        {
          id: name,
          type: 'function' as const,
          function: { name, arguments: JSON.stringify(args) },
        },
      ],
      finishReason: 'tool_calls' as const,
      usage,
      model: 'mock',
    })
    // The Root spawns one sub-worker, then ends via finish_scan (repeated past any one raw-fact reflection), collecting
    // the sub-worker's report with wait_for_workers whenever finish_scan is held for it; the sub-worker settles on its
    // text-only reply.
    const llm: SwarmLlmPort = {
      model: 'mock',
      calls: () => 0,
      spendUsd: () => 0,
      complete: async req => {
        const { id, turn } = req.conversation!
        if (id !== 'coordinator')
          return {
            text: 'area exhausted',
            toolCalls: [],
            finishReason: 'stop',
            usage,
            model: 'mock',
          }
        if (turn === 0) return tool('spawn_worker', { area: 'svc/api', brief: 'read' })
        const lastTurn = req.messages.slice(req.messages.findLastIndex(m => m.role === 'assistant'))
        if (lastTurn.some(m => (m.content ?? '').includes('sub-worker results not delivered yet')))
          return tool('wait_for_workers', { waitSec: 5 })
        return tool('finish_scan', { disposition: 'inconclusive', summary: 'done' })
      },
    }
    const { rt, counters } = engineRuntime(llm)
    // Two operator-pinned lanes: the Root + one sub-worker (`max_children === 1`).
    await withEnv({ KOVO_WORKER_CONCURRENCY: '2' }, () =>
      codingSwarmEngine.run(rt, {
        target: 'http://127.0.0.1:9',
        budgetUsd: 1,
        deadlineMs: undefined,
        signal: undefined,
      }),
    )
    assert.equal(counters[HOST_SUMMARY_EMITTED_COUNTER], 1)
    assert.ok((counters['host_summary.workers_spawned'] ?? 0) >= 1)
    assert.equal(counters[HOST_SUMMARY_INVALID_COUNTER], undefined)
  })
})
