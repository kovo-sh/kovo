/**
 * Council #46 stream S4a (Rung 1, < 5s): native-unit worker activity, the Coordinator footer's raw Law-3 facts, tool-batch counters
 * and the run cell's measured-vs-unavailable terminal metrics.
 *
 *   (a) 200 / 401 / 404 / 500 reconcile: every HTTP exchange lands in exactly one status bucket (5xx never dropped,
 *       401 its own bucket), commands and exchanges are separate totals, a 2xx/5xx flip is an unproved diff route
 *       until a prove attempt targets it, and identical kernel rejections extend one `lastReject` streak;
 *   (b) a REAL pool worker + REAL Coordinator session: the footer carries `worker_live_facts` with `live5xx`,
 *       `live401`, `probesSinceProve`, `lastReject` and `unprovedDiffs`, and both loops emit `tool_batch.*`;
 *   (c) terminal metrics are `measured` (with the seam's numbers) or explicitly `unavailable`, never a silent `0`.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import type { ProofScriptInput } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { snapshotTerminalMetrics } from '../src/server/app/run-cell.ts'
import { createTurnProgress } from '../src/server/core/budgets/turn-gate.ts'
import { runCoordinatorSession } from '../src/server/engine/coding-swarm/coordinator-loop.ts'
import { WorkerScratch } from '../src/server/engine/coding-swarm/run-artifacts.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { SwarmWorkerPool } from '../src/server/engine/coding-swarm/swarm-worker-loop.ts'
import { runToolCallBatch } from '../src/server/engine/coding-swarm/tool-surface.ts'
import { WorkerActivity } from '../src/server/engine/coding-swarm/worker-activity.ts'
import {
  createSwarmRunLedger,
  type MinimalSwarmRuntime,
  type SwarmLlmPort,
  type SwarmLlmRequest,
  type SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/worker-loop.ts'

const ORIGIN = 'http://127.0.0.1:9'
const roots: string[] = []
const tempDir = (prefix: string): string => {
  const d = mkdtempSync(join(tmpdir(), prefix))
  roots.push(d)
  return d
}
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})

const ex = (status: number, path = '/api/items/7', bytes = 10) => ({
  method: 'GET',
  path,
  status,
  bytes,
})

describe('WorkerActivity: native units', () => {
  it('(a) 200/401/404/500 reconcile to the HTTP total; commands never mix with exchanges', () => {
    const a = new WorkerActivity()
    a.noteCommand()
    a.noteCommand()
    a.noteExplore([ex(200), ex(401), ex(404), ex(500)], 3)
    a.noteExplore([ex(99, '/other')], 0)
    assert.equal(a.commands, 2)
    assert.equal(a.sourceReads, 2)
    assert.equal(a.httpExchanges, 5)
    assert.equal(a.browserExchanges, 3)
    assert.equal(a.liveProbes, 8, 'HTTP + browser exchanges, never commands')
    assert.deepEqual(
      [a.live2xx, a.live3xx, a.live401, a.live4xx, a.live5xx, a.liveOther],
      [1, 0, 1, 1, 1, 1],
    )
    const buckets = a.live2xx + a.live3xx + a.live401 + a.live4xx + a.live5xx + a.liveOther
    assert.equal(buckets, a.httpExchanges, 'the histogram sums to the HTTP exchange total')
    assert.equal(a.probesSinceProve, 8)
    assert.match(a.progressFacts(), /live_401 1 · live_4xx 1 · live_5xx 1 · live_other 1/)
  })

  it('(a) unproved diff routes (2xx/5xx flip, 2xx byte delta) clear once a prove targets them', () => {
    const a = new WorkerActivity()
    a.noteExplore([ex(200, '/api/items/7?x=1'), ex(500, '/api/items/8')], 0)
    a.noteExplore([ex(200, '/api/users/1', 10), ex(200, '/api/users/2', 12)], 0)
    a.noteExplore([ex(200, '/api/stable', 5), ex(200, '/api/stable', 5)], 0)
    assert.deepEqual(a.unprovedDiffRoutes(), ['GET /api/items/:id', 'GET /api/users/:id'])
    a.noteProveAttempt({ targetPath: '/api/items/9' })
    assert.equal(a.proveAttempts, 1)
    assert.equal(a.probesSinceProve, 0)
    assert.deepEqual(a.unprovedDiffRoutes(), ['GET /api/users/:id'])
    a.noteProveOutcome({ confirmed: false, oracle: 'o1', round: 1, reasonCode: 'r_same' })
    a.noteProveAttempt({})
    a.noteProveOutcome({ confirmed: false, oracle: 'o1', round: 2, reasonCode: 'r_same' })
    assert.deepEqual(a.lastReject, { oracle: 'o1', reasonCode: 'r_same', count: 2 })
    a.noteProveOutcome({ confirmed: false, oracle: 'o1', round: 1 })
    assert.deepEqual(a.lastReject, { oracle: 'o1', reasonCode: null, count: 1 })
    a.noteProveOutcome({ confirmed: true, oracle: 'o1', round: 2, pathTemplate: '/api/users/{id}' })
    assert.equal(a.lastReject, null)
    assert.deepEqual(a.unprovedDiffRoutes(), [])
  })
})

describe('tool batch counters', () => {
  it('counts one parallel group and one single (ordered) group', async () => {
    const call = (id: string) => ({
      id,
      type: 'function' as const,
      function: { name: 'bash', arguments: '{}' },
    })
    const seen: string[] = []
    await runToolCallBatch([call('a'), call('b'), call('P')], {
      schedule: c => (c.id === 'P' ? 'ordered' : 'concurrent'),
      execute: async c => c.id,
      commit: async () => {},
      stopped: () => false,
      counter: name => void seen.push(name),
    })
    assert.deepEqual(seen, ['tool_batch.parallel', 'tool_batch.single'])
  })
})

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
  model: 'mock',
})
const bash = (command: string, stdin?: string): [string, unknown] => [
  'bash',
  stdin === undefined ? { command } : { command, stdin },
]

describe('Coordinator footer: raw Law-3 live facts', () => {
  it('(b) live5xx / live401 / lastReject / unprovedDiffs reach the footer; batch counters emitted', async () => {
    const counters = new Map<string, number>()
    const count = (n: string, d = 1) => void counters.set(n, (counters.get(n) ?? 0) + d)
    let release = (): void => {}
    const gate = new Promise<void>(r => (release = r))
    const coordinatorTools: string[] = []
    const llm: SwarmLlmPort = {
      model: 'mock',
      contextWindow: 200_000,
      calls: () => 0,
      spendUsd: () => 0,
      async complete(req: SwarmLlmRequest) {
        const { id, turn } = req.conversation!
        await new Promise(r => setImmediate(r))
        if (id === 'coordinator') {
          for (const m of req.messages)
            if (m.role === 'tool') coordinatorTools.push(m.content ?? '')
          if (turn === 0) return reply('', [bash('kovo-board fact looking')])
          release()
          return reply('', [['finish_scan', { summary: 'done' }]])
        }
        if (turn === 0)
          return reply('', [
            bash('kovo-run', "await kovo.get('alice', '/api/items/7')"),
            bash('ls src'),
          ])
        if (turn === 1)
          return reply('', [bash('kovo-run --prove cross_tenant_read --op "GET /x"', 'script')])
        await gate
        return reply('worker done')
      },
    }
    const rt: MinimalSwarmRuntime = {
      runId: 'run-c46-s4a',
      allowedOrigins: [ORIGIN],
      llm,
      personas: [{ id: 'alice', authenticated: true, tenant: null, role: null }],
      broker: {
        send: async () => ({ status: 200, headers: {}, body: '{}' }),
        factLogCount: () => 0,
      },
      kernel: {
        prove: async input => ({ confirmed: false, oracle: input.oracle, reasonCode: 'unused' }),
        listOracles: () => ['cross_tenant_read'],
        runProofScript: async (input: ProofScriptInput) => ({
          confirmed: false,
          oracle: input.oracle,
          round: 1,
          reasonCode: 'no_differential',
        }),
        runExploreScript: async () => ({
          ok: true,
          exitCode: 0 as const,
          consoleLines: [],
          notes: [],
          exchanges: [200, 401, 404, 500].map((status, i) => ({
            exchangeId: `x${i}`,
            persona: 'alice',
            method: 'GET',
            path: `/api/items/${i}`,
            status,
            bytes: 2,
            preview: '{}',
          })),
          browserExchanges: 0,
        }),
      },
      vault: { listTemplates: () => [], roleDenialCount: () => 0 },
      surface: { read: () => null },
      browser: { navigate: async () => ({ status: 200 }) },
      repo: null,
      sandbox: { execBash: async () => ({ exitCode: 0, stdout: 'src\n', stderr: '' }) },
      telemetry: { recordCounter: count, spendUsd: () => 0, elapsedSec: () => 1 },
    }
    const board = new SwarmBoard(() => {})
    const ledger = createSwarmRunLedger()
    const controller = new AbortController()
    const swarmCounter = (n: string, d = 1) => count(`coding_swarm.${n}`, d)
    const pool = new SwarmWorkerPool({
      rt,
      llm,
      board,
      ledger,
      target: `${ORIGIN}/`,
      sessionPrefix: 'run-c46-s4a',
      signal: controller.signal,
      admitTurn: () => !controller.signal.aborted,
      concurrency: {
        initialConcurrency: 1,
        maxConcurrency: 1,
        target: 1,
        tryRamp: () => false,
        noteActive: () => {},
      },
      budgetUsd: 50,
      deadlineMs: null,
      contextWindow: 200_000,
      toolOutputMaxBytes: 64_000,
      scratchRoot: tempDir('kovo-c46-pool-'),
      counter: swarmCounter,
      failRun: err => assert.fail(String(err)),
      now: Date.now,
    })
    assert.equal(pool.spawn('items', () => 'brief').kind, 'started')
    // Let the worker run its explore + prove turns and block on the gate (still active).
    for (let i = 0; i < 200 && (pool.activeFacts()[0]?.proveCalls ?? 0) === 0; i++)
      await new Promise(r => setImmediate(r))
    const facts = pool.activeFacts()[0]!
    assert.deepEqual(
      [facts.httpExchanges, facts.live2xx, facts.live401, facts.live4xx, facts.live5xx],
      [4, 1, 1, 1, 1],
    )
    assert.equal(facts.sourceReads, 1, 'one command, separate from the 4 exchanges')
    assert.deepEqual(facts.lastReject, {
      oracle: 'cross_tenant_read',
      reasonCode: 'no_differential',
      count: 1,
    })
    assert.equal(counters.get('coding_swarm.activity.http_5xx'), 1)

    const hostDir = tempDir('kovo-c46-coord-')
    mkdirSync(hostDir, { recursive: true })
    const end = await runCoordinatorSession({
      rt,
      llm,
      pool,
      board,
      ledger,
      state: { boardCursor: board.head, reflections: 1, turns: 0 },
      conversationId: 'coordinator',
      sessionId: 'run-c46-s4a:coordinator',
      signal: controller.signal,
      admitTurn: () => true,
      budgetUsd: 50,
      deadlineMs: null,
      contextWindow: 200_000,
      toolOutputMaxBytes: 64_000,
      scratch: new WorkerScratch(hostDir, undefined),
      sandbox: undefined,
      mounted: false,
      systemPrompt: 'system',
      opening: 'opening',
      observedLines: 0,
      progress: createTurnProgress({
        spendUsd: () => 0,
        elapsedSec: () => 1,
        now: Date.now,
        counter: () => {},
      }),
      counter: swarmCounter,
      now: Date.now,
    })
    assert.equal(end.kind, 'finished')
    pool.dispose()
    const footer = coordinatorTools[0]!
    const line = footer.split('\n').find(l => l.startsWith('worker_live_facts '))
    assert.ok(line, footer)
    const live = JSON.parse(line.slice('worker_live_facts '.length)) as Record<string, unknown>
    assert.deepEqual(live['w1'], {
      live401: 1,
      live5xx: 1,
      probesSinceProve: 0,
      lastReject: { oracle: 'cross_tenant_read', reasonCode: 'no_differential', count: 1 },
      unprovedDiffs: ['GET /api/items/:id'],
    })
    assert.equal(counters.get('coding_swarm.unproved_diffs_surfaced'), 1)
    assert.equal(counters.get('coding_swarm.worker.last_reject_reported'), 1)
    assert.ok((counters.get('coding_swarm.tool_batch.parallel') ?? 0) >= 1, 'worker explore + ls')
    assert.ok((counters.get('coding_swarm.tool_batch.single') ?? 0) >= 2, 'coordinator + prove')
  })
})

describe('run cell terminal metrics ADT', () => {
  it('(c) measured carries the seam numbers; a missing or throwing port is unavailable, never 0', () => {
    const metrics = {
      probesSent: 0,
      costUsd: 0.5,
      tokens: 10,
      confirmedPersisted: 2,
      elapsedMs: 9,
      terminationReason: 'completed',
    }
    assert.deepEqual(snapshotTerminalMetrics({ getMetrics: () => metrics }), {
      kind: 'measured',
      ...metrics,
    })
    const absent = snapshotTerminalMetrics({})
    assert.equal(absent.kind, 'unavailable')
    assert.ok(!('probesSent' in absent), 'no numeric field to misread as a clean 0')
    const thrown = snapshotTerminalMetrics({
      getMetrics: () => {
        throw new Error('disposed')
      },
    })
    assert.equal(thrown.kind, 'unavailable')
    assert.match(thrown.kind === 'unavailable' ? thrown.reason : '', /getMetrics failed/)
  })
})
