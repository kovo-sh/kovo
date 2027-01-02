/**
 * Council #46 stream S4a (Rung 1, < 5s): the Root's raw sub-worker facts, tool-batch counters and the run cell's
 * measured-vs-unavailable terminal metrics.
 *
 *   (b) a REAL pool sub-worker: the pool's live facts carry its raw `{ workerId, area, status, turns,
 *       wireHops, proves, confirmed, elapsedSec }` (host-counted; the per-worker activity tally was retired), and the
 *       loop emits `tool_batch.*`;
 *   (c) terminal metrics are `measured` (with the seam's numbers) or explicitly `unavailable`, never a silent `0`.
 */
import {
  noForkBoot,
  noOpenRounds,
  unwiredPremiseQuery,
} from './helpers/kernel-port-test-factory.ts'
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import type { ProofScriptInput } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { snapshotTerminalMetrics } from '../src/server/app/run-cell.ts'
import { RefusedWriteFrontier } from '../src/server/engine/coding-swarm/refused-write-lead.ts'
import { SwarmBoard, UNANCHORED_LEAD } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { SwarmWorkerPool } from '../src/server/engine/coding-swarm/swarm-worker-loop.ts'
import { runToolCallBatch } from '../src/server/engine/coding-swarm/tool-surface.ts'
import {
  createSwarmRunLedger,
  type MinimalSwarmRuntime,
  type SwarmLlmPort,
  type SwarmLlmRequest,
  type SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { inlineSandboxExecResult } from './helpers/sandbox-exec-result.ts'
import { UNMETERED_OUTAGE } from './helpers/outage-account.ts'
import { moneyLeft } from './helpers/main-part-money.ts'
import { endsByTask } from './helpers/ends-by-task.ts'
import { sourceRepoPort } from './helpers/source-repo.ts'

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

describe('raw Law-3 live worker facts', () => {
  it('(b) a running worker shows its raw facts; batch counters emitted', async () => {
    const counters = new Map<string, number>()
    const count = (n: string, d = 1) => void counters.set(n, (counters.get(n) ?? 0) + d)
    let release = (): void => {}
    const gate = new Promise<void>(r => (release = r))
    const llm = endsByTask({
      model: 'mock',
      contextWindow: 200_000,
      calls: () => 0,
      spendUsd: () => 0,
      async complete(req: SwarmLlmRequest) {
        const { turn } = req.conversation!
        await new Promise(r => setImmediate(r))
        if (turn === 0)
          return reply('', [
            bash('kovo-run', "await kovo.user('alice').fetch('/api/items/7')"),
            bash('ls src'),
          ])
        if (turn === 1)
          return reply('', [bash('kovo-run --prove cross_tenant_read --op "GET /x"', 'script')])
        await gate
        return reply('worker done')
      },
    })
    const rt: MinimalSwarmRuntime = {
      ...inertScanRuntimePorts(),
      runId: 'run-c46-s4a',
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
            bodyDigest: 'sha256:0',
            universe: { kind: 'canonical' as const },
            foreignCanaryHits:
              i === 0
                ? [
                    {
                      relation: 'foreign_canary' as const,
                      carrier: 'body' as const,
                      source: 'round_mint' as const,
                      persona: 'bob',
                      offset: 0,
                      snippet: '',
                    },
                  ]
                : [],
          })),
          browserExchanges: 0,
        }),
      },
      vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
      surface: { read: () => null },
      repo: sourceRepoPort(),
      sandbox: { execBash: async () => inlineSandboxExecResult({ stdout: 'src\n' }) },
      telemetry: {
        recordEvent: () => undefined,
        recordCounter: count,
        spendUsd: () => 0,
        mainPartMoney: () => moneyLeft(50, 0),
        elapsedSec: () => 1,
      },
    }
    const board = new SwarmBoard()
    const ledger = createSwarmRunLedger()
    const controller = new AbortController()
    const swarmCounter = (n: string, d = 1) => count(`coding_swarm.${n}`, d)
    const pool = new SwarmWorkerPool({
      rt,
      llm,
      board,
      refusedWrites: new RefusedWriteFrontier(),
      ledger,
      target: `${ORIGIN}/`,
      sessionPrefix: 'run-c46-s4a',
      signal: controller.signal,
      admitTurn: () => !controller.signal.aborted,
      budgetUsd: 50,
      deadlineMs: () => null,
      outage: UNMETERED_OUTAGE,
      contextWindow: 200_000,
      toolOutputMaxBytes: 64_000,
      scratchRoot: tempDir('kovo-c46-pool-'),
      counter: swarmCounter,
      failRun: err => assert.fail(String(err)),
    })
    // Admitted the way the Root's orchestrator admits it: lease + `spawned` first, then the launch.
    board.recordWorkerLifecycle('w1', { phase: 'spawned', area: 'items' })
    pool.launch({
      workerId: 'w1',
      area: 'items',
      brief: 'brief',
      lead: UNANCHORED_LEAD,
      duty: 'prover',
      start: { toolCallId: 'call_1', lead: null },
      context: { kind: 'fresh' },
    })
    // Let the worker run its explore + prove turns and block on the gate (still active).
    const waitUntil = Date.now() + 10_000
    while ((pool.activeFacts()[0]?.turns ?? 0) < 2 && Date.now() < waitUntil)
      await new Promise(r => setImmediate(r))
    const w1 = pool.activeFacts().find(w => w.workerId === 'w1')!
    assert.deepEqual(Object.keys(w1).sort(), [
      'area',
      'confirmed',
      'elapsedSec',
      'proves',
      'status',
      'turns',
      'wireHops',
      'workerId',
    ])
    assert.deepEqual([w1.area, w1.status, w1.turns], ['items', 'running', 2])
    release()
    await pool.drain()
    pool.dispose()
    assert.ok((counters.get('coding_swarm.tool_batch.parallel') ?? 0) >= 1, 'worker explore + ls')
    assert.ok((counters.get('coding_swarm.tool_batch.single') ?? 0) >= 1, 'the ordered prove')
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
    const thrown = snapshotTerminalMetrics({
      getMetrics: () => {
        throw new Error('disposed')
      },
    })
    assert.equal(thrown.kind, 'unavailable')
    assert.ok(!('probesSent' in thrown), 'no numeric field to misread as a clean 0')
    assert.match(thrown.kind === 'unavailable' ? thrown.reason : '', /getMetrics failed/)
  })
})
