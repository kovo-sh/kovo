/**
 * Flash scaling W2 worker depth (`<5s`, `$0`, the real worker loop over a scripted LLM):
 *   1. a child's prose never ends its session; its first `end_task` does, and that summary is its report;
 *   2. the `[host progress]` line carries the run's spend / elapsed / turns / `explores_since_prove` facts only (the
 *      per-worker activity tail was retired);
 *   3. a checkpoint reset appends the latest `r<N>` to the fresh session and the worker posts no host-authored leads;
 *   4. turn admission is the run's one shared `admitTurn` gate (no hollow per-worker USD slice option):
 *      a refusal stops the worker cleanly (`budget`) regardless of its own billed USD.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'
import type { RuntimeSourceLead } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import {
  createSwarmRunLedger,
  runMinimalCodingWorker,
  type MinimalSwarmRuntime,
  type MinimalWorkerOptions,
  type SwarmLlmMessage,
  type SwarmLlmPort,
  type SwarmLlmResponse,
  type SwarmLlmToolCall,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { ProviderFailureError } from '../src/server/runtime/llm/provider-core-errors.ts'
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import { testKernelPort } from './helpers/kernel-port-test-factory.ts'
import { liveRuntimeAtWall } from './helpers/virtual-host-runtime.ts'
import { hostOnlySession } from './helpers/worker-session-options.ts'
import { inlineSandboxExecResult } from './helpers/sandbox-exec-result.ts'
import { moneyLeft } from './helpers/main-part-money.ts'
import { endsByTask } from './helpers/ends-by-task.ts'
import { sourceRepoPort } from './helpers/source-repo.ts'

const TARGET = 'http://app.test'
const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

const bash = (id: string, command: string): SwarmLlmToolCall => ({
  id,
  type: 'function',
  function: { name: 'bash', arguments: JSON.stringify({ command }) },
})

const reply = (
  text: string,
  toolCalls: SwarmLlmToolCall[] = [],
  costUsd = 0,
): SwarmLlmResponse => ({
  text,
  toolCalls,
  finishReason: toolCalls.length > 0 ? 'tool_calls' : 'stop',
  usage: { inputTokens: 10, cachedInputTokens: 0, outputTokens: 5, costUsd },
  model: 'flash',
})

interface Harness {
  readonly result: Awaited<ReturnType<typeof runMinimalCodingWorker>>
  /** Every request's messages, deep-copied at call time. */
  readonly requests: SwarmLlmMessage[][]
  readonly board: SwarmBoard
  readonly sourceLeads: RuntimeSourceLead[]
  readonly counters: Map<string, number>
}

async function runWorker(
  script: (call: number) => SwarmLlmResponse,
  extra: Partial<MinimalWorkerOptions> = {},
): Promise<Harness> {
  const requests: SwarmLlmMessage[][] = []
  const counters = new Map<string, number>()
  const sourceLeads: RuntimeSourceLead[] = []
  const llm = endsByTask({
    model: 'flash',
    calls: () => requests.length,
    spendUsd: () => 0,
    complete: async req => {
      requests.push(JSON.parse(JSON.stringify(req.messages)) as SwarmLlmMessage[])
      return script(requests.length)
    },
  })
  const rt: MinimalSwarmRuntime = {
    ...inertScanRuntimePorts(),
    hostRuntime: liveRuntimeAtWall(() => 0),
    allowedOrigins: [TARGET],
    personas: [],
    broker: { send: async () => ({ status: 200, headers: {}, body: '{}' }), factLogCount: () => 0 },
    kernel: testKernelPort({ postSourceLead: lead => void sourceLeads.push(lead) }),
    vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
    surface: { read: () => null },
    repo: sourceRepoPort(),
    sandbox: { execBash: async () => inlineSandboxExecResult({ stdout: 'ok' }) },
    transcript: { recordTurn: () => {}, flush: async () => {} },
    telemetry: {
      recordEvent: () => undefined,
      recordCounter: (name, delta = 1) =>
        void counters.set(name, (counters.get(name) ?? 0) + delta),
      spendUsd: () => 0,
      mainPartMoney: () => moneyLeft(1, 0),
      elapsedSec: () => 0,
    },
  }
  const root = mkdtempSync(join(tmpdir(), 'flash-worker-depth-'))
  dirs.push(root)
  const board = new SwarmBoard()
  const result = await runMinimalCodingWorker({
    role: { kind: 'subworker', duty: 'prover', brief: '' } as const,
    rt,
    llm,
    board,
    ledger: createSwarmRunLedger(),
    workerId: 'w1',
    area: 'src/api',
    target: TARGET,
    sessionId: 's-w1',
    ...hostOnlySession(join(root, 'w1')),
    signal: new AbortController().signal,
    admitTurn: () => true,
    contextWindow: 64_000,
    toolOutputMaxBytes: 16_384,
    ...extra,
  })
  return { result, requests, board, sourceLeads, counters }
}

const progressTailOf = (m: SwarmLlmMessage | undefined): string => {
  const content = m?.role === 'user' ? (m.content ?? '') : ''
  assert.ok(content.startsWith('[host progress]'), 'a host progress line')
  return content
}

describe('child final report', () => {
  test('end_task ends the session at once; its report is one summary and one lead', async () => {
    const h = await runWorker(() => reply('I think GET /api/docs/7 leaks.'))
    assert.equal(h.result.stopReason, 'finished')
    assert.equal(h.result.turns, 1)
    assert.equal(h.result.summary, 'I think GET /api/docs/7 leaks.')
    assert.equal(h.requests.length, 1)
    assert.equal(h.sourceLeads.filter(l => l.source === 'final_reply').length, 1)
  })
})

describe('[host progress] line', () => {
  test('carries the run facts and no per-worker activity tail', async () => {
    const h = await runWorker(n => (n <= 2 ? reply('', [bash(`c${n}`, 'ls')]) : reply('done')), {
      runway: { kind: 'bounded', budgetUsd: 1, deadlineMs: () => null },
    })
    assert.equal(h.result.turns, 3)
    for (const n of [1, 2]) {
      const line = progressTailOf(h.requests[n]!.at(-1))
      assert.match(line, / · explores_since_prove 0$/)
      assert.doesNotMatch(line, /source_reads|reads_since_live_probe|prove_calls|live_2xx/)
    }
  })
})

describe('checkpoint continuity', () => {
  for (const kind of ['context_overflow', 'request_size_limit'] as const)
    test(`${kind}: a fresh wN.rK session appends the latest round; exit posts no host leads`, async () => {
      const overflow = new ProviderFailureError('prompt too large', { kind })
      const h = await runWorker(n => {
        if (n === 1) return reply('', [bash('c1', "kovo-run -e 'console.log(1)'")])
        if (n === 2) throw overflow
        return reply('Done.')
      })
      assert.equal(h.result.checkpointResets, 1)
      const resume = h.requests[2]!.at(-1)!
      assert.equal(resume.role, 'user')
      assert.equal(resume.content, '[host progress] checkpoint 1 · latest_round r1')
      assert.deepEqual(
        h.board.readDeltaSince(0).events.filter(e => e.workerId === 'host'),
        [],
      )
      assert.deepEqual(
        h.sourceLeads.filter(l => l.workerId === 'host'),
        [],
      )
    })
})

describe('shared admitTurn is the only turn gate', () => {
  test('the worker stops when the shared gate refuses, not at a private USD slice', async () => {
    let admitted = 0
    const h = await runWorker(n => reply('', [bash(`c${n}`, 'ls')], 0.01), {
      admitTurn: () => admitted++ < 5,
      // @ts-expect-error pmr-0e39027e3c9f: no per-worker USD slice seam option (it had no production caller)
      budgetUsdSlice: 0.025,
    })
    assert.equal(h.result.stopReason, 'budget')
    assert.equal(h.result.turns, 5)
    assert.equal(h.counters.get('coding_swarm_minimal.budget_slice_exhausted'), undefined)
  })
})
