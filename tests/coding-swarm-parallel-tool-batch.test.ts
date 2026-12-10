/**
 * Within-turn parallel tool batching (`runToolCallBatch`):
 *   (a) consecutive independent calls overlap (wall time ~max(t_i), not sum(t_i)) while results are committed in
 *       exact call-index order whatever the completion order;
 *   (b) `kovo-run --prove` and piped builtins are ordered barriers; malformed calls stay concurrent usage errors;
 *   (c) the minimal worker appends `role: "tool"` results in `toolCalls` order, so the next request's frozen head is
 *       byte-identical across completion-order permutations;
 *   (d) tool-bearing provider payloads opt into `parallel_tool_calls`.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'

import {
  buildChatCompletionsPayload,
  buildResponsesPayload,
} from '../src/server/app/kovo-scan-runtime-llm-wire.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import {
  codingSwarmCallScheduling,
  runToolCallBatch,
} from '../src/server/engine/coding-swarm/tool-surface.ts'
import {
  createSwarmRunLedger,
  runMinimalCodingWorker,
  type MinimalSwarmRuntime,
  type SwarmLlmPort,
  type SwarmLlmRequest,
  type SwarmLlmResponse,
  type SwarmLlmToolCall,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { testKernelPort } from './helpers/kernel-port-test-factory.ts'

const TARGET = 'http://app.test'
const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

const usage = { inputTokens: 10, cachedInputTokens: 0, outputTokens: 2, costUsd: 0 }
const sleep = (ms: number) => new Promise<void>(done => setTimeout(done, ms))
const bash = (id: string, command: string, stdin?: string): SwarmLlmToolCall => ({
  id,
  type: 'function',
  function: { name: 'bash', arguments: JSON.stringify({ command, ...(stdin ? { stdin } : {}) }) },
})
const reply = (text: string, toolCalls: SwarmLlmToolCall[] = []): SwarmLlmResponse => ({
  text,
  toolCalls,
  finishReason: toolCalls.length > 0 ? 'tool_calls' : 'stop',
  usage,
  model: 'mock',
})

describe('runToolCallBatch', () => {
  test('4 concurrent calls finish in ~max(t_i) and commit in exact call-index order', async () => {
    const delays = [160, 40, 120, 80]
    const calls = delays.map((_, i) => bash(`c${i}`, `echo ${i}`))
    const finished: string[] = []
    const committed: string[] = []
    const started = Date.now()
    await runToolCallBatch(calls, {
      schedule: () => 'concurrent',
      execute: async call => {
        await sleep(delays[Number(call.id.slice(1))]!)
        finished.push(call.id)
        return call.id
      },
      commit: async (call, out) => {
        assert.equal(out, call.id)
        committed.push(call.id)
      },
      stopped: () => false,
      counter: () => {},
    })
    const elapsed = Date.now() - started
    assert.deepEqual(finished, ['c1', 'c3', 'c2', 'c0'], 'calls really overlapped')
    assert.deepEqual(committed, ['c0', 'c1', 'c2', 'c3'])
    assert.ok(elapsed < 160 + 120, `elapsed ${elapsed}ms ~ max(t_i), sum(t_i) = 400ms`)
  })

  test('an ordered call is a barrier; stopped() skips every later call', async () => {
    const log: string[] = []
    const calls = ['a', 'b', 'P', 'c', 'F', 'z'].map(id => bash(id, id))
    let finished = false
    await runToolCallBatch(calls, {
      schedule: call => (call.id === 'P' || call.id === 'F' ? 'ordered' : 'concurrent'),
      execute: async call => {
        log.push(`start:${call.id}`)
        await sleep(call.id === 'a' ? 30 : 5)
        log.push(`end:${call.id}`)
        if (call.id === 'F') finished = true
        return call.id
      },
      commit: async call => void log.push(`commit:${call.id}`),
      stopped: () => finished,
      counter: () => {},
    })
    assert.deepEqual(log, [
      'start:a',
      'start:b',
      'end:b',
      'end:a',
      'commit:a',
      'commit:b',
      'start:P',
      'end:P',
      'commit:P',
      'start:c',
      'end:c',
      'commit:c',
      'start:F',
      'end:F',
      'commit:F',
    ])
  })

  test('a rejection settles its siblings, commits the earlier results, then rethrows at its index', async () => {
    const committed: string[] = []
    let siblingsSettled = 0
    const calls = ['a', 'b', 'c'].map(id => bash(id, id))
    await assert.rejects(
      runToolCallBatch(calls, {
        schedule: () => 'concurrent',
        execute: async call => {
          await sleep(call.id === 'c' ? 20 : 1)
          siblingsSettled += 1
          if (call.id === 'b') throw new Error('transcript sink down')
          return call.id
        },
        commit: async call => void committed.push(call.id),
        stopped: () => false,
        counter: () => {},
      }),
      /transcript sink down/,
    )
    assert.equal(siblingsSettled, 3, 'no orphaned in-flight call')
    assert.deepEqual(committed, ['a'])
  })
})

describe('codingSwarmCallScheduling', () => {
  test('prove and piped builtins are ordered; explore, board, shell and malformed calls are concurrent', () => {
    const malformed: SwarmLlmToolCall = {
      id: 'm',
      type: 'function',
      function: { name: 'bash', arguments: '{not json' },
    }
    const cases: Array<[SwarmLlmToolCall, string]> = [
      [bash('1', 'kovo-run --prove bola --from r1'), 'ordered'],
      [bash('2', "kovo-run <<'EOF' | rg 200\nreturn 1\nEOF"), 'ordered'],
      [bash('2b', 'kovo-board list | rg lead'), 'ordered'],
      [bash('3', 'kovo-run', "await kovo.get('alice', '/x')"), 'concurrent'],
      [bash('4', 'kovo-board fact the list route is paginated'), 'concurrent'],
      [bash('5', "rg -n 'tenant' src && sed -n '1,40p' src/a.ts"), 'concurrent'],
      [malformed, 'concurrent'],
    ]
    for (const [call, want] of cases)
      assert.equal(codingSwarmCallScheduling(call), want, call.function.arguments)
  })
})

function workerRuntime(delays: Readonly<Record<string, number>>): MinimalSwarmRuntime {
  return {
    allowedOrigins: [TARGET],
    personas: [{ id: 'alice', authenticated: true, tenant: null, role: null }],
    broker: { send: async () => ({ status: 200, headers: {}, body: '{}' }), factLogCount: () => 0 },
    kernel: testKernelPort({
      prove: async input => ({ confirmed: false, oracle: input.oracle, reasonCode: 'no_diff' }),
      listOracles: () => ['bola'],
    }),
    vault: { listTemplates: () => [], roleDenialCount: () => 0 },
    browser: { navigate: async () => ({ status: 200 }) },
    surface: { read: () => null },
    repo: null,
    sandbox: {
      execBash: async ({ command }) => {
        await sleep(delays[command] ?? 0)
        return { exitCode: 0, stdout: `out:${command}`, stderr: '' }
      },
    },
    transcript: { recordTurn: () => {}, flush: async () => {} },
    telemetry: { recordCounter: () => {}, spendUsd: () => 0, elapsedSec: () => 0 },
  }
}

async function runWorker(delays: Readonly<Record<string, number>>) {
  const seen: SwarmLlmRequest['messages'][] = []
  const commands = Object.keys(delays)
  const script = [
    reply(
      'read',
      commands.map((c, i) => bash(`call_${i}`, c)),
    ),
    reply('done'),
  ]
  const llm: SwarmLlmPort = {
    model: 'mock',
    calls: () => seen.length,
    spendUsd: () => 0,
    async complete(req) {
      seen.push(req.messages.map(m => ({ ...m })))
      return script[seen.length - 1] ?? reply('done')
    },
  }
  const root = mkdtempSync(join(tmpdir(), 'parallel-tool-batch-'))
  dirs.push(root)
  const started = Date.now()
  const r = await runMinimalCodingWorker({
    role: { kind: 'child', mode: 'verify', brief: '' } as const,
    rt: workerRuntime(delays),
    llm,
    board: new SwarmBoard(() => {}),
    ledger: createSwarmRunLedger(),
    workerId: 'w1',
    area: 'repo:svc',
    target: TARGET,
    sessionId: 's-w1',
    scratchDir: join(root, 'w1'),
    signal: new AbortController().signal,
    admitTurn: () => true,
    contextWindow: 64_000,
    toolOutputMaxBytes: 16_384,
    nowMs: () => 0,
  })
  return { r, seen, root, elapsed: Date.now() - started }
}

describe('minimal worker parallel tool batch', () => {
  test('dispatches 4 bash calls concurrently and appends tool results in exact tool_call_id order', async () => {
    const delays = { 'ls a': 160, 'ls b': 40, 'ls c': 120, 'ls d': 80 }
    const { r, seen, elapsed } = await runWorker(delays)
    assert.equal(r.stopReason, 'finished')
    assert.equal(r.toolCalls, 4)
    assert.ok(elapsed < 160 + 120, `elapsed ${elapsed}ms ~ max(t_i), sum(t_i) = 400ms`)
    const tools = seen[1]!.filter(m => m.role === 'tool')
    assert.deepEqual(
      tools.map(m => m.tool_call_id),
      ['call_0', 'call_1', 'call_2', 'call_3'],
    )
    assert.deepEqual(
      tools.map(m => m.content),
      ['exit=0\nout:ls a', 'exit=0\nout:ls b', 'exit=0\nout:ls c', 'exit=0\nout:ls d'],
    )
    // Append-only: turn 2 extends turn 1's request byte-for-byte (frozen KV head).
    const head = JSON.stringify(seen[0])
    assert.equal(JSON.stringify(seen[1]!.slice(0, seen[0]!.length)), head)
  })

  test('the next request is byte-identical whatever order the calls complete in', async () => {
    const a = await runWorker({ 'ls a': 90, 'ls b': 10, 'ls c': 60, 'ls d': 30 })
    const b = await runWorker({ 'ls a': 10, 'ls b': 90, 'ls c': 30, 'ls d': 60 })
    // The opening names this run's host scratch plane (`<root>/w1/shared`); only that per-run temp root may differ.
    const norm = (x: { seen: unknown[]; root: string }) =>
      JSON.stringify(x.seen[1]).split(x.root).join('<root>')
    assert.ok(
      JSON.stringify(a.seen[1]).includes(a.root),
      'the opening cites the run-shared plane path',
    )
    assert.equal(norm(a), norm(b))
  })
})

describe('provider payloads opt into parallel tool calls', () => {
  const profile = { model: 'm', apiKey: 'k', endpoint: 'https://llm.test/v1' }
  const tool = {
    type: 'function' as const,
    function: { name: 'bash', description: 'd', parameters: { type: 'object' } },
  }
  const messages = [{ role: 'user' as const, content: 'go' }]

  test('Chat Completions and Responses set parallel_tool_calls only when tools are offered', () => {
    const cfg = profile as unknown as Parameters<typeof buildChatCompletionsPayload>[0]
    assert.equal(
      buildChatCompletionsPayload(cfg, { messages, tools: [tool] }).parallel_tool_calls,
      true,
    )
    assert.equal(buildResponsesPayload(cfg, { messages, tools: [tool] }).parallel_tool_calls, true)
    assert.equal('parallel_tool_calls' in buildChatCompletionsPayload(cfg, { messages }), false)
    assert.equal('parallel_tool_calls' in buildResponsesPayload(cfg, { messages }), false)
  })
})
