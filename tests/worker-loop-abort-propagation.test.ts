/**
 * Worker stop-signal propagation (QA 4c9322568 n15):
 *   (a) the minimal worker forwards its `AbortSignal` into every `llm.complete()` request;
 *   (b) a stop while a turn is in flight: the late-resolving turn's tool calls NEVER execute, the loop exits `aborted`;
 *   (c) a stop mid-batch: every later tool call of that turn is skipped;
 *   (d) the seam port forwards `req.signal` to the live turn driver (which cancels the provider stream);
 *   (e) the Root outage wrapper never sleeps through / re-sends a request whose own signal already aborted.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'
import { inlineSandboxExecResult } from './helpers/sandbox-exec-result.ts'

import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import type { Option7TurnRequest } from '../src/server/engine/engine-contracts.ts'
import { absorbProviderOutages } from '../src/server/engine/coding-swarm/root-provider-outage.ts'
import { createSeamLlmPort } from '../src/server/engine/coding-swarm/seam-llm-port.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { codingSwarmCallScheduling } from '../src/server/engine/coding-swarm/tool-surface.ts'
import {
  createSwarmRunLedger,
  runMinimalCodingWorker,
  type MinimalSwarmRuntime,
  type SwarmLlmPort,
  type SwarmLlmRequest,
  type SwarmLlmResponse,
  type SwarmLlmToolCall,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { ProviderFailureError } from '../src/server/runtime/llm/provider-core-errors.ts'
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import { testKernelPort } from './helpers/kernel-port-test-factory.ts'
import { liveRuntimeAtWall } from './helpers/virtual-host-runtime.ts'
import { UNMETERED_OUTAGE } from './helpers/outage-account.ts'
import { hostOnlySession } from './helpers/worker-session-options.ts'
import { endsByTask } from './helpers/ends-by-task.ts'
import { sourceRepoPort } from './helpers/source-repo.ts'
import { err } from '../src/server/core/fx/result.ts'

const TARGET = 'http://app.test'
const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

const usage = { inputTokens: 10, cachedInputTokens: 0, outputTokens: 2, costUsd: 0 }
const bash = (id: string, command: string): SwarmLlmToolCall => ({
  id,
  type: 'function',
  function: { name: 'bash', arguments: JSON.stringify({ command }) },
})
const reply = (text: string, toolCalls: SwarmLlmToolCall[] = []): SwarmLlmResponse => ({
  text,
  toolCalls,
  finishReason: toolCalls.length > 0 ? 'tool_calls' : 'stop',
  usage,
  model: 'mock',
})

function workerRuntime(executed: string[], onExec: (command: string) => void): MinimalSwarmRuntime {
  return {
    ...inertScanRuntimePorts(),
    hostRuntime: liveRuntimeAtWall(() => 0),
    allowedOrigins: [TARGET],
    personas: [{ id: 'alice', authenticated: true, tenant: null, role: null }],
    broker: { send: async () => ({ status: 200, headers: {}, body: '{}' }), factLogCount: () => 0 },
    kernel: testKernelPort({
      listOracles: () => ['bola'],
    }),
    vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
    surface: { read: () => null },
    repo: sourceRepoPort(),
    sandbox: {
      execBash: async ({ command }) => {
        executed.push(command)
        onExec(command)
        return inlineSandboxExecResult({ stdout: `out:${command}` })
      },
    },
    transcript: { recordTurn: () => {}, flush: async () => {} },
    telemetry: {
      recordEvent: () => undefined,
      recordCounter: () => {},
      spendUsd: () => 0,
      mainPartMoney: () => ({ kind: 'unlimited' }),
      elapsedSec: () => 0,
    },
  }
}

async function runWorker(llm: SwarmLlmPort, ac: AbortController, onExec = (_c: string) => {}) {
  const executed: string[] = []
  const root = mkdtempSync(join(tmpdir(), 'worker-abort-'))
  dirs.push(root)
  const r = await runMinimalCodingWorker({
    role: { kind: 'subworker', duty: 'prover', brief: '' } as const,
    rt: workerRuntime(executed, onExec),
    llm,
    board: new SwarmBoard(),
    ledger: createSwarmRunLedger(),
    workerId: 'w1',
    area: 'repo:svc',
    target: TARGET,
    sessionId: 's-w1',
    ...hostOnlySession(join(root, 'w1')),
    signal: ac.signal,
    admitTurn: () => true,
    contextWindow: 64_000,
    toolOutputMaxBytes: 16_384,
  })
  return { r, executed }
}

function scriptedLlm(complete: (req: SwarmLlmRequest, n: number) => Promise<SwarmLlmResponse>) {
  const seen: SwarmLlmRequest[] = []
  const llm = endsByTask({
    model: 'mock',
    calls: () => seen.length,
    spendUsd: () => 0,
    complete: req => {
      seen.push(req)
      return complete(req, seen.length)
    },
  })
  return { llm, seen }
}

describe('minimal worker abort propagation', () => {
  test('forwards the worker AbortSignal into every llm.complete() request', async () => {
    const ac = new AbortController()
    const { llm, seen } = scriptedLlm(async (_req, n) =>
      n === 1 ? reply('read', [bash('c0', 'ls a')]) : reply('done'),
    )
    const { r, executed } = await runWorker(llm, ac)
    assert.equal(r.stopReason, 'finished')
    assert.deepEqual(executed, ['ls a'])
    assert.equal(seen.length, 2)
    for (const req of seen) assert.equal(req.signal, ac.signal)
  })

  test('a stop during an in-flight turn: the late tool calls never execute and the loop exits aborted', async () => {
    const ac = new AbortController()
    const { llm, seen } = scriptedLlm(async () => {
      ac.abort() // the engine stops the run while the provider call is in flight
      return reply('late', [bash('c0', 'ls a'), bash('c1', 'ls b')]) // ...and the turn still resolves late
    })
    const { r, executed } = await runWorker(llm, ac)
    assert.equal(r.stopReason, 'aborted')
    assert.deepEqual(executed, [], 'zero late tool calls executed')
    assert.equal(r.toolCalls, 0)
    assert.equal(seen.length, 1, 'no further turn requested')
  })

  test('a stop mid-batch skips every later tool call of the turn', async () => {
    const ac = new AbortController()
    // A prove call is an ordered barrier: it runs alone after the first group, so the stop lands between groups.
    const later = bash('c1', 'kovo-run --prove --oracle bola')
    assert.equal(codingSwarmCallScheduling(later), 'ordered')
    const { llm, seen } = scriptedLlm(async () => reply('read', [bash('c0', 'ls a'), later]))
    const { r, executed } = await runWorker(llm, ac, () => ac.abort())
    assert.equal(r.stopReason, 'aborted')
    assert.deepEqual(executed, ['ls a'])
    assert.equal(r.toolCalls, 1, 'the call after the stop never dispatched')
    assert.equal(seen.length, 1)
  })
})

describe('signal forwarding through the LLM ports', () => {
  test('the seam port forwards req.signal to the live turn driver', async () => {
    const got: Option7TurnRequest[] = []
    const port = createSeamLlmPort(
      {
        model: 'seam',
        contextWindow: 128_000,
        turnDriver: async req => {
          got.push(req)
          return err({ kind: 'stopped' })
        },
      },
      () => {},
    )
    const ac = new AbortController()
    await assert.rejects(
      port.complete({ messages: [{ role: 'user', content: 'hi' }], signal: ac.signal }),
    )
    await assert.rejects(port.complete({ messages: [{ role: 'user', content: 'hi' }] }))
    assert.equal(got[0]!.signal, ac.signal)
    assert.equal('signal' in got[1]!, false, 'a signal-less one-shot request stays byte-identical')
  })

  test('the Root outage wrapper forwards req.signal and never re-sends an aborted request', async () => {
    const drop = new ProviderFailureError('dropped', { kind: 'stream_drop' })
    const { llm, seen } = scriptedLlm(async () => {
      throw drop
    })
    const counters: string[] = []
    const wrapped = absorbProviderOutages(llm, {
      ...UNMETERED_OUTAGE,
      owner: 'root',
      signal: new AbortController().signal, // the run itself is still live
      deadlineMs: () => Date.now() + 3_600_000,
      runtime: liveHostRuntime,
      counter: name => void counters.push(name),
    })
    const ac = new AbortController()
    ac.abort()
    await assert.rejects(wrapped.complete({ messages: [], signal: ac.signal }), drop)
    assert.equal(seen.length, 1, 'never re-sent')
    assert.equal(seen[0]!.signal, ac.signal)
    assert.deepEqual(counters, [], 'no cooldown absorbed')
  })
})
