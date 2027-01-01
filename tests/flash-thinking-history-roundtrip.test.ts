/**
 * Provider reasoning rides multi-turn worker history verbatim (Harness Law 1: append-only, never stripped):
 *   1. the live driver's content mapper captures EVERY pi-ai thinking block verbatim (signed, redacted, empty-text);
 *   2. worker loop -> seam port -> grouped `{ text, toolCalls, reasoning }` history -> `toV9PiMessages` -> the real
 *      pi-ai `responses` codec replays turns 1..N's reasoning items byte-identical on turns 2..N+1, and every request
 *      is a byte-for-byte prefix of the next one (KV-prefix immutability);
 *   3. reasoning replays only onto the wire that produced it; a reasoning-free turn stays byte-identical to the
 *      legacy grouped shape; a malformed reasoning field fails closed (never a partial signed sequence);
 *   4. `WorkerSession` counts reasoning once in its proactive overflow estimate (via the provider `outputTokens`).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'
import { normalizeContext, type Message, type Model } from '@earendil-works/pi-ai'
import { convertResponsesMessages } from '@earendil-works/pi-ai/api/openai-responses-shared'
import { inlineSandboxExecResult } from './helpers/sandbox-exec-result.ts'

import { decodeAssistantTurn } from '../src/server/engine/live-turn-kv-prefix.ts'
import type {
  AssistantReasoning,
  ContextMessage,
  TurnWireOrigin,
} from '../src/server/engine/engine-contracts.ts'
import { readAssistantOutput } from '../src/server/engine/live-transcript-writer.ts'
import { toV9PiMessages, turnWireOrigin } from '../src/server/engine/live-turn-call-ids.ts'
import {
  extractActionsFromContent,
  type AssistantContentPart,
} from '../src/server/engine/live-turn-output.ts'
import { createSeamLlmPort } from '../src/server/engine/coding-swarm/seam-llm-port.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { WorkerScratch } from '../src/server/engine/coding-swarm/run-artifacts.ts'
import { WorkerSession } from '../src/server/engine/coding-swarm/worker-checkpoint.ts'
import {
  createSwarmRunLedger,
  runMinimalCodingWorker,
  type MinimalSwarmRuntime,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import { testKernelPort } from './helpers/kernel-port-test-factory.ts'
import { liveRuntimeAtWall } from './helpers/virtual-host-runtime.ts'
import { hostOnlySession } from './helpers/worker-session-options.ts'
import { endsByTask } from './helpers/ends-by-task.ts'

const TARGET = 'http://app.test'
const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})
const tempDir = (prefix: string): string => {
  const d = mkdtempSync(join(tmpdir(), prefix))
  dirs.push(d)
  return d
}

const MODEL: Model<'openai-responses'> = {
  id: 'flash-reasoner',
  name: 'flash-reasoner',
  api: 'openai-responses',
  provider: 'kovo',
  baseUrl: 'http://127.0.0.1:1/api/v1',
  reasoning: true,
  input: ['text'],
  cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
  contextWindow: 128_000,
  maxTokens: 8_000,
}
const WIRE: TurnWireOrigin = turnWireOrigin(MODEL)

/** A `responses` reasoning item as pi-ai stores it in `thinkingSignature` (summary + opaque encrypted content). */
const reasoningItem = (n: number): string =>
  JSON.stringify({
    type: 'reasoning',
    id: `rs_${n}`,
    summary: [{ type: 'summary_text', text: `plan ${n}` }],
    encrypted_content: `opaque+${n}/==`,
  })
const thinking = (n: number): AssistantContentPart => ({
  type: 'thinking',
  thinking: `  plan ${n}\n`,
  thinkingSignature: reasoningItem(n),
})
const bashCall = (n: number): AssistantContentPart => ({
  type: 'toolCall',
  id: `call_${n}|fc_${n}`,
  name: 'bash',
  arguments: { command: `ls dir${n}` },
})

function workerRuntime(): MinimalSwarmRuntime {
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
    repo: null,
    sandbox: {
      execBash: async ({ command }) => inlineSandboxExecResult({ stdout: `out:${command}` }),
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

describe('live content mapper', () => {
  test('captures every thinking block verbatim with its serving wire (signed, redacted, empty-text)', () => {
    const actions = extractActionsFromContent(
      [
        thinking(1),
        { type: 'text', text: 'probe' },
        { type: 'thinking', thinking: '', thinkingSignature: reasoningItem(2) },
        { type: 'thinking', thinking: 'hidden', thinkingSignature: 'enc', redacted: true },
        bashCall(1),
      ],
      WIRE,
    )
    const out = readAssistantOutput(actions)!
    assert.equal(
      out.thinking,
      'plan 1',
      'the clipped transcript view still trims and skips redacted blocks',
    )
    assert.deepEqual(out.reasoning, {
      wire: WIRE,
      blocks: [
        { thinking: '  plan 1\n', signature: reasoningItem(1), redacted: false },
        { thinking: '', signature: reasoningItem(2), redacted: false },
        { thinking: 'hidden', signature: 'enc', redacted: true },
      ],
    })
    const plain = extractActionsFromContent([{ type: 'text', text: 'no reasoning' }], WIRE)
    assert.equal(readAssistantOutput(plain)!.reasoning, undefined)
  })
})

describe('multi-turn worker history -> responses wire body', () => {
  test('replays turns 1..N reasoning verbatim and keeps every request a byte prefix of the next', async () => {
    const script: AssistantContentPart[][] = [
      [thinking(1), { type: 'text', text: 'look around' }, bashCall(1)],
      [thinking(2), bashCall(2)],
      [thinking(3), { type: 'text', text: 'area exhausted' }],
    ]
    const contexts: ContextMessage[][] = []
    const bodies: unknown[][] = []
    const llm = endsByTask(
      createSeamLlmPort(
        {
          model: MODEL.id,
          contextWindow: MODEL.contextWindow,
          turnDriver: async req => {
            contexts.push([...req.messages])
            const { systemPrompt, piMessages } = toV9PiMessages(
              req.messages,
              MODEL,
              () => undefined,
            )
            bodies.push(
              convertResponsesMessages(
                MODEL,
                normalizeContext({ systemPrompt, messages: piMessages }),
                new Set(['kovo']),
              ),
            )
            return extractActionsFromContent(script[contexts.length - 1]!, WIRE)
          },
        },
        () => {},
      ),
    )
    const root = tempDir('flash-thinking-worker-')
    const r = await runMinimalCodingWorker({
      role: { kind: 'subworker', duty: 'prover', brief: '' } as const,
      rt: workerRuntime(),
      llm,
      board: new SwarmBoard(() => {}),
      ledger: createSwarmRunLedger(),
      workerId: 'w1',
      area: 'repo:svc',
      target: TARGET,
      sessionId: 's-w1',
      ...hostOnlySession(join(root, 'w1')),
      signal: new AbortController().signal,
      admitTurn: () => true,
      contextWindow: 128_000,
      toolOutputMaxBytes: 16_384,
    })
    assert.equal(r.stopReason, 'finished')
    assert.equal(bodies.length, 3)

    // Reasoning items of every earlier turn reach the wire verbatim (the exact stored item), ahead of that turn's calls.
    const reasoningItems = (body: unknown[]) =>
      body.filter(i => (i as { type?: unknown }).type === 'reasoning').map(i => JSON.stringify(i))
    assert.deepEqual(reasoningItems(bodies[0]!), [])
    assert.deepEqual(reasoningItems(bodies[1]!), [reasoningItem(1)])
    assert.deepEqual(reasoningItems(bodies[2]!), [reasoningItem(1), reasoningItem(2)])
    const turn1 = bodies[1]!.map(
      i => (i as { type?: string }).type ?? (i as { role?: string }).role,
    )
    const at = turn1.indexOf('reasoning')
    assert.deepEqual(turn1.slice(at, at + 3), ['reasoning', 'message', 'function_call'])

    // KV-prefix immutability: history and wire body of turn N are byte-identical prefixes of turn N+1.
    for (let n = 1; n < bodies.length; n++) {
      const prev = contexts[n - 1]!
      assert.equal(JSON.stringify(contexts[n]!.slice(0, prev.length)), JSON.stringify(prev))
      const wirePrev = JSON.stringify(bodies[n - 1]).slice(0, -1)
      assert.ok(
        JSON.stringify(bodies[n]).startsWith(wirePrev),
        `wire body ${n} extends body ${n - 1}`,
      )
    }
  })
})

describe('grouped turn encoding + replay scope', () => {
  const reasoning: AssistantReasoning = {
    wire: WIRE,
    blocks: [
      { thinking: 'why', signature: 'sig-1', redacted: false },
      { thinking: '', signature: 'enc-2', redacted: true },
    ],
  }
  const turnMessage = (r: AssistantReasoning | undefined): ContextMessage => ({
    role: 'assistant',
    content: JSON.stringify({ text: 'ok', toolCalls: [], ...(r ? { reasoning: r } : {}) }),
  })
  const replay = (msg: ContextMessage, target: Model<'openai-responses'>) => {
    const { piMessages } = toV9PiMessages(
      [{ role: 'system', content: 's' }, msg],
      target,
      () => undefined,
    )
    return piMessages[0] as Extract<Message, { role: 'assistant' }>
  }

  test('the seam port leaves a reasoning-free turn byte-identical to the legacy grouped shape', async () => {
    const sent: ContextMessage[][] = []
    const port = createSeamLlmPort(
      {
        model: 'm',
        contextWindow: 8_000,
        turnDriver: async req => {
          sent.push([...req.messages])
          return extractActionsFromContent([{ type: 'text', text: 'x' }], WIRE)
        },
      },
      () => {},
    )
    await port.complete({
      messages: [
        { role: 'assistant', content: 'plain' },
        { role: 'assistant', content: 'deep', reasoning },
      ],
    })
    assert.equal(sent[0]![0]!.content, JSON.stringify({ text: 'plain', toolCalls: [] }))
    assert.equal(sent[0]![1]!.content, JSON.stringify({ text: 'deep', toolCalls: [], reasoning }))
  })

  test('replays thinking parts first on the producing wire and omits them on any other wire', () => {
    const same = replay(turnMessage(reasoning), MODEL)
    assert.deepEqual(same.content, [
      { type: 'thinking', thinking: 'why', thinkingSignature: 'sig-1' },
      { type: 'thinking', thinking: '', thinkingSignature: 'enc-2', redacted: true },
      { type: 'text', text: 'ok' },
    ])
    assert.equal(same.model, WIRE.model)
    const foreign = replay(turnMessage(reasoning), { ...MODEL, baseUrl: 'http://127.0.0.1:2/v1' })
    assert.deepEqual(foreign.content, [{ type: 'text', text: 'ok' }])
  })

  test('a malformed reasoning field fails closed (no partial signed sequence)', () => {
    const bad = {
      ...reasoning,
      blocks: [reasoning.blocks[0], { thinking: 'x', signature: 7, redacted: false }],
    }
    const msg: ContextMessage = {
      role: 'assistant',
      content: JSON.stringify({ text: 'ok', toolCalls: [], reasoning: bad }),
    }
    assert.equal(decodeAssistantTurn(msg)!.reasoning, undefined)
    assert.deepEqual(decodeAssistantTurn(turnMessage(reasoning))!.reasoning, reasoning)
  })
})

describe('WorkerSession overflow accounting', () => {
  function session() {
    const scratchDir = tempDir('flash-thinking-checkpoint-')
    const rt = {
      transcript: { recordTurn: () => {}, flush: async () => {} },
      telemetry: { recordCounter: () => {}, spendUsd: () => 0, elapsedSec: () => 0 },
      surface: { read: () => null },
      vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
      repo: null,
    } as unknown as MinimalSwarmRuntime
    return new WorkerSession({
      o: {
        rt,
        board: new SwarmBoard(() => {}),
        ledger: createSwarmRunLedger(),
        workerId: 'w1',
        area: 'src/api',
        sessionId: 'run:w1',
        scratchDir,
        contextWindow: 10_000,
        role: { kind: 'subworker', duty: 'prover', brief: 'BRIEF' },
      },
      scratch: new WorkerScratch(scratchDir, undefined),
      systemPrompt: 'SYSTEM',
      outputsDir: join(scratchDir, 'outputs'),
      now: () => 0,
      counter: () => {},
      swarmCounter: () => {},
      stats: () => ({ turns: 1, toolCalls: 0, spills: 0 }),
      observeRestart: (_reason, restart) => restart(),
    })
  }
  /** Reasoning whose serialized blocks are exactly `bytes` long. */
  const reasoningOfBytes = (bytes: number): AssistantReasoning => {
    const overhead = Buffer.byteLength(
      JSON.stringify([{ thinking: '', signature: null, redacted: false }]),
    )
    return {
      wire: WIRE,
      blocks: [{ thinking: 'r'.repeat(bytes - overhead), signature: null, redacted: false }],
    }
  }
  const usage = { inputTokens: 7_000, outputTokens: 0, cachedInputTokens: 0, costUsd: 0 }

  test('replayed reasoning is counted once, via the provider outputTokens (never re-added as bytes)', async () => {
    // Window 10k x ratio 0.8 = 8000 tokens. Reasoning tokens arrive in `outputTokens`; appending the same reasoning
    // verbatim to history (Law 1) must not add its bytes a second time.
    for (const [outputTokens, resets] of [
      [999, 0],
      [1_000, 1],
    ] as const) {
      const s = session()
      await s.open()
      s.noteResponse({ usage: { ...usage, outputTokens } })
      await s.append({
        role: 'assistant',
        content: 'x'.repeat(40_000),
        reasoning: reasoningOfBytes(40_000),
      })
      await s.checkpointIfOverflowing()
      assert.equal(s.checkpointResets, resets, `${outputTokens} output tokens`)
    }
  })
})
