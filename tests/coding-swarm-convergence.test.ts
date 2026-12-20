/**
 * KV-cache prefix invariant of the production coding swarm (`codingSwarmEngine`, `coordinator-engine.ts`): the ONE
 * Universal Root Agent session and every child session are append-only, so the provider reuses its cached prefix.
 *
 *   - solo Root (`max_children === 0`): across EVERY LLM call of the run, `sha256(messages.slice(0, 2))` (system
 *     prompt + opening brief) is one value, and each successive call strictly extends the previous one
 *     byte-identically (host progress lines and tool results are appended, never spliced).
 *   - Root + children: the Root carries its own system prompt, so child calls are filtered by conversation id. All
 *     child sessions share ONE system prompt (`messages[0]`); each child keeps one `messages.slice(0, 2)` hash, and a
 *     Root `message_worker` note reaches its child through the scoped board view at the next turn boundary — never
 *     prepended or rewritten into the cached prefix.
 */
import { unwiredPremiseQuery } from './helpers/kernel-port-test-factory.ts'
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { describe, it } from 'node:test'
import type { ProofScriptInput } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import type {
  MinimalSwarmRuntime,
  SwarmLlmMessage,
  SwarmLlmPort,
  SwarmLlmRequest,
  SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { NO_AUTO_SETTLE } from '../src/server/core/ports/explore-auto-settle.ts'

const TARGET = 'http://app.test'

// ---- Scripted LLM: one script per conversation; every request copied and serialized at call time ----

interface Call {
  readonly id: string
  readonly turn: number
  readonly messages: readonly SwarmLlmMessage[]
  /** The byte-exact view the provider caches against (one JSON string per message). */
  readonly snapshot: readonly string[]
}
type Script = (id: string, turn: number, req: SwarmLlmRequest) => Promise<SwarmLlmResponse>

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
const explore = (): [string, unknown] =>
  bash('kovo-run', "await kovo.http('alice', '/api/items/2')")
const prove = (): [string, unknown] =>
  bash('kovo-run --prove cross_tenant_read --op "GET /api/items/2"', 'proof script')

/**
 * Worker ids whose reports the host has delivered to this conversation: every `wait_for_workers` tool result is
 * `exit=0` plus the raw `SwarmWaitResult` JSON. The scripted Root reads the same host facts a model reads, never a
 * test-side flag raised before the host has collected the child's exit.
 */
function deliveredReports(req: SwarmLlmRequest): string[] {
  const waits = new Set(
    req.messages.flatMap(m =>
      (m.tool_calls ?? []).filter(c => c.function.name === 'wait_for_workers').map(c => c.id),
    ),
  )
  return req.messages
    .filter(m => m.role === 'tool' && m.tool_call_id !== undefined && waits.has(m.tool_call_id))
    .flatMap(m => {
      const text = m.content ?? ''
      const wait = JSON.parse(text.slice(text.indexOf('\n') + 1)) as {
        reports: readonly { workerId: string }[]
      }
      return wait.reports.map(r => r.workerId)
    })
}

function deferred(): { promise: Promise<void>; resolve: () => void } {
  let release = (): void => {}
  const promise = new Promise<void>(r => (release = r))
  return { promise, resolve: release }
}

function scriptedLlm(script: Script) {
  const calls: Call[] = []
  const port: SwarmLlmPort = {
    model: 'mock',
    contextWindow: 200_000,
    calls: () => calls.length,
    spendUsd: () => 0,
    async complete(req) {
      const { id, turn } = req.conversation!
      calls.push({
        id,
        turn,
        messages: req.messages.map(m => ({ ...m })),
        snapshot: req.messages.map(m => JSON.stringify(m)),
      })
      await new Promise(r => setImmediate(r))
      return script(id, turn, req)
    },
  }
  return { port, calls }
}

// ---- In-memory host runtime: the kernel mints a receipt for every proof ----

function fakeRuntime(llm: SwarmLlmPort) {
  const counters = new Map<string, number>()
  let receipts = 0
  const rt: MinimalSwarmRuntime = {
    ...inertScanRuntimePorts(),
    allowedOrigins: [TARGET],
    llm,
    personas: [
      { id: 'alice', authenticated: true, tenant: null, role: null },
      { id: 'bob', authenticated: true, tenant: null, role: null },
    ],
    broker: {
      send: async () => ({ status: 200, headers: {}, body: '{}' }),
      factLogCount: () => 0,
    },
    kernel: {
      queryRbacPremise: unwiredPremiseQuery,
      postSourceLead: () => {}, // no durable run board in this harness
      prove: async input => ({
        confirmed: false,
        oracle: input.oracle,
        reasonCode: 'insufficient',
      }),
      listOracles: () => ['cross_tenant_read'],
      runProofScript: async (input: ProofScriptInput) => ({
        confirmed: true,
        oracle: input.oracle,
        round: 2,
        receiptId: `rcpt-${++receipts}`,
        receipt: {},
      }),
      runExploreScript: async () => ({
        ok: true,
        exitCode: 0 as const,
        consoleLines: [],
        notes: [],
        browserExchanges: 0,
        autoSettle: NO_AUTO_SETTLE,
        exchanges: [
          {
            exchangeId: 'x0',
            persona: 'alice',
            method: 'GET',
            path: '/api/items/2',
            status: 200,
            bytes: 2,
            preview: '{}',
            bodyDigest: 'sha256:0',
            foreignCanaryHits: [],
          },
        ],
      }),
    },
    vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
    surface: { read: () => null },
    repo: null,
    transcript: { recordTurn: () => {}, flush: async () => {} },
    telemetry: {
      recordEvent: () => undefined,
      recordCounter: (n, d = 1) => void counters.set(n, (counters.get(n) ?? 0) + d),
      spendUsd: () => 0,
      elapsedSec: () => 1,
    },
  }
  return { rt, counters }
}

const runEngine = (rt: MinimalSwarmRuntime, maxLanes: number) =>
  codingSwarmEngine.run(rt, {
    target: `${TARGET}/`,
    budgetUsd: 50,
    concurrencyTopology: { explicitOverride: maxLanes },
  })

const sha256 = (v: unknown): string => createHash('sha256').update(JSON.stringify(v)).digest('hex')
const ROOT = 'coordinator'

/** Each successive call of conversation `id` strictly extends the previous one, byte-identically. */
function assertAppendOnly(calls: readonly Call[], id: string): readonly Call[] {
  const list = calls.filter(c => c.id === id)
  assert.ok(list.length > 1, `${id}: served more than one turn`)
  list.forEach((c, i) => assert.equal(c.turn, i, `${id}: turn index`))
  for (let i = 1; i < list.length; i++) {
    const prev = list[i - 1]!
    const next = list[i]!
    assert.ok(next.snapshot.length > prev.snapshot.length, `${id}: call ${i} must strictly extend`)
    assert.deepEqual(
      next.snapshot.slice(0, prev.snapshot.length),
      prev.snapshot,
      `${id}: call ${i}`,
    )
    assert.equal(sha256(next.messages.slice(0, prev.messages.length)), sha256(prev.messages))
  }
  return list
}

describe('coding swarm KV-cache prefix invariant (codingSwarmEngine, Universal Root Agent)', () => {
  it('solo Root: one sha256(messages.slice(0, 2)) across every LLM call; each call extends the last', async () => {
    const { port, calls } = scriptedLlm(async (_id, turn) => {
      if (turn === 0) return reply('', [explore()])
      if (turn === 1) return reply('', [bash('kovo-board fact owner check missing on items')])
      if (turn === 2) return reply('', [prove()])
      return reply('', [['finish_scan', { disposition: 'verified', summary: 'GET /api/items/2' }]])
    })
    const { rt, counters } = fakeRuntime(port)
    const result = await runEngine(rt, 1)
    assert.equal(result.confirmedCount, 1)
    assert.equal(counters.get('coding_swarm.root.finish.verified'), 1)
    // One Root conversation, no child session: every call of the run is a Root call.
    assert.deepEqual([...new Set(calls.map(c => c.id))], [ROOT])
    // No forced reflection hold: turn 3's verified finish_scan (backed by a confirmed proof) is accepted.
    assert.equal(calls.length, 4)
    assert.equal(calls[0]!.messages[0]!.role, 'system')
    assert.equal(calls[0]!.messages[1]!.role, 'user')
    assert.equal(new Set(calls.map(c => sha256(c.messages.slice(0, 2)))).size, 1)
    const list = assertAppendOnly(calls, ROOT)
    // Host progress lines are appended per turn, never spliced into the cached prefix.
    const progress = list
      .at(-1)!
      .messages.filter(m => m.role === 'user' && m.content?.startsWith('[host progress]'))
    assert.equal(progress.length, 3, 'one appended [host progress] line per turn after the first')
  })

  it('Root + children: one child system prompt, stable per-session prefixes, steering appended', async () => {
    const w2Serving = deferred()
    const steered = deferred()
    const { port, calls } = scriptedLlm(async (id, turn, req) => {
      if (id === ROOT) {
        if (turn === 0)
          return reply('', [
            [
              'spawn_worker',
              { mode: 'verify', area: 'src/items', brief: 'cross-tenant item reads' },
            ],
            ['spawn_worker', { mode: 'verify', area: 'src/billing', brief: 'invoice reads' }],
          ])
        if (turn === 1) {
          // Steer only once w2's first turn is in flight, so the note lands at its NEXT turn boundary.
          await w2Serving.promise
          return reply('', [
            ['message_worker', { workerId: 'w2', message: 'steer: compare bob against alice' }],
          ])
        }
        if (turn === 2) steered.resolve()
        // The host holds finish_scan until wait_for_workers has delivered every child report, so the Root waits
        // (event-driven: a worker exit or board post wakes it) until both reports arrived, then finishes.
        if (deliveredReports(req).length < 2) return reply('', [['wait_for_workers', {}]])
        return reply('', [['finish_scan', { disposition: 'verified', summary: 'done' }]])
      }
      if (id === 'w1') {
        if (turn === 0) return reply('', [bash('kovo-board fact w1 saw an owner check gap')])
        return reply('w1 done')
      }
      if (turn === 0) {
        w2Serving.resolve()
        await steered.promise
        return reply('', [explore()])
      }
      if (turn === 1) return reply('', [prove()])
      return reply('w2 done')
    })
    const { rt, counters } = fakeRuntime(port)
    const result = await runEngine(rt, 3)
    assert.equal(result.confirmedCount, 1)
    assert.equal(counters.get('coding_swarm.root.finish.verified'), 1)

    // The Root session has its own system prompt: child calls are filtered by conversation id.
    const childCalls = calls.filter(c => c.id !== ROOT)
    assert.deepEqual([...new Set(childCalls.map(c => c.id))].sort(), ['w1', 'w2'])
    const rootSystem = calls.find(c => c.id === ROOT)!.messages[0]!
    assert.equal(new Set(childCalls.map(c => sha256(c.messages.slice(0, 1)))).size, 1)
    assert.notEqual(sha256(rootSystem), sha256(childCalls[0]!.messages[0]))
    for (const id of ['w1', 'w2']) {
      const session = childCalls.filter(c => c.id === id)
      assert.equal(new Set(session.map(c => sha256(c.messages.slice(0, 2)))).size, 1, id)
      assertAppendOnly(calls, id)
    }
    assertAppendOnly(calls, ROOT)

    // The Root's steering note lands AFTER w2's first served turn (appended, never prepended).
    const w2 = childCalls.filter(c => c.id === 'w2')
    const tail = w2[1]!.messages.slice(w2[0]!.messages.length)
    assert.ok(
      tail.some(m => m.content?.includes('steer: compare bob against alice')),
      'steering appended after turn 0',
    )
    for (const m of w2[0]!.messages)
      assert.ok(!m.content?.includes('steer: compare'), 'steering never enters the cached prefix')
    assert.ok((counters.get('coding_swarm.board.scoped_delivery') ?? 0) > 0)
  })
})
