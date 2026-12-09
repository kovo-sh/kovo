/**
 * KV-cache prefix invariant of the production coding swarm (`codingSwarmEngine`, `coordinator-engine.ts`): every
 * worker session is append-only, so the provider can reuse its cached prefix on every turn.
 *
 *   - Solo-Lead run (1 slot, one worker, no Coordinator session): across EVERY LLM call of the run,
 *     `sha256(messages.slice(0, 2))` (system prompt + opening brief) is one value, and each successive call strictly
 *     extends the previous one byte-identically (host progress lines and tool results are appended, never spliced).
 *   - Coordinator run (2 slots, two workers): the Coordinator session carries its own system prompt, so worker calls
 *     are filtered by conversation id. All worker sessions share ONE system prompt (`messages[0]`); each worker session
 *     keeps one `messages.slice(0, 2)` hash, and a sibling's board post and Coordinator `message_worker` steering are
 *     appended at the next turn boundary — never prepended or rewritten into the cached prefix.
 */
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
import { withEnv } from './helpers/with-env.ts'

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
const explore = (): [string, unknown] => bash('kovo-run', "await kovo.get('alice', '/api/items/2')")
const prove = (): [string, unknown] =>
  bash('kovo-run --prove cross_tenant_read --op "GET /api/items/2"', 'proof script')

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
        exchanges: [
          {
            exchangeId: 'x0',
            persona: 'alice',
            method: 'GET',
            path: '/api/items/2',
            status: 200,
            bytes: 2,
            preview: '{}',
          },
        ],
      }),
    },
    vault: { listTemplates: () => [], roleDenialCount: () => 0 },
    surface: { read: () => null },
    browser: { navigate: async () => ({ status: 200 }) },
    repo: null,
    transcript: { recordTurn: () => {}, flush: async () => {} },
    telemetry: {
      recordCounter: (n, d = 1) => void counters.set(n, (counters.get(n) ?? 0) + d),
      spendUsd: () => 0,
      elapsedSec: () => 1,
    },
  }
  return { rt, counters }
}

const runEngine = (rt: MinimalSwarmRuntime, slots: number) =>
  withEnv({ KOVO_WORKER_CONCURRENCY: String(slots) }, () =>
    codingSwarmEngine.run(rt, { target: `${TARGET}/`, budgetUsd: 50 }),
  )

const sha256 = (v: unknown): string => createHash('sha256').update(JSON.stringify(v)).digest('hex')
const isCoordinator = (id: string): boolean => id === 'coordinator' || id.startsWith('coordinator.')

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

describe('coding swarm KV-cache prefix invariant (codingSwarmEngine)', () => {
  it('Solo-Lead run: one sha256(messages.slice(0, 2)) across every LLM call; each call extends the last', async () => {
    const { port, calls } = scriptedLlm(async (_id, turn) => {
      if (turn === 0) return reply('explore', [explore()])
      if (turn === 1) return reply('post', [bash('kovo-board fact owner check missing on items')])
      if (turn === 2) return reply('prove', [prove()])
      return reply('lead: confirmed GET /api/items/2')
    })
    const { rt, counters } = fakeRuntime(port)
    const result = await runEngine(rt, 1)
    assert.equal(counters.get('coding_swarm.start_mode.solo_lead'), 1)
    assert.equal(result.confirmedCount, 1)
    // One worker conversation, no Coordinator session: every call of the run is a worker call.
    assert.deepEqual([...new Set(calls.map(c => c.id))], ['w1'])
    assert.equal(calls.length, 4)
    assert.equal(calls[0]!.messages[0]!.role, 'system')
    assert.equal(calls[0]!.messages[1]!.role, 'user')
    assert.equal(new Set(calls.map(c => sha256(c.messages.slice(0, 2)))).size, 1)
    const list = assertAppendOnly(calls, 'w1')
    // Host progress lines are appended per turn, never spliced into the cached prefix.
    const progress = list
      .at(-1)!
      .messages.filter(m => m.role === 'user' && m.content?.startsWith('[host progress]'))
    assert.equal(progress.length, 3, 'one appended [host progress] line per turn after the first')
  })

  it('Coordinator run: one worker system prompt, a stable per-session prefix, appended board deltas + steering', async () => {
    const w1Posted = deferred()
    const w2Serving = deferred()
    const steered = deferred()
    let reports = 0
    const { port, calls } = scriptedLlm(async (id, turn, req) => {
      if (isCoordinator(id)) {
        if (turn === 0)
          return reply('dispatch', [
            ['spawn_worker', { area: 'items-api', goal: 'cross-tenant item reads' }],
            ['spawn_worker', { area: 'billing-api', goal: 'cross-tenant invoice reads' }],
          ])
        if (turn === 1) {
          // Steer only once w2's first turn is in flight, so the note lands at its NEXT turn boundary.
          await w2Serving.promise
          return reply('steer', [
            ['message_worker', { workerId: 'w3', message: 'steer: compare bob against alice' }],
          ])
        }
        if (turn === 2) steered.resolve() // the steering note is queued on w2's inbox by now
        const last = req.messages.at(-1)?.content ?? ''
        if (last.startsWith('{') && last.includes('"wokeOn"')) {
          const body = JSON.parse(last.split('\n[host progress]')[0]!) as { reports: unknown[] }
          reports += body.reports.length
        }
        if (reports < 3) return reply('collect', [['wait_for_workers', {}]])
        return reply('finish', [['finish_scan', { summary: 'done' }]])
      }
      // F1: the warm whole-target lead (w1) holds slot 1 from t=0; it settles at once here.
      if (req.messages.some(m => m.content?.includes('[solo-lead brief]')))
        return reply('lead done')
      if (id === 'w2') {
        if (turn === 0) {
          await w2Serving.promise // w3's opening is frozen before w2 posts
          return reply('post', [bash('kovo-board fact w2 saw an owner check gap')])
        }
        if (turn === 1) {
          w1Posted.resolve() // the fact is on the board before w2's second turn
          return reply('explore', [explore()])
        }
        return reply('w2 done')
      }
      if (turn === 0) {
        w2Serving.resolve()
        await Promise.all([w1Posted.promise, steered.promise])
        return reply('explore', [explore()])
      }
      if (turn === 1) return reply('prove', [prove()])
      return reply('w3 done')
    })
    const { rt, counters } = fakeRuntime(port)
    const result = await runEngine(rt, 2)
    assert.equal(counters.get('coding_swarm.start_mode.coordinator'), 1)
    assert.equal(counters.get('coding_swarm.coordinator.finish.accepted'), 1)
    assert.equal(result.confirmedCount, 1)

    // The Coordinator session has its own system prompt: worker calls are filtered by conversation id.
    const workerCalls = calls.filter(c => !isCoordinator(c.id))
    assert.deepEqual([...new Set(workerCalls.map(c => c.id))].sort(), ['w1', 'w2', 'w3'])
    const coordinatorSystem = calls.find(c => isCoordinator(c.id))!.messages[0]!
    assert.equal(new Set(workerCalls.map(c => sha256(c.messages.slice(0, 1)))).size, 1)
    assert.notEqual(sha256(coordinatorSystem), sha256(workerCalls[0]!.messages[0]))
    for (const id of ['w2', 'w3']) {
      const session = workerCalls.filter(c => c.id === id)
      assert.equal(new Set(session.map(c => sha256(c.messages.slice(0, 2)))).size, 1, id)
      assertAppendOnly(calls, id)
    }
    assertAppendOnly(calls, 'coordinator')

    // w2's sibling board delta and Coordinator steering land AFTER its first served turn (appended, not prepended).
    const w3 = workerCalls.filter(c => c.id === 'w3')
    const firstLen = w3[0]!.messages.length
    const tail = w3[1]!.messages.slice(firstLen)
    const boardAt = tail.findIndex(
      m => m.role === 'user' && m.content?.includes('w2 saw an owner check gap'),
    )
    const steerAt = tail.findIndex(
      m => m.role === 'user' && m.content?.includes('steer: compare bob against alice'),
    )
    assert.ok(boardAt >= 0, 'board delta appended after turn 0')
    assert.ok(tail[boardAt]!.content!.startsWith('Board update (#'))
    assert.ok(steerAt >= 0, 'steering appended after turn 0')
    for (const m of w3[0]!.messages)
      assert.ok(!m.content?.includes('steer: compare'), 'steering never enters the cached prefix')
  })
})
