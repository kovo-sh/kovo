/**
 * `coding-swarm-coordinator` (C43 W1) — a deterministic scripted LLM drives the REAL engine (real Coordinator sessions,
 * real `SwarmWorkerPool`, real shared `runMinimalCodingWorker` workers, real boards / ledger / passive run-facts
 * ledger) over an in-memory host runtime whose kernel settles every proof with a host-minted receipt:
 *
 *   (a) 1-slot Solo-Lead start and its online transition when `tryRamp()` unlocks slot 2 (lead never restarted);
 *   (b) `wait()` wakes on worker exit / slot unlock / board post; FIFO spawn queue; `message_worker` warm-prefix
 *       steering; the full (> 2500 B) brief reaches the worker untruncated;
 *   (c) an injected upstream 502 retires ONE worker (`coding_swarm.llm.failure.isolated`) while a sibling confirms;
 *   (d) the passive run-facts ledger emits the verified host summary;
 *   (e) H3: proactive >= 85% handoff (`/kovo-scratch/handoff.md`) and the reactive 400 `context_overflow` fallback
 *       boot a fresh Coordinator session while the active worker keeps running in its own warm session;
 *   (f) the Coordinator system prompt carries every `describeOracles()` oracle;
 * plus registry / alias registration (the arena registry in-process, the real `recall-canary.mjs` process).
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { createHash } from 'node:crypto'
import { appendFileSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'
import type {
  KovoEngineConfig,
  ProofScriptInput,
  RuntimeTranscriptTurn,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { LlmUpstreamHttpError } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  CODING_SWARM_COORDINATOR_ID,
  codingSwarmEngine,
  type CoordinatorEngineResult,
} from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import { COORDINATOR_HANDOFF_CONTEXT_RATIO } from '../src/server/engine/coding-swarm/coordinator-loop.ts'
import {
  buildCoordinatorSystemPrompt,
  renderCoordinatorOpening,
  renderSoloLeadBrief,
  renderWorkerBrief,
} from '../src/server/engine/coding-swarm/coordinator-prompts.ts'
import {
  COORDINATOR_WORKFLOW_LINE,
  OBSERVED_SURFACE_SEED_NOTE,
  SWARM_IMPACT_GOAL,
  WORKER_WORKFLOW_LINE,
} from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import {
  resolveSwarmStartMode,
  runSoloLead,
  SOLO_LEAD_AREA,
  spawnWarmLead,
} from '../src/server/engine/coding-swarm/solo-lead.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import {
  isolatableOutageStatus,
  SwarmWorkerPool,
  type SwarmWakeReason,
} from '../src/server/engine/coding-swarm/swarm-worker-loop.ts'
import { createSwarmRunLedger } from '../src/server/engine/coding-swarm/worker-loop.ts'
import type {
  MinimalSwarmRuntime,
  SwarmLlmPort,
  SwarmLlmRequest,
  SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { resolveExperimentEngine } from '../src/server/experiments/registry.ts'
import type { AdaptiveWorkerConcurrency } from '../src/server/run-safety-budgets.ts'
import { ProviderFailureError } from '../src/server/runtime/llm/provider-core-errors.ts'
import { describeOracles } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import { resolveEngineAlias } from '../scripts/lib/swarm-engine-aliases.ts'

const ROOT = resolve(import.meta.dirname, '..')
const ORIGIN = 'http://127.0.0.1:9'
const WINDOW = 200_000
const roots: string[] = []
const tempDir = (prefix: string): string => {
  const d = mkdtempSync(join(tmpdir(), prefix))
  roots.push(d)
  return d
}
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})

// ---- scripted LLM: one script per conversation; every request snapshotted byte-exactly ----

interface Seen {
  readonly id: string
  readonly turn: number
  readonly snapshot: readonly string[]
  readonly req: SwarmLlmRequest
}
type Script = (id: string, turn: number, req: SwarmLlmRequest) => Promise<SwarmLlmResponse>

let seq = 0
const reply = (
  text: string,
  calls: readonly [string, unknown][] = [],
  inputTokens = 20,
): SwarmLlmResponse => ({
  text,
  toolCalls: calls.map(([name, args]) => ({
    id: `c${++seq}`,
    type: 'function' as const,
    function: { name, arguments: JSON.stringify(args) },
  })),
  finishReason: calls.length > 0 ? 'tool_calls' : 'stop',
  usage: { inputTokens, cachedInputTokens: 10, outputTokens: 5, costUsd: 0.01 },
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
  const seen: Seen[] = []
  const port: SwarmLlmPort = {
    model: 'mock',
    contextWindow: WINDOW,
    calls: () => seen.length,
    spendUsd: () => 0,
    async complete(req) {
      const { id, turn } = req.conversation!
      seen.push({ id, turn, snapshot: req.messages.map(m => JSON.stringify(m)), req })
      await new Promise(r => setImmediate(r))
      return script(id, turn, req)
    },
  }
  return { port, seen }
}

const isCoordinator = (id: string): boolean => id === 'coordinator' || id.startsWith('coordinator.')
/** The F1 warm whole-target lead (its session opens with the solo-lead brief). */
const isWarmLead = (req: SwarmLlmRequest): boolean =>
  req.messages.some(m => (m.content ?? '').includes('[solo-lead brief]'))
const lastContent = (req: SwarmLlmRequest): string => req.messages.at(-1)?.content ?? ''
/** The raw JSON body of a tool result (its `[host progress]` footer stripped). */
const toolJson = <T>(content: string): T => JSON.parse(content.split('\n[host progress]')[0]!) as T

function assertAppendOnly(seen: readonly Seen[], id: string): void {
  const list = seen.filter(s => s.id === id)
  assert.ok(list.length > 0, `${id}: served`)
  list.forEach((s, i) => assert.equal(s.turn, i, `${id}: turn index`))
  for (let i = 1; i < list.length; i++) {
    const prev = list[i - 1]!.snapshot
    assert.deepEqual(list[i]!.snapshot.slice(0, prev.length), prev, `${id}: prefix rewritten`)
  }
}

// ---- in-memory host runtime: the kernel mints a receipt for every proof ----

function runtime(llm: SwarmLlmPort | null, runScratchDir: string | null = null) {
  const counters = new Map<string, number>()
  const turns: RuntimeTranscriptTurn[] = []
  let receipts = 0
  const rt: MinimalSwarmRuntime = {
    runId: 'run-c43-w1',
    allowedOrigins: [ORIGIN],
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
        browserExchanges: 0,
      }),
    },
    vault: {
      listTemplates: () => [{ method: 'GET', pathTemplate: '/api/items/:id', opId: 'getItem' }],
      roleDenialCount: () => 0,
    },
    surface: { read: () => null },
    browser: { navigate: async () => ({ status: 200 }) },
    repo: null,
    transcript: { recordTurn: t => void turns.push(t), flush: async () => {} },
    telemetry: {
      recordCounter: (n, d = 1) => void counters.set(n, (counters.get(n) ?? 0) + d),
      spendUsd: () => 0,
      elapsedSec: () => 1,
    },
    runScratchDir,
  }
  return { rt, counters, turns }
}

const runEngine = (
  rt: MinimalSwarmRuntime,
  cfg: Partial<KovoEngineConfig> = {},
): Promise<CoordinatorEngineResult> =>
  codingSwarmEngine.run(rt, {
    target: `${ORIGIN}/`,
    budgetUsd: 50,
    ...cfg,
  }) as Promise<CoordinatorEngineResult>

async function withSlots<T>(slots: number, run: () => Promise<T>): Promise<T> {
  const prev = process.env.KOVO_WORKER_CONCURRENCY
  process.env.KOVO_WORKER_CONCURRENCY = String(slots)
  try {
    return await run()
  } finally {
    if (prev === undefined) delete process.env.KOVO_WORKER_CONCURRENCY
    else process.env.KOVO_WORKER_CONCURRENCY = prev
  }
}

// ---- a controllable slot controller + a bare pool (unit level) ----

function slots(initial: number, max: number) {
  let target = initial
  let armed = false
  const c: AdaptiveWorkerConcurrency & { arm(): void } = {
    initialConcurrency: initial,
    maxConcurrency: max,
    get target() {
      return target
    },
    tryRamp(active) {
      if (!armed || target >= max || active < target) return false
      armed = false
      target += 1
      return true
    },
    noteActive: () => {},
    arm: () => void (armed = true),
  }
  return c
}

function pool(
  llm: SwarmLlmPort,
  concurrency: AdaptiveWorkerConcurrency,
  patch: Partial<MinimalSwarmRuntime> = {},
  now: () => number = Date.now,
) {
  const base = runtime(llm)
  const { counters } = base
  const rt: MinimalSwarmRuntime = { ...base.rt, ...patch }
  const board = new SwarmBoard(() => {})
  const controller = new AbortController()
  const failures: unknown[] = []
  const p = new SwarmWorkerPool({
    rt,
    llm,
    board,
    ledger: createSwarmRunLedger(),
    target: `${ORIGIN}/`,
    sessionPrefix: 'run-c43-w1',
    signal: controller.signal,
    admitTurn: () => !controller.signal.aborted,
    concurrency,
    budgetUsd: 50,
    deadlineMs: null,
    contextWindow: WINDOW,
    toolOutputMaxBytes: 64_000,
    scratchRoot: tempDir('kovo-c43-pool-'),
    counter: (n, d = 1) =>
      void counters.set(`coding_swarm.${n}`, (counters.get(`coding_swarm.${n}`) ?? 0) + d),
    failRun: err => void failures.push(err),
    now,
  })
  return { pool: p, board, controller, failures, counters }
}

/** `true` when `p` settles within `ticks` macrotask turns (a pending `wait()` is a real block, never a spin). */
async function settledWithin(p: Promise<unknown>, ticks = 20): Promise<boolean> {
  let done = false
  void p.then(() => (done = true))
  for (let i = 0; i < ticks && !done; i++) await new Promise(r => setImmediate(r))
  return done
}

/** Wait on the pool until `reason` is among the wake reasons (returns every wait result seen). */
async function waitFor(p: SwarmWorkerPool, signal: AbortSignal, reason: SwarmWakeReason) {
  for (;;) {
    const r = await p.wait(signal)
    if (r.wokeOn.includes(reason)) return r
  }
}

describe('coding-swarm-coordinator: prompts + start mode', () => {
  it('(f) the Coordinator system prompt carries every describeOracles() oracle and alias', () => {
    const prompt = buildCoordinatorSystemPrompt()
    for (const o of describeOracles()) {
      assert.ok(prompt.includes(`- ${o.canonical}: settlement=${o.settlement}`), o.canonical)
      for (const a of o.aliases) assert.ok(prompt.includes(a), `${o.canonical} alias ${a}`)
    }
    assert.equal(buildCoordinatorSystemPrompt(), prompt, 'run-constant (KV-prefix stable)')
    for (const tool of ['spawn_worker', 'wait_for_workers', 'message_worker', 'finish_scan'])
      assert.ok(prompt.includes(tool), tool)
  })

  it('(a) a 1-slot controller starts a Solo-Lead, a wider one a Coordinator', () => {
    assert.deepEqual(resolveSwarmStartMode(slots(1, 4)), { kind: 'solo_lead' })
    assert.deepEqual(resolveSwarmStartMode(slots(3, 4)), { kind: 'coordinator', initialSlots: 3 })
  })

  it('classifies isolatable provider outages structurally', () => {
    const e502 = new ProviderFailureError('upstream', { kind: 'server', status: 502 })
    assert.equal(isolatableOutageStatus(e502), 502)
    assert.equal(isolatableOutageStatus(new LlmUpstreamHttpError(503, 'x')), 503)
    const overflow = new ProviderFailureError('ctx', { kind: 'context_overflow', status: 400 })
    assert.equal(isolatableOutageStatus(overflow), null)
    assert.equal(isolatableOutageStatus(new Error('boom')), null)
  })
})

describe('coding-swarm-coordinator: dynamic worker pool', () => {
  it('(a) the Solo-Lead ramps online to a Coordinator handle without restarting its session', async () => {
    const c = slots(1, 3)
    const hold = deferred()
    const { port, seen } = scriptedLlm(async (_id, turn) => {
      if (turn === 0) {
        c.arm() // the next turn boundary's tryRamp() unlocks slot 2
        return reply('explore', [explore()])
      }
      if (turn === 1) {
        await hold.promise
        return reply('prove', [prove()])
      }
      return reply('lead: confirmed GET /api/items/2')
    })
    const { pool: p, controller, failures } = pool(port, c)
    const out = await runSoloLead({
      pool: p,
      target: `${ORIGIN}/`,
      signal: controller.signal,
      counter: () => {},
    })
    assert.deepEqual(out, { kind: 'ramped' })
    assert.deepEqual(
      p.activeFacts().map(f => f.workerId),
      ['w1'],
      'the lead is the first active handle',
    )
    assert.equal(p.busy, 1, 'the lead keeps running through the transition')
    assert.equal(p.target, 2)
    hold.resolve()
    await p.drain()
    assert.deepEqual(failures, [])
    assert.deepEqual(
      [...new Set(seen.map(s => s.id))],
      ['w1'],
      'one warm conversation, never restarted',
    )
    assertAppendOnly(seen, 'w1')
    assert.match(seen[0]!.snapshot.join('\n'), /\[solo-lead brief\]/)
    const settled = await p.wait(controller.signal)
    assert.equal(settled.reports[0]!.confirmed, 1)
  })

  it('(b) wakes on board post / exit / slot unlock; FIFO queue; warm steering; untruncated brief', async () => {
    const c = slots(1, 2)
    const gates = { w1: deferred(), w2: deferred(), w2b: deferred() }
    const { port, seen } = scriptedLlm(async (id, turn) => {
      if (id === 'w1') {
        if (turn === 0) return reply('post', [bash('kovo-board fact w1 saw an owner check gap')])
        await gates.w1.promise
        return reply('w1 done')
      }
      if (turn === 0) {
        c.arm()
        return reply('explore', [explore()])
      }
      if (turn === 1) {
        await gates.w2.promise
        return reply('explore again', [explore()])
      }
      await gates.w2b.promise
      return reply('w2 done')
    })
    const { pool: p, controller, failures } = pool(port, c)
    const longGoal = `verify cross-tenant reads ${'x'.repeat(3000)} END-OF-BRIEF`
    assert.equal(p.spawn('items', () => 'brief one').kind, 'started')
    const queued = p.spawn('billing', id => `[brief for ${id}] ${longGoal}`)
    assert.deepEqual(queued, { kind: 'queued', workerId: 'w2', position: 1 })
    assert.equal(p.spawn('items', () => 'dup').kind, 'refused', 'one worker per area')
    assert.equal(p.message('w2', 'not running yet'), false)

    const posted = await waitFor(p, controller.signal, 'board_post')
    assert.ok(posted.workers.some(w => w.workerId === 'w1' && w.status === 'running'))
    gates.w1.resolve()
    const exited = await waitFor(p, controller.signal, 'worker_exit')
    assert.equal(exited.reports[0]!.workerId, 'w1')
    assert.deepEqual(Object.keys(exited.reports[0]!).sort(), [
      'area',
      'browserExchanges',
      'confirmed',
      'elapsedSec',
      'httpExchanges',
      'lastReject',
      'live2xx',
      'live3xx',
      'live401',
      'live4xx',
      'live5xx',
      'liveOther',
      'liveProbes',
      'probesSinceProve',
      'proveCalls',
      'readsSinceLiveProbe',
      'sourceReads',
      'status',
      'summary',
      'turns',
      'unprovedDiffs',
      'workerId',
    ])
    // The queued spawn started FIFO on the freed slot; its first turn unlocks slot 2.
    await waitFor(p, controller.signal, 'slot_unlocked')
    assert.equal(p.target, 2)
    const w2First = seen.find(s => s.id === 'w2')!.snapshot.join('\n')
    assert.ok(w2First.includes('END-OF-BRIEF') && w2First.includes('x'.repeat(3000)), 'full brief')
    assert.ok(Buffer.byteLength(longGoal) > 2500)

    assert.equal(p.message('w2', 'steer: compare bob against alice'), true)
    gates.w2.resolve()
    gates.w2b.resolve()
    await p.drain()
    assert.deepEqual(failures, [])
    assertAppendOnly(seen, 'w2')
    const w2 = seen.filter(s => s.id === 'w2')
    assert.ok(w2.at(-1)!.snapshot.some(m => m.includes('[coordinator message] steer: compare bob')))
    assert.ok(
      !w2[1]!.snapshot.some(m => m.includes('steer: compare')),
      'steering is appended, never prepended',
    )
  })
})

describe('F1 + F3a: t=0 slot-1 warm lead and free-slot wait_for_workers wakeup', () => {
  it('F1: the warm lead starts on slot 1 at t=0, recorded as a spawned lifecycle on the SwarmBoard', async () => {
    const hold = deferred()
    const { port, seen } = scriptedLlm(async () => {
      await hold.promise
      return reply('lead: ruled out')
    })
    const { pool: p, board, controller, counters } = pool(port, slots(2, 2))
    const counter = (n: string, d = 1): void => void counters.set(n, (counters.get(n) ?? 0) + d)
    assert.equal(spawnWarmLead({ pool: p, target: `${ORIGIN}/`, counter }), true)
    // Synchronously visible (no await yet): the board, the running handle and the free slot 2.
    assert.deepEqual(board.readDeltaSince(0).events, [
      { seq: 1, kind: 'lifecycle', workerId: 'w1', phase: 'spawned', area: SOLO_LEAD_AREA },
    ])
    assert.deepEqual(
      p.activeFacts().map(f => [f.workerId, f.area, f.status]),
      [['w1', SOLO_LEAD_AREA, 'running']],
    )
    assert.deepEqual([p.busy, p.target, p.freeSlots], [1, 2, 1])
    assert.equal(counters.get('solo_lead.started'), 1)
    while (seen.length === 0) await new Promise(r => setImmediate(r))
    assert.match(seen[0]!.snapshot.join('\n'), /\[solo-lead brief\]/)
    hold.resolve()
    await p.drain()
    controller.abort()
    assert.equal(spawnWarmLead({ pool: p, target: `${ORIGIN}/`, counter }), false, 'run stopping')
    assert.equal(counters.get('solo_lead.refused'), 1)
  })

  it('F3a: wait wakes at once on busy < target, a repeat call blocks (no busy-spin), exits and ramps re-wake', async () => {
    const c = slots(2, 3)
    const gates = { w1: deferred(), w2: deferred() }
    const reached = deferred()
    const { port } = scriptedLlm(async (id, turn) => {
      if (id === 'w2' && turn === 0) {
        c.arm() // the next turn boundary's tryRamp() unlocks slot 3
        return reply('explore', [explore()])
      }
      if (id === 'w2') reached.resolve()
      await gates[id as 'w1' | 'w2'].promise
      return reply(`${id} done`)
    })
    const { pool: p, controller } = pool(port, c)
    const { signal } = controller
    p.spawn('items', () => 'brief one')
    const first = await p.wait(signal)
    assert.deepEqual(first.wokeOn, ['slot_unlocked'], 'slot 2 is free right now')
    assert.equal(first.reports.length, 0)
    const repeat = p.wait(signal)
    assert.equal(await settledWithin(repeat), false, 'same free slot already reported: blocks')
    // Filling slot 2 lowers the edge; the ramp to 3 slots is a fresh free slot that releases the waiter.
    p.spawn('billing', () => 'brief two')
    await reached.promise
    assert.equal(p.target, 3)
    const ramped = await repeat
    assert.ok(ramped.wokeOn.includes('slot_unlocked'), JSON.stringify(ramped.wokeOn))
    const blocked = p.wait(signal)
    assert.equal(await settledWithin(blocked), false, 'slot 3 already reported: blocks again')
    gates.w1.resolve()
    const exit = await blocked
    assert.deepEqual([...exit.wokeOn].sort(), ['slot_unlocked', 'worker_exit'])
    assert.equal(exit.reports[0]!.workerId, 'w1')
    // A fresh consumer (a new Coordinator session) is re-told about every free slot at once.
    p.rearmSlotWake()
    assert.deepEqual((await p.wait(signal)).wokeOn, ['slot_unlocked'])
    gates.w2.resolve()
    await p.drain()
    const idle = await p.wait(signal)
    assert.equal(idle.workers.length, 0, 'nothing running: returns at once')
  })
})

/** A fake workspace-less run sandbox: every executed command is one source read. */
const SANDBOX: Partial<MinimalSwarmRuntime> = {
  sandbox: { execBash: async () => ({ exitCode: 0, stdout: 'src\n', stderr: '' }) },
}
const userTexts = (s: Seen): string[] =>
  s.snapshot
    .map(x => JSON.parse(x) as { role: string; content: string | null })
    .filter(m => m.role === 'user')
    .map(m => m.content ?? '')

describe('coding-swarm-coordinator: empty-response glitch + raw activity facts', () => {
  it('an empty turn (0 tool calls, 0 text) is re-asked twice, then settles empty_response with an empty_exit summary', async () => {
    const { port, seen } = scriptedLlm(async (_id, turn) => {
      if (turn === 0) return reply('Turn-1 reasoning: reading the handlers', [bash('ls src')])
      if (turn === 1) return reply('', [explore()])
      if (turn === 2) return reply('', [prove()])
      return reply('')
    })
    const { pool: p, controller, failures, counters } = pool(port, slots(1, 1), SANDBOX)
    assert.equal(p.spawn('items', () => 'brief').kind, 'started')
    const settled = await waitFor(p, controller.signal, 'worker_exit')
    await p.drain()
    assert.deepEqual(failures, [])
    const r = settled.reports[0]!
    assert.equal(r.status, 'empty_response', 'never a clean finish')
    assert.equal(r.summary, 'empty_exit (source_reads=1, live_probes=1, prove_calls=1)')
    assert.doesNotMatch(r.summary, /Turn-1/, 'stale turn-1 prose is never recycled')
    assert.deepEqual([r.sourceReads, r.liveProbes, r.proveCalls, r.turns], [1, 1, 1, 6])
    const w1 = seen.filter(s => s.id === 'w1')
    assert.equal(w1.length, 6, '3 tool turns + 1 empty turn + 2 re-asks')
    assertAppendOnly(seen, 'w1')
    const notice =
      '[host notice] Empty response received (0 tool calls, 0 text); live_probes=1, prove_calls=1. ' +
      'Continue or summarize your conclusion.'
    assert.equal(userTexts(w1.at(-1)!).filter(t => t === notice).length, 2)
    // `[host progress]` splits the raw activity kinds (append-only, one line per turn).
    const progress = userTexts(w1[3]!).filter(t => t.startsWith('[host progress]'))
    assert.match(progress.at(-1)!, / · source_reads 1 · live_probes 1 · prove_calls 1$/)
    assert.match(progress[0]!, / · source_reads 1 · live_probes 0 · prove_calls 0$/)
    assert.equal(counters.get('coding_swarm_minimal.llm.empty_response_retry'), 2)
  })

  it('one empty glitch then a real reply finishes normally with the actual final text', async () => {
    const { port } = scriptedLlm(async (_id, turn) =>
      turn === 0
        ? reply('Turn-1 plan', [bash('ls')])
        : turn === 1
          ? reply('')
          : reply('all ruled out'),
    )
    const { pool: p, controller } = pool(port, slots(1, 1), SANDBOX)
    p.spawn('items', () => 'brief')
    const { reports } = await waitFor(p, controller.signal, 'worker_exit')
    assert.deepEqual([reports[0]!.status, reports[0]!.summary], ['finished', 'all ruled out'])
  })

  it('a spawn that fills every slot clears a pending slot_unlocked wake; the footer clock tracks zero workers', async () => {
    const c = slots(1, 2)
    const reached = deferred()
    const hold = deferred()
    const { port } = scriptedLlm(async (id, turn) => {
      if (id === 'w1' && turn === 0) {
        c.arm() // the next turn boundary unlocks slot 2 (wake reason slot_unlocked)
        return reply('explore', [explore()])
      }
      if (id === 'w1') reached.resolve()
      await hold.promise // both workers hold their slot until released
      return reply(`${id} done`)
    })
    const { pool: p, controller } = pool(port, c)
    assert.equal(typeof p.zeroWorkerElapsedSec, 'number', 'no worker has run yet')
    p.spawn('items', () => 'brief one')
    assert.equal(p.zeroWorkerElapsedSec, null)
    await reached.promise
    assert.equal(p.target, 2)
    assert.equal(p.spawn('billing', () => 'brief two').kind, 'started')
    assert.equal(p.busy, p.target, 'every slot busy')
    const pending = p.wait(controller.signal)
    assert.equal(await settledWithin(pending), false, 'no stale unlock while every slot is busy')
    hold.resolve()
    const next = await pending
    assert.ok(next.wokeOn.includes('worker_exit'), JSON.stringify(next.wokeOn))
    await p.drain()
    assert.equal(p.zeroWorkerElapsedSec, 0)
  })

  it('[host progress] raw slot facts: integrated idle_slot_seconds and the controller ramp= fact', async () => {
    let t = 0
    const hold = deferred()
    const reached = { w1: deferred(), w2: deferred() }
    const { port } = scriptedLlm(async (id, turn) => {
      if (turn === 0 && (id === 'w1' || id === 'w2')) {
        reached[id].resolve()
        await hold.promise
      }
      return reply(`${id} done`)
    })
    const { pool: p } = pool(port, slots(2, 3), {}, () => t)
    assert.equal(p.rampFact, 'need_full_slots')
    t = 5_000
    assert.equal(p.idleSlotSeconds, 10, '2 idle slots x 5 s')
    p.spawn('items', () => 'brief one')
    await reached.w1.promise
    t = 7_000
    assert.equal(p.idleSlotSeconds, 12, '+ 1 idle slot x 2 s')
    p.spawn('billing', () => 'brief two')
    await reached.w2.promise
    assert.equal(p.rampFact, 'declined', 'every slot busy and the last ramp check refused a lane')
    t = 9_000
    assert.equal(p.idleSlotSeconds, 12, 'no idle slot while both run')
    hold.resolve()
    await p.drain()
    assert.deepEqual(
      p.workerWireIndexFiles().map(f => f.split('/').slice(-3).join('/')),
      ['w1/shared/wire-index.jsonl', 'w2/shared/wire-index.jsonl'],
      'one host-only <scratch>/shared wire index per unmounted worker (counted in the opening frame line)',
    )
    assert.equal(pool(port, slots(1, 1)).pool.rampFact, 'at_max')
  })
})

describe('BITTER-LESSON-PROMPTS: a — 4-part Coordinator + worker prompt contract', () => {
  const brief = { area: 'a', goal: 'g', startingHints: [], personaHint: null }
  const prompts = { coordinator: buildCoordinatorSystemPrompt() }
  for (const [name, prompt] of Object.entries(prompts)) {
    it(`${name}: 1-line impact goal, non-destructive rules, full oracle catalog, tool docs, no framework hints`, () => {
      const goal = prompt.split('\n').filter(l => l.startsWith('Goal:'))
      assert.deepEqual(goal, [SWARM_IMPACT_GOAL], 'exactly one goal line')
      assert.equal(SWARM_IMPACT_GOAL.split(/\.(?:\s|$)/).filter(Boolean).length, 1, 'one sentence')
      assert.match(SWARM_IMPACT_GOAL, /Critical and High impact/)
      assert.match(
        prompt,
        /never delete, overwrite or corrupt pre-existing records you did not mint/,
      )
      assert.match(prompt, /no flooding, load or denial-of-service traffic/)
      for (const o of describeOracles()) {
        for (const n of [o.canonical, ...o.aliases])
          assert.match(prompt, new RegExp(`(?<![\\w-])${n}(?![\\w-])`), `${name}: oracle ${n}`)
        for (const d of o.dialects) assert.ok(prompt.includes(d.mode), `${name}: mode ${d.mode}`)
      }
      for (const tool of [
        'kovo-run --prove',
        'kovo.browser',
        'kovo.fetchPageBundles',
        '/kovo-scratch',
      ])
        assert.ok(prompt.includes(tool), `${name}: ${tool}`)
      assert.ok(prompt.includes('SwarmBoard'))
      assert.ok(prompt.includes(COORDINATOR_WORKFLOW_LINE))
      assert.match(prompt, /idle_slots/)
      assert.match(prompt, /zero_worker_elapsed/)
      assert.match(prompt, /sourceReads, liveProbes, proveCalls/)
      // Zero framework-specific hunting hints (universal tools and raw facts only).
      assert.doesNotMatch(
        prompt,
        /\b(?:next\.?js|nuxt|react|vue|angular|svelte|rails|django|flask|fastapi)\b/i,
      )
      assert.doesNotMatch(
        prompt,
        /\b(?:laravel|symfony|spring|express|nestjs|prisma|sequelize|wordpress)\b/i,
      )
      assert.doesNotMatch(prompt, /multi-tenant (?:HTTP|contracts)/, 'no tenancy-only bias')
      assert.doesNotMatch(prompt, /2-4 quick bash turns|Spread workers across every oracle class/)
    })
  }

  it('coordinator: the 4 parts in order, both workflow lines, slot / ramp facts and finish_scan-only termination', () => {
    const prompt = buildCoordinatorSystemPrompt()
    const at = (needle: string): number => {
      const i = prompt.indexOf(needle)
      assert.ok(i >= 0, needle)
      return i
    }
    const parts = [
      at(SWARM_IMPACT_GOAL),
      at('Scope & personas:'),
      at('Safety (non-destructive, authorized scope only):'),
      at('Your tools:'),
      at('Canonical confirmation-kernel oracles'),
    ]
    assert.deepEqual(
      [...parts].sort((a, b) => a - b),
      parts,
      'goal → scope → safety → tools + oracles',
    )
    assert.match(prompt, /observed-surface digest/)
    assert.match(prompt, /workers do all live work; idle slots are unused capacity/)
    assert.match(prompt, /Monitor idle_slot_seconds and each worker's readsSinceLiveProbe/)
    assert.doesNotMatch(
      prompt,
      /2-4 quick turns|25\+ solo bash calls/,
      'no numeric turn/call coaching',
    )
    assert.match(
      prompt,
      /Workers probe live via kovo-run and escalate to kovo-run --prove as soon as they spot/,
    )
    for (const fact of ['idle_slots', 'zero_worker_elapsed', 'idle_slot_seconds', 'ramp=<fact>'])
      assert.ok(prompt.includes(fact), fact)
    assert.match(prompt, /A turn without a tool call never ends the scan: only finish_scan/)
    for (const o of describeOracles())
      assert.ok(prompt.includes(`- ${o.canonical}: settlement=${o.settlement}`), o.canonical)
  })

  it('openings carry the observed-surface seed sentence; briefs never repeat the system-prompt goal/workflow', () => {
    const opening = renderCoordinatorOpening({
      target: ORIGIN,
      origins: [ORIGIN],
      personas: [],
      targetMode: { kind: 'blackbox', liveBaseUrl: ORIGIN },
      scratchRoot: '/kovo-scratch',
      observedSurface: null,
      floorSummary: 'none',
      initialSlots: 2,
      maxSlots: 4,
      activeWorkers: [],
      sharedPlane: '/kovo-shared: observed-surface.jsonl',
      wireIndex: { path: '/kovo-shared/wire-index.jsonl', frames: 3 },
      repoTopology: null,
    })
    assert.ok(opening.includes(OBSERVED_SURFACE_SEED_NOTE))
    assert.ok(
      opening.includes(
        'Run-shared wire index: /kovo-shared/wire-index.jsonl — 3 browser frame(s) so far',
      ),
    )
    assert.doesNotMatch(opening, /Repository topology/, 'black-box: no repo topology section')
    const briefs = [renderWorkerBrief('w1', brief), renderSoloLeadBrief(ORIGIN)]
    for (const text of briefs) {
      assert.equal(text.includes(SWARM_IMPACT_GOAL), false)
      assert.equal(text.includes(WORKER_WORKFLOW_LINE), false)
    }
  })
})

describe('coding-swarm-coordinator engine', () => {
  it('(a) 1-slot runs: a warm Solo-Lead confirms with 0% coordinator tax', async () => {
    const { port, seen } = scriptedLlm(async (_id, turn) =>
      turn === 0
        ? reply('explore', [explore()])
        : turn === 1
          ? reply('prove', [prove()])
          : reply('done'),
    )
    const { rt, counters } = runtime(port)
    const result = await withSlots(1, () => runEngine(rt))
    assert.equal(result.engineId, CODING_SWARM_COORDINATOR_ID)
    assert.equal(result.confirmedCount, 1)
    assert.equal(counters.get('coding_swarm.start_mode.solo_lead'), 1)
    assert.equal(counters.get('coding_swarm.solo_lead.outcome.completed'), 1)
    assert.ok(!seen.some(s => isCoordinator(s.id)), 'no Coordinator session')
    assert.equal(result.coordinatorSpendUsd, 0)
    assert.ok(result.workerSpendUsd > 0)
  })

  it('(c)(d) an injected 502 retires one worker while its sibling confirms; host summary emitted', async () => {
    const longGoal = `cross-tenant item reads ${'y'.repeat(2600)} GOAL-END`
    let reports = 0
    const { port, seen } = scriptedLlm(async (id, turn, req) => {
      if (isCoordinator(id)) {
        if (turn === 0)
          return reply('dispatch', [
            ['spawn_worker', { area: 'items-api', goal: 'outage canary' }],
            [
              'spawn_worker',
              { area: 'billing-api', goal: longGoal, startingHints: ['/api/items/2'] },
            ],
          ])
        const last = lastContent(req)
        if (last.startsWith('{') && last.includes('"wokeOn"'))
          reports += toolJson<{ reports: unknown[] }>(last).reports.length
        if (reports < 3) return reply('collect', [['wait_for_workers', {}]])
        return reply('finish', [['finish_scan', { summary: 'billing confirmed; items retired' }]])
      }
      if (isWarmLead(req)) return reply('lead: ruled out')
      if (id === 'w2')
        throw new ProviderFailureError('upstream 502', { kind: 'server', status: 502 })
      return turn === 0
        ? reply('explore', [explore()])
        : turn === 1
          ? reply('prove', [prove()])
          : reply('billing: confirmed')
    })
    const { rt, counters } = runtime(port)
    const result = await withSlots(2, () => runEngine(rt))
    assert.equal(counters.get('coding_swarm.llm.failure.isolated'), 1)
    assert.equal(counters.get('coding_swarm.worker.failed_isolated.http_502'), 1)
    assert.equal(result.confirmedCount, 1, 'the sibling still confirmed')
    assert.equal(counters.get('coding_swarm.start_mode.coordinator'), 1)
    // (d) passive run-facts ledger: verified host summary over real kernel / board facts.
    assert.equal(counters.get('telemetry.host_summary_emitted'), 1)
    assert.equal(counters.get('telemetry.host_summary_invalid'), undefined)
    assert.equal(counters.get('host_summary.workers_spawned'), 3, 'F1 warm lead + 2 spawned')
    assert.equal(counters.get('host_summary.confirmed'), 1)
    assert.ok((counters.get('host_summary.prove_calls') ?? 0) >= 1)
    assert.equal(counters.get('host_summary.stop_reason.finished'), 1)
    // Untruncated brief (> board entry ceiling) delivered verbatim.
    const w3 = seen.find(s => s.id === 'w3')!.snapshot.join('\n')
    assert.ok(w3.includes('y'.repeat(2600)) && w3.includes('GOAL-END'))
    // H3 footer: every Coordinator tool result ends with progress + board delta + prove counts.
    const coordTools = seen
      .filter(s => s.id === 'coordinator')
      .at(-1)!
      .snapshot.map(m => JSON.parse(m) as { role: string; content: string })
      .filter(m => m.role === 'tool')
    assert.ok(coordTools.every(m => m.content.includes('[host progress]')))
    assert.ok(coordTools.some(m => m.content.includes('[board +')))
    assert.ok(
      coordTools.some(m => /\nreads_since_live_probe w\d+=\d+/.test(m.content)),
      'per-worker raw read counts',
    )
    assert.ok(coordTools.at(-1)!.content.includes('proveCalls by oracle: cross_tenant_read=1'))
    assertAppendOnly(seen, 'coordinator')
    // Per-role cost attribution on the engine result.
    const coordCalls = seen.filter(s => isCoordinator(s.id)).length
    assert.ok(Math.abs(result.coordinatorSpendUsd - coordCalls * 0.01) < 1e-9)
    assert.ok(result.workerSpendUsd > 0)
    assert.equal(result.coordinatorCachedInputShare, 0.5)
  })

  it('F1 engine: a 2-slot run boots the warm lead at t=0, listed in the first turn; frozen head sha256 stable', async () => {
    let firstFooter = ''
    const { port, seen } = scriptedLlm(async (id, turn, req) => {
      if (isWarmLead(req)) return turn === 0 ? reply('explore', [explore()]) : reply('lead: done')
      if (!isCoordinator(id)) return reply('worker: ruled out')
      if (turn === 0) return reply('wait', [['wait_for_workers', {}]])
      if (turn === 1) {
        firstFooter = lastContent(req)
        return reply('spawn', [['spawn_worker', { area: 'teams-api', goal: 'reads' }]])
      }
      if (turn === 2) return reply('wait', [['wait_for_workers', {}]])
      return reply('finish', [['finish_scan', { summary: 'done' }]])
    })
    const { rt, counters } = runtime(port)
    const result = await withSlots(2, () => runEngine(rt))
    assert.equal(counters.get('coding_swarm.start_mode.coordinator'), 1)
    assert.equal(counters.get('coding_swarm.solo_lead.started'), 1)
    const coord = seen.filter(s => s.id === 'coordinator')
    assert.match(
      coord[0]!.req.messages[1]!.content ?? '',
      /Active workers \(already running\): w1@whole-target/,
      'the slot-1 lead is visible in the Coordinator first turn',
    )
    assert.ok(seen.some(s => s.id === 'w1' && isWarmLead(s.req)))
    // F3a: the first wait_for_workers returned at once on the free slot 2 (no worker had exited).
    const woke = toolJson<{ wokeOn: string[] }>(firstFooter).wokeOn
    assert.ok(woke.includes('slot_unlocked'), JSON.stringify(woke))
    // Harness Law 1: the frozen head (system + opening) hashes identically on every Coordinator turn.
    const head = (x: Seen): string =>
      createHash('sha256').update(x.snapshot.slice(0, 2).join('\n')).digest('hex')
    assert.ok(coord.length >= 4)
    assert.equal(new Set(coord.map(head)).size, 1)
    assertAppendOnly(seen, 'coordinator')
    assertAppendOnly(seen, 'w1')
    assert.equal(counters.get('coding_swarm.worker.started'), 2)
    assert.equal(result.confirmedCount, 0)
  })

  it('3 tool-less narration turns never finish: [host notice] facts, then spawn_worker, only finish_scan ends', async () => {
    const notices: string[] = []
    let footer = ''
    const lead = deferred()
    const { port, seen } = scriptedLlm(async (id, turn, req) => {
      if (isWarmLead(req)) {
        await lead.promise // the F1 lead holds slot 1 until the Coordinator finishes
        return reply('lead: ruled out')
      }
      if (!isCoordinator(id)) return reply('teams: ruled out')
      if (turn > 0 && turn <= 3) notices.push(lastContent(req))
      if (turn < 3) return reply("I'll spawn w5 next")
      if (turn === 3)
        return reply('spawn', [['spawn_worker', { area: 'teams-api', goal: 'reads' }]])
      if (turn === 4) return reply('wait', [['wait_for_workers', {}]])
      if (turn === 5) footer = lastContent(req)
      lead.resolve()
      return reply('finish', [['finish_scan', { summary: 'done' }]])
    })
    const { rt, counters } = runtime(port)
    await withSlots(2, () => runEngine(rt))
    assert.equal(counters.get('coding_swarm.coordinator.narration_only'), 3)
    assert.equal(notices.length, 3)
    for (const n of notices)
      assert.match(
        n,
        /^\[host notice\] No tool called \(narration only\)\. active_workers=1 idle_slots=1 spend=\$0\.00\/\$50\.00 elapsed=1s\/\S+\. Call a tool \(spawn_worker \/ wait_for_workers \/ message_worker \/ bash\) or call finish_scan when done\.$/,
      )
    assert.equal(
      counters.get('coding_swarm.worker.started'),
      2,
      'the F1 warm lead + spawn_worker after the narration',
    )
    assert.match(footer, /\[host progress\].* · idle_slots=1 · queued 0 · idle_slot_seconds=/)
    assert.match(footer, / · idle_slot_seconds=\d+s · ramp=at_max/)
    assert.equal(
      counters.get('coding_swarm.coordinator.finish.accepted'),
      1,
      'only finish_scan ends it',
    )
    assert.equal(counters.get('coding_swarm.coordinator.session_end.finished'), 1)
    assertAppendOnly(seen, 'coordinator')
  })

  it('F3: a white-box run with 0 advisory /surface/ templates counts session.advisory_stage.degraded', async () => {
    const finish = (id: string): Promise<SwarmLlmResponse> =>
      Promise.resolve(
        isCoordinator(id)
          ? reply('finish', [['finish_scan', { summary: 'done' }]])
          : reply('lead: ruled out'),
      )
    const opening = (seen: readonly Seen[]): string =>
      seen.find(s => s.id === 'coordinator')!.req.messages[1]!.content ?? ''
    const repo = { rootDir: tempDir('kovo-f3-repo-'), readSlice: async () => '' }
    const degradedLlm = scriptedLlm(finish)
    const degraded = runtime(degradedLlm.port)
    await withSlots(2, () => runEngine({ ...degraded.rt, repo }))
    assert.equal(degraded.counters.get('session.advisory_stage.degraded'), 1)
    // BB + WB parity: the opening cites the run-shared wire index frame count (never parsed into the surface).
    assert.equal(degraded.counters.get('coding_swarm.opening.wire_index_frames'), 0)
    assert.match(
      opening(degradedLlm.seen),
      /Run-shared wire index: \S+wire-index\.jsonl — 0 browser frame\(s\) so far/,
    )
    assert.doesNotMatch(
      opening(degradedLlm.seen),
      /Repository topology/,
      'no repoTree: no topology section',
    )
    assert.equal(degraded.counters.get('coding_swarm.opening.repo_topology_bytes'), undefined)
    const routedLlm = scriptedLlm(finish)
    const routed = runtime(routedLlm.port)
    const template = {
      method: 'GET',
      pathTemplate: '/api/teams/:id',
      sources: ['captured' as const],
    }
    const surface = {
      read: () => ({
        templates: [template],
        roleDenials: [],
        priorityHints: { focus: [], variantLeads: [] },
        repoTree: 'src/\n  routes/teams.ts\n',
      }),
    }
    await withSlots(2, () => runEngine({ ...routed.rt, repo, surface }))
    assert.equal(
      routed.counters.get('session.advisory_stage.degraded'),
      undefined,
      'advisory /surface/ templates present',
    )
    assert.equal(routed.counters.get('coding_swarm.opening.wire_index_frames'), 0)
    assert.match(opening(routedLlm.seen), /Run-shared wire index: .* — 0 browser frame\(s\) so far/)
    assert.match(
      opening(routedLlm.seen),
      /Repository topology \(\$0 digest; full doc \S+\):\n[^]*routes\/teams\.ts/,
    )
    assert.ok((routed.counters.get('coding_swarm.opening.repo_topology_bytes') ?? 0) > 0)
  })

  it('(H2) finish_scan gets one raw-fact reflection while a worker is active, then is accepted', async () => {
    const hold = deferred()
    const { port } = scriptedLlm(async (id, turn, req) => {
      if (isCoordinator(id)) {
        if (turn === 0)
          return reply('spawn', [['spawn_worker', { area: 'items-api', goal: 'reads' }]])
        if (turn === 1) return reply('finish?', [['finish_scan', { summary: 'early' }]])
        assert.match(lastContent(req), /finish_scan not applied yet/)
        hold.resolve()
        return reply('finish', [['finish_scan', { summary: 'done' }]])
      }
      if (isWarmLead(req)) return reply('lead: ruled out')
      if (turn === 0) {
        await hold.promise
        return reply('explore', [explore()])
      }
      return reply('done')
    })
    const { rt, counters } = runtime(port)
    await withSlots(2, () => runEngine(rt))
    assert.equal(counters.get('coding_swarm.coordinator.finish.reflection'), 1)
    assert.equal(counters.get('coding_swarm.coordinator.finish.accepted'), 1)
    assert.equal(
      counters.get('coding_swarm.worker.stop.finished'),
      2,
      'the F1 warm lead + the awaited active worker',
    )
  })

  it('(e) proactive >= 85% handoff: handoff.md + fresh session seeded while the worker keeps running', async () => {
    const hold = deferred()
    const explored = deferred()
    const full = Math.ceil(WINDOW * COORDINATOR_HANDOFF_CONTEXT_RATIO) + 1
    let h1Opening = ''
    let done = false
    const { port, seen } = scriptedLlm(async (id, turn, req) => {
      if (id === 'coordinator') {
        if (turn === 0)
          return reply('spawn', [['spawn_worker', { area: 'items-api', goal: 'reads' }]], full)
        assert.match(lastContent(req), /physical\s+context window/)
        await explored.promise // the worker's browser frame lands before the h1 opening counts frames
        return reply('HANDOFF NOTE: items-api in flight on w1; next look at billing')
      }
      if (id === 'coordinator.h1') {
        if (turn === 0) {
          h1Opening = req.messages[1]!.content ?? ''
          hold.resolve()
        }
        const last = lastContent(req)
        if (
          last.startsWith('{') &&
          toolJson<{ reports: { area: string }[] }>(last).reports.some(r => r.area === 'items-api')
        )
          done = true
        return done
          ? reply('finish', [['finish_scan', { summary: 'done' }]])
          : reply('wait', [['wait_for_workers', {}]])
      }
      if (isWarmLead(req)) return reply('lead: ruled out')
      if (turn === 0) return reply('explore', [explore()])
      if (turn === 1) {
        await hold.promise
        return reply('prove', [prove()])
      }
      return reply('w1 done')
    })
    const scratch = tempDir('kovo-c43-run-scratch-')
    const base = runtime(port, scratch)
    const { counters } = base
    // One browser frame per explore round, appended to the worker's run-shared plane (as the real host does).
    const rt: MinimalSwarmRuntime = {
      ...base.rt,
      kernel: {
        ...base.rt.kernel,
        runExploreScript: async input => {
          const dir = input.archive!.shared.dir
          mkdirSync(dir, { recursive: true })
          appendFileSync(
            join(dir, 'wire-index.jsonl'),
            `${JSON.stringify({ url: `${ORIGIN}/app` })}\n`,
          )
          const out = await base.rt.kernel.runExploreScript!(input)
          explored.resolve()
          return out
        },
      },
    }
    const result = await withSlots(2, () => runEngine(rt))
    assert.equal(counters.get('coding_swarm.coordinator.handoff.proactive_context_share'), 1)
    const firstOpening = seen.find(s => s.id === 'coordinator')!.req.messages[1]!.content ?? ''
    assert.match(
      firstOpening,
      / — 0 browser frame\(s\) so far/,
      'no worker browsed before the first opening',
    )
    assert.match(
      h1Opening,
      / — 1 browser frame\(s\) so far/,
      'the fresh session counts frames across worker planes',
    )
    assert.equal(
      counters.get('coding_swarm.opening.wire_index_frames'),
      1,
      '0 + 1 over both openings',
    )
    assert.match(h1Opening, /\[handoff 1: fresh Coordinator session \(proactive_context_share\)/)
    assert.match(h1Opening, /HANDOFF NOTE: items-api in flight/)
    assert.match(h1Opening, /w2@items-api \(running/)
    assert.match(h1Opening, /SwarmBoard \(#1\.\.#\d+\)/)
    const runDir = readdirSync(scratch).find(d => d.startsWith(CODING_SWARM_COORDINATOR_ID))!
    const note = readFileSync(join(scratch, runDir, 'coordinator', 'handoff.md'), 'utf8')
    assert.match(note, /HANDOFF NOTE/)
    assertAppendOnly(seen, 'w2')
    assertAppendOnly(seen, 'coordinator')
    assertAppendOnly(seen, 'coordinator.h1')
    assert.equal(result.confirmedCount, 1, 'the worker confirmed across the Coordinator handoff')
    const coordCalls = seen.filter(s => isCoordinator(s.id)).length
    assert.ok(
      Math.abs(result.coordinatorSpendUsd - coordCalls * 0.01) < 1e-9,
      'h1 metered as coordinator',
    )
  })

  it('(e) reactive 400 context_overflow boots a fresh session from the board + active handles', async () => {
    const hold = deferred()
    let h1Opening = ''
    let done = false
    const { port, seen } = scriptedLlm(async (id, turn, req) => {
      if (id === 'coordinator') {
        if (turn === 0)
          return reply('spawn', [['spawn_worker', { area: 'items-api', goal: 'reads' }]])
        throw new ProviderFailureError('too long', { kind: 'context_overflow', status: 400 })
      }
      if (id === 'coordinator.h1') {
        if (turn === 0) {
          h1Opening = req.messages[1]!.content ?? ''
          hold.resolve()
        }
        const last = lastContent(req)
        if (
          last.startsWith('{') &&
          toolJson<{ reports: { area: string }[] }>(last).reports.some(r => r.area === 'items-api')
        )
          done = true
        return done
          ? reply('finish', [['finish_scan', { summary: 'done' }]])
          : reply('wait', [['wait_for_workers', {}]])
      }
      if (isWarmLead(req)) return reply('lead: ruled out')
      if (turn === 0) {
        await hold.promise
        return reply('explore', [explore()])
      }
      return reply('w1 done')
    })
    const { rt, counters } = runtime(port)
    await withSlots(2, () => runEngine(rt))
    assert.equal(counters.get('coding_swarm.coordinator.handoff.reactive_context_length_400'), 1)
    assert.match(h1Opening, /reactive_context_length_400/)
    assert.match(h1Opening, /No handoff note was written/)
    assert.match(h1Opening, /w2@items-api/)
    assert.equal(counters.get('coding_swarm.worker.stop.finished'), 2, 'F1 lead + items-api')
    assertAppendOnly(seen, 'w2')
  })

  it('fails closed when a fresh Coordinator session is rejected before serving any turn', async () => {
    const { port } = scriptedLlm(async id => {
      if (!isCoordinator(id)) return reply('lead: ruled out')
      throw new ProviderFailureError('too long', { kind: 'context_overflow', status: 400 })
    })
    const { rt } = runtime(port)
    await assert.rejects(
      withSlots(2, () => runEngine(rt)),
      /before any served turn/,
    )
  })

  it('--no-llm runs the shared deterministic floor only, with a verified host summary', async () => {
    const { rt, counters } = runtime(null)
    const result = await runEngine(rt)
    assert.equal(result.turnsUsed, 0)
    assert.equal(counters.get('coding_swarm.no_llm_floor_only'), 1)
    assert.equal(counters.get('host_summary.stop_reason.floor_complete'), 1)
    assert.equal(counters.get('telemetry.host_summary_emitted'), 1)
  })
})

describe('coding-swarm-coordinator registration', () => {
  it('registers in the experiment registry and resolves the `coordinator` alias', () => {
    const { engine, manifest } = resolveExperimentEngine(CODING_SWARM_COORDINATOR_ID)
    assert.equal(engine.experimental, true)
    assert.equal(engine.run, codingSwarmEngine.run)
    assert.equal(manifest.id, CODING_SWARM_COORDINATOR_ID)
    assert.equal(resolveEngineAlias('coordinator'), CODING_SWARM_COORDINATOR_ID)
  })

  const env = (): NodeJS.ProcessEnv => {
    const e: NodeJS.ProcessEnv = { ...process.env, HOME: tempDir('kovo-c43-home-') }
    delete e.NODE_TEST_CONTEXT
    return e
  }
  const spawnNode = (args: readonly string[]) =>
    new Promise<{ code: number; stdout: string; stderr: string }>(done =>
      execFile(process.execPath, args, { cwd: ROOT, env: env() }, (err, stdout, stderr) =>
        done({ code: err ? (typeof err.code === 'number' ? err.code : 1) : 0, stdout, stderr }),
      ),
    )

  it('the real recall-canary process resolves `coordinator` through the shared alias table', async () => {
    const canary = await spawnNode([
      'scripts/recall-canary.mjs',
      '--engine',
      'coordinator',
      '--host',
      'local',
      '--dry-run',
    ])
    assert.equal(canary.code, 0, canary.stderr)
    const { plan } = JSON.parse(canary.stdout) as { plan: { engines: string[] } }
    assert.deepEqual(plan.engines, [CODING_SWARM_COORDINATOR_ID])
  })
})
