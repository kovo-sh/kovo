/**
 * `coding-swarm-coordinator` (C43 W1; C47-MWPI W1-S4 fused Universal Root Agent cutover) — a deterministic scripted LLM
 * drives the REAL engine (ONE Root session of the shared worker loop, `RootOrchestrator`, real `SwarmWorkerPool`
 * sub-workers, real board / ledger / passive run-facts ledger) over an in-memory host runtime whose kernel settles every
 * proof with a host-minted receipt:
 *
 *   (a) the pool: `wait()` wakes on board post / child exit; raw report facts; the full (> 2500 B) Root brief reaches
 *       the child untruncated; a Root `message_worker` note is appended to the child's own warm session;
 *   (b) empty-response glitch handling and the raw `[host progress]` activity facts of a child;
 *   (c) an injected upstream 502 retires ONE child (`coding_swarm.llm.failure.isolated`) while a sibling confirms;
 *   (d) the passive run-facts ledger emits the verified host summary; per-role cost attribution;
 *   (e) F3 advisory-stage degradation + the Root opening's wire-index / repo topology facts;
 *   (f) `finish_scan` is held while a child is active or its report uncollected, then reflects once and is accepted;
 * plus `--no-llm` and registry / alias registration (the arena registry in-process, the real `recall-canary.mjs`).
 */
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'
import type {
  KovoEngineConfig,
  ProofScriptInput,
  RuntimeTranscriptTurn,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  CODING_SWARM_COORDINATOR_ID,
  codingSwarmEngine,
  type CoordinatorEngineResult,
} from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import type { RootWorkerMode } from '../src/server/engine/coding-swarm/coordinator-tool-surface.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import {
  COORDINATOR_BOARD_ID,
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
import { ProviderFailureError } from '../src/server/runtime/llm/provider-core-errors.ts'
import { resolveEngineAlias } from '../scripts/lib/swarm-engine-aliases.ts'

const ROOT_DIR = resolve(import.meta.dirname, '..')
const ORIGIN = 'http://127.0.0.1:9'
const WINDOW = 200_000
const ROOT = COORDINATOR_BOARD_ID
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
const spawn = (mode: RootWorkerMode, area: string, brief: string): [string, unknown] => [
  'spawn_worker',
  { mode, area, brief },
]
const finish = (summary: string): [string, unknown] => [
  'finish_scan',
  { disposition: 'inconclusive', summary },
]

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

const isRoot = (id: string): boolean => id === ROOT || id.startsWith(`${ROOT}.`)
/** The newest tool result (the `[host progress]` line is appended after it as its own message). */
const lastTool = (req: SwarmLlmRequest): string =>
  req.messages.findLast(m => m.role === 'tool')?.content ?? ''
const userTexts = (s: Seen): string[] =>
  s.snapshot
    .map(x => JSON.parse(x) as { role: string; content: string | null })
    .filter(m => m.role === 'user')
    .map(m => m.content ?? '')
/** Worker reports the Root has read so far (every `wait_for_workers` JSON tool result in its history). */
const reportsRead = (req: SwarmLlmRequest): { area: string; status: string }[] =>
  req.messages
    .filter(m => m.role === 'tool' && (m.content ?? '').includes('"wokeOn"'))
    .map(m => m.content!.slice(m.content!.indexOf('{')))
    .flatMap(c => (JSON.parse(c) as { reports: { area: string; status: string }[] }).reports)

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

function runtime(llm: SwarmLlmPort | null) {
  const counters = new Map<string, number>()
  const turns: RuntimeTranscriptTurn[] = []
  let receipts = 0
  const rt: MinimalSwarmRuntime = {
    ...inertScanRuntimePorts(),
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
    runScratchDir: null,
  }
  return { rt, counters, turns }
}

/** `explicitOverride: n` = the Root + `n - 1` sub-worker slots. */
const runEngine = (
  rt: MinimalSwarmRuntime,
  agents: number,
  cfg: Partial<KovoEngineConfig> = {},
): Promise<CoordinatorEngineResult> =>
  codingSwarmEngine.run(rt, {
    target: `${ORIGIN}/`,
    budgetUsd: 50,
    concurrencyTopology: { explicitOverride: agents },
    // Bounded horizon: a stalled scripted loop aborts in seconds instead of hanging the file timeout.
    signal: AbortSignal.timeout(20_000),
    ...cfg,
  }) as Promise<CoordinatorEngineResult>

// ---- a bare pool (unit level): launches are pre-admitted the way `RootOrchestrator` admits them ----

function pool(llm: SwarmLlmPort, patch: Partial<MinimalSwarmRuntime> = {}) {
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
    budgetUsd: 50,
    deadlineMs: () => null,
    contextWindow: WINDOW,
    toolOutputMaxBytes: 64_000,
    scratchRoot: tempDir('kovo-c43-pool-'),
    counter: (n, d = 1) =>
      void counters.set(`coding_swarm.${n}`, (counters.get(`coding_swarm.${n}`) ?? 0) + d),
    failRun: err => void failures.push(err),
    now: Date.now,
  })
  const launch = (workerId: string, area: string, brief: string): void => {
    assert.ok(board.claimArea(workerId, area), `${workerId}: lease '${area}' claimed`)
    board.recordWorkerLifecycle(workerId, { phase: 'spawned', area })
    p.launch({ workerId, mode: 'verify', area, brief })
  }
  return { pool: p, board, controller, failures, counters, launch }
}

/** Wait on the pool until `reason` is among the wake reasons. */
async function waitFor(p: SwarmWorkerPool, signal: AbortSignal, reason: SwarmWakeReason) {
  for (;;) {
    const r = await p.wait(signal)
    if (r.wokeOn.includes(reason)) return r
  }
}

/** A fake workspace-less run sandbox: every executed command is one source read. */
const SANDBOX: Partial<MinimalSwarmRuntime> = {
  sandbox: { execBash: async () => ({ exitCode: 0, stdout: 'src\n', stderr: '' }) },
}

describe('coding-swarm-coordinator: sub-worker pool', () => {
  it('classifies isolatable provider outages structurally', () => {
    const e502 = new ProviderFailureError('upstream', { kind: 'server', status: 502 })
    assert.equal(isolatableOutageStatus(e502), 502)
    assert.equal(
      isolatableOutageStatus(Object.assign(new Error('x'), { status: 503 })),
      null,
      'untyped status is fatal',
    )
    const overflow = new ProviderFailureError('ctx', { kind: 'context_overflow', status: 400 })
    assert.equal(isolatableOutageStatus(overflow), null)
    assert.equal(isolatableOutageStatus(new Error('boom')), null)
  })

  it('(a) wakes on board post / exit; raw report facts; untruncated brief; scoped warm steering', async () => {
    const gates = { w1: deferred(), w2: deferred(), w2b: deferred() }
    const { port, seen } = scriptedLlm(async (id, turn) => {
      if (id === 'w1') {
        if (turn === 0) return reply('post', [bash('kovo-board fact w1 saw an owner check gap')])
        await gates.w1.promise
        return reply('w1 done')
      }
      if (turn === 0) return reply('explore', [explore()])
      if (turn === 1) {
        await gates.w2.promise
        return reply('explore again', [explore()])
      }
      await gates.w2b.promise
      return reply('w2 done')
    })
    const { pool: p, board, controller, failures, launch } = pool(port)
    const longGoal = `verify cross-tenant reads ${'x'.repeat(3000)} END-OF-BRIEF`
    launch('w1', 'src/items', 'brief one')
    assert.equal(p.isRunning('w1'), true)
    assert.throws(() => p.launch({ workerId: 'w1', mode: 'audit', area: 'x', brief: 'b' }))

    const posted = await waitFor(p, controller.signal, 'board_post')
    assert.ok(posted.workers.some(w => w.workerId === 'w1' && w.status === 'running'))
    gates.w1.resolve()
    const exited = await waitFor(p, controller.signal, 'worker_exit')
    assert.equal(exited.reports[0]!.workerId, 'w1')
    assert.equal(board.areaOwner('src/items'), undefined, 'the lease is released at exit')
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

    launch('w2', 'src/billing', longGoal)
    while (!seen.some(s => s.id === 'w2' && s.turn === 1)) await new Promise(r => setImmediate(r))
    const w2First = seen.find(s => s.id === 'w2')!.snapshot.join('\n')
    assert.ok(w2First.includes('END-OF-BRIEF') && w2First.includes('x'.repeat(3000)), 'full brief')
    assert.ok(Buffer.byteLength(longGoal) > 2500)

    board.postMessage(ROOT, 'w2', 'steer: compare bob against alice')
    gates.w2.resolve()
    gates.w2b.resolve()
    await p.drain()
    assert.deepEqual(failures, [])
    assertAppendOnly(seen, 'w2')
    const w2 = seen.filter(s => s.id === 'w2')
    assert.ok(w2.at(-1)!.snapshot.some(m => m.includes('steer: compare bob against alice')))
    assert.ok(
      !w2[1]!.snapshot.some(m => m.includes('steer: compare')),
      'steering is appended, never prepended',
    )
    const idle = await p.wait(controller.signal)
    assert.equal(idle.workers.length, 0, 'nothing running: returns at once')
  })
})

describe('coding-swarm-coordinator: empty-response glitch + raw activity facts', () => {
  it('an empty turn (0 tool calls, 0 text) is re-asked twice, then settles empty_response with an empty_exit summary', async () => {
    const { port, seen } = scriptedLlm(async (_id, turn) => {
      if (turn === 0) return reply('Turn-1 reasoning: reading the handlers', [bash('ls src')])
      if (turn === 1) return reply('', [explore()])
      if (turn === 2) return reply('', [prove()])
      return reply('')
    })
    const { pool: p, controller, failures, counters, launch } = pool(port, SANDBOX)
    launch('w1', 'src/items', 'brief')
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
    const { pool: p, controller, launch } = pool(port, SANDBOX)
    launch('w1', 'src/items', 'brief')
    const { reports } = await waitFor(p, controller.signal, 'worker_exit')
    assert.deepEqual([reports[0]!.status, reports[0]!.summary], ['finished', 'all ruled out'])
  })
})

describe('coding-swarm-coordinator engine', () => {
  it('(c)(d) an injected 502 retires one child while its sibling confirms; host summary emitted', async () => {
    const longGoal = `cross-tenant item reads ${'y'.repeat(2600)} GOAL-END`
    const { port, seen } = scriptedLlm(async (id, turn, req) => {
      if (isRoot(id)) {
        if (turn === 0)
          return reply('dispatch', [
            spawn('verify', 'src/items', 'outage canary'),
            spawn('verify', 'src/billing', longGoal),
          ])
        if (reportsRead(req).length < 2) return reply('collect', [['wait_for_workers', {}]])
        return reply('finish', [finish('billing confirmed; items retired')])
      }
      if (id === 'w1')
        throw new ProviderFailureError('upstream 502', { kind: 'server', status: 502 })
      return turn === 0
        ? reply('explore', [explore()])
        : turn === 1
          ? reply('prove', [prove()])
          : reply('billing: confirmed')
    })
    const { rt, counters } = runtime(port)
    const result = await runEngine(rt, 3)
    assert.equal(result.engineId, CODING_SWARM_COORDINATOR_ID)
    assert.equal(counters.get('coding_swarm.llm.failure.isolated'), 1)
    assert.equal(counters.get('coding_swarm.worker.failed_isolated.http_502'), 1)
    assert.equal(result.confirmedCount, 1, 'the sibling still confirmed')
    assert.equal(counters.get('coding_swarm.root.spawn.verify'), 2)
    // (d) passive run-facts ledger: verified host summary over real kernel / board facts.
    assert.equal(counters.get('telemetry.host_summary_emitted'), 1)
    assert.equal(counters.get('telemetry.host_summary_invalid'), undefined)
    assert.equal(counters.get('host_summary.workers_spawned'), 2)
    assert.equal(counters.get('host_summary.confirmed'), 1)
    assert.ok((counters.get('host_summary.prove_calls') ?? 0) >= 1)
    assert.equal(counters.get('host_summary.stop_reason.finished'), 1)
    // Untruncated brief (> board entry ceiling) delivered verbatim.
    const w2 = seen.find(s => s.id === 'w2')!.snapshot.join('\n')
    assert.ok(w2.includes('y'.repeat(2600)) && w2.includes('GOAL-END'))
    assertAppendOnly(seen, ROOT)
    // Per-role cost attribution on the engine result.
    const rootCalls = seen.filter(s => isRoot(s.id)).length
    assert.ok(Math.abs(result.coordinatorSpendUsd - rootCalls * 0.01) < 1e-9)
    assert.ok(result.workerSpendUsd > 0)
    assert.equal(result.coordinatorCachedInputShare, 0.5)
  })

  it('(e) F3: a white-box run with 0 advisory /surface/ templates counts session.advisory_stage.degraded', async () => {
    const done = (): Promise<SwarmLlmResponse> =>
      Promise.resolve(reply('finish', [['finish_scan', { disposition: 'verified', summary: 'd' }]]))
    const opening = (seen: readonly Seen[]): string =>
      seen.find(s => s.id === ROOT)!.req.messages[1]!.content ?? ''
    const repo = { rootDir: tempDir('kovo-f3-repo-'), readSlice: async () => '' }
    const degradedLlm = scriptedLlm(done)
    const degraded = runtime(degradedLlm.port)
    await runEngine({ ...degraded.rt, repo }, 2)
    assert.equal(degraded.counters.get('session.advisory_stage.degraded'), 1)
    // BB + WB parity: the opening cites the run-shared wire index path; its frame count is a settlement fact only.
    assert.equal(degraded.counters.get('coding_swarm.opening.wire_index_frames'), undefined)
    assert.equal(degraded.counters.get('host_summary.wire_index_frames'), 0)
    assert.match(
      opening(degradedLlm.seen),
      /Run-shared wire index: \S+wire-index\.jsonl \(every worker's browser rounds append frames/,
    )
    assert.doesNotMatch(
      opening(degradedLlm.seen),
      /Repository topology/,
      'no repoTree: no topology section',
    )
    assert.equal(degraded.counters.get('coding_swarm.opening.repo_topology_bytes'), undefined)
    const routedLlm = scriptedLlm(done)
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
        priorityHints: { variantLeads: [] },
        repoTree: 'src/\n  routes/teams.ts\n',
      }),
    }
    await runEngine({ ...routed.rt, repo, surface }, 2)
    assert.equal(
      routed.counters.get('session.advisory_stage.degraded'),
      undefined,
      'advisory /surface/ templates present',
    )
    assert.match(opening(routedLlm.seen), /Run-shared wire index: \S+wire-index\.jsonl \(/)
    // 0-byte Turn-0 prefix: the digest is a disk pointer only, never inlined.
    assert.match(
      opening(routedLlm.seen),
      /Repository topology \(\$0 digest, on disk, not inlined\): \S+repo-tree\.md/,
    )
    assert.equal(opening(routedLlm.seen).includes('routes/teams.ts'), false)
    assert.equal(routed.counters.get('coding_swarm.opening.repo_topology_bytes'), 0)
  })

  it('(f) finish_scan is held while a child is active, then reflects once and is accepted', async () => {
    const hold = deferred()
    const { port } = scriptedLlm(async (id, turn, req) => {
      if (isRoot(id)) {
        if (turn === 0) return reply('spawn', [spawn('verify', 'src/items', 'reads')])
        if (turn === 1) return reply('finish?', [finish('early')])
        if (turn === 2) {
          assert.match(
            lastTool(req),
            /finish_scan not applied: sub-worker results not delivered yet/,
          )
          assert.match(
            lastTool(req),
            /active_children=1 idle_worker_slots=0 max_children=1 proves_run=0/,
          )
          hold.resolve()
        }
        if (/sub-worker results not delivered yet/.test(lastTool(req)))
          return reply('collect', [['wait_for_workers', { waitSec: 5 }]])
        return reply('finish', [finish('done')])
      }
      if (turn === 0) {
        await hold.promise
        return reply('explore', [explore()])
      }
      return reply('done')
    })
    const { rt, counters } = runtime(port)
    await runEngine(rt, 2)
    assert.ok((counters.get('coding_swarm.root.finish.refused_children_in_flight') ?? 0) >= 1)
    assert.equal(counters.get('coding_swarm.root.finish.reflection'), 1)
    assert.equal(counters.get('coding_swarm.root.finish.reflection.no_proves'), 1)
    assert.equal(counters.get('coding_swarm.root.finish.inconclusive'), 1)
    assert.equal(
      counters.get('coding_swarm.worker.stop.finished'),
      1,
      'the active child is awaited',
    )
  })

  it('--no-llm runs the shared deterministic floor only, with a verified host summary', async () => {
    const { rt, counters } = runtime(null)
    const result = await runEngine(rt, 1)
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
      execFile(
        process.execPath,
        args,
        { cwd: ROOT_DIR, env: env(), timeout: 20_000, killSignal: 'SIGKILL' },
        (err, stdout, stderr) =>
          done({ code: err ? (typeof err.code === 'number' ? err.code : 1) : 0, stdout, stderr }),
      ),
    )

  it('the real recall-canary process resolves `coordinator` through the shared alias table', async () => {
    const canary = await spawnNode([
      'scripts/recall-canary.mjs',
      '--engines',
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
