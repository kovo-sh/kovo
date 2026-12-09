/**
 * Rung-1 seam contract of the C44 coding-swarm cutover (< 5s, no network, no Docker): one live `codingSwarmEngine` run
 * per mode over an in-memory host runtime and a scripted LLM, plus static guards over `src/`.
 *
 *   - the Coordinator's Turn-1 opening carries the compact `$0` repo topology digest + the run-shared `/kovo-shared`
 *     plane (`coding_swarm.opening.repo_topology_bytes > 0` on white-box; the wire-index line on BB and WB alike);
 *   - the slot-1 warm lead opens with the live-wire-scout pass (`coding_swarm.live_wire_scout.started > 0`);
 *   - every live worker session opens with the byte-identical `buildWorkerSystemPrompt()` prefix, and nothing in `src/`
 *     imports the deleted advisory-surface-map / legacy board / surface-jsonl writer;
 *   - the ONE `SwarmBoard` owns area leases (a spawn on the warm lead's held area is refused in the live run);
 *   - Law 1: every conversation (Coordinator + each worker) is append-only — each request's messages extend the
 *     previous request's messages byte-for-byte.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'

import type {
  KovoEngineConfig,
  ProofScriptInput,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import { LIVE_WIRE_SCOUT_LINE } from '../src/server/engine/coding-swarm/coordinator-prompts.ts'
import { buildWorkerSystemPrompt } from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import type {
  MinimalSwarmRuntime,
  SwarmLlmPort,
  SwarmLlmRequest,
  SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/worker-loop.ts'

const ROOT = resolve(import.meta.dirname, '..')
const ORIGIN = 'http://127.0.0.1:9'
const TARGET = `${ORIGIN}/`
const REPO_TREE =
  '# Repository topology (advisory, $0)\n\nfiles: 2 · truncated: 0\n\n- `src/` .ts×2\n'
const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})

let callSeq = 0
const reply = (text: string, calls: readonly [string, unknown][] = []): SwarmLlmResponse => ({
  text,
  toolCalls: calls.map(([name, args]) => ({
    id: `c${++callSeq}`,
    type: 'function' as const,
    function: { name, arguments: JSON.stringify(args) },
  })),
  finishReason: calls.length > 0 ? 'tool_calls' : 'stop',
  usage: { inputTokens: 20, cachedInputTokens: 10, outputTokens: 5, costUsd: 0.01 },
  model: 'mock',
})

interface Seen {
  readonly id: string
  readonly snapshot: readonly string[]
  readonly req: SwarmLlmRequest
}

const isCoordinator = (id: string): boolean => id === 'coordinator' || id.startsWith('coordinator.')
const text = (req: SwarmLlmRequest, i: number): string => req.messages[i]?.content ?? ''

/** Coordinator: spawn on the warm lead's held area (refused), spawn a worker, then finish (reflection + accept). */
function scriptedLlm() {
  const seen: Seen[] = []
  // Workers hold their final turn until the Coordinator's 2nd request (after its first spawn result), so the warm
  // lead still holds its lease when the Coordinator tries to spawn onto it (deterministic interleaving).
  let releaseWorkers = (): void => {}
  const coordinatorSpawned = new Promise<void>(r => (releaseWorkers = r))
  const coordinatorTurns = [
    reply('', [['spawn_worker', { area: 'whole-target', goal: 'duplicate the warm lead' }]]),
    reply('', [['spawn_worker', { area: 'api items', goal: 'verify item reads across tenants' }]]),
    reply('', [['finish_scan', { summary: 'done' }]]),
    reply('', [['finish_scan', { summary: 'done' }]]),
  ]
  const workerTurns = [
    reply('', [
      ['bash', { command: 'kovo-run', stdin: "await kovo.get('alice', '/api/items/2')" }],
    ]),
    reply('covered: item reads; nothing confirmed'),
  ]
  const port: SwarmLlmPort = {
    model: 'mock',
    contextWindow: 200_000,
    calls: () => seen.length,
    spendUsd: () => 0,
    async complete(req) {
      const { id, turn } = req.conversation!
      seen.push({ id, snapshot: req.messages.map(m => JSON.stringify(m)), req })
      await new Promise(r => setImmediate(r))
      if (isCoordinator(id) && turn === 1) releaseWorkers()
      if (!isCoordinator(id) && turn === 1) await coordinatorSpawned
      const turns = isCoordinator(id) ? coordinatorTurns : workerTurns
      return turns[turn] ?? reply(isCoordinator(id) ? '' : 'done', [])
    },
  }
  return { port, seen }
}

function runtime(llm: SwarmLlmPort, whitebox: boolean) {
  const counters = new Map<string, number>()
  let receipts = 0
  const repoRoot = mkdtempSync(join(tmpdir(), 'kovo-cutover-repo-'))
  roots.push(repoRoot)
  const rt: MinimalSwarmRuntime = {
    runId: 'run-c44-cutover',
    allowedOrigins: [ORIGIN],
    llm,
    personas: [
      { id: 'alice', authenticated: true },
      { id: 'bob', authenticated: true },
    ],
    broker: { send: async () => ({ status: 200, headers: {}, body: '{}' }), factLogCount: () => 0 },
    kernel: {
      prove: async input => ({
        confirmed: false,
        oracle: input.oracle,
        reasonCode: 'insufficient',
      }),
      listOracles: () => ['cross_tenant_read'],
      runProofScript: async (input: ProofScriptInput) => ({
        confirmed: false,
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
    surface: {
      read: () => ({
        templates: [],
        roleDenials: [],
        priorityHints: { variantLeads: [] },
        repoTree: whitebox ? REPO_TREE : null,
      }),
    },
    browser: { navigate: async () => ({ status: 200 }) },
    repo: whitebox ? { rootDir: repoRoot, readSlice: async () => '' } : null,
    transcript: { recordTurn: () => {}, flush: async () => {} },
    telemetry: {
      recordCounter: (n, d = 1) => void counters.set(n, (counters.get(n) ?? 0) + d),
      spendUsd: () => 0,
      elapsedSec: () => 1,
    },
    runScratchDir: null,
  }
  return { rt, counters }
}

async function liveRun(whitebox: boolean) {
  const llm = scriptedLlm()
  const { rt, counters } = runtime(llm.port, whitebox)
  const prev = process.env.KOVO_WORKER_CONCURRENCY
  process.env.KOVO_WORKER_CONCURRENCY = '2'
  try {
    const cfg: KovoEngineConfig = { target: TARGET, budgetUsd: 50 }
    await codingSwarmEngine.run(rt, cfg)
  } finally {
    if (prev === undefined) delete process.env.KOVO_WORKER_CONCURRENCY
    else process.env.KOVO_WORKER_CONCURRENCY = prev
  }
  return { rt, counters, seen: llm.seen }
}

/** Law 1: within one conversation every request's messages extend the previous request's byte-for-byte. */
function assertAppendOnly(seen: readonly Seen[]): void {
  const ids = [...new Set(seen.map(s => s.id))]
  for (const id of ids) {
    const list = seen.filter(s => s.id === id)
    for (let i = 1; i < list.length; i++) {
      const prev = list[i - 1]!.snapshot
      assert.deepEqual(
        list[i]!.snapshot.slice(0, prev.length),
        prev,
        `${id}: KV prefix rewritten at turn ${i}`,
      )
    }
  }
}

describe('coding-swarm cutover seam contract (live coordinator run)', () => {
  it('white-box: repo topology + shared plane in the Coordinator opening, warm-lead wire scout, one worker prompt', async () => {
    const { rt, counters, seen } = await liveRun(true)
    assert.ok(
      (counters.get('coding_swarm.opening.repo_topology_bytes') ?? 0) > 0,
      'repo_topology_bytes > 0',
    )
    assert.ok(
      (counters.get('coding_swarm.live_wire_scout.started') ?? 0) > 0,
      'live_wire_scout.started > 0',
    )

    const coordinator = seen.find(s => s.id === 'coordinator')!
    const opening = text(coordinator.req, 1)
    assert.ok(
      opening.includes(REPO_TREE.split('\n')[0]!),
      'opening carries the repo-tree.md digest',
    )
    assert.match(opening, /Repository topology \(\$0 digest; full doc \S+repo-tree\.md\)/)
    assert.match(opening, /Run-shared plane \(read-only, the same for every worker\): /)
    assert.match(opening, /Run-shared wire index: \S+wire-index\.jsonl — \d+ browser frame/)

    const workers = seen.filter(s => !isCoordinator(s.id))
    const workerIds = new Set(workers.map(s => s.id))
    assert.ok(
      workerIds.size >= 2,
      `warm lead + spawned worker served (got ${[...workerIds].join(',')})`,
    )
    const prompt = buildWorkerSystemPrompt(rt, TARGET)
    for (const w of workers) {
      assert.equal(w.req.messages[0]?.role, 'system')
      assert.equal(
        text(w.req, 0),
        prompt,
        `${w.id}: worker system prefix is buildWorkerSystemPrompt()`,
      )
    }
    const lead = workers.find(
      w =>
        text(w.req, 1).includes('[solo-lead brief]') ||
        text(w.req, 2).includes('[solo-lead brief]'),
    )
    assert.ok(lead, 'the slot-1 warm lead was served')
    assert.ok(
      lead.req.messages.some(m => (m.content ?? '').includes(LIVE_WIRE_SCOUT_LINE)),
      'warm lead brief opens the scout',
    )

    // The single SwarmBoard owns the lease: the Coordinator's spawn on the warm lead's held area is refused.
    const refusal = seen.find(
      s => isCoordinator(s.id) && s.req.messages.some(m => m.role === 'tool'),
    )!
    const firstTool = refusal.req.messages.find(m => m.role === 'tool')!.content ?? ''
    assert.match(firstTool, /spawn_worker refused: area 'whole-target' is already held/)
    assert.equal(counters.get('coding_swarm.spawn.refused_area_busy'), 1)

    assertAppendOnly(seen)
  })

  it('black-box: the shared wire-index plane is cited too (BB + WB parity), no repo topology', async () => {
    const { counters, seen } = await liveRun(false)
    const opening = text(seen.find(s => s.id === 'coordinator')!.req, 1)
    assert.match(opening, /Run-shared wire index: \S+wire-index\.jsonl — \d+ browser frame/)
    assert.equal(opening.includes('Repository topology'), false)
    assert.equal(counters.get('coding_swarm.opening.repo_topology_bytes'), undefined)
    assert.ok((counters.get('coding_swarm.live_wire_scout.started') ?? 0) > 0)
    assertAppendOnly(seen)
  })
})

describe('coding-swarm cutover static guards (src/)', () => {
  const srcFiles = (dir: string): string[] =>
    readdirSync(dir).flatMap(name => {
      const p = join(dir, name)
      if (statSync(p).isDirectory()) return srcFiles(p)
      return p.endsWith('.ts') ? [p] : []
    })
  const files = srcFiles(join(ROOT, 'src')).map(p => ({ p, body: readFileSync(p, 'utf8') }))

  it('the three legacy dual paths are deleted and nothing in src/ imports them', () => {
    for (const rel of [
      'src/server/engine/coding-swarm/advisory-surface-map.ts',
      'src/server/engine/coding-swarm/board.ts',
      'src/server/core/coverage/surface-jsonl-writer.ts',
    ])
      assert.equal(existsSync(join(ROOT, rel)), false, `${rel} must stay deleted`)
    const banned = [
      'advisory-surface-map',
      '/board.ts',
      'surface-jsonl-writer',
      'CoordinatedSwarmBoard',
      'MinimalSwarmBoard',
    ]
    for (const { p, body } of files)
      for (const b of banned) assert.equal(body.includes(b), false, `${p} references ${b}`)
  })

  it('every coding-swarm worker session builds its system prompt with buildWorkerSystemPrompt()', () => {
    const worker = files.find(f => f.p.endsWith('engine/coding-swarm/worker-loop.ts'))!
    assert.match(worker.body, /this\.systemPrompt = buildWorkerSystemPrompt\(o\.rt, o\.target\)/)
    const isCode = (line: string): boolean => !/^\s*(\*|\/\/|\/\*)/.test(line)
    const callers = files
      .filter(f =>
        f.body.split('\n').some(l => isCode(l) && l.includes('buildWorkerSystemPrompt(')),
      )
      .map(f => f.p)
    assert.deepEqual(callers.map(p => p.slice(ROOT.length + 1)).sort(), [
      'src/server/engine/coding-swarm/swarm-prompt-doctrine.ts',
      'src/server/engine/coding-swarm/worker-loop.ts',
    ])
  })
})
