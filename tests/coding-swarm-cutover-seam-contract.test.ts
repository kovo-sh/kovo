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
 *     previous request's messages byte-for-byte;
 *   - prod/arena parity: `wait_for_workers` forwards `waitSec` / `timeoutSec` to `pool.wait`; arena workspaces mount a
 *     `/kovo-shared` plane seeded with the repo topology docs; the arena prove host binds `kovo.browser` to the real
 *     `ScopedBrowser`; the production provider transport sends `parallel_tool_calls: true` on tool-bearing requests.
 */
import assert from 'node:assert/strict'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'

import { createKovoScanRuntime } from '../src/server/app/kovo-scan-runtime-adapter.ts'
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
import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { providerPool } from '../src/server/runtime/llm/provider.ts'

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
    // Both heartbeat arguments reach `pool.wait` (its own range refusal comes back as the tool result).
    reply('', [['wait_for_workers', { waitSec: 1, timeoutSec: 1 }]]),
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
      { id: 'alice', authenticated: true, tenant: null, role: null },
      { id: 'bob', authenticated: true, tenant: null, role: null },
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

    // `waitSec` / `timeoutSec` are forwarded to `pool.wait` (not dropped by the Coordinator dispatch).
    const waitOut = seen
      .filter(s => isCoordinator(s.id))
      .flatMap(s => s.req.messages.filter(m => m.role === 'tool').map(m => m.content ?? ''))
    assert.ok(
      waitOut.some(c => c.startsWith('wait_for_workers: supply waitSec or timeoutSec, not both')),
      'wait_for_workers heartbeat arguments reach pool.wait',
    )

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

/** One hosted (arena) runtime over fake dedicated workspace sessions: no Docker, no network, no LLM. */
async function arenaWorkspacePlane(repoDir: string | null) {
  const counters = new Map<string, number>()
  const rt = createKovoScanRuntime({
    target: TARGET,
    repoDir,
    llm: null,
    workspaceSessions: {
      open: async () => ({
        shellExec: async () => assert.fail('no shell in this contract'),
        close: async () => {},
      }),
    },
  })
  try {
    const ws = await rt.openWorkspace!('w1', new AbortController().signal)
    assert.equal(ws.shared.mountedAt, '/kovo-shared')
    const docs = readdirSync(ws.shared.hostDir)
      .filter(f => f.startsWith('repo-'))
      .sort()
    const tree = docs.includes('repo-tree.md')
      ? readFileSync(join(ws.shared.hostDir, 'repo-tree.md'), 'utf8')
      : ''
    for (const [k, v] of Object.entries(rt.counters())) counters.set(k, v)
    await ws.release()
    return { docs, tree, counters }
  } finally {
    rt.dispose()
  }
}

/** One production provider-transport request (chat-completions), returning the egressed JSON body. */
async function productionOutboundBody(withTools: boolean): Promise<Record<string, unknown>> {
  const bodies: Record<string, unknown>[] = []
  const chunk = (delta: object, finish: string | null) =>
    `data: ${JSON.stringify({ id: 'c1', object: 'chat.completion.chunk', choices: [{ index: 0, delta, finish_reason: finish }] })}\n\n`
  const fetchImpl = (async (_u: string | URL | Request, init?: RequestInit) => {
    bodies.push(JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>)
    const sse =
      chunk({ role: 'assistant', content: 'ok' }, null) + chunk({}, 'stop') + 'data: [DONE]\n\n'
    return new Response(sse, { status: 200, headers: { 'content-type': 'text/event-stream' } })
  }) as typeof fetch
  const profile: ResolvedModelProfile = {
    ...{
      id: 'prof-cutover-ptc',
      name: 'Cutover PTC Fixture',
      model: 'ptc-fixture',
      key: 'fixture-key-cutover',
    },
    ...{
      endpoint: 'http://127.0.0.1:18799/v1',
      protocol: 'chat-completions',
      enabled: true,
      priority: 100,
    },
    ...{ contextWindow: 128_000, maxTokens: 4096, thinkingLevel: 'medium', roleAffinity: 'any' },
    ...{ inputCostPerMtok: 0.1, cachedInputCostPerMtok: 0.01, outputCostPerMtok: 0.2 },
    ...{ healthState: 'closed', cooldownUntil: null, lastError: null },
  }
  const timeouts = { kind: 'explicit', firstEventMs: 2_000, idleMs: 2_000, totalMs: 5_000 } as const
  const { models, model } = providerPool(
    [profile],
    'worker-investigation',
    { maxTransportRetries: 0, transportRetryBaseMs: 0, timeouts },
    { fetch: fetchImpl },
  )
  const tool = { name: 'bash', description: 'Run', parameters: { type: 'object', properties: {} } }
  const stream = models.stream(model, {
    systemPrompt: 'cutover parity probe',
    messages: [{ role: 'user', content: 'ping', timestamp: 0 }],
    tools: withTools ? [tool as never] : [],
  })
  for await (const _ev of stream) void _ev
  assert.equal((await stream.result()).stopReason, 'stop')
  assert.equal(bodies.length, 1)
  return bodies[0]!
}

describe('coding-swarm cutover prod/arena seam parity', () => {
  it('arena white-box workspaces mount a /kovo-shared plane seeded with repo-tree.md + repo-files.txt', async () => {
    const repoDir = mkdtempSync(join(tmpdir(), 'kovo-cutover-arena-repo-'))
    roots.push(repoDir)
    mkdirSync(join(repoDir, 'src'))
    writeFileSync(join(repoDir, 'src', 'app.ts'), 'export const x = 1\n')
    const wb = await arenaWorkspacePlane(repoDir)
    assert.deepEqual(wb.docs, ['repo-files.txt', 'repo-tree.md'])
    assert.match(wb.tree, /src\//)
    assert.equal(wb.counters.get('surface.mounted'), 1)
    // Black-box: no repo, nothing seeded (production parity: `seam-surface.ts` writes nothing either).
    const bb = await arenaWorkspacePlane(null)
    assert.deepEqual(bb.docs, [])
    assert.equal(bb.counters.get('surface.mounted'), undefined)
  })

  it('arena prove host binds kovo.browser to the real ScopedBrowser (no browser_unavailable)', async () => {
    const rt = createKovoScanRuntime({
      target: TARGET,
      llm: null,
      personas: { alice: { headers: { authorization: 'Bearer cutover-fixture' } } },
    })
    try {
      assert.deepEqual(rt.browserBinding, { kind: 'bound' })
      assert.equal(typeof rt.browser.visitPage, 'function', 'rt.browser shares the bound browser')
      // Off-scope never launches Chromium: the bound port's scope gate refuses before any lease opens.
      const script = "return await kovo.browser.visit('alice', 'https://off-scope.invalid/x')"
      const out = await rt.kernel.runExploreScript({ script })
      assert.equal(out.error?.reasonCode, 'browser_origin_denied')
      assert.equal(rt.counters()['coding_prove.browser.unavailable'], undefined)
    } finally {
      rt.dispose()
    }
  })

  it('production provider transport sends parallel_tool_calls: true on tool-bearing requests only', async () => {
    const prev = process.env.KOVO_ALLOW_LOCAL_MODEL
    process.env.KOVO_ALLOW_LOCAL_MODEL = '1' // the loopback model fixture endpoint
    try {
      assert.equal((await productionOutboundBody(true)).parallel_tool_calls, true)
      assert.equal(Object.hasOwn(await productionOutboundBody(false), 'parallel_tool_calls'), false)
    } finally {
      if (prev === undefined) delete process.env.KOVO_ALLOW_LOCAL_MODEL
      else process.env.KOVO_ALLOW_LOCAL_MODEL = prev
    }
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
