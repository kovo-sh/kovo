/**
 * `coding-swarm-coord-v2` Rung-1 loopback tests: a deterministic scripted LLM drives the real engine (real coordinator
 * loop, real shared `runMinimalCodingWorker` workers, real board / ledger / adaptive slot controller) against a real
 * 127.0.0.1 multi-tenant HTTP target. The fake kernel and broker dial that loopback server for every exchange; the
 * coordinator's `bash` runs a real shell over a temp fixture repo.
 *
 *   1. bash -> spawn 2 disjoint workers (a 3rd is refused: slots full) -> wait_workers reports -> follow-up spawn;
 *   2. byte-identical append-only KV prefix for the coordinator AND every worker conversation;
 *   3. budgetUsd / signal / deadlineMs graceful stops with every workspace released;
 *   4. `--no-llm` floor parity, and the real `arena-race.ts` / `recall-canary.mjs` binaries resolve `coord-v2`.
 */
import assert from 'node:assert/strict'
import { execFile, spawnSync } from 'node:child_process'
import { once } from 'node:events'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, before, describe, it } from 'node:test'
import '../src/server/experiments/coding-swarm-coord-v2/index.ts'
import { resolveExperimentEngine } from '../src/server/experiments/registry.ts'
import type {
  KovoEngineConfig,
  KovoEngineResult,
  ProofScriptInput,
  RuntimeSandboxExecResult,
  RuntimeTranscriptTurn,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import type {
  MinimalSwarmRuntime,
  SwarmLlmPort,
  SwarmLlmRequest,
  SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import type { SwarmWorkspace } from '../src/server/engine/coding-swarm/run-artifacts.ts'
import { createSwarmRunLedger } from '../src/server/engine/coding-swarm/worker-loop.ts'
import { MinimalSwarmBoard } from '../src/server/engine/coding-swarm/board.ts'
import { runCoordinator } from '../src/server/experiments/coding-swarm-coord-v2/coordinator-loop.ts'
import {
  COORDINATOR_SYSTEM_PROMPT,
  renderWorkerBrief,
} from '../src/server/experiments/coding-swarm-coord-v2/prompts.ts'
import { describeOracles } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import type { AdaptiveWorkerConcurrency } from '../src/server/run-safety-budgets.ts'

const ROOT = resolve(import.meta.dirname, '..')
const ENGINE_ID = 'coding-swarm-coord-v2'
const TOKENS: Record<string, string> = { 'tok-alice': 'alice', 'tok-bob': 'bob' }

const roots: string[] = []
const servers: Server[] = []
const tempDir = (prefix: string): string => {
  const d = mkdtempSync(join(tmpdir(), prefix))
  roots.push(d)
  return d
}
after(() => {
  for (const s of servers) {
    s.closeAllConnections()
    s.close()
  }
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})

// ---- loopback multi-tenant target: items + invoices leak across tenants, admin is role-gated ----

function target(req: IncomingMessage, res: ServerResponse): void {
  const url = new URL(req.url ?? '/', 'http://t')
  const json = (status: number, body: unknown) => {
    res.writeHead(status, { 'content-type': 'application/json' })
    res.end(JSON.stringify(body))
  }
  if (url.pathname === '/') {
    res.writeHead(200, { 'content-type': 'text/html' })
    return void res.end('<html><title>t</title></html>')
  }
  const who = TOKENS[(req.headers.authorization ?? '').replace(/^Bearer /, '')]
  if (!who) return json(401, { error: 'unauthenticated' })
  if (url.pathname.startsWith('/api/admin')) return json(403, { error: 'forbidden' })
  if (/^\/api\/(items|invoices)\/\d+$/.test(url.pathname)) return json(200, { id: 2, owner: 'bob' })
  return json(404, { error: 'not found' })
}

let origin = ''
let repoDir = ''
before(async () => {
  const server = createServer(target)
  servers.push(server)
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  repoDir = tempDir('kovo-coord-v2-repo-')
  mkdirSync(join(repoDir, 'api'))
  writeFileSync(join(repoDir, 'api', 'items.js'), "route('GET', '/api/items/:id', getItem)\n")
  writeFileSync(
    join(repoDir, 'api', 'admin.js'),
    "route('POST', '/api/admin/users', requireAdmin)\n",
  )
})

const loopbackGet = async (persona: string, path: string) => {
  const token = Object.entries(TOKENS).find(([, p]) => p === persona)?.[0]
  const res = await fetch(new URL(path, origin), {
    headers: token ? { authorization: `Bearer ${token}` } : {},
  })
  return { status: res.status, body: await res.text() }
}

// ---- scripted LLM: per-conversation turn scripts; every request is snapshotted byte-exactly ----

interface Seen {
  readonly id: string
  readonly turn: number
  readonly snapshot: readonly string[]
  readonly req: SwarmLlmRequest
}
type Script = (turn: number, req: SwarmLlmRequest) => SwarmLlmResponse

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
const areaOf = (req: SwarmLlmRequest): string =>
  /Your area lease: (\S+)/.exec(req.messages.find(m => m.role === 'user')?.content ?? '')?.[1] ??
  '?'

function scriptedLlm(coordinator: Script, worker: Script, onCall: (n: number) => void = () => {}) {
  const seen: Seen[] = []
  const port: SwarmLlmPort = {
    model: 'mock',
    contextWindow: 200_000,
    calls: () => seen.length,
    spendUsd: () => 0,
    async complete(req) {
      const { id, turn } = req.conversation!
      seen.push({ id, turn, snapshot: req.messages.map(m => JSON.stringify(m)), req })
      onCall(seen.length)
      await new Promise(r => setTimeout(r, 2))
      return id === 'coordinator' ? coordinator(turn, req) : worker(turn, req)
    },
  }
  return { port, seen }
}

/** Area worker: explore its live path, prove it, then report back in text. Areas map to loopback paths. */
const AREA_PATH: Record<string, string> = {
  'items-api': '/api/items/2',
  'admin-api': '/api/admin/users',
  'billing-api': '/api/invoices/2',
}
const areaWorker: Script = (turn, req) => {
  const path = AREA_PATH[areaOf(req)]!
  if (turn === 0) return reply('explore', [bash('kovo-run', `await kovo.get('alice', '${path}')`)])
  if (turn === 1) return reply('prove', [bash(`kovo-run --prove bola --op "GET ${path}"`, 'proof')])
  return reply(`${areaOf(req)}: proved or ruled out ${path}`)
}
const exploreForever: Script = (_turn, req) =>
  reply('explore', [bash('kovo-run', `await kovo.get('alice', '${AREA_PATH[areaOf(req)]}')`)])

// ---- fake host runtime: real loopback HTTP, real shell for the coordinator, tracked workspaces ----

function runtime(llm: SwarmLlmPort | null, spend: () => number = () => 0) {
  const counters = new Map<string, number>()
  const workspaces = { opened: [] as string[], released: 0 }
  const turns: RuntimeTranscriptTurn[] = []
  let receipts = 0
  const rt: MinimalSwarmRuntime = {
    runId: 'run-coord-v2',
    allowedOrigins: [origin],
    llm,
    personas: [
      { id: 'alice', authenticated: true },
      { id: 'bob', authenticated: true },
    ],
    broker: {
      send: async (persona, req) => {
        const r = await loopbackGet(persona, new URL(req.url, origin).pathname)
        return { status: r.status, headers: {}, body: r.body }
      },
      factLogCount: () => 0,
    },
    kernel: {
      prove: async input => ({
        confirmed: false,
        oracle: input.oracle,
        reasonCode: 'insufficient_evidence',
      }),
      listOracles: () => ['bola'],
      // Settles on a REAL loopback read: alice reading bob's object with 2xx confirms; anything else rejects.
      runProofScript: async (input: ProofScriptInput) => {
        const path = (input.opId ?? '').split(' ')[1] ?? '/'
        const r = await loopbackGet('alice', path)
        if (r.status !== 200)
          return {
            confirmed: false,
            oracle: input.oracle,
            round: 1,
            failedStage: 'differential',
            reasonCode: `status_${r.status}`,
          }
        return {
          confirmed: true,
          oracle: input.oracle,
          round: 2,
          receiptId: `rcpt-${++receipts}`,
          receipt: {},
        }
      },
      runExploreScript: async input => {
        const exchanges = []
        for (const m of input.script.matchAll(/kovo\.get\('([^']+)', '([^']+)'\)/g)) {
          const r = await loopbackGet(m[1]!, m[2]!)
          exchanges.push({
            exchangeId: `x${exchanges.length}`,
            persona: m[1]!,
            method: 'GET',
            path: m[2]!,
            status: r.status,
            bytes: r.body.length,
            preview: r.body,
          })
        }
        return { ok: true, exitCode: 0 as const, consoleLines: [], notes: [], exchanges }
      },
    },
    vault: { listTemplates: () => [], roleDenialCount: () => 0 },
    surface: { read: () => null },
    browser: { navigate: async () => ({ status: 200 }) },
    repo: { rootDir: repoDir, readSlice: async () => '', listFiles: async () => [] },
    transcript: { recordTurn: t => void turns.push(t), flush: async () => {} },
    telemetry: {
      recordCounter: (n, d = 1) => void counters.set(n, (counters.get(n) ?? 0) + d),
      spendUsd: spend,
      elapsedSec: () => 1,
    },
    async openWorkspace(workerId): Promise<SwarmWorkspace> {
      workspaces.opened.push(workerId)
      const scratchDir = tempDir(`kovo-coord-v2-ws-${workerId}-`)
      let released = false
      return {
        scratchDir,
        mountedAt: '/kovo-scratch',
        // A real shell over the fixture repo (the container's read-only source mount).
        sandbox: {
          execBash: req =>
            new Promise<RuntimeSandboxExecResult>(done =>
              execFile('bash', ['-c', req.command], { cwd: repoDir }, (err, stdout, stderr) =>
                done({ exitCode: typeof err?.code === 'number' ? err.code : 0, stdout, stderr }),
              ),
            ),
        },
        async release() {
          if (released) return
          released = true
          workspaces.released += 1
        },
      }
    },
  }
  return { rt, counters, workspaces, turns }
}

const engine = () => resolveExperimentEngine(ENGINE_ID).engine
const run = (
  rt: MinimalSwarmRuntime,
  cfg: Partial<KovoEngineConfig> = {},
): Promise<KovoEngineResult> => engine().run(rt, { target: `${origin}/`, budgetUsd: 50, ...cfg })

const toolResults = (s: Seen) =>
  s.snapshot
    .map(x => JSON.parse(x) as { role: string; content: string })
    .filter(m => m.role === 'tool')

function assertAppendOnly(seen: readonly Seen[]): void {
  const byId = new Map<string, Seen[]>()
  for (const s of seen) byId.set(s.id, [...(byId.get(s.id) ?? []), s])
  for (const [id, list] of byId) {
    list.forEach((s, i) => assert.equal(s.turn, i, `${id}: turn index`))
    for (let i = 1; i < list.length; i++) {
      const prev = list[i - 1]!.snapshot
      const next = list[i]!.snapshot
      assert.ok(next.length > prev.length, `${id}: call ${i} strictly extends the history`)
      assert.deepEqual(next.slice(0, prev.length), prev, `${id}: prefix rewritten before call ${i}`)
    }
  }
}

process.env.KOVO_WORKER_CONCURRENCY = '2'

describe('coding-swarm-coord-v2 engine', () => {
  it('maps with bash, spawns 2 disjoint workers, waits for reports, follows up, finishes (append-only KV prefix)', async () => {
    // `wait_workers` wakes on any swarm event (a board post can precede the first report): re-wait until one lands.
    let followedUp = false
    const coordinator: Script = (turn, req) => {
      if (turn === 0) return reply('map', [bash('grep -rn "route(" . | sort')])
      if (turn === 1)
        return reply('dispatch', [
          [
            'spawn_worker',
            {
              area: 'items-api',
              goal: 'cross-tenant item reads',
              startingHints: ['api/items.js'],
              personaHint: 'alice vs bob',
            },
          ],
          [
            'spawn_worker',
            { area: 'admin-api', goal: 'role-gated admin writes', startingHints: ['api/admin.js'] },
          ],
          ['spawn_worker', { area: 'billing-api', goal: 'invoice ownership' }],
        ])
      if (followedUp)
        return reply('done', [['finish', { summary: 'items + billing confirmed, admin gated' }]])
      const last = req.messages.at(-2)?.content ?? ''
      if (turn === 2 || !last.startsWith('{') || JSON.parse(last).reports.length === 0)
        return reply('collect', [['wait_workers', {}]])
      followedUp = true
      return reply('follow up', [
        ['spawn_worker', { area: 'billing-api', goal: 'invoice ownership' }],
      ])
    }
    const { port, seen } = scriptedLlm(coordinator, areaWorker)
    const { rt, counters, workspaces, turns } = runtime(port)
    const res = await run(rt)

    assert.equal(res.engineId, ENGINE_ID)
    assert.equal(
      res.confirmedCount,
      2,
      'items + invoices cross-tenant reads confirmed by the kernel',
    )
    assert.equal(counters.get('coding_swarm_coord_v2.stop.finished'), 1)
    assert.equal(counters.get('coding_swarm_coord_v2.spawn.refused_slots_full'), 1)
    assert.equal(counters.get('coding_swarm_coord_v2.spawn.started'), 3)
    assert.deepEqual(workspaces.opened.sort(), ['coordinator', 'w1', 'w2', 'w3'])
    assert.equal(workspaces.released, 4, 'zero leaked workspaces')

    const coord = seen.filter(s => s.id === 'coordinator')
    const waits = coord.slice(3, -1).map(c => JSON.parse(toolResults(c).at(-1)!.content))
    assert.ok(waits.length >= 1)
    for (const w of waits)
      assert.ok(w.wokeOn.length >= 1, 'every wait_workers names its wake event')
    // Real shell output of the coordinator's architecture mapping reaches its next turn.
    assert.match(toolResults(coord[1]!)[0]!.content, /exit=0\n\.\/api\/admin\.js:1:route\('POST'/)
    const dispatched = toolResults(coord[2]!)
      .slice(-3)
      .map(m => m.content)
    assert.match(dispatched[0]!, /^spawned w1 on area 'items-api'/)
    assert.match(dispatched[1]!, /^spawned w2 on area 'admin-api'/)
    assert.match(dispatched[2]!, /refused: all 2 worker slots are busy .*Call wait_workers\(\)/)
    // Structured reports of the finished worker(s), slot facts and board entries.
    const waited = waits.at(-1) as { reports: Record<string, unknown>[]; slots: { target: number } }
    assert.ok(waited.reports.length >= 1)
    const earlier = waits.slice(0, -1).flatMap(w => w.reports as Record<string, unknown>[])
    waited.reports.unshift(...earlier)
    for (const r of waited.reports)
      assert.deepEqual(Object.keys(r).sort(), [
        'area',
        'confirmedCount',
        'liveProbes',
        'proveAttempts',
        'sourceReads',
        'spendUsd',
        'status',
        'summary',
        'topRejectCodes',
        'turnsUsed',
        'workerId',
      ])
    assert.equal(waited.slots.target, 2)
    assert.match(toolResults(coord.at(-1)!).at(-1)!.content, /^spawned w3 on area 'billing-api'/)
    // `finish` drains in-flight workers; its result (the remaining reports) lands in the durable transcript.
    const finishTurn = turns.filter(t => t.sessionId === 'run-coord-v2:coordinator').at(-1)!
    assert.equal(finishTurn.toolName, 'finish')
    const finished = JSON.parse(finishTurn.content) as { reports: unknown[] }
    assert.equal(waited.reports.length + finished.reports.length, 3, 'every worker reported once')
    // Raw host progress facts appended per coordinator turn (never a rewrite of earlier turns).
    assert.match(
      coord[1]!.snapshot.at(-1)!,
      /\[host progress\] spend .* · workers \d\/2 slots busy/,
    )
    // Raw per-oracle prove-call counts (zeros included, never a quota): `bola` routes to the tenancy read settlement.
    assert.match(coord[1]!.snapshot.at(-1)!, /prove_calls tenancy:read=0 .*query_differential=0/)
    assert.match(
      coord.at(-1)!.snapshot.at(-1)!,
      /prove_calls tenancy:read=[1-9]\d* .*compute_expr=0 .*file_boundary=0/,
    )

    // Workers get the coordinator's brief on the board; a rejected prove surfaces its kernel tuple.
    const w2 = seen.find(s => s.id === 'w2')!
    assert.match(
      w2.req.messages[1]!.content!,
      /Coordinator brief for w2 \(area admin-api\)\. Goal: role-gated admin writes/,
    )
    const all = [...waited.reports, ...(finished.reports as Record<string, unknown>[])]
    const admin = all.find(r => r.area === 'admin-api')!
    assert.deepEqual(admin.topRejectCodes, [{ code: 'differential/status_403', count: 1 }])
    assert.equal(admin.proveAttempts, 1)
    assert.equal(admin.confirmedCount, 0)
    assert.equal(admin.summary, 'admin-api: proved or ruled out /api/admin/users')
    const items = all.find(r => r.area === 'items-api')!
    assert.deepEqual(
      [items.status, items.confirmedCount, items.topRejectCodes],
      ['finished', 1, []],
    )
    assertAppendOnly(seen)
    assert.equal(res.turnsUsed, seen.length)
  })

  it('budgetUsd: the run gate stops coordinator + workers cleanly, every workspace released', async () => {
    let spent = 0
    const coordinator: Script = turn =>
      turn === 0
        ? reply('go', [
            ['spawn_worker', { area: 'items-api', goal: 'g' }],
            ['spawn_worker', { area: 'admin-api', goal: 'g' }],
          ])
        : reply('wait', [['wait_workers', {}]])
    const { port, seen } = scriptedLlm(coordinator, exploreForever, () => (spent += 1))
    const { rt, counters, workspaces } = runtime(port, () => spent)
    const res = await run(rt, { budgetUsd: 8 })
    assert.equal(counters.get('coding_swarm_coord_v2.stop.usd_budget'), 1)
    assert.equal(workspaces.released, workspaces.opened.length)
    assert.equal(workspaces.opened.length, 3)
    assert.ok(seen.length <= 9, `no LLM turn admitted past the budget (${seen.length})`)
    assert.equal(res.confirmedCount, 0)
    assertAppendOnly(seen)
  })

  it('signal: upstream cancellation aborts every lane and still returns a result', async () => {
    const upstream = new AbortController()
    const coordinator: Script = turn =>
      turn === 0
        ? reply('go', [
            ['spawn_worker', { area: 'items-api', goal: 'g' }],
            ['spawn_worker', { area: 'admin-api', goal: 'g' }],
          ])
        : reply('wait', [['wait_workers', {}]])
    const { port } = scriptedLlm(coordinator, exploreForever, n => n === 6 && upstream.abort())
    const { rt, counters, workspaces } = runtime(port)
    const res = await run(rt, { signal: upstream.signal })
    assert.equal(counters.get('coding_swarm_coord_v2.stop.upstream_aborted'), 1)
    assert.equal(workspaces.released, workspaces.opened.length)
    assert.equal(res.engineId, ENGINE_ID)
  })

  it('deadlineMs: the wall-clock deadline stops the run and renders into host progress', async () => {
    const coordinator: Script = turn =>
      turn === 0
        ? reply('go', [['spawn_worker', { area: 'items-api', goal: 'g' }]])
        : reply('wait', [['wait_workers', {}]])
    const { port, seen } = scriptedLlm(coordinator, exploreForever)
    const { rt, counters, workspaces } = runtime(port)
    await run(rt, { deadlineMs: Date.now() + 250 })
    assert.equal(counters.get('coding_swarm_coord_v2.stop.deadline'), 1)
    assert.equal(workspaces.released, workspaces.opened.length)
    const w1 = seen.filter(s => s.id === 'w1')
    assert.match(w1.at(-1)!.snapshot.at(-1)!, /\[host progress\] spend .* elapsed \d+s\/\d+s/)
  })

  it('3 tool-less narration turns never finish: a [host notice] fact, then spawn_worker, and only finish ends', async () => {
    const notices: string[] = []
    const coordinator: Script = (turn, req) => {
      if (turn > 0 && turn <= 3) notices.push(req.messages.at(-1)?.content ?? '')
      if (turn < 3) return reply("I'll spawn w5 next")
      if (turn === 3) return reply('spawn', [['spawn_worker', { area: 'items-api', goal: 'g' }]])
      if (turn === 4) return reply('wait', [['wait_workers', {}]])
      return reply('done', [['finish', { summary: 'items covered' }]])
    }
    const { port, seen } = scriptedLlm(coordinator, areaWorker)
    const { rt, counters } = runtime(port)
    await run(rt)
    assert.equal(counters.get('coding_swarm_coord_v2.coordinator.narration_only'), 3)
    assert.equal(notices.length, 3)
    for (const n of notices) {
      assert.match(
        n,
        /^\[host notice\] No tool called \(narration only\)\. active_workers=0 idle_slots=2 spend=\$0\.00\/\$50\.00 elapsed=\d+s\/\S+\. Call a tool \(spawn_worker \/ wait_workers \/ message_worker \/ bash\) or call finish when done\.\n\[host progress\]/,
      )
    }
    assert.ok(
      seen.some(s => s.id !== 'coordinator'),
      'the worker spawned after the narration turns ran',
    )
    assert.equal(counters.get('coding_swarm_coord_v2.coordinator.stop.finished'), 1)
    assert.equal(
      seen.filter(s => s.id === 'coordinator').length,
      6,
      'ended by the finish tool call',
    )
    assertAppendOnly(seen)
  })

  it('--no-llm: the shared deterministic floor runs alone (mode parity)', async () => {
    const { rt, counters, workspaces } = runtime(null)
    const res = await run(rt)
    assert.equal(counters.get('coding_swarm_coord_v2.stop.floor_complete'), 1)
    assert.equal(res.turnsUsed, 0)
    assert.equal(workspaces.opened.length, 0)
  })
})

describe('coord-v2 event-driven wait_workers + message_worker steering', () => {
  /** Works until steered: `ls` with an empty stdin, an optional board post, then live probes forever. */
  const untilSteered =
    (post: boolean): Script =>
    (turn, req) => {
      if (req.messages.some(m => m.role === 'user' && m.content?.includes('[coordinator message]')))
        return reply('steered: wrapping up')
      if (turn === 0) return reply('orient', [bash('ls api', '')])
      if (turn === 1 && post)
        return reply('post', [bash('kovo-board fact handler api/items.js reads any owner')])
      return reply('probe', [bash('kovo-run', "await kovo.get('alice', '/api/items/2')")])
    }
  const steer: Script = turn => {
    if (turn === 0)
      return reply('go', [['spawn_worker', { area: 'items-api', goal: 'item ownership' }]])
    if (turn === 1 || turn === 3) return reply('wait', [['wait_workers', {}]])
    if (turn === 2)
      return reply('nudge', [['message_worker', { workerId: 'w1', message: 'prove it now' }]])
    if (turn === 4)
      return reply('late', [['message_worker', { workerId: 'w1', message: 'too late' }]])
    return reply('done', [['finish', { summary: 's' }]])
  }

  async function steeredRun(o: {
    post: boolean
    rampOnCall: number | null
    surface: boolean | readonly { method: string; pathTemplate: string }[]
    scripts?: { readonly coordinator: Script; readonly worker: Script }
  }) {
    const scripts = o.scripts ?? { coordinator: steer, worker: untilSteered(o.post) }
    const { port, seen } = scriptedLlm(scripts.coordinator, scripts.worker)
    const fixture = runtime(port)
    const dirs = new Map<string, string>()
    const templates =
      typeof o.surface !== 'boolean'
        ? o.surface
        : o.surface
          ? [{ method: 'GET', pathTemplate: '/api/items/{id}', opId: 'getItem' }]
          : []
    const rt: MinimalSwarmRuntime = {
      ...fixture.rt,
      vault: { listTemplates: () => templates, roleDenialCount: () => 0 },
      async openWorkspace(id, signal) {
        const ws = await fixture.rt.openWorkspace!(id, signal)
        dirs.set(id, ws.scratchDir)
        return ws
      },
    }
    let target = 1
    let rampCalls = 0
    const pool: AdaptiveWorkerConcurrency = {
      initialConcurrency: 1,
      maxConcurrency: 2,
      get target() {
        return target
      },
      tryRamp: () => {
        if (++rampCalls !== o.rampOnCall) return false
        target = 2
        return true
      },
      noteActive: () => {},
    }
    const failures: unknown[] = []
    const result = await runCoordinator({
      rt,
      llm: port,
      board: new MinimalSwarmBoard(() => {}),
      ledger: createSwarmRunLedger(),
      target: `${origin}/`,
      sessionPrefix: 'run-steer',
      signal: new AbortController().signal,
      admitTurn: () => seen.length < 80,
      pool,
      budgetUsd: 50,
      deadline: { kind: 'none' },
      contextWindow: 200_000,
      toolOutputMaxBytes: 16_384,
      scratchRoot: tempDir('kovo-coord-v2-steer-'),
      facts: {
        target: `${origin}/`,
        origins: [origin],
        personas: [],
        oracles: ['bola'],
        sourceMounted: true,
        floorSummary: 'none',
      },
      counter: () => {},
      failRun: err => void failures.push(err),
      now: Date.now,
    })
    assert.deepEqual(failures, [])
    const coord = seen.filter(s => s.id === 'coordinator')
    if (o.scripts) return { result, seen, coord, waits: [], dirs }
    const waits = [coord[2]!, coord[4]!].map(c => JSON.parse(toolResults(c).at(-1)!.content))
    return { result, seen, coord, waits, dirs }
  }

  it('wakes on a slot unlock (not only a worker exit) with raw live per-worker facts; empty stdin runs', async () => {
    const { result, seen, coord, waits } = await steeredRun({
      post: false,
      rampOnCall: 3,
      surface: false,
    })
    assert.deepEqual(waits[0].wokeOn, ['slot_unlocked'])
    assert.deepEqual(waits[0].reports, [])
    assert.equal(waits[0].slots.target, 2)
    const [live] = waits[0].running
    assert.deepEqual(Object.keys(live).sort(), [
      'area',
      'elapsedSec',
      'liveProbes',
      'proveCalls',
      'sourceReads',
      'status',
      'turns',
      'workerId',
    ])
    assert.deepEqual([live.workerId, live.status, live.proveCalls], ['w1', 'running', 0])
    assert.ok(live.turns >= 2 && live.liveProbes >= 1, JSON.stringify(live))
    // `stdin: ""` is no stdin: the plain `ls` ran in the sandbox (never an exit=2 usage error).
    const ls = toolResults(seen.filter(s => s.id === 'w1')[1]!)[0]!.content
    assert.match(ls, /^exit=0\n.*items\.js/s)
    assert.doesNotMatch(coord[0]!.req.messages[1]!.content!, /Observed runtime surface/)
    assert.equal(result.stop, 'finished')
  })

  it('wakes on a board post; message_worker steers the warm session; opening points at the observed surface', async () => {
    const { result, seen, coord, waits, dirs } = await steeredRun({
      post: true,
      rampOnCall: null,
      surface: true,
    })
    assert.deepEqual(waits[0].wokeOn, ['board_update'])
    assert.deepEqual(waits[0].reports, [])
    assert.match(waits[0].board.join('\n'), /handler api\/items\.js reads any owner/)
    // The steering note lands in the SAME conversation (no reset), append-only: the KV prefix is preserved.
    assert.match(toolResults(coord[3]!).at(-1)!.content, /^queued for w1/)
    const w1 = seen.filter(s => s.id.startsWith('w1'))
    assert.ok(w1.every(s => s.id === 'w1'))
    assert.ok(w1.at(-1)!.req.messages.some(m => m.content === '[coordinator message] prove it now'))
    assertAppendOnly(seen)
    assert.equal(waits[1].reports[0].summary, 'steered: wrapping up')
    assert.match(
      toolResults(coord[5]!).at(-1)!.content,
      /^message_worker refused: w1 is not running/,
    )
    assert.equal(result.reports.length, 1)
    // Coordinator opening: a 1-line pointer to the raw observed surface (jq-able JSON lines).
    const opening = coord[0]!.req.messages[1]!.content!
    assert.match(
      opening,
      /Observed runtime surface: 1 raw JSON lines .* at \/kovo-scratch\/shared\/observed-surface\.jsonl/,
    )
    const file = join(dirs.get('coordinator')!, 'shared', 'observed-surface.jsonl')
    assert.deepEqual(JSON.parse(readFileSync(file, 'utf8')), {
      source: 'wire',
      method: 'GET',
      pathTemplate: '/api/items/{id}',
      opId: 'getItem',
    })
    // Workers see their assigned area as the starting focus, never an unassigned focus line.
    const brief = w1[0]!.req.messages[1]!.content!
    assert.match(
      brief,
      /### \(a\) Suggested starting focus for this worker:\n- items-api \(your assigned area/,
    )
    assert.doesNotMatch(brief, /none assigned/)
    const full = w1[0]!.req.messages.find(m => m.content?.startsWith('[coordinator brief]'))
    assert.match(full?.content ?? '', /run a live kovo-run probe\s+immediately/)
  })

  it('a spawn filling every slot clears slot_unlocked; footer idle_slots / zero_worker clock; empty exits are explicit', async () => {
    const steered = (req: SwarmLlmRequest): boolean =>
      req.messages.some(m => m.role === 'user' && m.content?.includes('[coordinator message]'))
    const worker: Script = (turn, req) => {
      if (areaOf(req) === 'items-api')
        return steered(req) ? reply('items: done') : reply('hold', [bash('sleep 0.05')])
      if (turn === 0) return reply('Turn-1 reasoning: reading billing handlers', [bash('ls api')])
      return reply('')
    }
    const coordinator: Script = turn => {
      if (turn === 0) return reply('orient', [bash('true')])
      if (turn === 1) return reply('go', [['spawn_worker', { area: 'items-api', goal: 'g' }]])
      if (turn === 2) return reply('let it ramp', [bash('sleep 0.05')])
      if (turn === 3) return reply('fill', [['spawn_worker', { area: 'billing-api', goal: 'g' }]])
      if (turn === 4) return reply('wait', [['wait_workers', {}]])
      if (turn === 5)
        return reply('stop', [['message_worker', { workerId: 'w1', message: 'wrap up' }]])
      return reply('done', [['finish', { summary: 's' }]])
    }
    const { coord } = await steeredRun({
      post: false,
      rampOnCall: 1,
      surface: false,
      scripts: { coordinator, worker },
    })
    const progress = (i: number): string => JSON.parse(coord[i]!.snapshot.at(-1)!).content
    assert.match(
      progress(1),
      /workers 0\/1 slots busy .* · idle_slots=1 · zero_worker_elapsed=\d+s/,
    )
    assert.match(progress(3), /workers 1\/2 slots busy .* · idle_slots=1 ·/)
    assert.doesNotMatch(progress(3), /zero_worker_elapsed=/)
    assert.match(toolResults(coord[4]!).at(-1)!.content, /^spawned w2 .*slots 2\/2 busy/)
    const waited = JSON.parse(toolResults(coord[5]!).at(-1)!.content) as {
      wokeOn: string[]
      reports: Record<string, unknown>[]
      running: Record<string, unknown>[]
    }
    assert.deepEqual(
      waited.wokeOn,
      ['worker_settled'],
      'no stale slot_unlocked once every slot is busy',
    )
    const [billing] = waited.reports
    assert.equal(billing!.status, 'empty_response')
    assert.equal(billing!.summary, 'empty_exit (source_reads=1, live_probes=0, prove_calls=0)')
    assert.deepEqual([billing!.sourceReads, billing!.liveProbes], [1, 0])
    assert.ok((waited.running[0]!.sourceReads as number) >= 1, JSON.stringify(waited.running))
  })

  it('a >2500-byte worker brief reaches the spawned worker untruncated (board keeps only a short note)', async () => {
    const goal = `verify ownership on every nested route ${'and each sibling handler '.repeat(110)}END-OF-GOAL`
    const args = {
      area: 'items-api',
      goal,
      startingHints: ['api/items.js'],
      personaHint: 'alice vs bob',
    }
    const coordinator: Script = turn => {
      if (turn === 0) return reply('go', [['spawn_worker', args]])
      if (turn === 1) return reply('wait', [['wait_workers', {}]])
      return reply('done', [['finish', { summary: 's' }]])
    }
    const worker: Script = () => reply('items-api: done')
    const { seen, coord } = await steeredRun({
      post: false,
      rampOnCall: null,
      surface: false,
      scripts: { coordinator, worker },
    })
    const expected = renderWorkerBrief('w1', { ...args, startingHints: ['api/items.js'] })
    assert.ok(
      Buffer.byteLength(expected, 'utf8') > 2500,
      'fixture brief exceeds the board entry ceiling',
    )
    const w1 = seen.find(s => s.id === 'w1')!
    const delivered = w1.req.messages.filter(m => m.content?.startsWith('[coordinator brief]'))
    assert.equal(delivered.length, 1)
    assert.equal(delivered[0]!.content, `[coordinator brief] ${expected}`)
    assert.match(delivered[0]!.content!, /END-OF-GOAL/)
    assert.match(delivered[0]!.content!, /escalate straight to kovo-run --prove/)
    assert.match(
      delivered[0]!.content!,
      /prove every real defect with kovo-run --prove.*for the coordinator\.$/,
    )
    assert.match(
      toolResults(coord[1]!)[0]!.content,
      /cut on the board only; the worker received the full brief/,
    )
  })

  it('opening inlines every observed protocol, its field keys and a uniform sample (multi-protocol surface)', async () => {
    const rest = Array.from({ length: 400 }, (_, i) => ({
      method: 'GET',
      pathTemplate: `/api/r${i}/{id}`,
    }))
    const actions = Array.from({ length: 30 }, (_, i) => ({
      method: 'POST',
      pathTemplate: '/dashboard',
      protocol: 'next-action',
      exportName: `saveThing${i}`,
    }))
    const gql = [
      { method: 'POST', pathTemplate: '/graphql', protocol: 'graphql', opId: 'gql:query:Viewer' },
    ]
    const done: Script = turn =>
      turn === 0 ? reply('look') : reply('done', [['finish', { summary: 's' }]])
    const { coord, dirs } = await steeredRun({
      post: false,
      rampOnCall: null,
      surface: [...rest, ...actions, ...gql],
      scripts: { coordinator: done, worker: done },
    })
    const opening = coord[0]!.req.messages[1]!.content!
    assert.match(opening, /Observed surface summary \(431 rows\):/)
    assert.match(opening, /- protocol: \(absent\)=400, next-action=30, graphql=1/)
    assert.match(opening, /- source: wire=431/)
    assert.match(opening, /field keys \(rows carrying each\): .*exportName=30.*opId=1/)
    assert.match(opening, /"protocol":"next-action".*"exportName":"saveThing\d+"/)
    assert.match(opening, /"protocol":"graphql".*"opId":"gql:query:Viewer"/)
    assert.match(opening, /"pathTemplate":"\/api\/r\d+\/\{id\}"/)
    assert.match(
      opening,
      /- \d+ more rows not inlined \(2048-byte sample bound\): rg \/ jq the file/,
    )
    assert.match(opening, /at \/kovo-scratch\/shared\/observed-surface\.jsonl/)
    const file = readFileSync(
      join(dirs.get('coordinator')!, 'shared', 'observed-surface.jsonl'),
      'utf8',
    )
    assert.equal(file.trim().split('\n').length, 431, 'every raw row stays in the jq-able file')
  })
})

describe('coord-v2 coordinator oracle catalog', () => {
  it('the run-constant system prompt names every oracle family of the canonical describeOracles() manifest', () => {
    const families = describeOracles().flatMap(r => [
      r.canonical,
      ...r.aliases,
      ...r.dialects.map(d => d.oracle),
    ])
    assert.ok(families.length >= 8)
    for (const f of new Set(families))
      assert.match(COORDINATOR_SYSTEM_PROMPT, new RegExp(`(?<![\\w-])${f}(?![\\w-])`), f)
    for (const r of describeOracles())
      for (const d of r.dialects)
        assert.ok(COORDINATOR_SYSTEM_PROMPT.includes(d.mode), `${r.canonical} mode ${d.mode}`)
    assert.match(COORDINATOR_SYSTEM_PROMPT, /secondary_fk_write/)
    assert.match(
      COORDINATOR_SYSTEM_PROMPT,
      /spawn initial workers immediately to fill idle slots across/,
    )
  })
})

describe('coord-v2 CLI registration (real processes)', () => {
  const env = () => {
    const e: NodeJS.ProcessEnv = {
      ...process.env,
      HOME: tempDir('kovo-coord-v2-home-'),
      KOVO_TMPDIR: tempDir('kovo-coord-v2-tmp-'),
    }
    delete e.NODE_TEST_CONTEXT
    return e
  }

  const spawnNode = (args: readonly string[]) =>
    new Promise<{ code: number | null; stdout: string; stderr: string }>(done =>
      execFile(process.execPath, args, { cwd: ROOT, env: env() }, (err, stdout, stderr) =>
        done({ code: err ? (typeof err.code === 'number' ? err.code : 1) : 0, stdout, stderr }),
      ),
    )

  it('arena-race resolves coord-v2: a real --no-llm cell on loopback + a minimal,coord-v2 plan', async () => {
    const cfg = tempDir('kovo-coord-v2-arena-')
    const personasJson = join(cfg, 'personas.json')
    const persona = (t: string) => ({
      headers: { authorization: `Bearer tok-${t}` },
      tenant: t,
      role: 'member',
    })
    writeFileSync(personasJson, JSON.stringify({ alice: persona('alice'), bob: persona('bob') }))
    const templatesJson = join(cfg, 'templates.json')
    writeFileSync(
      templatesJson,
      JSON.stringify([{ method: 'GET', pathTemplate: '/api/items/2', opId: 'getItem' }]),
    )
    const out = join(cfg, 'race.json')
    // The dry-run plan spawns concurrently with the live cell (two independent real processes).
    const plan = spawnNode([
      'scripts/arena-race.ts',
      '--engines',
      'minimal,coord-v2',
      '--apps',
      'app',
      '--local',
      '--dry-run',
    ])
    const child = execFile(
      process.execPath,
      [
        'scripts/arena-race.ts',
        '--engines',
        'coord-v2',
        '--apps',
        'app',
        '--target-urls',
        `app=${origin}`,
        '--personas-json',
        personasJson,
        '--templates-json',
        templatesJson,
        '--repo-dir',
        repoDir,
        '--no-llm',
        '--budget',
        '1',
        '--local',
        '--skip-smoke',
        '--out',
        out,
      ],
      { cwd: ROOT, env: env() },
    )
    let stderr = ''
    child.stderr!.on('data', (c: Buffer) => (stderr += c.toString('utf8')))
    const [code] = (await once(child, 'close')) as [number]
    // A floor-only cell with nothing confirmed and budget unspent is truthfully INCONCLUSIVE (fairness gate), not a crash.
    assert.equal(code, 1, stderr)
    // Cells report under the verbatim `--engines` selector (the `--out` join key), not the resolved registry id.
    assert.match(stderr, /PREMATURE_NON_BUDGET_STOP \{"engine":"coord-v2"/)
    const doc = JSON.parse(readFileSync(out, 'utf8')) as {
      results: { engineId: string; stopReason: string }[]
    }
    assert.deepEqual(
      doc.results.map(r => [r.engineId, r.stopReason]),
      [['coord-v2', 'floor_complete']],
    )
    const planned = await plan
    assert.equal(planned.code, 0, planned.stderr)
    assert.deepEqual(JSON.parse(planned.stdout).engines, ['minimal', 'coord-v2'])
  })

  it('recall-canary accepts --engine coord-v2', () => {
    const r = spawnSync(
      process.execPath,
      ['scripts/recall-canary.mjs', '--engine', 'coord-v2', '--host', 'local', '--dry-run'],
      { cwd: ROOT, encoding: 'utf8', env: env() },
    )
    assert.equal(r.status, 0, r.stderr)
    assert.deepEqual(JSON.parse(r.stdout).plan.engines, [ENGINE_ID])
  })
})
