import assert from 'node:assert/strict'
import { readFileSync, readdirSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import test, { mock } from 'node:test'
import ts from 'typescript'
import type {
  KovoEngineResult,
  ProofScriptInput,
  ProofScriptOutcome,
  RuntimeHttpRequest,
  RuntimeHttpResponse,
  RuntimeProveInput,
  RuntimeProveResult,
  RuntimeSurfaceSnapshot,
  RuntimeTranscriptTurn,
  RuntimeWireTemplate,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  resolveSwarmSessionBriefMaxBytes,
  resolveToolOutputMaxBytes,
} from '../src/server/core/budgets/run-safety-budgets-llm.ts'
import '../src/server/experiments/coding-swarm-accelerated/index.ts'
import {
  areaWorkerTools,
  CODING_SWARM_ACCELERATED_TOOLS,
} from '../src/server/experiments/coding-swarm-accelerated/area-tools.ts'
import type { AcceleratedWorkerRuntime } from '../src/server/experiments/coding-swarm-accelerated/area-tools.ts'
import { shardAreaPackets } from '../src/server/experiments/coding-swarm-accelerated/area-workers.ts'
import type {
  AcceleratedLlmMessage,
  AcceleratedLlmPort,
} from '../src/server/experiments/coding-swarm-accelerated/area-workers.ts'
import { resolveRunWorkerConcurrency } from '../src/server/run-safety-budgets.ts'
import { LlmUpstreamHttpError } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  seedSurface,
  SurfaceFrontier,
  triageSeededSurface,
} from '../src/server/experiments/coding-swarm-accelerated/surface-seeder.ts'
import { stratifyOps } from '../src/server/experiments/coding-swarm-accelerated/surface-priority.ts'
import { extractRouteFamily } from '../src/server/core/coverage/obligation-priority.ts'
import type {
  SeederRuntime,
  SurfacePersona,
} from '../src/server/experiments/coding-swarm-accelerated/surface-seeder.ts'
import { resolveExperimentEngine } from '../src/server/experiments/registry.ts'
import {
  CODING_SWARM_PROOF_API_PREAMBLE,
  isSwarmNonAuthzOracle,
} from '../src/server/engine/coding-swarm/swarm-floor.ts'
import { DEFAULT_PROVE_DIALECTS_CATALOG } from '../src/server/verify/coding-prove/index.ts'

const SCRIPT_SETTLED_ORACLES = [
  ...new Set(DEFAULT_PROVE_DIALECTS_CATALOG.dialects.map(d => d.oracle)),
]
import { resolveProfileContextWindow } from '../src/server/provider-runtime-policy.ts'

const TARGET = 'http://app.test'
const MODEL = 'mock-accelerated'
const WINDOW = resolveProfileContextWindow({ model: MODEL })
const PERSONAS: readonly SurfacePersona[] = [
  { id: 'admin-a', tenant: 'tenant-a', role: 'admin', authenticated: true },
  { id: 'anonymous', tenant: null, role: null, authenticated: false },
  { id: 'user-a', tenant: 'tenant-a', role: 'member', authenticated: true },
]

const engine = () => resolveExperimentEngine('coding-swarm-accelerated').engine

const SNAPSHOT: RuntimeSurfaceSnapshot = {
  templates: [
    {
      method: 'GET',
      pathTemplate: '/api/orders/:id',
      sources: ['captured', 'replay_2xx'],
      personas2xx: ['user-a', 'admin-a'],
    },
    {
      method: 'POST',
      pathTemplate: '/graphql',
      opId: 'gql:createOrder',
      sources: ['captured'],
      personas2xx: [],
    },
    { method: 'GET', pathTemplate: '/api/search', sources: ['repo_test'], personas2xx: [] },
    { method: 'POST', pathTemplate: '/api/export', sources: ['captured'], personas2xx: [] },
  ],
  roleDenials: [
    {
      method: 'DELETE',
      path: '/api/orders/7',
      allowedPersona: 'admin-a',
      deniedPersona: 'user-a',
      deniedStatus: 403,
    },
  ],
  testRoutes: [
    {
      method: 'POST',
      path: '/api/session/refresh',
      testFile: 'test/session.test.ts',
      line: 12,
      occurrences: 2,
      live2xxPersonas: ['anonymous'],
    },
  ],
  miningCoverage: null,
  priorityHints: {
    focus: ['src/orders.ts', 'src/export.ts', 'src/search.ts'],
    variantLeads: [
      { sibling: 'src/invoices.ts', patchedFile: 'src/orders.ts', status: 'unpatched', score: 0.9 },
      { sibling: 'src/export.ts', patchedFile: 'src/report.ts', status: 'unpatched', score: 0.5 },
    ],
  },
}

interface Fixture {
  readonly rt: SeederRuntime & { llm: AcceleratedLlmPort | null }
  readonly counters: Map<string, number>
  readonly sends: { persona: string; req: RuntimeHttpRequest }[]
  readonly proofs: ProofScriptInput[]
  readonly proves: RuntimeProveInput[]
  readonly transcript: RuntimeTranscriptTurn[]
  readonly flushes: () => number
  readonly spend: { usd: number }
}

function fixture(opts: {
  readonly llm?: AcceleratedLlmPort | null
  readonly snapshot?: RuntimeSurfaceSnapshot | null
  readonly vault?: readonly RuntimeWireTemplate[]
  readonly respond?: (persona: string, req: RuntimeHttpRequest) => RuntimeHttpResponse
  readonly prove?: (input: RuntimeProveInput) => RuntimeProveResult
  readonly proofScript?: (input: ProofScriptInput) => ProofScriptOutcome
  readonly repo?: boolean
}): Fixture {
  const counters = new Map<string, number>()
  const sends: Fixture['sends'] = []
  const proofs: ProofScriptInput[] = []
  const proves: RuntimeProveInput[] = []
  const transcript: RuntimeTranscriptTurn[] = []
  const spend = { usd: 0 }
  let flushes = 0
  let exchange = 0
  const rt: Fixture['rt'] = {
    allowedOrigins: [TARGET],
    personas: PERSONAS,
    llm: opts.llm ?? null,
    broker: {
      async send(persona, req) {
        sends.push({ persona, req })
        exchange += 1
        const res = opts.respond?.(persona, req) ?? { status: 404, headers: {}, body: '{}' }
        return { ...res, headers: { ...res.headers, 'x-kovo-exchange-id': `ex-${exchange}` } }
      },
      factLogCount: () => exchange,
    },
    kernel: {
      listOracles: () => ['tenancy_canary', 'sqli_boolean', 'ssrf', 'jwt_oauth', 'compute_expr'],
      async prove(input) {
        proves.push(input)
        return (
          opts.prove?.(input) ?? { confirmed: false, oracle: input.oracle, reasonCode: 'no_diff' }
        )
      },
      async runProofScript(input) {
        proofs.push(input)
        return (
          opts.proofScript?.(input) ?? {
            confirmed: false,
            oracle: input.oracle,
            round: 1,
            failedStage: 'control_parity',
            reasonCode: 'missing_control_baseline',
            hint: 'include a clean control request',
          }
        )
      },
    },
    vault: { listTemplates: () => opts.vault ?? [], roleDenialCount: () => 0 },
    browser: { navigate: async () => ({ status: 200, title: 'ok' }) },
    surface: { read: () => (opts.snapshot === undefined ? SNAPSHOT : opts.snapshot) },
    repo: opts.repo ? { rootDir: '/repo', readSlice: async (p, s, e) => `${p}:${s}-${e}` } : null,
    transcript: {
      recordTurn: turn => void transcript.push(turn),
      flush: async () => void (flushes += 1),
    },
    telemetry: {
      recordCounter: (name, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
      spendUsd: () => spend.usd,
      elapsedSec: () => 1,
    },
  }
  return { rt, counters, sends, proofs, proves, transcript, flushes: () => flushes, spend }
}

interface Turn {
  readonly text?: string
  readonly calls?: readonly { readonly name: string; readonly args: unknown }[]
  readonly inputTokens?: number
}

const ROUTE_TRIAGE_PROMPT_HEAD = 'Route families ('
const isRouteTriage = (msgs: readonly AcceleratedLlmMessage[]) =>
  (msgs.find(m => m.role === 'user')?.content ?? '').startsWith(ROUTE_TRIAGE_PROMPT_HEAD)

/**
 * Scripted model: one turn list per area (read from the opening user turn); records every worker request. The
 * one-shot route-family triage call is answered on its own channel (`triage`, reply `triageReply`) so worker request
 * counts stay exact.
 */
function scriptedLlm(
  script: Partial<Record<string, readonly Turn[]>>,
  fail?: string,
  failWith: () => unknown = () => new Error('provider exploded'),
  triageReply = 'no ranking',
) {
  const triage: { tools: number }[] = []
  const requests: {
    area: string
    worker: string
    messages: readonly AcceleratedLlmMessage[]
    tools: string[]
  }[] = []
  const cursor = new Map<string, number>()
  let callSeq = 0
  const port: AcceleratedLlmPort = {
    model: MODEL,
    async complete(req) {
      if (isRouteTriage(req.messages)) {
        triage.push({ tools: req.tools.length })
        const usage = { inputTokens: 10, cachedInputTokens: 0, outputTokens: 5 }
        return { text: triageReply, toolCalls: [], usage, model: MODEL }
      }
      const opening = req.messages.find(m => m.role === 'user')?.content ?? ''
      const area = /Your area: ([a-z_]+)|Resuming your area '([a-z_]+)'/.exec(opening)
      const name = area?.[1] ?? area?.[2] ?? 'unknown'
      const worker = workerOf(req.messages)
      requests.push({
        area: name,
        worker,
        messages: req.messages,
        tools: req.tools.map(t => t.function.name),
      })
      if (name === fail) throw failWith()
      const i = cursor.get(worker) ?? 0
      cursor.set(worker, i + 1)
      // Per-shard script first (`<area>.<n>`), else the area's script (every shard of the area runs it).
      const turn = (script[worker] ?? script[name])?.[i] ?? { text: 'area exhausted' }
      return {
        text: turn.text ?? '',
        toolCalls: (turn.calls ?? []).map(c => ({
          id: `call-${++callSeq}`,
          type: 'function' as const,
          function: {
            name: c.name,
            arguments: typeof c.args === 'string' ? c.args : JSON.stringify(c.args),
          },
        })),
        usage: { inputTokens: turn.inputTokens ?? 100, cachedInputTokens: 40, outputTokens: 10 },
        model: MODEL,
      }
    },
  }
  return { port, requests, triage }
}

const WORKERS_ENV = 'KOVO_WORKER_CONCURRENCY'
/** Seeded fixture packets: pinning the pool to this runs exactly one (unsharded) worker per area packet. */
const PER_PACKET = 4

/**
 * Run the engine with the run worker concurrency pinned through the registered env override (restored after), or the
 * workload-scaled product default when `workers` is omitted (a developer-shell override never leaks into tests).
 */
async function run(f: Fixture, budgetUsd = 5, workers?: number): Promise<KovoEngineResult> {
  const saved = process.env[WORKERS_ENV]
  if (workers === undefined) delete process.env[WORKERS_ENV]
  else process.env[WORKERS_ENV] = String(workers)
  try {
    return await engine().run(f.rt, { target: TARGET, budgetUsd })
  } finally {
    if (saved === undefined) delete process.env[WORKERS_ENV]
    else process.env[WORKERS_ENV] = saved
  }
}

/** Shard-qualified worker id from the opening turn: `<area>` unsharded, `<area>.<n>` for shard n. */
function workerOf(msgs: readonly AcceleratedLlmMessage[]): string {
  const opening = msgs.find(m => m.role === 'user')?.content ?? ''
  const area = /Your area: ([a-z_]+)|Resuming your area '([a-z_]+)'/.exec(opening)
  const name = area?.[1] ?? area?.[2] ?? 'unknown'
  const shard = /Your shard: (\d+)\/\d+/.exec(opening)?.[1]
  return shard ? `${name}.${shard}` : name
}

const scratchDirs = () =>
  readdirSync(tmpdir()).filter(n => n.startsWith('coding-swarm-accelerated-')).length

const toolResults = (msgs: readonly AcceleratedLlmMessage[]) =>
  msgs.filter(m => m.role === 'tool').map(m => m.content ?? '')

test('registry resolves coding-swarm-accelerated as an experimental engine with its manifest', () => {
  const hit = resolveExperimentEngine('coding-swarm-accelerated')
  assert.equal(hit.engine.id, 'coding-swarm-accelerated')
  assert.equal(hit.engine.experimental, true)
  assert.equal(hit.manifest.id, 'coding-swarm-accelerated')
  assert.ok(hit.manifest.hypothesis.length > 0)
})

test('seeding folds the host surface read-back + priority hints into disjoint, non-starved packets', () => {
  const f = fixture({ vault: [{ method: 'GET', pathTemplate: '/api/search' }], repo: true })
  const seeded = seedSurface(f.rt)
  assert.equal(seeded.mode, 'white_box')
  assert.equal(seeded.surfaceProjected, true)
  const opIds = seeded.packets.flatMap(p => p.ops.map(o => o.opId))
  assert.equal(new Set(opIds).size, opIds.length, 'every op lands in exactly one packet')
  assert.ok(opIds.includes('gql:createOrder'))
  assert.ok(opIds.includes('DELETE /api/orders/:id'), 'unmatched role denial seeds its own op')
  assert.ok(opIds.includes('POST /api/session/refresh'), 'repo-test route folded')
  assert.equal(opIds.filter(id => id === 'GET /api/search').length, 1, 'vault + snapshot dedupe')
  for (const p of seeded.packets) assert.ok(p.ops.length > 0, `${p.area} starved`)
  const gql = seeded.packets.flatMap(p => p.ops).find(o => o.opId === 'gql:createOrder')
  assert.equal(gql?.protocol, 'graphql')
  const denied = seeded.packets.find(p => p.ops.some(o => o.opId === 'DELETE /api/orders/:id'))
  assert.equal(denied?.area, 'authz_tenancy')
  // Priority hints: focus files first, variant siblings merged per path, dealt round-robin (disjoint).
  const leads = seeded.packets.flatMap(p => p.priority)
  assert.deepEqual(
    [...leads].sort((a, b) => a.rank - b.rank).map(l => l.path),
    ['src/orders.ts', 'src/export.ts', 'src/search.ts', 'src/invoices.ts'],
  )
  const exportLead = leads.find(l => l.path === 'src/export.ts')
  assert.equal(exportLead?.inGitFocus, true)
  assert.equal(exportLead?.variantOf, 'src/report.ts')
  assert.equal(leads.find(l => l.path === 'src/invoices.ts')?.inGitFocus, false)
  const focusOf = (area: string) => seeded.packets.find(p => p.area === area)!.focusOracles
  assert.deepEqual(focusOf('authz_tenancy'), ['tenancy_canary'])
  assert.deepEqual(focusOf('query_and_expr'), ['compute_expr', 'sqli_boolean'])
  assert.deepEqual(focusOf('file_and_oob'), ['ssrf'])
  assert.deepEqual(focusOf('session_and_state'), ['jwt_oauth'])
  assert.equal(f.counters.get('coding_swarm_accelerated.seed.priority_leads'), 4)
  assert.equal(f.counters.get('coding_swarm_accelerated.seed.variant_leads'), 2)
})

test('black-box run with no projected surface seeds from the vault alone and says so', () => {
  const f = fixture({ snapshot: null, vault: [{ method: 'GET', pathTemplate: '/api/me' }] })
  const seeded = seedSurface(f.rt)
  assert.equal(seeded.mode, 'black_box')
  assert.equal(seeded.surfaceProjected, false)
  assert.deepEqual(
    seeded.packets.flatMap(p => p.ops.map(o => o.opId)),
    ['GET /api/me'],
  )
  assert.equal(seeded.packets.flatMap(p => p.priority).length, 0)
  assert.equal(f.counters.get('coding_swarm_accelerated.seed.surface_unprojected'), 1)
})

test('--no-llm runs the shared deterministic floor; receipt-less confirmations never score', async () => {
  const respond = () => ({ status: 200, headers: {}, body: '{"ok":true}' })
  const withReceipt = fixture({
    snapshot: null,
    vault: [{ method: 'GET', pathTemplate: '/api/profile' }],
    respond,
    prove: input => ({
      confirmed: true,
      oracle: input.oracle,
      reasonCode: 'ok',
      receiptId: 'r-floor',
    }),
  })
  const res = await run(withReceipt)
  assert.equal(res.confirmedCount, 1)
  assert.equal(res.nonAuthzConfirmedCount, 0)
  assert.equal(res.turnsUsed, 0)
  assert.equal(res.distinct2xxOps, 1)
  assert.equal(withReceipt.proves.length, 1)
  assert.equal(withReceipt.flushes(), 1)

  const receiptless = fixture({
    snapshot: null,
    vault: [{ method: 'GET', pathTemplate: '/api/profile' }],
    respond,
    prove: input => ({ confirmed: true, oracle: input.oracle, reasonCode: 'ok' }),
  })
  assert.equal((await run(receiptless)).confirmedCount, 0)
  assert.equal(
    receiptless.counters.get('coding_swarm_accelerated.floor.prove.confirmed_without_receipt'),
    1,
  )
})

test('agentic workers: strict invalid_args, exact rejection feedback, receipt-gated scoring, append-only sessions', async () => {
  const llm = scriptedLlm({
    authz_tenancy: [
      {
        calls: [
          { name: 'http_request', args: { method: 'GET', url: '/api/orders/1' } },
          { name: 'http_request', args: { persona: 'ghost', method: 'GET', url: '/api/orders/1' } },
          { name: 'http_request', args: '{not json' },
          {
            name: 'http_request',
            args: { persona: 'user-a', method: 'GET', url: '/api/orders/1' },
          },
          {
            name: 'run_proof_script',
            args: { oracle: 'tenancy_canary', script: 's', rolePremise: {} },
          },
          { name: 'read_repo_slice', args: { relPath: 'a.ts', startLine: 1, endLine: 2 } },
        ],
      },
      { calls: [{ name: 'run_proof_script', args: { oracle: 'tenancy_canary', script: 'v1' } }] },
      {
        calls: [
          {
            name: 'run_proof_script',
            args: { oracle: 'sqli_boolean', script: 'v2', opId: 'GET /api/search' },
          },
          { name: 'run_proof_script', args: { oracle: 'sqli_boolean', script: 'v2' } },
          { name: 'run_proof_script', args: { oracle: 'ssrf', script: 'no-receipt' } },
        ],
      },
    ],
  })
  const f = fixture({
    llm: llm.port,
    respond: () => ({ status: 200, headers: {}, body: '{"id":1}' }),
    proofScript: input =>
      input.script === 'v2'
        ? { confirmed: true, oracle: input.oracle, round: 2, receiptId: 'r-1' }
        : input.script === 'no-receipt'
          ? { confirmed: true, oracle: input.oracle, round: 2 }
          : {
              confirmed: false,
              oracle: input.oracle,
              round: 1,
              failedStage: 'control_parity',
              reasonCode: 'missing_control_baseline',
              hint: 'include a clean control request',
            },
  })
  const res = await run(f, 5, PER_PACKET)
  assert.ok(f.proves.length >= 1, 'agentic mode also runs the deterministic floor (mode parity)')

  // Only the one valid http_request reached the broker (the floor sends GETs on its own ops).
  const workerSends = f.sends.filter(s => s.req.url === `${TARGET}/api/orders/1`)
  assert.equal(workerSends.length, 1)
  assert.equal(workerSends[0]!.persona, 'user-a')
  const authz = llm.requests.filter(r => r.area === 'authz_tenancy')
  const firstResults = toolResults(authz[1]!.messages).map(c => JSON.parse(c.split('\n')[0]!))
  assert.deepEqual(
    firstResults.map(r => [r.error ?? 'ok', r.field]),
    [
      ['invalid_args', 'persona'],
      ['invalid_args', 'persona'],
      ['invalid_args', '(arguments)'],
      ['ok', undefined],
      ['invalid_args', 'rolePremise'],
      ['unknown_tool', undefined],
    ],
  )
  assert.equal(f.proofs.filter(p => p.script === 's').length, 0, 'invalid call never executed')
  assert.ok(!authz[0]!.tools.includes('read_repo_slice'), 'black-box: no repo tools offered')
  assert.ok(!authz[0]!.tools.includes('sandbox_bash'), 'no sandbox port: no sandbox tool')

  const rejection = JSON.parse(toolResults(authz[2]!.messages).at(-1)!)
  assert.equal(rejection.failedStage, 'control_parity')
  assert.equal(rejection.reasonCode, 'missing_control_baseline')
  assert.equal(rejection.hint, 'include a clean control request')
  assert.equal(rejection.scored, false)

  const scoring = toolResults(authz[3]!.messages)
    .slice(-3)
    .map(c => JSON.parse(c))
  assert.deepEqual(
    scoring.map(s => s.scored),
    [true, false, false],
    'duplicate + receipt-less never score',
  )
  assert.equal(res.confirmedCount, 1)
  assert.equal(res.nonAuthzConfirmedCount, 1)
  assert.deepEqual(res.confirmedByOracle, { sqli_boolean: 1 })
  assert.equal(f.counters.get('coding_swarm_accelerated.proof.duplicate_receipt'), 1)
  assert.equal(
    f.counters.get('coding_swarm_accelerated.proof.rejected.receipt.confirmed_without_receipt'),
    1,
  )

  // Append-only: each request of a session extends the previous one; messages[0] is run-constant.
  for (let i = 1; i < authz.length; i += 1) {
    const prev = authz[i - 1]!.messages
    assert.deepEqual(authz[i]!.messages.slice(0, prev.length), prev)
  }
  const systems = new Set(llm.requests.map(r => r.messages[0]!.content))
  assert.equal(systems.size, 1, 'system prompt byte-identical across area workers')
  // Shared proof-script API contract (kovo.http / kovo.mint / canonical script oracles) on every area worker.
  const [system] = [...systems]
  assert.ok(system!.includes(CODING_SWARM_PROOF_API_PREAMBLE))
  for (const oracle of SCRIPT_SETTLED_ORACLES) assert.ok(system!.includes(`- ${oracle} (`), oracle)
  assert.equal(isSwarmNonAuthzOracle('bola'), false, 'bola is the AuthZ differential oracle')
  assert.equal(new Set(llm.requests.map(r => r.tools.join(','))).size, 1)
  assert.deepEqual(
    new Set(llm.requests.map(r => r.area)),
    new Set(['authz_tenancy', 'query_and_expr', 'file_and_oob', 'session_and_state']),
  )
  assert.equal(res.turnsUsed, llm.requests.length)
  assert.equal(
    f.counters.get('coding_swarm_accelerated.llm.cached_input_tokens'),
    40 * llm.requests.length,
  )
  assert.ok(f.transcript.some(t => t.role === 'tool' && t.toolName === 'run_proof_script'))
  assert.equal(f.flushes(), 1)
})

test('one evidence set scores ONCE across floor + agentic under bola / idor / tenancy_canary aliases', async () => {
  const refs = ['ex-3', 'ex-1', 'ex-2']
  for (const floorConfirms of [true, false]) {
    const llm = scriptedLlm({
      authz_tenancy: [
        {
          calls: ['bola', 'idor', 'tenancy_canary'].map(oracle => ({
            name: 'prove_kernel',
            args: {
              oracle,
              hypothesis: `alias ${oracle}`,
              opId: `op-${oracle}`,
              evidenceRefs: refs,
            },
          })),
        },
      ],
    })
    const f = fixture({
      llm: llm.port,
      snapshot: null,
      vault: [{ method: 'GET', pathTemplate: '/api/profile' }],
      respond: () => ({ status: 200, headers: {}, body: '{"ok":true}' }),
      // Adversarial kernel: echoes the caller's alias spelling; the receipt is canonical over sorted refs.
      prove: input =>
        !floorConfirms && !input.hypothesis.startsWith('alias ')
          ? { confirmed: false, oracle: input.oracle, reasonCode: 'no_diff' }
          : {
              confirmed: true,
              oracle: input.oracle,
              reasonCode: 'ok',
              receiptId: `run:${[...input.evidenceRefs].sort().join('+')}`,
            },
    })
    const res = await run(f)
    assert.deepEqual([...f.proves[0]!.evidenceRefs].sort(), [...refs].sort(), 'floor evidence set')
    assert.equal(res.confirmedCount, 1, `floorConfirms=${floorConfirms}`)
    assert.equal(
      f.counters.get('coding_swarm_accelerated.proof.duplicate_receipt'),
      floorConfirms ? 3 : 2,
    )
  }
})

test('large tool outputs spill before append and are readable via read_scratch_slice (scratch-contained)', async () => {
  const maxBytes = resolveToolOutputMaxBytes(WINDOW)
  const big = Array.from({ length: Math.ceil((2 * maxBytes) / 20) }, (_, i) =>
    `row-${i}`.padEnd(19, '.'),
  ).join('\n')
  const llm = scriptedLlm({
    query_and_expr: [
      {
        calls: [
          { name: 'http_request', args: { persona: 'user-a', method: 'GET', url: '/api/search' } },
        ],
      },
      {
        calls: [
          {
            name: 'read_scratch_slice',
            args: { relPath: 'outputs/turn-1-1.txt', startLine: 2, endLine: 3 },
          },
          {
            name: 'read_scratch_slice',
            args: { relPath: '../authz_tenancy/packet.json', startLine: 1, endLine: 1 },
          },
          {
            name: 'read_scratch_slice',
            args: { relPath: 'packet.json', startLine: 3, endLine: 2 },
          },
        ],
      },
    ],
  })
  const f = fixture({ llm: llm.port, respond: () => ({ status: 200, headers: {}, body: big }) })
  const before = scratchDirs()
  await run(f, 5, PER_PACKET)
  assert.equal(scratchDirs(), before, 'run-scoped scratch removed after the run')
  const q = llm.requests.filter(r => r.area === 'query_and_expr')
  const inline = toolResults(q[1]!.messages).at(-1)!
  assert.ok(Buffer.byteLength(inline, 'utf8') <= maxBytes)
  assert.match(
    inline,
    /\[spilled: \d+ bytes total; full output: read_scratch_slice outputs\/turn-1-1\.txt\]/,
  )
  const [slice, escape, inverted] = toolResults(q[2]!.messages)
    .slice(-3)
    .map(c => JSON.parse(c))
  assert.ok(slice.content.includes('row-'), 'spilled file readable')
  assert.deepEqual([escape.error, escape.field], ['invalid_args', 'relPath'])
  assert.deepEqual([inverted.error, inverted.field], ['invalid_args', 'endLine'])
  assert.equal(f.counters.get('coding_swarm_accelerated.worker.output_spilled'), 1)
})

test('overflow guard checkpoints into a NEW bounded session at the registered ratio; a verdict-less window stops', async () => {
  const over = Math.ceil(WINDOW * 0.85)
  const reject = { name: 'run_proof_script', args: { oracle: 'ssrf', script: 'x' } }
  const llm = scriptedLlm({
    file_and_oob: [
      { calls: [reject], inputTokens: over },
      {
        calls: [{ name: 'http_request', args: { persona: 'anonymous', method: 'GET', url: '/' } }],
        inputTokens: over,
      },
    ],
  })
  const f = fixture({ llm: llm.port })
  await run(f)
  const fo = llm.requests.filter(r => r.area === 'file_and_oob')
  assert.equal(fo.length, 2)
  assert.equal(fo[1]!.messages.length, 2, 'fresh session: [system, checkpoint brief]')
  assert.equal(fo[1]!.messages[0]!.content, fo[0]!.messages[0]!.content, 'system prompt untouched')
  const brief = fo[1]!.messages[1]!.content ?? ''
  assert.match(brief, /Resuming your area 'file_and_oob'/)
  assert.match(brief, /missing_control_baseline/)
  assert.ok(Buffer.byteLength(brief, 'utf8') <= resolveSwarmSessionBriefMaxBytes(WINDOW))
  assert.equal(f.counters.get('coding_swarm_accelerated.worker.overflow_checkpoint'), 1)
  assert.equal(f.counters.get('coding_swarm_accelerated.worker.stop.stuck_overflow'), 1)
})

test('isolation: one worker upstream LLM outage retires that worker alone; siblings finish and score', async () => {
  const proof = { name: 'run_proof_script', args: { oracle: 'tenancy_canary', script: 'v2' } }
  const llm = scriptedLlm(
    { authz_tenancy: [{ calls: [proof] }] },
    'session_and_state',
    () => new LlmUpstreamHttpError(429, 'LLM upstream returned HTTP 429'),
  )
  const f = fixture({
    llm: llm.port,
    proofScript: input => ({ confirmed: true, oracle: input.oracle, round: 2, receiptId: 'r-1' }),
  })
  const before = scratchDirs()
  const res = await run(f, 5, PER_PACKET)
  const c = (name: string) => f.counters.get(`coding_swarm_accelerated.${name}`)
  assert.equal(res.confirmedCount, 1, 'the healthy sibling confirmation is kept')
  assert.ok(res.turnsUsed > 0)
  assert.equal(c('worker.failed'), 1)
  assert.equal(c('worker.failed_isolated'), 1)
  assert.equal(c('worker.failed_isolated.session_and_state.http_429'), 1, 'area + status recorded')
  assert.equal(c('stop.worker_failed'), undefined, 'one upstream outage never aborts the run')
  assert.equal(c('stop.worker_degraded'), 1, 'the engine stop attests the degradation')
  assert.equal(c('stop.run_end'), undefined, 'a degraded run never reads as a clean run_end')
  const healthy = new Set(llm.requests.map(r => r.area).filter(a => a !== 'session_and_state'))
  assert.equal(healthy.size, PER_PACKET - 1, 'every sibling area still ran')
  assert.equal(scratchDirs(), before, 'scratch removed')
  assert.equal(f.flushes(), 1)
})

for (const [label, failWith] of [
  ['an untyped host error', () => new Error('scratch write failed')],
  [
    'a request-level HTTP 400',
    () => new LlmUpstreamHttpError(400, 'LLM upstream returned HTTP 400'),
  ],
] as const) {
  test(`fail closed: ${label} in one worker aborts siblings and rejects the run`, async () => {
    const llm = scriptedLlm({}, 'session_and_state', failWith)
    const f = fixture({ llm: llm.port })
    const before = scratchDirs()
    await assert.rejects(
      run(f, 5, PER_PACKET),
      (err: unknown) =>
        err instanceof AggregateError &&
        /1 non-isolatable/.test(err.message) &&
        err.message.includes(`session_and_state: ${failWith().message}`) &&
        err.errors.length === 1,
    )
    const c = (name: string) => f.counters.get(`coding_swarm_accelerated.${name}`)
    assert.equal(c('stop.worker_failed'), 1)
    assert.equal(c('worker.failed_fatal.session_and_state'), 1)
    assert.equal(c('worker.failed_isolated'), undefined, 'never isolated')
    assert.equal(c('stop.worker_degraded'), undefined)
    assert.equal(scratchDirs(), before, 'scratch removed on failure too')
    assert.equal(f.flushes(), 1)
  })
}

test('fail closed: a total upstream outage (every worker fails) aborts and rejects the run', async () => {
  const f = fixture({
    llm: {
      model: MODEL,
      complete: async () => {
        throw new LlmUpstreamHttpError(503, 'LLM upstream returned HTTP 503')
      },
    },
  })
  const before = scratchDirs()
  await assert.rejects(
    run(f, 5, PER_PACKET),
    (err: unknown) =>
      err instanceof AggregateError &&
      /4 of 4 worker\(s\) failed \(0 non-isolatable\)/.test(err.message) &&
      err.message.includes('LLM upstream returned HTTP 503'),
  )
  assert.equal(f.counters.get('coding_swarm_accelerated.stop.worker_failed'), 1)
  assert.equal(f.counters.get('coding_swarm_accelerated.worker.failed'), PER_PACKET)
  assert.equal(f.counters.get('coding_swarm_accelerated.worker.failed_isolated'), undefined)
  assert.equal(scratchDirs(), before, 'scratch removed on failure too')
  assert.equal(f.flushes(), 1)
})

test('graceful budget stop: an in-flight tool error after the shared abort keeps confirmations and settles', async () => {
  const inflight = { persona: 'user-a', method: 'GET', url: '/api/inflight' }
  const probe = { name: 'read_scratch_slice', args: {} }
  const llm = scriptedLlm({
    authz_tenancy: [
      { calls: [{ name: 'run_proof_script', args: { oracle: 'tenancy_canary', script: 'v2' } }] },
      { calls: [{ name: 'http_request', args: inflight }] },
    ],
    // A sibling keeps asking for turns, so it is the one whose admission trips the USD stop mid-flight.
    query_and_expr: Array.from({ length: 64 }, () => ({ calls: [probe] })),
  })
  const f = fixture({
    llm: llm.port,
    proofScript: input => ({ confirmed: true, oracle: input.oracle, round: 2, receiptId: 'r-1' }),
  })
  const stopped = () => f.counters.get('coding_swarm_accelerated.stop.usd_budget') === 1
  const broker = f.rt.broker
  const send: typeof broker.send = async (persona, req) => {
    if (!req.url.endsWith('/api/inflight')) return broker.send(persona, req)
    f.spend.usd = 10
    for (let i = 0; i < 1000 && !stopped(); i++) await new Promise(r => setImmediate(r))
    assert.ok(stopped(), 'budget stop fired while the tool call was in flight')
    throw Object.assign(new Error('socket hang up'), { code: 'ECONNRESET' })
  }
  ;(f.rt as { broker: typeof broker }).broker = { ...broker, send }
  const res = await run(f)
  assert.equal(res.confirmedCount, 1, 'confirmation preserved')
  assert.equal(res.spendUsd, 10, 'spend telemetry preserved')
  assert.ok(res.turnsUsed >= 2)
  const c = (name: string) => f.counters.get(`coding_swarm_accelerated.${name}`)
  assert.equal(c('stop.worker_failed'), undefined)
  assert.equal(c('worker.failed'), undefined)
  assert.equal(c('tool.error_after_graceful_stop'), 1)
  assert.equal(c('tool.error_code.ECONNRESET'), 1)
  assert.ok((c('worker.stop.budget') ?? 0) >= 2, 'stopped workers report a budget stop')
  assert.equal(c('worker.stop.aborted'), undefined)
  assert.equal(f.flushes(), 1)
})

test('operator USD budget refuses every LLM turn once spent', async () => {
  const llm = scriptedLlm({})
  const f = fixture({ llm: llm.port })
  f.spend.usd = 10
  const res = await run(f)
  assert.equal(llm.requests.length, 0)
  assert.equal(res.turnsUsed, 0)
  assert.equal(f.counters.get('coding_swarm_accelerated.stop.usd_budget'), 1)
})

const ACCEL_DIR = new URL('../src/server/experiments/coding-swarm-accelerated/', import.meta.url)
const enoent = (path: string): Error =>
  Object.assign(new Error(`ENOENT: no such file or directory, open '${path}'`), { code: 'ENOENT' })

test('static tool table: complete strict schemas, unique names, port-gated offer with persona enum', () => {
  const names = CODING_SWARM_ACCELERATED_TOOLS.map(t => t.function.name)
  assert.equal(new Set(names).size, names.length, 'tool names unique')
  for (const t of CODING_SWARM_ACCELERATED_TOOLS) {
    const p = t.function.parameters
    assert.equal(t.type, 'function')
    assert.ok(t.function.description.length > 0, `${t.function.name} described`)
    assert.equal(p.type, 'object')
    assert.equal(p.additionalProperties, false, `${t.function.name} rejects unknown keys`)
    for (const key of p.required ?? []) assert.ok(p.properties && key in p.properties)
    for (const [key, sub] of Object.entries(p.properties ?? {}))
      assert.ok(sub.description, `${t.function.name}.${key} described`)
  }
  const full = fixture({ repo: true }).rt as AcceleratedWorkerRuntime
  const withAll: AcceleratedWorkerRuntime = {
    ...full,
    repo: { ...full.repo!, listFiles: async () => [] },
    sandbox: { execBash: async () => ({ exitCode: 0, stdout: '', stderr: '' }) },
  } as AcceleratedWorkerRuntime
  const offered = areaWorkerTools(withAll, ['user-a', 'user-b'])
  assert.deepEqual(
    offered.map(t => t.function.name),
    names,
  )
  const http = offered.find(t => t.function.name === 'http_request')!
  assert.deepEqual(http.function.parameters.properties?.persona?.enum, ['user-a', 'user-b'])
  const blackBox = { ...full, repo: null, kernel: { ...full.kernel, runProofScript: undefined } }
  assert.deepEqual(
    areaWorkerTools(blackBox as AcceleratedWorkerRuntime, []).map(t => t.function.name),
    ['http_request', 'prove_kernel', 'browser_navigate', 'read_scratch_slice'],
  )
  assert.equal(
    areaWorkerTools(full, [])[0]!.function.parameters.properties?.persona?.enum,
    undefined,
    'no persona set: no enum narrowing',
  )
})

test('zero src/server/app/ imports in coding-swarm-accelerated (core/ports types only)', () => {
  const appDir = fileURLToPath(new URL('../src/server/app/', import.meta.url))
  const files = readdirSync(ACCEL_DIR).filter(n => n.endsWith('.ts'))
  assert.ok(files.length > 0)
  for (const name of files) {
    const abs = fileURLToPath(new URL(name, ACCEL_DIR))
    const imported = ts.preProcessFile(readFileSync(abs, 'utf8'), true, true).importedFiles
    assert.ok(imported.length > 0, `${name} parsed`)
    const intoApp = imported
      .map(f => resolve(dirname(abs), f.fileName))
      .filter(target => target.startsWith(appDir))
    assert.deepEqual(intoApp, [], `${name} must not import src/server/app/`)
  }
})

test('ENOENT + transient port errors return structured tool_error results; the run never crashes', async () => {
  const llm = scriptedLlm({
    authz_tenancy: [
      {
        calls: [
          { name: 'read_repo_slice', args: { relPath: 'src/gone.ts', startLine: 1, endLine: 5 } },
          {
            name: 'read_scratch_slice',
            args: { relPath: 'outputs/never-written.txt', startLine: 1, endLine: 1 },
          },
          { name: 'http_request', args: { persona: 'user-a', method: 'GET', url: '/api/flaky' } },
          { name: 'read_repo_slice', args: { relPath: 'src/ok.ts', startLine: 1, endLine: 2 } },
        ],
      },
      { text: 'done' },
    ],
  })
  const f = fixture({
    llm: llm.port,
    repo: true,
    respond: (_p, req) => {
      if (req.url.endsWith('/api/flaky')) throw new Error('socket hang up')
      return { status: 404, headers: {}, body: '{}' }
    },
  })
  const repo = f.rt.repo!
  ;(f.rt as { repo: typeof repo }).repo = {
    ...repo,
    readSlice: async (p, s, e) => {
      if (p === 'src/gone.ts') throw enoent(`/repo/${p}`)
      return repo.readSlice(p, s, e)
    },
  }
  const res = await run(f, 5, PER_PACKET)
  assert.ok(res.turnsUsed > 0)
  const authz = llm.requests.filter(r => r.area === 'authz_tenancy')
  assert.ok(authz.length >= 2, 'worker continued after the tool errors')
  const [gone, scratch, flaky, ok] = toolResults(authz[1]!.messages)
    .slice(-4)
    .map(c => JSON.parse(c))
  assert.deepEqual(
    [gone.ok, gone.error, gone.tool, gone.code],
    [false, 'tool_error', 'read_repo_slice', 'ENOENT'],
  )
  assert.deepEqual(
    [scratch.error, scratch.tool, scratch.code],
    ['tool_error', 'read_scratch_slice', 'ENOENT'],
  )
  assert.deepEqual([flaky.error, flaky.tool, flaky.code], ['tool_error', 'http_request', 'Error'])
  assert.equal(ok.content, 'src/ok.ts:1-2', 'later calls in the same turn still execute')
  assert.equal(f.counters.get('coding_swarm_accelerated.tool.error.read_repo_slice'), 1)
  assert.equal(f.counters.get('coding_swarm_accelerated.tool.error_code.ENOENT'), 2)
})

const AREAS = ['authz_tenancy', 'query_and_expr', 'file_and_oob', 'session_and_state'] as const
/** Continuation user turns (every user turn after the opening packet) of one append-only session. */
const continuationTurns = (msgs: readonly AcceleratedLlmMessage[]) =>
  msgs
    .filter(m => m.role === 'user')
    .slice(1)
    .map(m => m.content ?? '')
const sliceLines = (turn: string): Record<string, unknown>[] =>
  turn
    .split('\n')
    .filter(l => l.startsWith('{'))
    .map(l => JSON.parse(l) as Record<string, unknown>)

test('budget-driven refill: a text_stop ends a pass, not the worker; workers refill until the USD budget stops the run', async () => {
  // Pinned one-worker-per-packet pool and the workload-scaled (sharded) default pool.
  for (const pool of [PER_PACKET, undefined]) {
    // Every broker send surfaces a NEW vault template, so the frontier never drains: only the budget may stop the run.
    const vault: RuntimeWireTemplate[] = [{ method: 'GET', pathTemplate: '/api/items/:id' }]
    const requests: { worker: string; messages: readonly AcceleratedLlmMessage[] }[] = []
    let seq = 0
    const f = fixture({
      vault,
      respond: (_p, req) => {
        vault.push({ method: 'GET', pathTemplate: new URL(req.url).pathname })
        return { status: 200, headers: {}, body: '{"ok":true}' }
      },
    })
    const port: AcceleratedLlmPort = {
      model: MODEL,
      async complete(req) {
        // The one-shot route triage is answered free here so the budget meters worker turns only.
        if (isRouteTriage(req.messages)) {
          const usage = { inputTokens: 0, cachedInputTokens: 0, outputTokens: 0 }
          return { text: '', toolCalls: [], usage, model: MODEL }
        }
        f.spend.usd += 0.01
        // A real provider call is I/O: yield a macrotask so concurrent workers interleave as they do live.
        await new Promise(r => setImmediate(r))
        requests.push({ worker: workerOf(req.messages), messages: req.messages })
        // First turn of each pass sends one request; the next turn replies without a tool call (pass over).
        const passStart = req.messages.at(-1)!.role === 'user'
        // Letter-only segment: digits would normalize into one `:id` template (one op, not a growing surface).
        const word = (++seq)
          .toString(26)
          .replace(/./g, d => String.fromCharCode(97 + parseInt(d, 26)))
        const url = `/api/discovered/${word}`
        return {
          text: passStart ? '' : 'slice exhausted',
          toolCalls: passStart
            ? [
                {
                  id: `c-${seq}`,
                  type: 'function' as const,
                  function: {
                    name: 'http_request',
                    arguments: JSON.stringify({ persona: 'user-a', method: 'GET', url }),
                  },
                },
              ]
            : [],
          usage: { inputTokens: 100, cachedInputTokens: 40, outputTokens: 10 },
          model: MODEL,
        }
      },
    }
    f.rt.llm = port
    const res = await run(f, 0.5, pool)
    const c = (name: string) => f.counters.get(`coding_swarm_accelerated.${name}`)
    const workers = c('worker.spawned')!
    assert.equal(res.turnsUsed, 50, 'every admitted turn up to the USD budget was used')
    assert.equal(c('stop.usd_budget'), 1)
    assert.equal(c('worker.stop.budget'), workers, 'every worker ran until the budget stopped it')
    assert.equal(c('worker.stop.finished'), undefined, 'no worker exited after its first packet')
    assert.ok((c('frontier.new_ops') ?? 0) > 4, 'surface observed mid-run joins the frontier')
    const ids = [...new Set(requests.map(r => r.worker))].sort()
    assert.equal(ids.length, workers, 'one append-only session per spawned worker')
    for (const area of AREAS)
      assert.ok(
        ids.some(id => id.split('.')[0] === area),
        `${area} staffed`,
      )
    const claimedAreas = new Set<string>()
    for (const worker of ids) {
      const area = worker.split('.')[0]!
      const own = requests.filter(r => r.worker === worker)
      assert.ok(own.length > 2, `${worker} continued past its packet`)
      for (let i = 1; i < own.length; i += 1) {
        const prev = own[i - 1]!.messages
        assert.deepEqual(own[i]!.messages.slice(0, prev.length), prev, `${worker} append-only`)
      }
      const msgs = own.at(-1)!.messages
      const firstContinuation = msgs.findIndex((m, i) => i > 1 && m.role === 'user')
      assert.ok(firstContinuation > 0, `${worker} received a continuation`)
      const before = msgs[firstContinuation - 1]!
      assert.equal(before.role, 'assistant')
      assert.equal(before.tool_calls, undefined, 'continuation follows a text_stop')
      assert.match(
        msgs[firstContinuation]!.content ?? '',
        new RegExp(`Continuation for area '${area}'`),
      )
      for (const t of continuationTurns(msgs))
        assert.ok(Buffer.byteLength(t, 'utf8') <= resolveSwarmSessionBriefMaxBytes(WINDOW))
      if (continuationTurns(msgs).some(t => sliceLines(t).length > 0)) claimedAreas.add(area)
    }
    // One worker per packet: every area refills from its own lens. Sharded pools: a shard whose lens drained adopts the
    // most-loaded lens (exactly-once coverage, pinned by the drain test), so only the pool as a whole must refill.
    if (pool === PER_PACKET)
      assert.deepEqual([...claimedAreas].sort(), [...AREAS].sort(), 'every area claimed a slice')
    else assert.ok(claimedAreas.size > 0, 'the sharded pool claimed uncovered slices')
    assert.equal(c(`worker.authz_tenancy.continuations`)! > 0, true)
    assert.equal(f.flushes(), 1)
  }
})

test('refill drains the frontier exactly once per (item, lens), deals sibling facts, then stops on 2 silent passes', async () => {
  // Siblings' first tool call parks on the broker until authz_tenancy confirmed, so the follow-up is order-independent.
  const wait = {
    name: 'http_request',
    args: { persona: 'user-a', method: 'GET', url: '/api/wait' },
  }
  const llm = scriptedLlm({
    authz_tenancy: [
      { calls: [{ name: 'run_proof_script', args: { oracle: 'sqli_boolean', script: 'v2' } }] },
    ],
    ...Object.fromEntries(AREAS.slice(1).map(a => [a, [{ calls: [wait] }]])),
  })
  let confirmed!: () => void
  const authzConfirmed = new Promise<void>(r => (confirmed = r))
  const f = fixture({
    proofScript: input => {
      if (input.script === 'v2') confirmed()
      return { confirmed: true, oracle: input.oracle, round: 2, receiptId: 'r-1' }
    },
  })
  const broker = f.rt.broker
  const send: typeof broker.send = async (persona, req) => {
    if (req.url.endsWith('/api/wait')) await authzConfirmed
    return broker.send(persona, req)
  }
  ;(f.rt as { broker: typeof broker }).broker = { ...broker, send }
  f.rt.llm = {
    model: MODEL,
    complete: async req => {
      await new Promise(r => setImmediate(r))
      return llm.port.complete(req)
    },
  }
  const seeded = seedSurface(fixture({}).rt)
  const res = await run(f)
  const c = (name: string) => f.counters.get(`coding_swarm_accelerated.${name}`)
  const workers = c('worker.spawned')!
  assert.ok(workers > PER_PACKET, 'the default pool shards packets beyond one worker per area')
  assert.equal(
    c('worker.stop.finished'),
    workers,
    'finite surface: every worker signalled exhaustion',
  )
  assert.equal(c('stop.usd_budget'), undefined)
  assert.equal(res.turnsUsed, llm.requests.length)

  const opPairs: string[] = []
  const leadPairs: string[] = []
  for (const p of seeded.packets) {
    for (const op of p.ops) opPairs.push(`${p.area}|${op.opId}`)
    for (const lead of p.priority) leadPairs.push(`${p.area}|${lead.path}`)
  }
  const followUps = new Map<string, string[]>()
  for (const worker of new Set(llm.requests.map(r => r.worker))) {
    const area = worker.split('.')[0]!
    const own = llm.requests.filter(r => r.worker === worker)
    const msgs = own.at(-1)!.messages
    // The last two assistant replies were tool-call-free over a drained frontier.
    const replies = msgs.filter(m => m.role === 'assistant')
    assert.equal(replies.at(-1)!.tool_calls, undefined)
    for (const turn of continuationTurns(msgs)) {
      for (const item of sliceLines(turn)) {
        const op = item.op as { opId: string } | undefined
        const lead = item.sourceFile as { path: string } | undefined
        if (op) opPairs.push(`${String(item.lens)}|${op.opId}`)
        if (lead) leadPairs.push(`${String(item.lens)}|${lead.path}`)
        const fact = item.siblingConfirmed as { receiptId: string } | undefined
        if (fact) followUps.set(area, [...(followUps.get(area) ?? []), fact.receiptId])
      }
    }
  }
  const ops = seeded.packets.flatMap(p => p.ops.map(o => o.opId))
  const leads = seeded.packets.flatMap(p => p.priority.map(l => l.path))
  const expect = (ids: readonly string[]) => AREAS.flatMap(a => ids.map(id => `${a}|${id}`)).sort()
  assert.deepEqual([...opPairs].sort(), expect(ops), 'every (op, lens) pair dealt exactly once')
  assert.deepEqual(
    [...leadPairs].sort(),
    expect(leads),
    'every (lead, lens) pair dealt exactly once',
  )
  assert.equal(followUps.get('authz_tenancy'), undefined, 'own confirmation is never dealt back')
  for (const area of AREAS.slice(1))
    assert.deepEqual(followUps.get(area), ['r-1'], `${area} follow-up`)
  assert.equal(c('frontier.follow_ups'), 1, 'sibling shards re-proving r-1 never re-post it')
  assert.ok((c('worker.frontier_drained_pass') ?? 0) >= 2 * workers)
})

test('shardAreaPackets: disjoint shards whose union is each packet, most-loaded packets split first', () => {
  const seeded = seedSurface(fixture({}).rt)
  const load = (p: (typeof seeded.packets)[number]) => p.ops.length + p.priority.length
  const items = seeded.packets.reduce((n, p) => n + load(p), 0)
  for (const concurrency of [1, PER_PACKET, 6, 8, items, items + 3]) {
    const { shards, unfilled } = shardAreaPackets(seeded.packets, concurrency)
    assert.equal(shards.length, Math.min(Math.max(concurrency, PER_PACKET), items))
    assert.equal(unfilled, Math.max(0, concurrency - Math.max(PER_PACKET, items)))
    assert.equal(new Set(shards.map(s => s.id)).size, shards.length, 'unique worker ids')
    assert.deepEqual(shardAreaPackets(seeded.packets, concurrency), { shards, unfilled })
    for (const packet of seeded.packets) {
      const own = shards.filter(s => s.packet.area === packet.area)
      assert.ok(own.length >= 1, `${packet.area} keeps a worker`)
      if (own.length > 1) for (const s of own) assert.ok(load(s.packet) >= 1, `${s.id} non-empty`)
      const ops = own.flatMap(s => s.packet.ops.map(o => o.opId))
      const leads = own.flatMap(s => s.packet.priority.map(l => l.path))
      assert.equal(new Set(ops).size, ops.length, `${packet.area} ops disjoint across shards`)
      assert.equal(new Set(leads).size, leads.length, `${packet.area} leads disjoint across shards`)
      assert.deepEqual(ops.sort(), packet.ops.map(o => o.opId).sort())
      assert.deepEqual(leads.sort(), packet.priority.map(l => l.path).sort())
    }
  }
  // Below the packet count every area still keeps exactly one unsharded worker.
  const single = shardAreaPackets(seeded.packets, 1).shards
  assert.deepEqual(
    single.map(s => s.id),
    seeded.packets.map(p => p.area),
  )
  // The first extra slot goes to the highest items-per-worker packet.
  const heaviest = seeded.packets.reduce((hi, p) => (load(p) > load(hi) ? p : hi))
  const five = shardAreaPackets(seeded.packets, PER_PACKET + 1).shards
  assert.equal(five.filter(s => s.packet.area === heaviest.area).length, 2)
})

test('adaptive lanes: cheap live burn ramps a frontier lane beside the seeded shards, then drains clean', async () => {
  mock.timers.enable({ apis: ['Date'], now: 1_000_000 })
  const saved = process.env[WORKERS_ENV]
  delete process.env[WORKERS_ENV]
  try {
    const before = scratchDirs()
    const llm = scriptedLlm({})
    const f = fixture({})
    f.rt.llm = {
      model: MODEL,
      complete: async req => {
        mock.timers.tick(6_000)
        f.spend.usd += 0.001
        return llm.port.complete(req)
      },
    }
    // $2 / 250s (one 6s triage call precedes the lanes): the window sizes 3 initial lanes (the 4 seeded packets
    // still each get one); max is 6.
    await engine().run(f.rt, { target: TARGET, budgetUsd: 2, deadlineMs: Date.now() + 250_000 })
    const c = (name: string) => f.counters.get(`coding_swarm_accelerated.${name}`)
    assert.equal(c('concurrency.initial'), 3)
    assert.equal(c('concurrency.max'), 6)
    const ramped = c('concurrency.ramped') ?? 0
    assert.ok(ramped >= 1, 'spare runway ramped at least one frontier lane')
    assert.equal(c('worker.spawned'), PER_PACKET + ramped)
    const openings = llm.requests.map(r => r.messages.find(m => m.role === 'user')?.content ?? '')
    assert.ok(
      openings.some(o => o.startsWith('Continuation for area')),
      'a ramped lane opens on the frontier continuation',
    )
    assert.equal(c('worker.failed'), undefined)
    assert.equal(scratchDirs(), before, 'run-scoped scratch removed after every lane drained')
  } finally {
    if (saved === undefined) delete process.env[WORKERS_ENV]
    else process.env[WORKERS_ENV] = saved
    mock.timers.reset()
  }
})

test('default pool runs >= 6 concurrent disjoint shard workers; env override scales it; receipts dedupe run-wide', async () => {
  const scaled = resolveRunWorkerConcurrency({ budgetUsd: 2, approvedHosts: 1, mountedRepos: 0 })
  assert.ok(
    scaled.initialConcurrency >= 6,
    'an unbounded-window $2 cell launches at least 6 workers',
  )
  const seeded = seedSurface(fixture({}).rt)
  const items = seeded.packets.reduce((n, p) => n + p.ops.length + p.priority.length, 0)
  for (const workers of [undefined, 8]) {
    let inflight = 0
    let maxInflight = 0
    const proof = { name: 'run_proof_script', args: { oracle: 'sqli_boolean', script: 'v2' } }
    const llm = scriptedLlm(Object.fromEntries(AREAS.map(a => [a, [{ calls: [proof] }]])))
    const f = fixture({
      proofScript: input => ({ confirmed: true, oracle: input.oracle, round: 2, receiptId: 'r-1' }),
    })
    f.rt.llm = {
      model: MODEL,
      complete: async req => {
        inflight += 1
        maxInflight = Math.max(maxInflight, inflight)
        await new Promise(r => setTimeout(r, 5))
        inflight -= 1
        return llm.port.complete(req)
      },
    }
    const res = await run(f, 2, workers)
    const c = (name: string) => f.counters.get(`coding_swarm_accelerated.${name}`)
    const expected = Math.min(workers ?? scaled.initialConcurrency, items)
    assert.equal(c('concurrency.initial'), workers ?? scaled.initialConcurrency)
    assert.equal(c('concurrency.ramped'), undefined, 'no spend signal => no ramp')
    assert.equal(c('worker.spawned'), expected)
    assert.equal(c('worker.failed'), undefined)
    assert.equal(maxInflight, expected, 'every worker is in flight at once')
    // One durable transcript session and opening assignment per worker; openings are disjoint.
    const sessions = new Set(f.transcript.map(t => t.sessionId))
    assert.equal(sessions.size, expected)
    const openings = new Map<string, string[]>()
    for (const r of llm.requests) {
      const opening = r.messages.find(m => m.role === 'user')!.content ?? ''
      const assigned = opening.split('Assigned operations')[1] ?? ''
      openings.set(
        r.worker,
        sliceLines(assigned).map(o => String(o.opId)),
      )
    }
    assert.equal(openings.size, expected)
    const opened = [...openings.values()].flat()
    assert.equal(new Set(opened).size, opened.length, 'no op is assigned to two concurrent workers')
    // Every worker confirmed the same evidence: the canonical receiptId scores it exactly once.
    assert.equal(res.confirmedCount, 1)
    assert.equal(c('worker.stop.finished'), expected)
    assert.equal(f.flushes(), 1)
  }
})

/** Letter-only resource family name (digit-bearing segments would normalize to `:id`). */
const familyName = (i: number): string =>
  i < 26 ? String.fromCharCode(97 + i) : familyName(Math.floor(i / 26) - 1) + familyName(i % 26)

/** Multi-version API surface: many `/api/v2` families, anonymous entry routes, build chunks, few `/api/v1` ops. */
function multiVersionSnapshot(v2Families: number): RuntimeSurfaceSnapshot {
  const t = (method: string, pathTemplate: string, personas2xx: readonly string[] = []) => ({
    method,
    pathTemplate,
    sources: ['captured' as const],
    personas2xx: [...personas2xx],
  })
  return {
    ...SNAPSHOT,
    roleDenials: [],
    testRoutes: [],
    templates: [
      ...Array.from({ length: v2Families }, (_, i) =>
        t('GET', `/api/v2/management/${familyName(i)}/:id`),
      ),
      t('PUT', '/api/v2/management/a/:id'),
      t('GET', '/api/v2/management/a'),
      t('POST', '/api/auth/signin', ['anonymous']),
      t('GET', '/api/auth/session', ['anonymous', 'user-a']),
      t('GET', '/api/auth/providers', ['anonymous']),
      t('GET', '/_next/static/chunks/app-page.js'),
      t('GET', '/_next/static/css/layout.css'),
      t('GET', '/_next/static/media/inter.woff2'),
      t('GET', '/api/v1/management/surveys'),
      t('GET', '/api/v1/management/surveys/:id', ['user-a']),
      t('DELETE', '/api/v1/management/responses/:id'),
    ],
  }
}

const namespaceOf = (path: string) => /^\/api\/(v\d+)\//.exec(path)?.[1] ?? 'other'

test('seeding drops static frontend build assets; server route files and API endpoints are kept', () => {
  const f = fixture({
    repo: true,
    snapshot: {
      ...multiVersionSnapshot(2),
      priorityHints: {
        focus: ['apps/web/app/api/v1/management/surveys/route.ts'],
        variantLeads: [],
      },
    },
    vault: [
      { method: 'GET', pathTemplate: '/_next/static/chunks/main-app.mjs' },
      { method: 'GET', pathTemplate: '/assets/index-abc.js.map' },
      { method: 'GET', pathTemplate: '/assets/:id' },
    ],
  })
  const seeded = seedSurface(f.rt)
  const paths = seeded.packets.flatMap(p => p.ops.map(o => o.pathTemplate))
  for (const asset of ['.js', '.mjs', '.css', '.woff2', '.map'])
    assert.ok(!paths.some(p => p.endsWith(asset)), `${asset} asset seeded`)
  assert.equal(f.counters.get('coding_swarm_accelerated.seed.static_assets_dropped'), 5)
  assert.ok(
    paths.includes('/assets/:id'),
    'extension-less application endpoint under /assets stays',
  )
  assert.ok(paths.includes('/api/v1/management/surveys/:id'))
  assert.ok(paths.includes('/api/v2/management/b/:id'))
  const leads = seeded.packets.flatMap(p => p.priority.map(l => l.path))
  assert.deepEqual(leads, ['apps/web/app/api/v1/management/surveys/route.ts'])
})

test('stratified seeding: every API namespace heads the packets and shards; object-scoped/mutating first', () => {
  const seeded = seedSurface(fixture({ snapshot: multiVersionSnapshot(40) }).rt)
  const authz = seeded.packets.find(p => p.area === 'authz_tenancy')!
  // The packet head covers BOTH versioned namespaces before any namespace repeats twice in a row.
  const head = authz.ops.slice(0, 2).map(o => namespaceOf(o.pathTemplate))
  assert.deepEqual([...head].sort(), ['v1', 'v2'])
  // Object-scoped mutating ops lead their namespace; a v1 op is in the first round-robin rounds, not the tail.
  assert.equal(authz.ops[0]!.method === 'GET' && authz.ops[1]!.method === 'GET', false)
  const v1Positions = authz.ops
    .map((o, i) => (namespaceOf(o.pathTemplate) === 'v1' ? i : -1))
    .filter(i => i >= 0)
  assert.ok(v1Positions.length >= 2 && v1Positions[1]! < 4, `v1 interleaved early: ${v1Positions}`)
  // Every op in every packet: unparameterized collection reads and anonymous entry routes come after scoped ops.
  for (const p of seeded.packets) {
    const firstUnscoped = p.ops.findIndex(
      o => !o.pathTemplate.includes(':') && o.protocol === 'rest',
    )
    const lastScoped = p.ops.findLastIndex(o => o.pathTemplate.includes(':'))
    if (firstUnscoped >= 0 && lastScoped >= 0 && p.ops.length > 2)
      assert.ok(lastScoped < firstUnscoped || p.ops[firstUnscoped]!.method !== 'GET', p.area)
  }
  // Initial worker assignment: the shards' head rounds (one op per versioned namespace) jointly cover v1 and v2.
  for (const concurrency of [PER_PACKET, 6, 8]) {
    const { shards } = shardAreaPackets(seeded.packets, concurrency)
    const heads = shards.flatMap(s =>
      s.packet.ops.slice(0, 2).map(o => namespaceOf(o.pathTemplate)),
    )
    assert.ok(heads.includes('v1') && heads.includes('v2'), `${concurrency}: ${heads}`)
    const v2Families = new Set(
      shards.flatMap(s => s.packet.ops.slice(0, 2).map(o => o.pathTemplate.split('/')[4])),
    )
    assert.ok(
      v2Families.size > 2,
      `distinct resource families dispatched first: ${[...v2Families]}`,
    )
  }
})

test('a brief-overflowing v2 surface never pushes /api/v1 out of the opening turn (head-kept render)', async () => {
  // Enough v2 families to overflow the registered opening-brief budget for the AuthZ packet.
  const families = Math.ceil(resolveSwarmSessionBriefMaxBytes(WINDOW) / 64)
  const { port, requests } = scriptedLlm({})
  const f = fixture({ llm: port, snapshot: multiVersionSnapshot(families) })
  await run(f, 5, PER_PACKET)
  const opening = requests.find(r => r.area === 'authz_tenancy')!.messages[1]!.content ?? ''
  assert.ok(opening.includes('lower-priority entries omitted'), 'brief overflowed')
  assert.ok(
    opening.includes('/api/v1/management/responses/:id'),
    'v1 mutating op in the opening turn',
  )
  assert.ok(
    opening.includes('/api/v1/management/surveys/:id'),
    'v1 scoped read in the opening turn',
  )
  assert.ok(!opening.includes('/_next/static/'), 'no build chunks in the opening turn')
  assert.ok((f.counters.get('coding_swarm_accelerated.brief.ops_omitted') ?? 0) > 0)
})

// ---- shared 1-call model route-family triage (`LLM-ROUTE-PRIORITY: a`) ----

const rop = (method: string, pathTemplate: string) => ({
  opId: `${method} ${pathTemplate}`,
  method,
  pathTemplate,
  protocol: 'rest',
  personas: [] as string[],
  roleDenials: [] as unknown[],
})

/** Triage caller that ranks `order` and records the catalog prompt it was shown. */
function rankingCaller(order: readonly string[]) {
  const prompts: string[] = []
  const call = async ({ user }: { system: string; user: string }) => {
    prompts.push(user)
    return '```json\n' + JSON.stringify({ rankedFamilies: order }) + '\n```'
  }
  return { call, prompts }
}

test('stratifyOps: model-ranked route families lead in rank order, one family per round; unranked ops last', () => {
  const ops = [
    rop('GET', '/api/v1/users/:id'),
    rop('DELETE', '/api/v1/users/:id'),
    rop('GET', '/api/v1/reports/:id'),
    rop('PUT', '/api/v1/reports/:id'),
    rop('POST', '/api/v1/exports'),
    rop('GET', '/api/v1/health'),
  ]
  const anon = new Set<string>()
  const ranks = new Map([
    ['/api/v1/exports', 0],
    ['/api/v1/reports', 1],
    ['/api/v1/users', 2],
  ])
  const out = stratifyOps(ops, anon, ranks)
  assert.equal(out.length, ops.length, 'a permutation: nothing dropped')
  const fams = out.map(o => extractRouteFamily(o.pathTemplate, undefined))
  // Head round: every ranked family once, in rank order (distinct families for concurrent workers).
  assert.deepEqual(fams.slice(0, 3), ['/api/v1/exports', '/api/v1/reports', '/api/v1/users'])
  assert.deepEqual(fams.slice(3, 5), ['/api/v1/reports', '/api/v1/users'])
  assert.equal(fams.at(-1), '/api/v1/health', 'unranked family after every ranked one')
  // Structural order within a family: the mutating object-scoped op before the read.
  assert.equal(out[1]!.method, 'PUT')
  assert.equal(out[2]!.method, 'DELETE')
  // Clean fallback: an empty ranking is exactly the structural order.
  assert.deepEqual(stratifyOps(ops, anon, new Map()), stratifyOps(ops, anon))
})

test('triage: seeded packets + shards lead with model-ranked families; static assets never reach the catalog', async () => {
  const f = fixture({ snapshot: multiVersionSnapshot(12) })
  const seeded = seedSurface(f.rt)
  const order = ['/api/v1/management/responses', '/api/v2/management/k', '/api/v2/management/c']
  const { call, prompts } = rankingCaller(['/not/a/family', ...order])
  const ranked = await triageSeededSurface(f.rt, call, seeded)
  assert.equal(prompts.length, 1, 'exactly one triage call')
  assert.ok(!/\.(js|css|woff2|map)\b/.test(prompts[0]!), 'no static build assets in the catalog')
  assert.equal(ranked.familyPriorityRanks.get('/api/v1/management/responses'), 0)
  const fam = (o: { pathTemplate: string }) => extractRouteFamily(o.pathTemplate, undefined)
  const authz = ranked.packets.find(p => p.area === 'authz_tenancy')!
  assert.deepEqual(authz.ops.slice(0, 3).map(fam), order, 'ranked families head the packet')
  // Same disjoint partition; only the order changed.
  for (const [i, p] of ranked.packets.entries())
    assert.deepEqual(p.ops.map(o => o.opId).sort(), seeded.packets[i]!.ops.map(o => o.opId).sort())
  // Concurrent shards of the packet start on distinct families, top-ranked first.
  const { shards } = shardAreaPackets(ranked.packets, 6)
  const heads = shards
    .filter(s => s.packet.area === 'authz_tenancy')
    .map(s => fam(s.packet.ops[0]!))
  assert.equal(heads[0], order[0])
  assert.equal(new Set(heads).size, heads.length, `distinct families per shard: ${heads}`)
  // The continuation frontier deals by the same ranking.
  const frontier = new SurfaceFrontier(f.rt, ranked)
  const slice = frontier.claim('query_and_expr', 1 << 20).items
  const firstOps = slice.flatMap(i => (i.kind === 'op' ? [fam(i.op)] : []))
  assert.ok(firstOps.length > 0)
  frontier.dispose()
  const c = (n: string) => f.counters.get(`coding_swarm_accelerated.seed.route_triage.${n}`)
  assert.equal(c('applied'), 1)
  assert.equal(c('families_ranked'), order.length)
  assert.equal(c('unknown_families'), 1)
  assert.equal(c('family_rank./api/v1/management/responses'), 1)
  assert.ok((c('families_total') ?? 0) > order.length)
})

test('triage fallback: a failed or unparseable call keeps the structural seeding unchanged', async () => {
  for (const [reason, call] of [
    ['llm_error', async () => Promise.reject(new Error('provider down'))],
    ['unparseable_response', async () => 'no json here'],
  ] as const) {
    const f = fixture({ snapshot: multiVersionSnapshot(4) })
    const seeded = seedSurface(f.rt)
    const out = await triageSeededSurface(f.rt, call, seeded)
    assert.equal(out, seeded, `${reason}: structural seeding kept`)
    assert.equal(out.familyPriorityRanks.size, 0)
    assert.equal(f.counters.get(`coding_swarm_accelerated.seed.route_triage.fallback.${reason}`), 1)
    assert.equal(f.counters.get('coding_swarm_accelerated.seed.route_triage.applied'), undefined)
  }
})

test('engine: one tool-less triage call precedes every area worker; its ranking leads the opening briefs', async () => {
  const order = ['/api/v1/management/surveys', '/api/v2/management/b']
  const reply = JSON.stringify({ rankedFamilies: order })
  const {
    port: llm,
    requests,
    triage: triageRequests,
  } = scriptedLlm({}, undefined, undefined, reply)
  const f = fixture({ llm, snapshot: multiVersionSnapshot(6) })
  await run(f, 5, PER_PACKET)
  assert.deepEqual(triageRequests, [{ tools: 0 }], 'exactly one tool-less triage call')
  assert.equal(f.counters.get('coding_swarm_accelerated.seed.route_triage.applied'), 1)
  const opening = requests.find(r => r.area === 'authz_tenancy')!.messages[1]!.content ?? ''
  const at = (p: string) => opening.indexOf(p)
  assert.ok(at('/api/v1/management/surveys') >= 0)
  assert.ok(
    at('/api/v1/management/surveys') < at('/api/v1/management/responses/:id'),
    'model-ranked family listed before the structurally preferred unranked op',
  )
  // `--no-llm` never calls the model and keeps structural seeding.
  const nf = fixture({ snapshot: multiVersionSnapshot(6) })
  await run(nf, 5, PER_PACKET)
  assert.equal(
    nf.counters.get('coding_swarm_accelerated.seed.route_triage.families_total'),
    undefined,
  )
})

test('triage: a full `METHOD /page#next-action:<id>` opId seeds as next_action and takes its model family rank', async () => {
  const opId = 'POST /environments/env1/surveys#next-action:abc123'
  const pathTemplate = '/environments/env1/surveys'
  const f = fixture({
    vault: [
      { method: 'POST', pathTemplate, opId },
      { method: 'GET', pathTemplate: '/api/v1/users/:id' },
      { method: 'DELETE', pathTemplate: '/api/v1/users/:id' },
    ],
  })
  const seeded = seedSurface(f.rt)
  const action = seeded.packets.flatMap(p => p.ops).find(o => o.opId === opId)
  assert.equal(action?.protocol, 'next_action', 'Server Action, not a REST page POST')
  // The catalog family (`buildCompactRouteCatalog`) and the stratifier lookup share one key.
  const family = extractRouteFamily(pathTemplate, opId)
  assert.ok(family.endsWith('#next-action'), family)
  const { call, prompts } = rankingCaller([family])
  const ranked = await triageSeededSurface(f.rt, call, seeded)
  assert.ok(prompts[0]!.includes(family), 'next-action family offered to the model')
  assert.equal(ranked.familyPriorityRanks.get(family), 0)
  const packet = ranked.packets.find(p => p.ops.some(o => o.opId === opId))!
  assert.equal(packet.ops[0]!.opId, opId, 'model-ranked Server Action family heads its packet')
})
