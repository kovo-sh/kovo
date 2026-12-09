import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import type {
  RuntimeLlmPort,
  RuntimeLlmResponse,
  RuntimeLlmToolCall,
} from '../src/server/app/kovo-scan-runtime-adapter.ts'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  runWorkerSession,
  workerTools,
} from '../src/server/experiments/coding-swarm-high-coord/escalation-swarm.ts'
import type { SwarmContext } from '../src/server/experiments/coding-swarm-high-coord/escalation-swarm.ts'
import {
  EscalationBoard,
  LeadPlanner,
} from '../src/server/experiments/coding-swarm-high-coord/lead-planner.ts'
import type { HighCoordRuntime } from '../src/server/experiments/coding-swarm-high-coord/lead-planner.ts'
import { hasStaticAssetExtension } from '../src/server/core/discovery/harvest-route-class.ts'
import {
  FamilyAwareLeadQueue,
  leadFamilyOf,
  prioritizeSurface,
  takeFamilyDiverse,
} from '../src/server/experiments/coding-swarm-high-coord/surface-priority.ts'

const TARGET = 'http://127.0.0.1:9/'
const spillDirs: string[] = []
after(() => {
  for (const d of spillDirs) rmSync(d, { recursive: true, force: true })
})

let seq = 0
const tc = (name: string, args: Record<string, unknown> | string): RuntimeLlmToolCall => ({
  id: `call_${(seq += 1)}`,
  type: 'function',
  function: { name, arguments: typeof args === 'string' ? args : JSON.stringify(args) },
})

const reply = (toolCalls: RuntimeLlmToolCall[], text = ''): RuntimeLlmResponse => ({
  text,
  toolCalls,
  finishReason: toolCalls.length > 0 ? 'tool_calls' : 'stop',
  usage: { inputTokens: 100, cachedInputTokens: 0, outputTokens: 10, costUsd: 0 },
  model: 'mock/flash',
})

/** Port replaying one scripted response per call, then a text-only stop. */
function scriptedPort(turns: RuntimeLlmToolCall[][]): RuntimeLlmPort & { seen: string[][] } {
  let i = 0
  const seen: string[][] = []
  return {
    model: 'mock/flash',
    calls: () => i,
    spendUsd: () => 0,
    seen,
    async complete(req) {
      seen.push(req.messages.filter(m => m.role === 'tool').map(m => m.content ?? ''))
      const t = turns[i]
      i += 1
      return reply(t ?? [], t ? '' : 'done')
    },
  }
}

/** Kernel whose proof-script verdict is keyed by `script` (`ok:<receipt>`, `ok-noreceipt`, else rejected). */
function harness(llm: RuntimeLlmPort) {
  const counters: Record<string, number> = {}
  const sent: string[] = []
  const rt = {
    allowedOrigins: [new URL(TARGET).origin],
    personas: [
      { id: 'alice', tenant: 't1', role: 'member', authenticated: true },
      { id: 'bob', tenant: 't2', role: 'member', authenticated: true },
    ],
    llm,
    broker: {
      async send(persona: string) {
        sent.push(persona)
        return { status: 200, headers: {}, body: '{}' }
      },
      factLogCount: () => 0,
    },
    kernel: {
      async prove(input: { oracle: string }) {
        return { confirmed: false, oracle: input.oracle, reasonCode: 'no_evidence' }
      },
      async runProofScript(input: { oracle: string; script: string }): Promise<ProofScriptOutcome> {
        if (input.script === 'ok-noreceipt')
          return { confirmed: true, oracle: input.oracle, round: 2 }
        if (input.script.startsWith('ok:')) {
          return {
            confirmed: true,
            oracle: input.oracle,
            round: 2,
            receiptId: input.script.slice(3),
          }
        }
        return {
          confirmed: false,
          oracle: input.oracle,
          round: 1,
          failedStage: 'control_premise',
          reasonCode: 'victim_persona_not_bound',
        }
      },
    },
    vault: { listTemplates: () => [], roleDenialCount: () => 0 },
    browser: { navigate: async () => ({ status: 200 }) },
    repo: null,
    telemetry: {
      recordCounter: (name: string, delta = 1) =>
        void (counters[name] = (counters[name] ?? 0) + delta),
      spendUsd: () => 0,
      elapsedSec: () => 1,
    },
    surface: { read: () => null },
  } as unknown as HighCoordRuntime
  const spillDir = mkdtempSync(join(tmpdir(), 'kovo-high-coord-scoring-'))
  spillDirs.push(spillDir)
  const board = new EscalationBoard()
  const ctx: SwarmContext = {
    rt,
    board,
    target: TARGET,
    budgetUsd: 5,
    contextWindow: 1_000_000,
    toolOutputMaxBytes: 64_000,
    briefMaxBytes: 32_000,
    spillDir,
    planner: null,
    turns: 0,
    spillSeq: 0,
    sends: 0,
    sends2xx: 0,
    sessions: 0,
    budgetExhausted: false,
    ok2xxOps: new Set(),
    confirmedByOracle: {},
    recorded: new Map(),
    checkpoints: new Map(),
  }
  const lead = (path = '/api/docs/{id}') =>
    board.addLead({ oracle: 'tenancy_canary', method: 'GET', pathTemplate: path, brief: 'b' })
  return { ctx, board, counters, sent, lead }
}

const script = (s: string) => tc('run_proof_script', { oracle: 'tenancy_canary', script: s })

describe('coding-swarm-high-coord receipt-deduped scoring', () => {
  it('never scores a receipt-less confirmation (fail closed, recorded as a rejection)', async () => {
    const h = harness(scriptedPort([[script('ok-noreceipt')]]))
    const l = h.lead()
    await runWorkerSession(h.ctx, l, workerTools(h.ctx))
    assert.deepEqual(h.ctx.confirmedByOracle, {})
    assert.notEqual(l.status, 'confirmed')
    assert.equal(h.board.confirmed.length, 0)
    assert.equal(h.counters['coding_swarm_high_coord.confirmed_without_receipt'], 1)
    assert.equal(l.rejections.at(-1)?.reasonCode, 'confirmed_without_receipt')
  })

  it('scores each receipt at most once run-wide, including floor receipts', async () => {
    const turns = [[script('ok:rcpt-floor')], [], [script('ok:rcpt-a')], [script('ok:rcpt-a')], []]
    const h = harness(scriptedPort(turns))
    h.board.recordFloorConfirmations([
      {
        opId: 'GET /api/x',
        oracle: 'tenancy_canary',
        receiptId: 'rcpt-floor',
        personas: ['alice'],
      },
    ])
    const tools = workerTools(h.ctx)
    const first = h.lead('/a')
    await runWorkerSession(h.ctx, first, tools)
    assert.notEqual(first.status, 'confirmed', 'a floor receipt never re-scores')
    const second = h.lead('/b')
    assert.equal((await runWorkerSession(h.ctx, second, tools)).kind, 'confirmed')
    const third = h.lead('/c')
    await runWorkerSession(h.ctx, third, tools)
    assert.notEqual(third.status, 'confirmed', 'a worker receipt never re-scores')
    assert.deepEqual(h.ctx.confirmedByOracle, { tenancy_canary: 1 })
    assert.equal(h.counters['coding_swarm_high_coord.duplicate_receipt'], 2)
  })

  it('two confirmations of one lead in one turn score once', async () => {
    const h = harness(scriptedPort([[script('ok:r1'), script('ok:r2')]]))
    const out = await runWorkerSession(h.ctx, h.lead(), workerTools(h.ctx))
    assert.equal(out.kind, 'confirmed')
    assert.deepEqual(h.ctx.confirmedByOracle, { tenancy_canary: 1 })
  })

  it('an earlier escalation + rejection in the same turn cannot re-open a confirmed lead', async () => {
    for (const order of ['escalate-first', 'confirm-first'] as const) {
      const esc = tc('escalate', { note: 'stuck' })
      const calls =
        order === 'escalate-first'
          ? [esc, script('rejected-1'), script('ok:r-same-turn')]
          : [script('ok:r-same-turn'), esc, script('rejected-1')]
      const h = harness(scriptedPort([calls]))
      const l = h.lead()
      const out = await runWorkerSession(h.ctx, l, workerTools(h.ctx))
      assert.equal(out.kind, 'confirmed', order)
      assert.equal(l.status, 'confirmed', order)
      assert.deepEqual(h.ctx.confirmedByOracle, { tenancy_canary: 1 }, order)
    }
  })

  it('rejects an unknown http_request persona with the valid persona list and never sends', async () => {
    const port = scriptedPort([
      [
        tc('http_request', { persona: 'mallory', method: 'GET', path: '/api/docs/1' }),
        tc('http_request', { persona: 'anonymous', method: 'GET', path: '/api/docs/1' }),
      ],
    ])
    const h = harness(port)
    await runWorkerSession(h.ctx, h.lead(), workerTools(h.ctx))
    const err = JSON.parse(port.seen[1]![0]!) as Record<string, unknown>
    assert.equal(err.error, 'tool_error')
    assert.equal(err.code, 'unknown_persona')
    assert.deepEqual(err.validPersonas, ['alice', 'bob', 'anonymous'])
    assert.deepEqual(h.sent, ['anonymous'], 'only the valid persona reached the broker')
    assert.equal(h.counters['coding_swarm_high_coord.tool.unknown_persona'], 1)
  })
})

describe('coding-swarm-high-coord LeadPlanner.diagnose', () => {
  it('malformed refine_lead JSON returns a structured tool_error instead of crashing', async () => {
    const h = harness(scriptedPort([]))
    const l = h.lead()
    const messagesSeen: string[] = []
    const planner = new LeadPlanner(
      h.ctx.rt,
      h.board,
      async messages => {
        for (const m of messages) if (m.role === 'tool') messagesSeen.push(m.content ?? '')
        return reply([tc('refine_lead', '{"leadId": "lead-1", "action": "ret')])
      },
      [],
      { contextWindow: 1_000_000, toolOutputMaxBytes: 64_000 },
      async messages => {
        for (const m of messages) if (m.role === 'tool') messagesSeen.push(m.content ?? '')
      },
    )
    const ref = await planner.diagnose({
      leadId: l.id,
      revision: 0,
      cause: 'worker_requested',
      history: [],
      workerNote: 'n',
    })
    assert.deepEqual(ref, { action: 'abandon', reason: 'coordinator_refinement_args_invalid' })
    const toolErr = messagesSeen
      .map(c => JSON.parse(c) as Record<string, unknown>)
      .find(c => c.error === 'tool_error')
    assert.equal(toolErr?.tool, 'refine_lead')
    assert.equal(h.counters['coding_swarm_high_coord.coordinator.tool_errors'], 1)
  })
})

/** Multi-version API surface in crawl order: v1 first, then a large v2 + auth block and build chunks. */
function multiVersionSurface(): { method: string; pathTemplate: string }[] {
  const out: { method: string; pathTemplate: string }[] = []
  for (const r of ['items', 'entries', 'action-classes']) {
    out.push({ method: 'GET', pathTemplate: `/api/v1/management/${r}` })
    out.push({ method: 'POST', pathTemplate: `/api/v1/management/${r}` })
    out.push({ method: 'GET', pathTemplate: `/api/v1/management/${r}/[${r}Id]` })
    out.push({ method: 'PUT', pathTemplate: `/api/v1/management/${r}/[${r}Id]` })
    out.push({ method: 'DELETE', pathTemplate: `/api/v1/management/${r}/:id` })
  }
  const v2 = ['contacts', 'responses', 'webhooks', 'roles', 'teams', 'projects', 'members', 'tags']
  for (const r of v2) {
    out.push({ method: 'GET', pathTemplate: `/api/v2/management/${r}` })
    out.push({ method: 'POST', pathTemplate: `/api/v2/management/${r}` })
    out.push({ method: 'GET', pathTemplate: `/api/v2/management/${r}/{id}` })
    out.push({ method: 'PUT', pathTemplate: `/api/v2/management/${r}/{id}` })
    out.push({ method: 'DELETE', pathTemplate: `/api/v2/management/${r}/{id}` })
  }
  for (let i = 0; i < 10; i += 1) {
    out.push({ method: 'GET', pathTemplate: `/api/auth/provider-${i}/callback` })
    out.push({ method: 'POST', pathTemplate: `/api/auth/provider-${i}/signin` })
  }
  for (let i = 0; i < 20; i += 1) {
    const ext = ['js', 'css', 'woff2', 'js'][i % 4]
    const path = i % 2 ? `/_next/static/chunks/c${i}.${ext}` : `/static/media/m${i}.${ext}`
    out.push({ method: 'GET', pathTemplate: path })
  }
  return out
}

const nsOf = (p: string): string =>
  p.startsWith('/api/v1/') ? 'v1' : p.startsWith('/api/v2/') ? 'v2' : 'other'
const familyOf = (p: string): string => p.split('/').slice(0, 5).join('/')
const isBareRead = (t: { method: string; pathTemplate: string }): boolean =>
  t.method === 'GET' && !/[[{:]/.test(t.pathTemplate)

describe('coding-swarm-high-coord surface prioritization', () => {
  it('drops static build assets via the shared structural classifier (same verdict as every engine)', () => {
    const paths = [
      '/_next/static/chunks/app-1a2b.js',
      '/_next/static/css/main.css',
      '/_next/image?url=%2Flogo.png&w=64',
      '/assets/fonts/inter.woff2',
      '/assets/42',
      '/static/js/bundle.mjs.map',
      '/app/api/v1/items/[id]/route.ts',
      '/api/v1/items/[id]',
      '/api/v1/exports/report.js',
      '/dashboard',
    ]
    const kept = prioritizeSurface(paths.map(pathTemplate => ({ method: 'GET', pathTemplate })))
    assert.deepEqual(
      new Set(kept.map(t => t.pathTemplate)),
      new Set(paths.filter(p => !hasStaticAssetExtension(p))),
    )
    assert.deepEqual(
      new Set(kept.map(t => t.pathTemplate)),
      new Set([
        '/_next/image?url=%2Flogo.png&w=64',
        '/assets/42',
        '/app/api/v1/items/[id]/route.ts',
        '/api/v1/items/[id]',
        '/dashboard',
      ]),
    )
  })

  it('tiers routes structurally: versioned or nested paths ahead of bare single-segment routes', () => {
    const ranked = prioritizeSurface([
      { method: 'GET', pathTemplate: '/dashboard' },
      { method: 'POST', pathTemplate: '/login' },
      { method: 'GET', pathTemplate: '/rest/things' },
      { method: 'GET', pathTemplate: '/svc/v3/things/{id}' },
      { method: 'GET', pathTemplate: '/zz/things/{id}' },
    ]).map(t => `${t.method} ${t.pathTemplate}`)
    assert.deepEqual(ranked, [
      'GET /svc/v3/things/{id}',
      'GET /zz/things/{id}',
      'GET /rest/things',
      'POST /login',
      'GET /dashboard',
    ])
  })

  it('interleaves v1 and v2 across families with object / mutating API routes first', () => {
    const surface = multiVersionSurface()
    assert.equal(surface.length, 95)
    const ranked = prioritizeSurface(surface)
    assert.equal(ranked.length, 75, 'only the 20 static chunks are dropped')
    assert.ok(
      ranked.every(
        t => !t.pathTemplate.startsWith('/_next/') && !t.pathTemplate.startsWith('/static/'),
      ),
    )
    // The first round-robin pass reaches every API namespace: v1 is never starved by the larger v2 / auth blocks.
    const head = ranked.slice(0, 3).map(t => nsOf(t.pathTemplate))
    assert.deepEqual(new Set(head), new Set(['v1', 'v2', 'other']))
    // Consecutive picks inside one namespace rotate resource families.
    const v1Head = ranked.filter(t => nsOf(t.pathTemplate) === 'v1').slice(0, 3)
    assert.equal(new Set(v1Head.map(t => familyOf(t.pathTemplate))).size, 3)
    const v2Head = ranked.filter(t => nsOf(t.pathTemplate) === 'v2').slice(0, 8)
    assert.equal(new Set(v2Head.map(t => familyOf(t.pathTemplate))).size, 8)
    // Every object-scoped / mutating API route precedes every bare collection read.
    const firstBare = ranked.findIndex(isBareRead)
    assert.ok(firstBare > 0)
    assert.ok(ranked.slice(firstBare).every(isBareRead))
  })

  it('LeadPlanner decomposition digest keeps v1 and drops build chunks under truncation', async () => {
    const h = harness(scriptedPort([]))
    let opening = ''
    const planner = new LeadPlanner(
      h.ctx.rt,
      h.board,
      async messages => {
        opening ||= messages.find(m => m.role === 'user')?.content ?? ''
        return reply([tc('emit_plan', { leads: [] })])
      },
      [],
      { contextWindow: 8_000, toolOutputMaxBytes: 64_000 },
      async () => {},
    )
    await planner.decompose(multiVersionSurface())
    const digest = opening.split('WIRE TEMPLATES:')[1]!.split('OPEN LEADS:')[0]!
    assert.ok((h.counters['coding_swarm_high_coord.coordinator.omitted.templates'] ?? 0) > 0)
    assert.ok(!digest.includes('_next') && !digest.includes('/static/'))
    assert.ok(digest.includes('/api/v1/management/'), 'v1 survives the byte-bounded digest')
    assert.ok(digest.includes('/api/v2/management/'))
  })

  it('worker claims prefer a resource family no active session is probing', async () => {
    const h = harness(scriptedPort([]))
    for (const p of ['/api/v2/a/{id}', '/api/v2/a', '/api/v2/a/{key}', '/api/v1/b/{id}']) h.lead(p)
    const queue = new FamilyAwareLeadQueue(h.board)
    const first = queue.claim()!
    let release!: () => void
    const running = queue.run(first, () => new Promise<void>(r => void (release = r)))
    assert.equal(first.pathTemplate, '/api/v2/a/{id}')
    assert.equal(queue.claim()?.pathTemplate, '/api/v1/b/{id}', 'idle family wins over host order')
    assert.equal(
      queue.claim()?.pathTemplate,
      '/api/v2/a',
      'falls back to host order when all are busy',
    )
    release()
    await running
    assert.equal(queue.claim()?.pathTemplate, '/api/v2/a/{key}')
    assert.equal(queue.claim(), undefined)
  })

  it('a Server Action on a busy page path is its own load bucket, matching its rank family', async () => {
    // Seam R5 regression: ranks key opId-aware families, so the load bucket must too. An active page lead used to
    // mark the same-path Server Action busy and hand the claim to a lower-ranked unrelated route.
    const h = harness(scriptedPort([]))
    const page = h.lead('/dashboard')
    const action = h.board.addLead({
      oracle: 'tenancy_canary',
      method: 'POST',
      pathTemplate: '/dashboard',
      opId: 'next-action:00ab',
      brief: 'b',
    })
    const other = h.lead('/zz/other/{id}')
    assert.notEqual(
      leadFamilyOf(action),
      leadFamilyOf(page),
      'action family is not the page family',
    )
    const ranks = new Map([
      [leadFamilyOf(page), 0],
      [leadFamilyOf(action), 1],
      [leadFamilyOf(other), 2],
    ])
    const queue = new FamilyAwareLeadQueue(h.board, ranks)
    const first = queue.claim()!
    assert.equal(first.id, page.id)
    let release!: () => void
    const running = queue.run(first, () => new Promise<void>(r => void (release = r)))
    assert.equal(
      queue.claim()?.id,
      action.id,
      'rank-1 action beats rank-2 route while the page is busy',
    )
    assert.equal(queue.claim()?.id, other.id)
    release()
    await running
  })
})

describe('coding-swarm-high-coord model route-family triage ordering', () => {
  const opsOf = (ts: readonly { method: string; pathTemplate: string }[]): string[] =>
    ts.map(t => `${t.method} ${t.pathTemplate}`)
  const SURFACE = [
    { method: 'GET', pathTemplate: '/dashboard' },
    { method: 'GET', pathTemplate: '/_next/static/chunks/app-1a2b.js' },
    { method: 'GET', pathTemplate: '/rest/things' },
    { method: 'GET', pathTemplate: '/svc/v3/things/{id}' },
    { method: 'POST', pathTemplate: '/zz/orders' },
    { method: 'GET', pathTemplate: '/zz/orders/{id}' },
  ]

  it('orders model-ranked families first (ahead of structural tiers) and still drops static assets', () => {
    // Rank keys are the shared `extractRouteFamily` strings the triage catalog uses.
    const ranks = new Map([
      ['/dashboard', 0],
      ['/zz/orders', 1],
      ['/_next/static/chunks/app-1a2b.js', 2],
    ])
    assert.deepEqual(opsOf(prioritizeSurface(SURFACE, ranks)), [
      'GET /dashboard',
      // Same family, same rank: the structural order (object-scoped / mutating tier) breaks the tie.
      'POST /zz/orders',
      'GET /zz/orders/{id}',
      // Families the triage did not rank follow every ranked one, in structural order.
      'GET /svc/v3/things/{id}',
      'GET /rest/things',
    ])
  })

  it('falls back to the structural order when the ranking is empty (`--no-llm` / triage fallback)', () => {
    assert.deepEqual(prioritizeSurface(SURFACE, new Map()), prioritizeSurface(SURFACE))
    assert.equal(opsOf(prioritizeSurface(SURFACE))[0], 'GET /svc/v3/things/{id}')
  })

  it('projection spreads one wave across families even under a rank-major queue', () => {
    const queue = prioritizeSurface(
      [
        { method: 'GET', pathTemplate: '/api/v1/a/{id}' },
        { method: 'DELETE', pathTemplate: '/api/v1/a/{id}' },
        { method: 'GET', pathTemplate: '/api/v1/b/{id}' },
      ],
      new Map([
        ['/api/v1/a', 0],
        ['/api/v1/b', 1],
      ]),
    )
    const busy = new Set<string>()
    const wave = [takeFamilyDiverse(queue, busy)!]
    busy.add(leadFamilyOf(wave[0]!))
    wave.push(takeFamilyDiverse(queue, busy)!)
    assert.deepEqual(
      wave.map(t => t.pathTemplate),
      ['/api/v1/a/{id}', '/api/v1/b/{id}'],
      'the second slot goes to the idle family, not the top family again',
    )
    busy.add(leadFamilyOf(wave[1]!))
    assert.equal(takeFamilyDiverse(queue, busy)?.method, 'DELETE', 'all busy: earliest route')
    assert.equal(takeFamilyDiverse(queue, busy), undefined)
  })

  it('worker claims take the best-ranked idle family, never piling onto a busy ranked family', async () => {
    const h = harness(scriptedPort([]))
    for (const p of ['/api/v1/c/{id}', '/api/v1/a/{id}', '/api/v1/a', '/api/v1/b/{id}']) h.lead(p)
    h.board.familyPriorityRanks = new Map([
      ['/api/v1/a', 0],
      ['/api/v1/b', 1],
    ])
    // Default ranks come from the board (the engine installs the triage result there before any wave).
    const queue = new FamilyAwareLeadQueue(h.board)
    const first = queue.claim()!
    assert.equal(first.pathTemplate, '/api/v1/a/{id}', 'rank 0 beats host order')
    let release!: () => void
    const running = queue.run(first, () => new Promise<void>(r => void (release = r)))
    assert.equal(
      queue.claim()?.pathTemplate,
      '/api/v1/b/{id}',
      'idle rank-1 family beats busy rank 0',
    )
    assert.equal(queue.claim()?.pathTemplate, '/api/v1/c/{id}', 'idle unranked family beats busy')
    release()
    await running
    assert.equal(queue.claim()?.pathTemplate, '/api/v1/a')
    h.board.dispose()
    assert.equal(h.board.familyPriorityRanks.size, 0, 'run-scoped ranking is dropped on dispose')
  })

  it('an empty ranking keeps the host-order claim fallback', () => {
    const h = harness(scriptedPort([]))
    for (const p of ['/api/v1/c/{id}', '/api/v1/a/{id}']) h.lead(p)
    const queue = new FamilyAwareLeadQueue(h.board, new Map())
    assert.equal(queue.claim()?.pathTemplate, '/api/v1/c/{id}')
  })
})
