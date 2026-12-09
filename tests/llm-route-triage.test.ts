import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import {
  HostCompletionGate,
  HostCoverageLedger,
} from '../src/server/core/coverage/host-coverage-ledger.ts'
import {
  applyLlmRouteTriage,
  buildCompactRouteCatalog,
  describeRouteTriage,
  rankRouteFamiliesWithLlm,
  ROUTE_TRIAGE_SYSTEM_PROMPT,
  type RouteTriageCaller,
} from '../src/server/core/coverage/llm-route-triage.ts'
import { extractRouteFamily } from '../src/server/core/coverage/obligation-priority.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import { createSeamLlmPort } from '../src/server/engine/coding-swarm/seam-llm-port.ts'
import type { InvestigatorAction } from '../src/server/engine/tools/index.ts'
import type { V9SeamLlm } from '../src/server/engine/index.ts'
import type { Option7SurfaceTurnRequest } from '../src/server/engine/live-turn-driver.ts'
import {
  attachAssistantOutput,
  markTextOnlySettle,
} from '../src/server/engine/live-transcript-writer.ts'
import type {
  MinimalSwarmRuntime,
  SwarmLlmPort,
  SwarmLlmRequest,
  SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/worker-loop.ts'

const ROUTES = [
  { method: 'GET', pathTemplate: '/api/v1/items', sourceFile: 'api/items.ts' },
  { method: 'POST', pathTemplate: '/api/v1/items', sourceFile: 'api/items.ts' },
  { method: 'DELETE', pathTemplate: '/api/v1/items/[itemId]', sourceFile: 'api/items.ts' },
  { method: 'GET', pathTemplate: '/api/v1/items/42' },
  { method: 'GET', pathTemplate: '/api/v2/items/{id}/exports' },
  { method: 'GET', pathTemplate: '/api/v2/settings' },
  { method: 'GET', pathTemplate: '/_next/static/chunks/main-abc.js' },
  { method: 'GET', pathTemplate: '/static/css/app.css?v=1' },
]
const CATALOG = buildCompactRouteCatalog(ROUTES)
const FAMILIES = CATALOG.map(e => e.family)
const reply =
  (text: string): RouteTriageCaller =>
  async () =>
    text

describe('buildCompactRouteCatalog', () => {
  test('drops static assets, groups by family, and keeps every distinct family across API versions', () => {
    assert.deepEqual(FAMILIES, ['/api/v1/items', '/api/v2/items/exports', '/api/v2/settings'])
    const items = CATALOG[0]!
    assert.equal(items.namespace, '/api/v1')
    assert.deepEqual(items.methods, ['DELETE', 'GET', 'POST'])
    assert.deepEqual(items.samplePaths, [
      '/api/v1/items',
      '/api/v1/items/[itemId]',
      '/api/v1/items/{id}',
    ])
    assert.equal(items.routeCount, 4)
    assert.equal(items.parameterized, true)
    assert.deepEqual(items.sourceFiles, ['api/items.ts'])
    assert.equal(CATALOG[2]!.parameterized, false)
    assert.equal(CATALOG[2]!.sourceFiles, undefined)
  })
})

describe('rankRouteFamiliesWithLlm', () => {
  test('parses bare JSON, ignores unknown families, dedupes, and appends omitted families stably', async () => {
    const r = await rankRouteFamiliesWithLlm({
      catalog: CATALOG,
      callLlm: reply(
        '{"rankedFamilies": ["/api/v2/settings", "/admin/hallucinated", "/api/v2/settings"]}',
      ),
    })
    assert.equal(r.ok, true)
    assert.equal(r.rankedCount, 1)
    assert.equal(r.totalFamilies, 3)
    assert.equal(r.unknownFamilies, 1)
    assert.deepEqual(
      [...r.familyPriorityRanks.entries()],
      [
        ['/api/v2/settings', 0],
        ['/api/v1/items', 1],
        ['/api/v2/items/exports', 2],
      ],
    )
    assert.match(describeRouteTriage(r), /ranked 1\/3 .*\/api\/v2\/settings > \/api\/v1\/items/)
  })

  test('tolerates fenced JSON wrapped in prose', async () => {
    const r = await rankRouteFamiliesWithLlm({
      catalog: CATALOG,
      callLlm: reply(
        'Here is the ranking:\n```json\n{"rankedFamilies": ["/api/v2/items/exports", "/api/v1/items"]}\n```\nDone.',
      ),
    })
    assert.equal(r.ok, true)
    assert.equal(r.rankedCount, 2)
    assert.equal(r.familyPriorityRanks.get('/api/v2/items/exports'), 0)
    assert.equal(r.familyPriorityRanks.get('/api/v2/settings'), 2)
  })

  test('sends one tool-less defensive-QA prompt listing every family', async () => {
    const prompts: { system: string; user: string }[] = []
    await rankRouteFamiliesWithLlm({
      catalog: CATALOG,
      callLlm: async p => {
        prompts.push(p)
        return '{"rankedFamilies": []}'
      },
    })
    assert.equal(prompts.length, 1)
    assert.equal(prompts[0]!.system, ROUTE_TRIAGE_SYSTEM_PROMPT)
    for (const f of FAMILIES) assert.ok(prompts[0]!.user.includes(`${f} |`), f)
    assert.ok(!prompts[0]!.user.includes('.js'), 'static assets never reach the prompt')
  })

  test('fails soft with a structured reason (malformed, empty, all-unknown, thrown, trivial)', async () => {
    const cases: [RouteTriageCaller, string][] = [
      [reply('not json at all'), 'unparseable_response'],
      [reply('{"rankedFamilies": ['), 'unparseable_response'],
      [reply('{"other": 1}'), 'unparseable_response'],
      [reply('{"rankedFamilies": []}'), 'empty_ranking'],
      [reply('{"rankedFamilies": ["/nope"]}'), 'no_valid_families'],
      [
        async () => {
          throw new Error('upstream 503')
        },
        'llm_error',
      ],
    ]
    for (const [callLlm, reason] of cases) {
      const r = await rankRouteFamiliesWithLlm({ catalog: CATALOG, callLlm })
      assert.equal(r.ok, false)
      assert.equal(r.fallbackReason, reason)
      assert.equal(r.familyPriorityRanks.size, 0)
      assert.equal(r.rankedCount, 0)
      assert.equal(r.totalFamilies, 3)
      assert.match(describeRouteTriage(r), new RegExp(`fallback \\(${reason}\\)`))
    }
    let called = false
    const trivial = await rankRouteFamiliesWithLlm({
      catalog: CATALOG.slice(0, 1),
      callLlm: async () => {
        called = true
        return ''
      },
    })
    assert.equal(trivial.skippedReason, 'trivial_catalog')
    assert.equal(called, false)
  })

  test('applyLlmRouteTriage spends no call when the coverage port cannot accept ranks', async () => {
    const counters = new Map<string, number>()
    let calls = 0
    const r = await applyLlmRouteTriage({
      coverage: { frontier: () => ({ pending: [], blocked: [] }) },
      llm: {
        complete: async () => {
          calls += 1
          return { text: '' }
        },
      },
      counter: n => void counters.set(n, (counters.get(n) ?? 0) + 1),
    })
    assert.equal(r, null)
    assert.equal(calls, 0)
    assert.equal(counters.get('route_triage.skipped.no_rank_sink'), 1)
  })
})

// ---- minimal engine wiring --------------------------------------------------------------------------------------

const TARGET = 'http://app.test'
const done = (text: string): SwarmLlmResponse => ({
  text,
  toolCalls: [],
  finishReason: 'stop',
  usage: { inputTokens: 1, cachedInputTokens: 0, outputTokens: 1, costUsd: 0 },
  model: 'mock',
})

function fakeRuntime(llm: SwarmLlmPort, coverage: MinimalSwarmRuntime['coverage']) {
  const counters = new Map<string, number>()
  const rt: MinimalSwarmRuntime = {
    allowedOrigins: [TARGET],
    llm,
    coverage,
    personas: [
      { id: 'alice', authenticated: true },
      { id: 'anonymous', authenticated: false },
    ],
    broker: {
      send: async () => ({ status: 200, headers: {}, body: '{}' }),
      factLogCount: () => 0,
    },
    kernel: {
      prove: async input => ({
        confirmed: false,
        oracle: input.oracle,
        reasonCode: 'insufficient_evidence',
      }),
      listOracles: () => ['bola'],
    },
    vault: { listTemplates: () => [], roleDenialCount: () => 0 },
    browser: { navigate: async () => ({ status: 200 }) },
    repo: null,
    transcript: { recordTurn: () => {}, flush: async () => {} },
    telemetry: {
      recordCounter: (n, d = 1) => void counters.set(n, (counters.get(n) ?? 0) + d),
      spendUsd: () => 0,
      elapsedSec: () => 1,
    },
    surface: { read: () => null },
  }
  return { rt, counters }
}

describe('coding-swarm-minimal runs the 1-call route triage before any worker claim', () => {
  test('lanes start on the model-prioritized families (one worker each)', async () => {
    const ledger = new HostCoverageLedger({
      actors: [{ role: 'alice', authenticated: true }],
      oracleFamiliesFor: () => ['bola'],
      whiteBox: true,
      dynamicDiscovery: false,
    })
    ledger.seedRouteIr(
      TARGET,
      ['alpha', 'bravo', 'charlie', 'delta'].map(f => ({
        method: 'POST',
        pathTemplate: `/api/v1/${f}`,
        sourceFile: `svc/${f}.ts`,
        guardChain: ['session'],
        paramSlots: [],
      })),
    )
    const gate = new HostCompletionGate(ledger)
    const coverage = {
      register: ledger.register.bind(ledger),
      settle: ledger.settle.bind(ledger),
      frontier: () => ledger.frontier(),
      yieldDecision: () => ledger.yieldDecision(),
      requestYieldOrComplete: (id: string) => gate.requestYieldOrComplete(id),
      claimNextObligation: (id: string) => gate.claim(id),
      setFamilyPriorityRanks: gate.setFamilyPriorityRanks.bind(gate),
    }
    const seen: { kind: 'triage' | 'worker'; workerId: string; area: string }[] = []
    const llm: SwarmLlmPort = {
      model: 'mock',
      calls: () => seen.length,
      spendUsd: () => 0,
      async complete(req: SwarmLlmRequest) {
        const system = req.messages.find(m => m.role === 'system')?.content
        if (system === ROUTE_TRIAGE_SYSTEM_PROMPT) {
          seen.push({ kind: 'triage', workerId: '', area: '' })
          return done('```json\n{"rankedFamilies": ["/api/v1/delta", "/api/v1/charlie"]}\n```')
        }
        const user = req.messages.find(m => m.role === 'user')?.content ?? ''
        const workerId = /Worker id: (\S+)/.exec(user)?.[1] ?? '?'
        seen.push({
          kind: 'worker',
          workerId,
          area: /Your area lease: (\S+)/.exec(user)?.[1] ?? '?',
        })
        return done('done')
      },
    }
    const { rt, counters } = fakeRuntime(llm, coverage)
    const saved = process.env.KOVO_WORKER_CONCURRENCY
    process.env.KOVO_WORKER_CONCURRENCY = '2'
    try {
      await codingSwarmEngine.run(rt, { target: TARGET, budgetUsd: 1, maxTurns: 50 })
    } finally {
      if (saved === undefined) delete process.env.KOVO_WORKER_CONCURRENCY
      else process.env.KOVO_WORKER_CONCURRENCY = saved
      gate.dispose()
      ledger.dispose()
    }
    assert.equal(seen.filter(s => s.kind === 'triage').length, 1, 'exactly one triage call')
    assert.equal(seen[0]?.kind, 'triage', 'triage precedes every worker turn')
    const firstArea = new Map<string, string>()
    for (const s of seen)
      if (s.kind === 'worker' && !firstArea.has(s.workerId)) firstArea.set(s.workerId, s.area)
    const laneFamilies = [...firstArea.values()].map(a =>
      extractRouteFamily(/^obligation:[A-Z]+:(\S+)@/.exec(a)?.[1] ?? a, undefined),
    )
    assert.deepEqual(laneFamilies.sort(), ['/api/v1/charlie', '/api/v1/delta'])
    assert.equal(counters.get('coding_swarm_minimal.route_triage.applied'), 1)
    assert.equal(counters.get('coding_swarm_minimal.route_triage.families_ranked'), 2)
    assert.equal(counters.get('coding_swarm_minimal.route_triage.families_total'), 4)
  })
})

// ---- production seam LLM port contract ----------------------------------------------------------------------------

describe('route triage over the production seam LLM port (createSeamLlmPort)', () => {
  test('a triage call is served on its own conversation: applied, zero llm_error fallback', async () => {
    const reqs: Option7SurfaceTurnRequest[] = []
    const ranked = '{"rankedFamilies": ["/api/v1/bravo", "/api/v1/alpha"]}'
    const v9: V9SeamLlm = {
      model: 'seam-model',
      contextWindow: 64_000,
      turnDriver: async req => {
        reqs.push(req)
        const settle = markTextOnlySettle({ tool: 'complete' }) as unknown as InvestigatorAction
        return attachAssistantOutput([settle], { text: ranked })
      },
    }
    const port = createSeamLlmPort(v9, [TARGET])
    const ledger = new HostCoverageLedger({
      actors: [{ role: 'alice', authenticated: true }],
      oracleFamiliesFor: () => ['bola'],
      whiteBox: true,
      dynamicDiscovery: false,
    })
    ledger.seedRouteIr(
      TARGET,
      ['alpha', 'bravo', 'charlie'].map(f => ({
        method: 'POST',
        pathTemplate: `/api/v1/${f}`,
        sourceFile: `svc/${f}.ts`,
        guardChain: ['session'],
        paramSlots: [],
      })),
    )
    const gate = new HostCompletionGate(ledger)
    const counters = new Map<string, number>()
    const coverage = {
      frontier: () => ledger.frontier(),
      setFamilyPriorityRanks: gate.setFamilyPriorityRanks.bind(gate),
    }
    try {
      const r = await applyLlmRouteTriage({
        coverage,
        llm: port,
        counter: (n, d = 1) => void counters.set(n, (counters.get(n) ?? 0) + d),
      })
      assert.equal(r?.ok, true)
      assert.equal(counters.get('route_triage.applied'), 1)
      assert.equal(counters.get('route_triage.fallback.llm_error'), undefined)
      assert.equal(counters.get('route_triage.families_ranked'), 2)
      assert.equal(reqs.length, 1)
      assert.equal(reqs[0]!.branchId, 'route-triage.1', 'the triage owns a one-shot conversation')
      assert.equal(reqs[0]!.turn, 0)
      assert.deepEqual(reqs[0]!.toolNames, [], 'tool-less')
      // A conversation-less one-shot request is auto-scoped to a fresh ephemeral branch (never a throw).
      await port.complete({ messages: [{ role: 'user', content: 'one-shot' }] })
      await port.complete({ messages: [{ role: 'user', content: 'one-shot' }] })
      assert.deepEqual(
        reqs.slice(1).map(q => [q.branchId, q.turn]),
        [
          ['ephemeral.1', 0],
          ['ephemeral.2', 0],
        ],
      )
      assert.equal(port.calls(), 3)
    } finally {
      gate.dispose()
      ledger.dispose()
    }
  })
})
