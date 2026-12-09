import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import {
  HostCompletionGate,
  HostCoverageLedger,
} from '../src/server/core/coverage/host-coverage-ledger.ts'
import {
  acceptsFamilyRanks,
  buildCompactRouteCatalog,
  createRouteTriageCallerFromSwarmLlm,
  rankRouteFamiliesWithLlm,
  ROUTE_TRIAGE_SYSTEM_PROMPT,
  type RouteTriageCaller,
} from '../src/server/core/coverage/llm-route-triage.ts'
import { createSeamLlmPort } from '../src/server/engine/coding-swarm/seam-llm-port.ts'
import type { InvestigatorAction } from '../src/server/engine/tools/index.ts'
import type { V9SeamLlm } from '../src/server/engine/index.ts'
import type { Option7SurfaceTurnRequest } from '../src/server/engine/live-turn-driver.ts'
import {
  attachAssistantOutput,
  markTextOnlySettle,
} from '../src/server/engine/live-transcript-writer.ts'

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

  test('acceptsFamilyRanks only admits a coverage port that can install a ranking', () => {
    const ledger = new HostCoverageLedger({
      actors: [{ role: 'alice', authenticated: true }],
      oracleFamiliesFor: () => ['bola'],
      whiteBox: true,
      dynamicDiscovery: false,
    })
    const gate = new HostCompletionGate(ledger)
    try {
      assert.equal(acceptsFamilyRanks({ frontier: () => ({ pending: [], blocked: [] }) }), false)
      assert.equal(acceptsFamilyRanks({ setFamilyPriorityRanks: 'not-a-function' }), false)
      assert.equal(acceptsFamilyRanks(gate), true)
    } finally {
      gate.dispose()
      ledger.dispose()
    }
  })
})

const TARGET = 'http://app.test'

// ---- production seam LLM port contract ----------------------------------------------------------------------------

describe('route triage over the production seam LLM port (createSeamLlmPort)', () => {
  test('a triage call is served on its own conversation, ranks cleanly, and reorders the gate claims', async () => {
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
    try {
      const { pending, blocked } = ledger.frontier()
      const r = await rankRouteFamiliesWithLlm({
        catalog: buildCompactRouteCatalog([...pending, ...blocked]),
        callLlm: createRouteTriageCallerFromSwarmLlm(port),
      })
      assert.equal(r.ok, true)
      assert.equal(r.fallbackReason, undefined, 'zero llm_error fallback')
      assert.equal(r.rankedCount, 2)
      assert.equal(r.totalFamilies, 3)
      gate.setFamilyPriorityRanks(r.familyPriorityRanks)
      const claimed = ['w1', 'w2', 'w3'].map(id => {
        const work = gate.claim(id)
        return work?.kind === 'obligation' ? work.obligation.pathTemplate : work?.kind
      })
      assert.deepEqual(claimed, ['/api/v1/bravo', '/api/v1/alpha', '/api/v1/charlie'])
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
