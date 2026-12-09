/**
 * Surface starvation guard (route triage input): repo-discovered operations (route IR REST routes + statically extracted Server
 * Actions) and black-box Server Action edges reach every engine's route triage, not only the bootstrap wire templates.
 *   (a) the coverage binding seeds route-IR Server Actions on their full `opKey` path (`<page>#action:<export>`), never
 *       collapsed onto a bare page POST, and a live `Next-Action` attempt settles on its `#next-action:<id>` obligation;
 *   (b) the response frontier extractor binds every Server Action edge to its response origin + page template;
 *   (c) `readCodingSurface`, `coding-swarm-high-coord`, and `coding-swarm-accelerated` all rank > 4 route families
 *       (incl. the frontier's `next-action:<id>` op) when the vault holds only four bootstrap login templates.
 * Hermetic (temp `/surface/` dir, in-memory runtime), < 5s.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'

import type {
  RuntimeLlmPort,
  RuntimeLlmResponse,
  RuntimeLlmToolCall,
} from '../src/server/app/kovo-scan-runtime-adapter.ts'
import { readCodingSurface } from '../src/server/app/coding-surface-projector.ts'
import {
  buildCompactRouteCatalog,
  ROUTE_TRIAGE_SYSTEM_PROMPT,
} from '../src/server/core/coverage/llm-route-triage.ts'
import type {
  KovoScanRuntime,
  RuntimeWireTemplate,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { normalizeRouteTemplate } from '../src/server/core/url/route-template.ts'
import { extractResponseDiscoveryEdges } from '../src/server/discovery/blackbox/response-frontier-extractor.ts'
import {
  coverageFrontierTemplates,
  createRuntimeCoverageBinding,
} from '../src/server/engine/runtime-coverage-binding.ts'
import '../src/server/experiments/coding-swarm-high-coord/index.ts'
import {
  seedSurface,
  triageSeededSurface,
  type SeederRuntime,
} from '../src/server/experiments/coding-swarm-accelerated/surface-seeder.ts'
import type { HighCoordRuntime } from '../src/server/experiments/coding-swarm-high-coord/lead-planner.ts'
import { resolveExperimentEngine } from '../src/server/experiments/registry.ts'
import type { HostExchangeFact, HostFactLog } from '../src/server/host-fact-log.ts'

const ORIGIN = 'http://127.0.0.1:9'
const TARGET = `${ORIGIN}/`
const SCHEMA = 'kovo-coding-surface/v1'
const SETTINGS = '/environments/:environmentId/settings'
const ACTION_ID = '7f'.repeat(20)
const LIVE_PAGE = '/environments/env1/settings'

/** The four bootstrap login templates the vault holds before any repo-discovered surface is merged. */
const BOOTSTRAP: readonly RuntimeWireTemplate[] = [
  { method: 'GET', pathTemplate: '/' },
  { method: 'GET', pathTemplate: '/api/auth/csrf' },
  { method: 'POST', pathTemplate: '/api/auth/callback/credentials' },
  { method: 'GET', pathTemplate: '/api/v2/management/contacts' },
]

const rec = (opKey: string, method: string, pathTemplate: string) => ({
  opKey,
  protocol: opKey.slice(0, opKey.indexOf(':')),
  framework: 'fixture',
  method,
  pathTemplate,
  sourceFile: 'app/routes.ts',
  line: 1,
  guardChain: [],
  provenance: 'proven',
})
const ROUTE_IR = [
  rec('http:GET /', 'GET', '/'),
  rec('http:GET /api/v1/projects', 'GET', '/api/v1/projects'),
  rec('http:GET /api/v1/widgets/:widgetId', 'GET', '/api/v1/widgets/:widgetId'),
  rec('http:DELETE /api/v1/webhooks/:webhookId', 'DELETE', '/api/v1/webhooks/:webhookId'),
  rec('http:PUT /api/v1/teams/:teamId/members', 'PUT', '/api/v1/teams/:teamId/members'),
  rec(`server_action:POST ${SETTINGS}#action:updateWidgetAction`, 'POST', SETTINGS),
  rec(`server_action:POST ${SETTINGS}#action:deleteWidgetAction`, 'POST', SETTINGS),
  rec('server_action:POST /#action:createTeamAction', 'POST', '/'),
]

const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

/** A projected accelerated white-box `/surface/` dir: 4 bootstrap wire templates + the repo route IR. */
function surfaceDir(): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-surface-frontier-'))
  dirs.push(dir)
  const write = (name: string, doc: object) =>
    writeFileSync(join(dir, name), JSON.stringify({ schema: SCHEMA, ...doc }))
  write('target.json', {
    mode: 'accelerated',
    repoMounted: true,
    priorityHints: { gitPriorityHints: null, ghsaVariantLeads: null },
  })
  write('wire-templates.json', {
    templates: BOOTSTRAP.map(t => ({ ...t, sources: ['captured'], personas2xx: [] })),
  })
  write('role-denials.json', { pairs: [] })
  write('route-sink-map.json', {
    routes: [],
    stacks: {},
    truncated: false,
    depthTruncatedDirs: 0,
    oversizeSkipped: 0,
    unreadableDirs: 0,
    unreadableFiles: 0,
  })
  write('route-ir.json', { records: ROUTE_IR })
  write('sink-hypotheses.json', { hypotheses: [] })
  return dir
}

const SETTINGS_HTML = `<form action=""><input type="hidden" name="$ACTION_ID_${ACTION_ID}"></form>`

/** Real coverage binding seeded from the projection, plus one live page response revealing a Server Action id. */
function seededCoverage(
  dir: string,
  facts: Readonly<Record<string, Partial<HostExchangeFact>>> = {},
) {
  const counters: Record<string, number> = {}
  const factLog = {
    getExchange: (id: string) => facts[id],
    orderedExchanges: () => [],
  } as unknown as HostFactLog
  const binding = createRuntimeCoverageBinding({
    origin: ORIGIN,
    personas: [{ id: 'anonymous', authenticated: false }],
    whiteBox: true,
    factLog,
    bump: (name, delta = 1) => void (counters[name] = (counters[name] ?? 0) + delta),
  })
  binding.seedFromProjection({ dir, routeIr: {}, sourceModules: null }, { templates: [] })
  binding.observeExchange({
    url: `${ORIGIN}${LIVE_PAGE}`,
    method: 'GET',
    status: 200,
    headers: { 'content-type': 'text/html' },
    body: SETTINGS_HTML,
  })
  after(() => binding.dispose())
  return { binding, counters }
}

const livePage = normalizeRouteTemplate(LIVE_PAGE)
const actionPath = `${livePage}#next-action:${ACTION_ID}`

describe('surface frontier operation parity', () => {
  it('(a) route-IR Server Actions keep their opKey identity; a Next-Action attempt settles its keyed obligation', () => {
    const attempt: Partial<HostExchangeFact> = {
      url: `${ORIGIN}${LIVE_PAGE}`,
      origin: ORIGIN,
      method: 'POST',
      requestHeaders: { 'Next-Action': ACTION_ID.toUpperCase(), 'content-type': 'text/plain' },
      rawRequestBody: '[]',
      actor: 'anonymous',
    }
    const { binding } = seededCoverage(surfaceDir(), { 'ex-1': attempt })
    const posts = () =>
      binding.port
        .exportSnapshot()
        .obligations.filter(o => o.method === 'POST')
        .map(o => o.pathTemplate)
    const seeded = posts()
    for (const path of [
      `${SETTINGS}#action:updateWidgetAction`,
      `${SETTINGS}#action:deleteWidgetAction`,
      '/#action:createTeamAction',
      actionPath,
    ])
      assert.ok(seeded.includes(path), `obligation seeded on ${path}`)
    assert.ok(!seeded.includes('/'), 'no Server Action collapsed onto a bare root POST')
    assert.ok(!seeded.includes(SETTINGS), 'no Server Action collapsed onto a bare page POST')

    binding.observeProofScript(
      {
        confirmed: false,
        oracle: 'cross_tenant_write',
        round: 1,
        failedStage: 'x',
        reasonCode: 'no_diff',
      },
      'ex-1',
    )
    const settled = binding.port.exportSnapshot().obligations.filter(o => o.attempts > 0)
    assert.deepEqual(
      settled.map(o => o.pathTemplate),
      [actionPath],
      'the attempt settles the #next-action obligation (no bare page POST minted)',
    )
  })

  it('(b) Server Action edges carry the response origin and page template', () => {
    const edges = extractResponseDiscoveryEdges({
      url: `${ORIGIN}${LIVE_PAGE}?tab=general`,
      method: 'GET',
      status: 200,
      headers: { 'content-type': 'text/html' },
      body: SETTINGS_HTML,
    })
    const action = edges.find(e => e.kind === 'next_action')
    assert.ok(action, 'the action id is mined')
    assert.equal(action.origin, ORIGIN)
    assert.equal(action.pathTemplate, actionPath)
    assert.equal(action.method, 'POST')
    assert.equal(action.label, ACTION_ID)
  })

  it('(c1) readCodingSurface merges route-IR operations (opKey kept, deduped against the wire)', () => {
    const snap = readCodingSurface(surfaceDir())
    const ids = snap.templates.map(t => t.opId ?? `${t.method} ${t.pathTemplate}`)
    assert.equal(new Set(ids).size, ids.length, 'one row per operation')
    assert.equal(
      ids.filter(id => id === 'GET /').length,
      1,
      'route-IR root deduped against the wire',
    )
    assert.ok(ids.includes(`POST ${SETTINGS}#action:updateWidgetAction`))
    assert.ok(ids.includes(`POST ${SETTINGS}#action:deleteWidgetAction`))
    assert.ok(ids.includes('DELETE /api/v1/webhooks/:webhookId'))
    const staticRows = snap.templates.filter(t => t.sources.length === 0)
    assert.equal(staticRows.length, ROUTE_IR.length - 1, 'static rows never claim live provenance')
    assert.ok(buildCompactRouteCatalog(snap.templates).length > BOOTSTRAP.length)
  })

  it('(c2) coding-swarm-high-coord triages the merged surface + coverage frontier (> 4 families)', async () => {
    const dir = surfaceDir()
    const { binding } = seededCoverage(dir)
    const triagePrompts: string[] = []
    let spend = 0
    let seq = 0
    const respond = (calls: RuntimeLlmToolCall[], text = ''): RuntimeLlmResponse => ({
      text,
      toolCalls: calls,
      finishReason: calls.length > 0 ? 'tool_calls' : 'stop',
      usage: { inputTokens: 100, cachedInputTokens: 0, outputTokens: 10, costUsd: 0.001 },
      model: 'mock/flash',
    })
    const call = (name: string, args: object): RuntimeLlmToolCall => ({
      id: `call_${(seq += 1)}`,
      type: 'function',
      function: { name, arguments: JSON.stringify(args) },
    })
    const llm: RuntimeLlmPort = {
      model: 'mock/flash',
      calls: () => seq,
      spendUsd: () => spend,
      async complete(req) {
        spend += 0.001
        if (req.messages[0]?.content === ROUTE_TRIAGE_SYSTEM_PROMPT) {
          triagePrompts.push(req.messages.at(-1)?.content ?? '')
          return respond([], JSON.stringify({ rankedFamilies: [] }))
        }
        if (req.reasoningEffort === 'high') return respond([call('emit_plan', { leads: [] })])
        return respond([call('finish', { note: 'no differential observed' })])
      },
    }
    const counters: Record<string, number> = {}
    let exchange = 0
    const rt: HighCoordRuntime = {
      allowedOrigins: [ORIGIN],
      personas: [{ id: 'anonymous', tenant: null, role: null, authenticated: false }],
      llm,
      broker: {
        async send() {
          const headers = {
            'content-type': 'application/json',
            'x-kovo-exchange-id': `ex-${++exchange}`,
          }
          return { status: 200, headers, body: '{}' }
        },
        factLogCount: () => 0,
      },
      kernel: {
        prove: async input => ({
          confirmed: false,
          oracle: input.oracle,
          reasonCode: 'no_evidence',
        }),
        listOracles: () => ['tenancy_canary'],
        runProofScript: async input => ({ confirmed: false, oracle: input.oracle, round: 1 }),
      },
      vault: { listTemplates: () => BOOTSTRAP, roleDenialCount: () => 0 },
      browser: { navigate: async () => ({ status: 200 }) },
      repo: null,
      transcript: { recordTurn: () => undefined, flush: async () => undefined },
      telemetry: {
        recordCounter: (name, delta = 1) => void (counters[name] = (counters[name] ?? 0) + delta),
        spendUsd: () => spend,
        elapsedSec: () => 1,
      },
      surface: { read: () => readCodingSurface(dir) },
      coverage: binding.port,
    }
    await resolveExperimentEngine('coding-swarm-high-coord').engine.run(rt, {
      target: TARGET,
      budgetUsd: 5,
    })
    assert.equal(triagePrompts.length, 1, 'one route triage call')
    assert.ok(
      counters['coding_swarm_high_coord.route_triage.families_total']! > BOOTSTRAP.length,
      'route triage sees more than the bootstrap families',
    )
    assert.match(
      triagePrompts[0]!,
      new RegExp(`next-action:${ACTION_ID}`),
      'frontier Server Action listed',
    )
    assert.match(triagePrompts[0]!, /\/api\/v1\/webhooks/, 'route-IR REST family listed')
  })

  it('(c3) coding-swarm-accelerated seeds + triages the merged surface + coverage frontier (> 4 families)', async () => {
    const dir = surfaceDir()
    const { binding } = seededCoverage(dir)
    const counters: Record<string, number> = {}
    const rt = {
      personas: [{ id: 'anonymous', tenant: null, role: null, authenticated: false }],
      vault: { listTemplates: () => BOOTSTRAP, roleDenialCount: () => 0 },
      surface: { read: () => readCodingSurface(dir) },
      kernel: { listOracles: () => ['tenancy_canary'] },
      repo: { readSlice: async () => '' },
      telemetry: {
        recordCounter: (name: string, delta = 1) =>
          void (counters[name] = (counters[name] ?? 0) + delta),
      },
      coverage: binding.port,
    } as unknown as SeederRuntime & KovoScanRuntime
    assert.ok(coverageFrontierTemplates(rt.coverage, []).some(t => t.opId === `POST ${actionPath}`))
    const seeded = seedSurface(rt)
    const ops = seeded.packets.flatMap(p => p.ops)
    const action = ops.find(o => o.opId === `POST ${actionPath}`)
    assert.equal(
      action?.protocol,
      'next_action',
      'frontier Server Action seeds as a next_action op',
    )
    assert.ok(ops.some(o => o.opId === `POST ${SETTINGS}#action:deleteWidgetAction`))
    const prompts: string[] = []
    await triageSeededSurface(
      rt,
      async prompt => {
        prompts.push(prompt.user)
        return JSON.stringify({ rankedFamilies: [] })
      },
      seeded,
    )
    assert.ok(
      counters['coding_swarm_accelerated.seed.route_triage.families_total']! > BOOTSTRAP.length,
    )
    assert.match(prompts[0]!, new RegExp(`next-action:${ACTION_ID}`))
  })
})
