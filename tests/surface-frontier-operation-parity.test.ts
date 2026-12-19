/**
 * Surface frontier guard: black-box wire-standard link edges reach the coverage frontier, while the projected advisory
 * declared-spec routes (`openapi-routes.jsonl`) stay leads and never become undrainable obligations.
 *   (a) a live `Next-Action` attempt settles on its own `#next-action:<id>` key, never collapsed onto a bare page POST,
 *       and HTML-embedded action ids are never scraped into obligations;
 *   (b) the response frontier extractor binds an RFC 8288 `Link` edge to its response origin + route template and
 *       never scrapes Server Action ids out of an HTML body;
 *   (c) the real coverage binding's open frontier lists the black-box `Link` route and none of the advisory routes;
 *   (d) distinct GraphQL operations on one URL settle distinct `#gql:<op>` obligations (keyed on the host operation
 *       stamp), never collapsed onto one bare `POST /graphql` key; a plain REST POST keeps its bare key.
 * Hermetic (temp `/surface/` dir, in-memory runtime), < 5s.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'

import type {
  ProofScriptOutcome,
  RuntimeWireTemplate,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { normalizeRouteTemplate } from '../src/server/core/url/route-template.ts'
import { extractResponseDiscoveryEdges } from '../src/server/discovery/blackbox/response-frontier-extractor.ts'
import {
  coverageFrontierTemplates,
  createRuntimeCoverageBinding,
} from '../src/server/engine/runtime-coverage-binding.ts'
import type { HostExchangeFact, HostFactLog } from '../src/server/host-fact-log.ts'
import { stampOperation } from '../src/server/protocol/operation-stamp.ts'

const ORIGIN = 'http://127.0.0.1:9'
const TARGET = `${ORIGIN}/`
const SCHEMA = 'kovo-coding-surface/v1'
const SETTINGS = '/environments/:environmentId/settings'
const ACTION_ID = '7f'.repeat(20)
const LIVE_PAGE = '/environments/env1/settings'
const LINKED = '/api/v1/reports'
/** The `$0` repo topology digest a mounted-repo projection always writes beside `target.json`. */
const REPO_TREE = '# Repository topology\n\n- app/routes.ts\n'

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

/** A projected accelerated white-box `/surface/` dir: 4 bootstrap wire templates + the advisory declared routes. */
function surfaceDir(): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-surface-frontier-'))
  dirs.push(dir)
  const write = (name: string, doc: object) =>
    writeFileSync(join(dir, name), JSON.stringify({ schema: SCHEMA, ...doc }))
  write('target.json', {
    mode: 'accelerated',
    repoMounted: true,
    priorityHints: { ghsaVariantLeads: null },
  })
  write('wire-templates.json', {
    templates: BOOTSTRAP.map(t => ({ ...t, sources: ['captured'] })),
  })
  write('role-denials.json', { pairs: [] })
  writeFileSync(
    join(dir, 'openapi-routes.jsonl'),
    ROUTE_IR.map(r => `${JSON.stringify(r)}\n`).join(''),
  )
  writeFileSync(join(dir, 'repo-tree.md'), REPO_TREE)
  return dir
}

/** One probe exchange carrying the host operation stamp `HostFactLog.recordExchange` attaches to every fact. */
function probe(
  pathAndQuery: string,
  requestHeaders: Readonly<Record<string, string>>,
  rawRequestBody: string,
): Partial<HostExchangeFact> {
  const stamp = { origin: ORIGIN, method: 'POST', pathAndQuery, requestHeaders, rawRequestBody }
  return {
    ...stamp,
    url: `${ORIGIN}${pathAndQuery}`,
    actor: 'anonymous',
    operation: stampOperation(stamp),
  }
}

const SETTINGS_HTML = `<form action=""><input type="hidden" name="$ACTION_ID_${ACTION_ID}"></form>`

/** Real coverage binding seeded from the projection, plus one live page response with an RFC 8288 `Link` header. */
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
  binding.seedFromProjection({ dir, sourceModules: null }, { templates: [] })
  binding.observeExchange({
    url: `${ORIGIN}${LIVE_PAGE}`,
    request: { method: 'GET', headers: {}, body: null },
    status: 200,
    headers: { 'content-type': 'text/html', link: `<${LINKED}>; rel="related"` },
    body: SETTINGS_HTML,
  })
  after(() => binding.dispose())
  return { binding, counters }
}

const livePage = normalizeRouteTemplate(LIVE_PAGE)
const actionPath = `${livePage}#next-action:${ACTION_ID}`

describe('surface frontier operation parity', () => {
  it('(a) a Next-Action attempt settles its own keyed obligation; advisory Server Action rows are never seeded', () => {
    const attempt = probe(
      LIVE_PAGE,
      { 'Next-Action': ACTION_ID.toUpperCase(), 'content-type': 'text/plain' },
      '[]',
    )
    const { binding } = seededCoverage(surfaceDir(), { 'ex-1': attempt })
    const posts = () =>
      binding.port
        .exportSnapshot()
        .obligations.filter(o => o.method === 'POST')
        .map(o => o.pathTemplate)
    const seeded = posts()
    // No advisory route and no HTML-embedded action id is seeded: the attempt below mints its own exact key.
    assert.deepEqual(seeded, [], 'advisory declared routes never seed POST obligations')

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

  it('(b) Link edges carry the response origin and route template; HTML action ids are not scraped', () => {
    const edges = extractResponseDiscoveryEdges({
      url: `${ORIGIN}${LIVE_PAGE}?tab=general`,
      request: { method: 'GET', headers: {}, body: null },
      status: 200,
      headers: { 'content-type': 'text/html', link: `<${LINKED}>; rel="related"` },
      body: SETTINGS_HTML,
    })
    assert.equal(edges.length, 1, 'only the Link header yields an edge')
    const link = edges[0]!
    assert.equal(link.kind, 'api_link')
    assert.equal(link.origin, ORIGIN)
    assert.equal(link.pathTemplate, LINKED)
    assert.equal(link.method, null)
  })

  it('(c) the coverage frontier lists the black-box Link route and no advisory declared route', () => {
    const { binding } = seededCoverage(surfaceDir())
    assert.ok(
      coverageFrontierTemplates(binding.port, []).some(
        t => t.method === 'GET' && t.pathTemplate === LINKED,
      ),
    )
    const { pending, blocked } = binding.port.frontier()
    const open = [...pending, ...blocked]
    assert.ok(
      open.some(o => o.pathTemplate === LINKED),
      'frontier black-box Link route listed',
    )
    const advisory = new Set(ROUTE_IR.map(r => r.pathTemplate))
    assert.ok(
      open.every(o => !advisory.has(o.pathTemplate)),
      'advisory declared routes stay leads, never open obligations',
    )
  })

  it('(d) distinct GraphQL operations on one URL settle distinct #gql obligations; REST keeps its bare key', () => {
    const json = { 'content-type': 'application/json' }
    const gql = (query: string) => probe('/graphql', json, JSON.stringify({ query }))
    const { binding } = seededCoverage(surfaceDir(), {
      'ex-del': gql('mutation { deleteItem(id: 1) { id } }'),
      'ex-ren': gql('mutation { renameItem(id: 1, name: "x") { id } }'),
      'ex-rest': probe('/api/v1/items', json, '{"name":"x"}'),
    })
    const verdict: ProofScriptOutcome = {
      confirmed: false,
      oracle: 'cross_tenant_write',
      round: 1,
      failedStage: 'x',
      reasonCode: 'no_diff',
    }
    for (const id of ['ex-del', 'ex-ren', 'ex-rest']) binding.observeProofScript(verdict, id)
    const attempted = binding.port
      .exportSnapshot()
      .obligations.filter(o => o.attempts > 0)
      .map(o => `${o.pathTemplate} x${o.attempts}`)
      .sort()
    assert.deepEqual(attempted, [
      '/api/v1/items x1',
      '/graphql#gql:mutation:deleteItem x1',
      '/graphql#gql:mutation:renameItem x1',
    ])
  })
})
