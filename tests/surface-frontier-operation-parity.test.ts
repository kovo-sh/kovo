/**
 * Surface starvation guard: repo-discovered operations (route IR REST routes + statically extracted Server Actions) and
 * black-box wire-standard link edges reach every engine's surface and coverage frontier, not only the bootstrap wire
 * templates.
 *   (a) the coverage binding seeds route-IR Server Actions on their full `opKey` path (`<page>#action:<export>`), never
 *       collapsed onto a bare page POST, and a live `Next-Action` attempt settles on its `#next-action:<id>` key;
 *   (b) the response frontier extractor binds an RFC 8288 `Link` edge to its response origin + route template and
 *       never scrapes Server Action ids out of an HTML body;
 *   (c) `readCodingSurface` and the real coverage binding's open frontier both span > 4 route families (incl. the
 *       black-box `Link` route) when the vault holds only four bootstrap login templates.
 * Hermetic (temp `/surface/` dir, in-memory runtime), < 5s.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'

import { readCodingSurface } from '../src/server/app/coding-surface-projector.ts'
import { extractRouteFamily } from '../src/server/core/coverage/obligation-priority.ts'
import type { RuntimeWireTemplate } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { normalizeRouteTemplate } from '../src/server/core/url/route-template.ts'
import { extractResponseDiscoveryEdges } from '../src/server/discovery/blackbox/response-frontier-extractor.ts'
import {
  coverageFrontierTemplates,
  createRuntimeCoverageBinding,
} from '../src/server/engine/runtime-coverage-binding.ts'
import type { HostExchangeFact, HostFactLog } from '../src/server/host-fact-log.ts'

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

/** A projected accelerated white-box `/surface/` dir: 4 bootstrap wire templates + the repo route IR. */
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
  write('route-ir.json', { records: ROUTE_IR })
  write('sink-hypotheses.json', { hypotheses: [] })
  writeFileSync(join(dir, 'repo-tree.md'), REPO_TREE)
  return dir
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
  binding.seedFromProjection({ dir, routeIr: {}, sourceModules: null }, { templates: [] })
  binding.observeExchange({
    url: `${ORIGIN}${LIVE_PAGE}`,
    method: 'GET',
    status: 200,
    headers: { 'content-type': 'text/html', link: `<${LINKED}>; rel="related"` },
    body: SETTINGS_HTML,
  })
  after(() => binding.dispose())
  return { binding, counters }
}

const familyCount = (rows: readonly { readonly pathTemplate: string; readonly opId?: string }[]) =>
  new Set(rows.map(r => extractRouteFamily(r.pathTemplate, r.opId))).size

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
    ])
      assert.ok(seeded.includes(path), `obligation seeded on ${path}`)
    assert.ok(
      !seeded.includes(actionPath),
      'HTML-embedded action ids are not scraped into obligations',
    )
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

  it('(b) Link edges carry the response origin and route template; HTML action ids are not scraped', () => {
    const edges = extractResponseDiscoveryEdges({
      url: `${ORIGIN}${LIVE_PAGE}?tab=general`,
      method: 'GET',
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
    assert.ok(familyCount(snap.templates) > BOOTSTRAP.length, 'more than the bootstrap families')
    assert.equal(snap.repoTree, REPO_TREE, 'a mounted repo serves its projected topology digest')
  })

  it('(c1) a mounted-repo projection without repo-tree.md fails closed', () => {
    const dir = surfaceDir()
    rmSync(join(dir, 'repo-tree.md'))
    assert.throws(() => readCodingSurface(dir), { code: 'ENOENT' })
  })

  it('(c2) the coverage frontier spans > 4 families, incl. the black-box Link route', () => {
    const { binding } = seededCoverage(surfaceDir())
    assert.ok(
      coverageFrontierTemplates(binding.port, []).some(
        t => t.method === 'GET' && t.pathTemplate === LINKED,
      ),
    )
    const { pending, blocked } = binding.port.frontier()
    const open = [...pending, ...blocked]
    assert.ok(
      familyCount(open) > BOOTSTRAP.length,
      'frontier spans more than the bootstrap families',
    )
    assert.ok(
      open.some(o => o.pathTemplate === LINKED),
      'frontier black-box Link route listed',
    )
    assert.ok(
      open.some(o => o.pathTemplate.startsWith('/api/v1/webhooks')),
      'route-IR REST family listed',
    )
  })
})
