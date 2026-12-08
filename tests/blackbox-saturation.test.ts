import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, it } from 'node:test'

import {
  BlackBoxSaturationEstimator,
  chao1LowerBound,
} from '../src/server/core/coverage/blackbox-saturation.ts'
import { indexSourceModules } from '../src/server/core/coverage/source-map-frontier.ts'
import {
  buildRepoSourceIndex,
  repoWalkPriority,
} from '../src/server/discovery/audit/data-access-obligations.ts'
import { extractResponseDiscoveryEdges } from '../src/server/discovery/blackbox/response-frontier-extractor.ts'

const ORIGIN = 'https://app.test'

describe('BlackBoxSaturationEstimator (replay-proof Good-Turing / Chao1)', () => {
  it('repeating one URL 50x never inflates N or fakes saturation', () => {
    const est = new BlackBoxSaturationEstimator()
    const body = '<a href="/a">a</a><a href="/b">b</a><a href="/c">c</a>'
    for (let i = 0; i < 50; i += 1) {
      const edges = extractResponseDiscoveryEdges({
        url: `${ORIGIN}/`,
        status: 200,
        headers: {},
        body,
      })
      for (const edge of edges) est.observe(edge)
    }
    const stats = est.getStats()
    assert.equal(stats.distinctSpecies, 3)
    assert.equal(stats.observations, 3)
    assert.equal(stats.singletons, 3)
    assert.equal(stats.replaysIgnored, 49 * 3)
    assert.equal(stats.gtC, 0)
    assert.equal(stats.chao1LowerBound, 3 + (3 * 2) / 2)
    assert.equal(stats.isSaturated, false)
  })

  it('a genuinely saturated finite space (every page links every page) saturates', () => {
    const est = new BlackBoxSaturationEstimator()
    const pages = ['/p1', '/p2', '/p3', '/p4']
    const body = pages.map(p => `<a href="${p}">x</a>`).join('')
    for (const page of pages) {
      for (const edge of extractResponseDiscoveryEdges({
        url: `${ORIGIN}${page}`,
        status: 200,
        headers: {},
        body,
      })) {
        est.observe(edge)
      }
    }
    const stats = est.getStats()
    assert.equal(stats.distinctSpecies, 4)
    assert.equal(stats.observations, 16)
    assert.equal(stats.singletons, 0)
    assert.equal(stats.gtC, 1)
    assert.equal(stats.chao1LowerBound, 4)
    assert.equal(stats.isSaturated, true)
  })

  it('an open frontier (each page reveals a new page) stays unsaturated with Chao1 above S_obs', () => {
    const est = new BlackBoxSaturationEstimator()
    for (let i = 0; i < 6; i += 1) {
      const body = `<a href="/">home</a><a href="/n${i + 1}">next</a>`
      for (const edge of extractResponseDiscoveryEdges({
        url: `${ORIGIN}/n${i}`,
        status: 200,
        headers: {},
        body,
      })) {
        est.observe(edge)
      }
    }
    const stats = est.getStats()
    assert.equal(stats.singletons, 6)
    assert.equal(stats.isSaturated, false)
    assert.ok(stats.gtC > 0 && stats.gtC < 1)
    assert.ok(stats.chao1LowerBound > stats.distinctSpecies)
  })

  it('chao1LowerBound uses the classic and bias-corrected forms', () => {
    assert.equal(chao1LowerBound(10, 4, 2), 10 + 16 / 4)
    assert.equal(chao1LowerBound(10, 4, 0), 10 + 6)
    assert.equal(chao1LowerBound(0, 0, 0), 0)
  })

  it('snapshot round-trips for --resume-run and fails closed on malformed input', () => {
    const est = new BlackBoxSaturationEstimator()
    est.observe({ species: 'endpoint|x', source: 'GET /a' })
    est.observe({ species: 'endpoint|x', source: 'GET /b' })
    est.observe({ species: 'endpoint|y', source: 'GET /a' })
    est.observe({ species: 'endpoint|y', source: 'GET /a' })
    const snap = JSON.parse(JSON.stringify(est.toSnapshot()))
    const resumed = BlackBoxSaturationEstimator.fromSnapshot(snap)
    assert.deepEqual(resumed.getStats(), est.getStats())
    assert.equal(resumed.observe({ species: 'endpoint|y', source: 'GET /a' }), false)
    assert.throws(
      () => BlackBoxSaturationEstimator.fromSnapshot({ ...snap, version: 2 }),
      /version/,
    )
    assert.throws(
      () =>
        BlackBoxSaturationEstimator.fromSnapshot({
          version: 1,
          species: [['s', []]],
          replaysIgnored: 0,
        }),
      /malformed/,
    )
    resumed.dispose()
    assert.equal(resumed.getStats().distinctSpecies, 0)
  })
})

describe('extractResponseDiscoveryEdges', () => {
  it('mines HTML links, forms, and Location; drops assets, queries, and opaque id segments', () => {
    const body = [
      '<a href="/orders/12345?token=abc">o</a>',
      '<link href="/static/app.css" rel="stylesheet">',
      '<a href="mailto:x@y.test">m</a>',
      '<form method="post" action="/settings/profile"></form>',
      '<form></form>',
    ].join('\n')
    const edges = extractResponseDiscoveryEdges({
      url: `${ORIGIN}/dashboard`,
      status: 200,
      headers: { Location: '/login' },
      body,
    })
    const keys = edges.map(e => e.species).sort()
    assert.deepEqual(keys, [
      `endpoint|${ORIGIN}/login`,
      `endpoint|${ORIGIN}/orders/:id`,
      `form_action|GET ${ORIGIN}/dashboard`,
      `form_action|POST ${ORIGIN}/settings/profile`,
    ])
    assert.ok(edges.every(e => e.source === 'GET /dashboard'))
    assert.ok(edges.every(e => !e.species.includes('token')))
  })

  it('mines JSON HAL / JSON:API links, path values, GraphQL types, and digested resource ids', () => {
    const json = {
      _links: { self: { href: '/api/items/7' }, next: { href: `${ORIGIN}/api/items?page=2` } },
      data: [
        { id: 'itm_secretvalue', __typename: 'Item', ownerId: 42, detail: '/api/items/7/detail' },
      ],
      links: { related: '/api/related' },
    }
    const edges = extractResponseDiscoveryEdges({
      url: `${ORIGIN}/api/items`,
      method: 'get',
      status: 200,
      headers: {
        'content-type': 'application/hal+json',
        link: `<${ORIGIN}/api/items?page=3>; rel="next"`,
      },
      body: JSON.stringify(json),
    })
    const byKind = (kind: string): string[] =>
      edges
        .filter(e => e.kind === kind)
        .map(e => e.species)
        .sort()
    assert.deepEqual(byKind('api_link'), [
      `api_link|${ORIGIN}/api/items`,
      `api_link|${ORIGIN}/api/items/:id`,
      `api_link|${ORIGIN}/api/related`,
    ])
    assert.deepEqual(byKind('endpoint'), [`endpoint|${ORIGIN}/api/items/:id/detail`])
    assert.deepEqual(byKind('graphql_type'), ['graphql_type|Item'])
    const ids = edges.filter(e => e.kind === 'resource_id')
    assert.equal(ids.length, 2)
    assert.ok(
      ids.every(
        e => e.pathTemplate === '/api/items' && /^(id|ownerId)#[0-9a-f]{16}$/.test(e.label ?? ''),
      ),
    )
    assert.ok(edges.every(e => !e.species.includes('secretvalue')))
  })

  it('mines Next.js server-action ids from RSC / HTML hints', () => {
    const actionId = 'a'.repeat(40)
    const body =
      `<input type="hidden" name="$ACTION_ID_${actionId}"/>` +
      `<script>createServerReference("${'b'.repeat(40)}", callServer)</script>`
    const edges = extractResponseDiscoveryEdges({
      url: `${ORIGIN}/`,
      status: 200,
      headers: {},
      body,
    })
    const actions = edges.filter(e => e.kind === 'next_action').map(e => e.label)
    assert.deepEqual(actions.sort(), [actionId, 'b'.repeat(40)])
  })

  it('returns no edges for an unparseable request URL', () => {
    assert.deepEqual(
      extractResponseDiscoveryEdges({ url: 'not a url', status: 200, headers: {}, body: '' }),
      [],
    )
  })
})

describe('indexSourceModules (language-agnostic $0 source frontier)', () => {
  const write = (root: string, rel: string, text: string): void => {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }

  it('indexes a custom Rust router repo where AST route extractors return 0 routes', () => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-srcmap-'))
    try {
      write(root, 'Cargo.toml', '[package]\nname = "svc"\n')
      write(root, 'Cargo.lock', '# lock\n')
      write(root, 'src/main.rs', 'fn main() { server::run(); }\n')
      write(
        root,
        'src/handlers/orders.rs',
        '#[get("/orders/{id}")]\nasync fn show() {}\n#[post("/orders")]\nasync fn create() {}\n',
      )
      write(
        root,
        'src/router.rs',
        'pub fn build(r: &mut R) { r.add("/custom/path", h); r.add("/other", h2); }\n',
      )
      write(root, 'src/util/strings.rs', 'pub fn trim(s: &str) -> &str { s }\n')
      write(root, 'target/debug/build.rs', '#[get("/generated")] fn x() {}\n')
      write(root, 'tests/api.rs', '#[get("/test-only")] fn t() {}\n')
      write(root, 'node_modules/pkg/index.js', 'app.get("/vendored", h)\n')

      const index = indexSourceModules(root, buildRepoSourceIndex, repoWalkPriority)
      const rels = index.modules.map(m => m.rel)
      assert.deepEqual([...rels].sort(), [
        'src/handlers/orders.rs',
        'src/main.rs',
        'src/router.rs',
        'src/util/strings.rs',
      ])
      assert.equal(rels[0], 'src/handlers/orders.rs')
      assert.equal(index.modules[0]!.routeRegistrations, 2)
      assert.ok(rels.indexOf('src/router.rs') < rels.indexOf('src/util/strings.rs'))
      assert.deepEqual(index.languages, { '.rs': 4 })
      assert.equal(index.truncated, false)
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })

  it('ranks route modules across mixed languages and reports truncation', () => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-srcmap-'))
    try {
      write(root, 'app/routes.rb', "get '/widgets', to: 'w#index'\n")
      write(root, 'cmd/server.go', 'mux.HandleFunc("/healthz", h)\n')
      write(root, 'web/Controller.cs', '[HttpGet] public void X() {}\n')
      write(root, 'lib/helpers.php', '<?php function f() {}\n')
      const full = indexSourceModules(root, buildRepoSourceIndex, repoWalkPriority)
      assert.equal(full.filesScanned, 4)
      assert.equal(full.modules[0]!.rel, 'app/routes.rb')
      const cut = indexSourceModules(root, buildRepoSourceIndex, repoWalkPriority, {
        maxFiles: 1,
        maxFileBytes: 1_000_000,
        maxTotalBytes: 10_000_000,
        maxDepth: 20,
        maxObligations: 1,
        maxSitesPerFile: 1,
      })
      assert.equal(cut.filesScanned, 1)
      assert.equal(cut.truncated, true)
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })
})
