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
const GET = { method: 'GET', headers: {}, body: null } as const

describe('BlackBoxSaturationEstimator (replay-proof Good-Turing / Chao1)', () => {
  it('repeating one URL 50x never inflates N or fakes saturation', () => {
    const est = new BlackBoxSaturationEstimator()
    const link = '</a>; rel="a", </b>; rel="b", </c>; rel="c"'
    for (let i = 0; i < 50; i += 1) {
      const edges = extractResponseDiscoveryEdges({
        url: `${ORIGIN}/`,
        request: GET,
        status: 200,
        headers: { link },
        body: '',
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
    const link = pages.map(p => `<${p}>; rel="item"`).join(', ')
    for (const page of pages) {
      for (const edge of extractResponseDiscoveryEdges({
        url: `${ORIGIN}${page}`,
        request: GET,
        status: 200,
        headers: { link },
        body: '',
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
      const body = JSON.stringify({ _links: { home: { href: '/' }, next: { href: `/n${i + 1}` } } })
      for (const edge of extractResponseDiscoveryEdges({
        url: `${ORIGIN}/n${i}`,
        request: GET,
        status: 200,
        headers: { 'content-type': 'application/hal+json' },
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
  it('mines Location and RFC 8288 Link headers; drops assets, queries, and opaque id segments', () => {
    const edges = extractResponseDiscoveryEdges({
      url: `${ORIGIN}/dashboard`,
      request: GET,
      status: 302,
      headers: {
        Location: '/orders/12345?token=abc',
        link: '</static/app.css>; rel="preload", <mailto:x@y.test>; rel="author", </help>; rel="help"',
      },
      body: '',
    })
    const keys = edges.map(e => e.species).sort()
    assert.deepEqual(keys, [`api_link|${ORIGIN}/help`, `endpoint|${ORIGIN}/orders/:id`])
    assert.ok(edges.every(e => e.source === 'GET /dashboard'))
    assert.ok(edges.every(e => !e.species.includes('token')))
  })

  it('mines HAL / JSON:API link targets and GraphQL types only; no path-value or id-key heuristics', () => {
    const json = {
      _links: {
        self: { href: '/api/items/7', title: 'Item seven' },
        next: { href: `${ORIGIN}/api/items?page=2` },
        item: [{ href: '/api/items/8', name: 'eight' }],
      },
      data: [
        { id: 'itm_secretvalue', __typename: 'Item', ownerId: 42, detail: '/api/items/7/detail' },
      ],
      links: { related: '/api/related', meta: { note: '/api/not-a-link' } },
    }
    const edges = extractResponseDiscoveryEdges({
      url: `${ORIGIN}/api/items`,
      request: GET,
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
    assert.deepEqual(byKind('graphql_type'), ['graphql_type|Item'])
    assert.equal(edges.length, 4, 'no endpoint edges from JSON path values, no resource-id edges')
    assert.ok(edges.every(e => !e.species.includes('secretvalue')))
  })

  it('does not scrape HTML or RSC bodies (links, forms, Server Action ids)', () => {
    const body =
      '<a href="/orders/1">o</a><form method="post" action="/settings/profile"></form>' +
      `<input type="hidden" name="$ACTION_ID_${'a'.repeat(40)}"/>` +
      `<script>createServerReference("${'b'.repeat(40)}", callServer)</script>`
    const edges = extractResponseDiscoveryEdges({
      url: `${ORIGIN}/`,
      request: GET,
      status: 200,
      headers: { 'content-type': 'text/html' },
      body,
    })
    assert.deepEqual(edges, [])
  })

  it('returns no edges for an unparseable request URL', () => {
    assert.deepEqual(
      extractResponseDiscoveryEdges({
        url: 'not a url',
        request: GET,
        status: 200,
        headers: {},
        body: '',
      }),
      [],
    )
  })

  // QA shift-left f11287cc3 n14: every GraphQL operation rides one `POST /graphql`, so a source of `METHOD template`
  // made each `__typename` a permanent singleton and black-box saturation (coverage accounting) never converged.
  const gqlTypes = (query: string, variables: Record<string, unknown>, typename: string) =>
    extractResponseDiscoveryEdges({
      url: `${ORIGIN}/graphql`,
      request: {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ query, variables }),
      },
      status: 200,
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ data: { node: { __typename: typename, id: 'u_1' } } }),
    })

  it('distinct GraphQL operations on one endpoint are distinct sources, so shared types saturate', () => {
    const est = new BlackBoxSaturationEstimator()
    const viewer = gqlTypes('query Me { viewer { __typename id } }', {}, 'User')
    const author = gqlTypes(
      'query Post($id: ID!) { post(id: $id) { author { __typename id } } }',
      { id: 'p_1' },
      'User',
    )
    for (const edge of [...viewer, ...author]) est.observe(edge)
    assert.notEqual(viewer[0]!.source, author[0]!.source, 'the source keys the GraphQL operation')
    assert.ok(viewer[0]!.source.startsWith('POST /graphql#'))
    const stats = est.getStats()
    assert.equal(stats.distinctSpecies, 1)
    assert.equal(stats.singletons, 0)
    assert.equal(stats.isSaturated, true)
  })

  it('clean twin: replaying one GraphQL operation with new variables never fakes saturation', () => {
    const est = new BlackBoxSaturationEstimator()
    const query = 'query Post($id: ID!) { post(id: $id) { author { __typename id } } }'
    for (const id of ['p_1', 'p_2', 'p_3'])
      for (const e of gqlTypes(query, { id }, 'User')) est.observe(e)
    const stats = est.getStats()
    assert.equal(stats.observations, 1)
    assert.equal(stats.replaysIgnored, 2)
    assert.equal(stats.singletons, 1)
    assert.equal(stats.isSaturated, false)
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
      // `cargo new`'s own ignore file: the walk prunes the build tree because the repo declares it.
      write(root, '.gitignore', '/target\n')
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
