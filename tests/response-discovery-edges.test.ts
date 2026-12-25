import assert from 'node:assert/strict'
import { once } from 'node:events'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, it } from 'node:test'

import { indexSourceModules } from '../src/server/core/coverage/source-map-frontier.ts'
import { buildRepoSourceIndex } from '../src/server/discovery/repo-walk.ts'
import { extractResponseDiscoveryEdges } from '../src/server/discovery/blackbox/response-frontier-extractor.ts'
import { createRuntimeCoverageBinding } from '../src/server/engine/runtime-coverage-binding.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'

const ORIGIN = 'https://app.test'
const GET = { method: 'GET', headers: {}, body: null } as const

describe('extractResponseDiscoveryEdges', () => {
  it('mines Location and RFC 8288 Link headers; keeps file-like paths; drops queries and opaque ids', () => {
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
    assert.deepEqual(keys, [
      `api_link|${ORIGIN}/help`,
      `api_link|${ORIGIN}/static/app.css`,
      `endpoint|${ORIGIN}/orders/:id`,
    ])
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
  // collapsed distinct operations into one discovery source.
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

  it('distinct GraphQL operations on one endpoint are distinct sources; new variables are not', () => {
    const viewer = gqlTypes('query Me { viewer { __typename id } }', {}, 'User')
    const query = 'query Post($id: ID!) { post(id: $id) { author { __typename id } } }'
    const [first, replay] = ['p_1', 'p_2'].map(id => gqlTypes(query, { id }, 'User'))
    assert.ok(viewer[0]!.source.startsWith('POST /graphql#'))
    assert.notEqual(viewer[0]!.source, first![0]!.source, 'the source keys the GraphQL operation')
    assert.deepEqual(replay, first)
  })
})

describe('HAL templated links (RFC 6570)', () => {
  /** Serve one HAL root over loopback, observe the real exchange, and list the routes the ledger now owes. */
  const seededRoutes = async (links: Record<string, unknown>): Promise<string[]> => {
    const server = createServer((_req, res) => {
      res.setHeader('content-type', 'application/hal+json')
      res.end(JSON.stringify({ _links: links }))
    })
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    const binding = createRuntimeCoverageBinding({
      personas: [{ id: 'alice', authenticated: true }],
      whiteBox: false,
      factLog: new HostFactLog(),
      bump: () => {},
    })
    try {
      const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}/`
      const res = await fetch(url, { headers: { connection: 'close' } })
      binding.observeExchange({
        url,
        request: GET,
        status: res.status,
        headers: Object.fromEntries(res.headers),
        body: await res.text(),
      })
      return [...new Set(binding.port.frontier().pending.map(o => o.pathTemplate))].sort()
    } finally {
      binding.dispose()
      server.close()
    }
  }

  it('seeds the route a templated link names, never its literal template text', async () => {
    const routes = await seededRoutes({
      orders: { href: '/orders{?page,size,sort}', templated: true },
      sorted: { templated: true, href: '/invoices?view=all{&sort}' },
      order: { href: '/orders{/id}', templated: true },
      line: { href: '/orders/{id}/lines{/line,part}{.format}{#anchor}', templated: true },
      list: [{ href: '/customers/{id}{?expand}', templated: true }],
    })
    assert.deepEqual(routes, [
      '/customers/:id',
      '/invoices',
      '/orders',
      '/orders/:id',
      '/orders/:id/lines/:id/:id',
    ])
  })

  it('seeds nothing for a template that names no single route', async () => {
    const routes = await seededRoutes({
      partial: { href: '/exports/{name}.report', templated: true },
      unclosed: { href: '/orders{?page', templated: true },
      ok: { href: '/orders{?page}', templated: true },
    })
    assert.deepEqual(routes, ['/orders'])
  })

  it('twin: a link that is not templated keeps its literal path', async () => {
    const routes = await seededRoutes({
      plain: { href: '/orders?page=2' },
      item: { href: '/orders/7', templated: false },
      literal: { href: '/notes/a%7Bb', templated: false },
    })
    assert.deepEqual(routes, ['/notes/a%7Bb', '/orders', '/orders/:id'])
  })
})

describe('discovery observation telemetry', () => {
  it('counts distinct (species, source) edges, so replays never inflate it', () => {
    const counters: Record<string, number> = {}
    const binding = createRuntimeCoverageBinding({
      personas: [{ id: 'alice', authenticated: true }],
      whiteBox: false,
      factLog: new HostFactLog(),
      bump: (name, delta = 1) => void (counters[name] = (counters[name] ?? 0) + delta),
    })
    const observe = (path: string) =>
      binding.observeExchange({
        url: `${ORIGIN}${path}`,
        request: GET,
        status: 200,
        headers: { link: '</a>; rel="a", </b>; rel="b"' },
        body: '',
      })
    for (let i = 0; i < 5; i += 1) observe('/')
    assert.equal(counters['coverage.blackbox.discovery_edges'], 10)
    assert.equal(counters['coverage.blackbox.discovery_observations'], 2)
    observe('/home')
    assert.equal(counters['coverage.blackbox.discovery_observations'], 4, 'a new source counts')
    binding.dispose()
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

      const index = indexSourceModules(root, buildRepoSourceIndex)
      const rels = index.modules.map(m => m.rel)
      assert.deepEqual(rels, [
        'src/handlers/orders.rs',
        'src/main.rs',
        'src/router.rs',
        'src/util/strings.rs',
      ])
      assert.deepEqual(index.languages, { '.rs': 4 })
      assert.equal(index.truncated, false)
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })

  it('lists modules across mixed languages and reports truncation', () => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-srcmap-'))
    try {
      write(root, 'app/routes.rb', "get '/widgets', to: 'w#index'\n")
      write(root, 'cmd/server.go', 'mux.HandleFunc("/healthz", h)\n')
      write(root, 'web/Controller.cs', '[HttpGet] public void X() {}\n')
      write(root, 'lib/helpers.php', '<?php function f() {}\n')
      const full = indexSourceModules(root, buildRepoSourceIndex)
      assert.equal(full.filesScanned, 4)
      const cut = indexSourceModules(root, buildRepoSourceIndex, {
        maxFiles: 1,
        maxFileBytes: 1_000_000,
        maxTotalBytes: 10_000_000,
        maxDepth: 20,
      })
      assert.equal(cut.filesScanned, 1)
      assert.equal(cut.truncated, true)
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })
})
