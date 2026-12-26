/**
 * Declared operations multiplexed on one path (`/index.php?action=approve`, `/index.php?action=export`) and declared
 * security (optional auth, explicit anonymous, AND / OR, scopes) reach the worker's `openapi-routes.jsonl` rows and the
 * persisted Phase-0 surface without collapsing.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import {
  readDeclaredSpecDocument,
  type DeclaredSecurity,
} from '../src/server/discovery/graph/world-graph-openapi.ts'
import {
  extractCodeRoutesDelta,
  extractRuntimeSpecRoutesDelta,
} from '../src/server/discovery/providers/code-routes.ts'
import {
  declaredMultiplexOf,
  extractDeclaredRouteIR,
  routeTemplateOf,
} from '../src/server/discovery/route-ir/declared-spec-routes.ts'
import { buildStage1StructuralIndex } from '../src/server/discovery/stage1-structural-index.ts'
import { servedSpecRoutesOf } from '../src/server/engine/coding-swarm/served-openapi-ops.ts'

const TARGET = 'http://127.0.0.1:9'
const ARTIFACT = '/kovo-scratch/exchanges/r1-e1.body'

const query = (...names: string[]) => ({ parameters: names.map(name => ({ name, in: 'query' })) })
/** One minified line, as a live target serves it: every key anchors at line 1. */
const specOf = (paths: Record<string, unknown>): string =>
  JSON.stringify({ openapi: '3.0.3', info: { title: 'app-a', version: '1' }, paths })

const irOf = (content: string) =>
  extractDeclaredRouteIR({
    source: { kind: 'files', files: [{ path: 'openapi.json', content }] },
    signal: null,
  })

const MULTIPLEXED = specOf({
  '/index.php?action=approve': { post: query('invoiceId') },
  '/index.php?action=export': { post: query('format') },
  '/rpc#listUsers': { post: query('page') },
  '/rpc#dropUser': { post: query('userId') },
})

describe('declared multiplex keys', () => {
  it('splits a route path into its transport template and its verbatim suffix', () => {
    assert.equal(routeTemplateOf('/a/{id}?op=x'), '/a/:id')
    assert.deepEqual(declaredMultiplexOf('/a?op=x#y'), {
      kind: 'dispatch_query',
      query: '?op=x#y',
    })
    assert.deepEqual(declaredMultiplexOf('/a#op'), { kind: 'fragment', fragment: '#op' })
    for (const plain of ['/a', '/a?', '/a#'])
      assert.deepEqual(declaredMultiplexOf(plain), { kind: 'none' }, plain)
  })

  it('keeps every sibling of a minified document as its own record on one transport path', () => {
    const { records } = irOf(MULTIPLEXED)
    assert.deepEqual(
      records.map(r => [r.opKey, r.pathTemplate, r.paramSlots.map(s => s.name)]),
      [
        ['http:POST /index.php?action=approve', '/index.php', ['invoiceId']],
        ['http:POST /index.php?action=export', '/index.php', ['format']],
        ['http:POST /rpc#dropUser', '/rpc', ['userId']],
        ['http:POST /rpc#listUsers', '/rpc', ['page']],
      ],
    )
    assert.equal(
      buildStage1StructuralIndex({ declaredRoutes: records, runtimeRoutes: [] }).routes,
      4,
    )
  })

  it('serves each sibling to workers under the path to send', () => {
    const { rows } = servedSpecRoutesOf(MULTIPLEXED, ARTIFACT, { served: TARGET, target: TARGET })
    assert.deepEqual(
      rows.map(r => r.row.pathTemplate),
      ['/index.php?action=approve', '/index.php?action=export', '/rpc#dropUser', '/rpc#listUsers'],
    )
    assert.equal(new Set(rows.map(r => r.op)).size, 4)
    for (const { row } of rows) assert.equal(row.opKey, `http:POST ${row.pathTemplate}`)
  })

  it('projects the parameters of every sibling onto the shared endpoint template', () => {
    const delta = extractRuntimeSpecRoutesDelta(
      TARGET,
      { path: 'openapi.json', content: MULTIPLEXED },
      { canRead: () => true },
      new AbortController().signal,
    )
    assert.deepEqual(
      new Set(delta.endpoints.map(e => String(e.routeTemplate))),
      new Set(['/index.php', '/rpc']),
    )
    assert.deepEqual(delta.params.map(p => `${p.routeTemplate} ${p.name}`).sort(), [
      '/index.php format',
      '/index.php invoiceId',
      '/rpc page',
      '/rpc userId',
    ])
  })

  it('two documents declaring one route share its endpoint and each add their own parameters, once', () => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-route-collision-'))
    try {
      for (const [dir, names] of [
        ['v1', ['x', 'both']],
        ['v2', ['both', 'y']],
      ] as const) {
        mkdirSync(join(root, dir))
        writeFileSync(join(root, dir, 'openapi.json'), specOf({ '/a': { get: query(...names) } }))
      }
      const signal = new AbortController().signal
      const delta = extractCodeRoutesDelta({ root }, [TARGET], { canRead: () => true }, signal)
      assert.deepEqual(
        delta.endpoints.map(e => String(e.routeTemplate)),
        ['/a'],
      )
      assert.deepEqual(delta.params.map(p => p.name).sort(), ['both', 'x', 'y'])
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  })

  it('two spellings of one plain operation stay one record that holds both parameter sets', () => {
    const { records } = irOf(specOf({ '/a': { get: query('x') }, '/a?': { get: query('x', 'y') } }))
    assert.deepEqual(
      records.map(r => [r.opKey, r.paramSlots.map(s => s.name)]),
      [['http:GET /a', ['x', 'y']]],
    )
  })
})

describe('declared security', () => {
  const securityOf = (operation: object, root: object = {}): DeclaredSecurity => {
    const doc = { openapi: '3.0.3', ...root, paths: { '/a': { get: operation } } }
    const [op] = readDeclaredSpecDocument(doc, { kind: 'single_document' }).operations
    assert.ok(op)
    return op.security
  }
  const required = (alternatives: unknown, allowsAnonymous = false) => ({
    kind: 'required',
    alternatives,
    allowsAnonymous,
  })
  const bearer = { scheme: 'bearer', scopes: [] }

  it('tells undeclared, anonymous, optional, AND, OR and scoped requirements apart', () => {
    const cases: readonly (readonly [unknown, unknown])[] = [
      [[], { kind: 'anonymous_only' }],
      [[{}], { kind: 'anonymous_only' }],
      [[{ bearer: [] }], required([[bearer]])],
      [[{ bearer: [] }, {}], required([[bearer]], true)],
      [[{ bearer: [], key: [] }], required([[bearer, { scheme: 'key', scopes: [] }]])],
      [[{ bearer: [] }, { key: [] }], required([[bearer], [{ scheme: 'key', scopes: [] }]])],
      [
        [{ oauth: ['admin', 'read'] }],
        required([[{ scheme: 'oauth', scopes: ['admin', 'read'] }]]),
      ],
    ]
    for (const [security, want] of cases)
      assert.deepEqual(securityOf({ security }), want, JSON.stringify(security))
    assert.deepEqual(securityOf({}), { kind: 'undeclared' })
  })

  it('an operation overrides its document, and a malformed value never reads as anonymous', () => {
    const root = { security: [{ bearer: [] }] }
    assert.deepEqual(securityOf({}, root), required([[bearer]]))
    assert.deepEqual(securityOf({ security: [] }, root), { kind: 'anonymous_only' })
    for (const security of [null, 'bearer', { bearer: [] }, ['bearer'], [null]])
      assert.deepEqual(securityOf({ security }, root), { kind: 'undeclared' }, String(security))
  })

  it('reaches the worker row whole', () => {
    const body = specOf({ '/a': { get: { security: [{ oauth: ['admin'] }, {}] } } })
    const { rows } = servedSpecRoutesOf(body, ARTIFACT, { served: TARGET, target: TARGET })
    assert.deepEqual(
      rows[0]?.row.security,
      required([[{ scheme: 'oauth', scopes: ['admin'] }]], true),
    )
  })
})
