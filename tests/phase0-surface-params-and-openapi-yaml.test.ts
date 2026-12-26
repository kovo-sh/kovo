/**
 * Phase-0 parameter-name and OpenAPI YAML regressions (Deep Audit R2 L05 P0-2 / P0-4) (Rung-1, hermetic, < 5s):
 *   1. the Phase-0 surface classifier admits Rails / PHP / JSON:API bracket parameters (`user[role]`,
 *      `filter[author_id]`, `ids[]`) and OData `$filter` instead of silently dropping them before `endpoint_params`,
 *      while still rejecting control chars, whitespace, wire delimiters, and prototype-accessor segments;
 *   2. OpenAPI YAML parses through the YAML 1.2 engine: zero-indent block sequences (`security:\n- bearerAuth: []`)
 *      keep their declared `security` requirements and every sibling `paths` entry.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'
import { DECLARED_SPEC_MAX_FILE_BYTES } from '../src/server/core/budgets/run-safety-budgets-repo-topology.ts'
import {
  readDeclaredSpecDocument,
  isOpenApiDocument,
} from '../src/server/discovery/graph/world-graph-openapi.ts'
import { declaredBodySlots } from '../src/server/discovery/graph/world-graph-openapi-body.ts'
import { newProject, newRun, type ParamLocation } from '../src/domain.ts'
import { upsertSurfaceParam } from '../src/server/discovery/providers/phase0/surface-classifier.ts'
import { parseJsonOrYaml } from '../src/server/discovery/providers/phase0/surface-parsers.ts'
import { ingestDeclaredSurface } from '../src/server/discovery/providers/phase0/declared-surface.ts'
import { parseJsonOrYamlInWorker } from '../src/server/discovery/providers/phase0/untrusted-tasks.ts'
import { extractDeclaredRouteIR } from '../src/server/discovery/route-ir/declared-spec-routes.ts'
import {
  closeSharedUntrustedComputePool,
  DEFAULT_WORKER_RESOURCE_LIMITS,
  UntrustedComputePool,
  UntrustedComputeTimeoutError,
} from '../src/server/runtime/sandbox/untrusted-compute-pool.ts'
import { Store } from '../src/server/store.ts'

after(closeSharedUntrustedComputePool)

/** Wire-safety verdict of the ONE Phase-0 param write (a recording store; `true` = the row was persisted). */
function isUseful(name: string, location: ParamLocation): boolean {
  const storage = { upsertEndpointParam: () => undefined as never }
  return upsertSurfaceParam(storage, {
    runId: 'r',
    endpointId: 'e',
    name,
    location,
    source: 'test',
  })
}

describe('surface classifier: structural parameter-name check', () => {
  test('bracket and `$` parameter names survive', () => {
    for (const name of [
      'user[role]',
      'filter[author_id]',
      'ids[]',
      'page[size]',
      '$filter',
      '$top',
      'a[b][0][c]',
    ]) {
      assert.equal(isUseful(name, 'query'), true, `query ${name}`)
      assert.equal(isUseful(name, 'form'), true, `form ${name}`)
    }
    assert.equal(isUseful('user[role]', 'json'), true)
    assert.equal(isUseful('X-Request-Id', 'header'), true)
  })

  test('control chars, whitespace, delimiters, oversize, and prototype accessors are rejected', () => {
    for (const name of [
      '',
      'a b',
      'a\tb',
      'a\u0000b',
      'a\u0085b',
      'a&b',
      'a=b',
      'a?b',
      'a#b',
      'a/b',
      'a;b',
      'a%20',
    ]) {
      assert.equal(isUseful(name, 'query'), false, JSON.stringify(name))
    }
    assert.equal(isUseful('x'.repeat(129), 'query'), false)
    assert.equal(isUseful('x'.repeat(128), 'query'), true)
    for (const name of ['user[__proto__]', 'a[constructor][prototype]', '__proto__']) {
      assert.equal(isUseful(name, 'json'), false, name)
    }
    assert.equal(isUseful('filter.status', 'query'), true)
    assert.equal(isUseful('a.b', 'json'), true)
  })
})

const OPENAPI_YAML = [
  'openapi: 3.0.0',
  'info:',
  '  title: t',
  '  version: "1"',
  'security:',
  '- bearerAuth: []',
  'paths:',
  '  /posts:',
  '    get:',
  '      parameters:',
  '      - name: filter[author_id]',
  '        in: query',
  '      - name: $filter',
  '        in: query',
  '      - name: ids[]',
  '        in: query',
  '      responses: {}',
  '  /admin/users/{id}:',
  '    patch:',
  '      security:',
  '      - apiKey: []',
  '        oauth: [admin]',
  '      parameters:',
  '      - name: id',
  '        in: path',
  '        required: true',
  '      requestBody:',
  '        content:',
  '          application/x-www-form-urlencoded:',
  '            schema:',
  '              type: object',
  '              properties:',
  '                user[role]: {type: string}',
  '      responses: {}',
  '  /public:',
  '    get:',
  '      security: []',
  '      responses: {}',
  '',
].join('\n')

const BEARER = {
  kind: 'required',
  alternatives: [[{ scheme: 'bearerAuth', scopes: [] }]],
  allowsAnonymous: false,
}
const API_KEY_AND_ADMIN = {
  kind: 'required',
  alternatives: [
    [
      { scheme: 'apiKey', scopes: [] },
      { scheme: 'oauth', scopes: ['admin'] },
    ],
  ],
  allowsAnonymous: false,
}

describe('OpenAPI YAML: declared security and bracket params preserved', () => {
  test('zero-indent sequences keep document + operation security and every path', () => {
    const doc = parseJsonOrYaml(OPENAPI_YAML)
    assert.ok(isOpenApiDocument(doc))
    assert.deepEqual(doc.security, [{ bearerAuth: [] }])
    const ops = new Map(
      readDeclaredSpecDocument(doc, { kind: 'single_document' }).operations.map(op => [
        `${op.method} ${op.rawPath}`,
        op,
      ]),
    )
    assert.deepEqual([...ops.keys()].sort(), [
      'GET /posts',
      'GET /public',
      'PATCH /admin/users/{id}',
    ])
    assert.deepEqual(ops.get('GET /posts')?.security, BEARER)
    assert.deepEqual(ops.get('PATCH /admin/users/{id}')?.security, API_KEY_AND_ADMIN)
    assert.deepEqual(ops.get('GET /public')?.security, { kind: 'anonymous_only' })
    const postsParams = ops.get('GET /posts')?.params ?? []
    assert.deepEqual(
      postsParams.map(p => p.name),
      ['filter[author_id]', '$filter', 'ids[]'],
    )
    assert.ok(postsParams.every(p => isUseful(p.name, 'query')))
    assert.deepEqual(declaredBodySlots(ops.get('PATCH /admin/users/{id}')?.bodies ?? []), [
      { name: 'user[role]', location: 'form' },
    ])
  })

  test('route IR carries the declared security, scopes and AND groups included', () => {
    const ir = extractDeclaredRouteIR({
      source: { kind: 'files', files: [{ path: 'openapi.yaml', content: OPENAPI_YAML }] },
      signal: null,
    })
    assert.equal(ir.diagnostics.parseFailures, 0)
    assert.deepEqual(
      new Map(ir.records.map(r => [`${r.method} ${r.pathTemplate}`, r.security])),
      new Map<string, unknown>([
        ['GET /posts', BEARER],
        ['GET /public', { kind: 'anonymous_only' }],
        ['PATCH /admin/users/:id', API_KEY_AND_ADMIN],
      ]),
    )
  })

  test('malformed YAML fails closed as null and is counted', () => {
    const bad = 'openapi: 3.0.0\npaths:\n  /a: [unterminated\n'
    assert.equal(parseJsonOrYaml(bad), null)
    const ir = extractDeclaredRouteIR({
      source: { kind: 'files', files: [{ path: 'bad.yaml', content: bad }] },
      signal: null,
    })
    assert.equal(ir.diagnostics.parseFailures, 1)
    assert.equal(ir.records.length, 0)
  })
})

describe('declared document worker ceiling', () => {
  const specOf = (bytes: number) =>
    JSON.stringify({
      openapi: '3.0.0',
      info: { description: 'x'.repeat(bytes) },
      paths: { '/a': { get: {} } },
    })

  test('a 5 MiB document parses in the isolate', async () => {
    const doc = await parseJsonOrYamlInWorker(specOf(5 * 1024 * 1024), { signal: undefined })
    assert.ok(isOpenApiDocument(doc))
    assert.equal(readDeclaredSpecDocument(doc, { kind: 'single_document' }).operations.length, 1)
  })

  test('clean twin: a document over the registered ceiling is refused by the worker', async () => {
    await assert.rejects(
      parseJsonOrYamlInWorker(specOf(DECLARED_SPEC_MAX_FILE_BYTES), { signal: undefined }),
      new RegExp(`exceeds maximum size of ${DECLARED_SPEC_MAX_FILE_BYTES} bytes`),
    )
  })

  test('clean twin: the isolate keeps its resource limits and its wall-clock kill', async () => {
    const pool = new UntrustedComputePool({
      workerEntry: new URL(
        '../src/server/discovery/providers/phase0/untrusted-task-worker-entry.ts',
        import.meta.url,
      ),
    })
    try {
      assert.deepEqual(pool.resourceLimits, DEFAULT_WORKER_RESOURCE_LIMITS)
      const text = `[${'{"a":{}},'.repeat(1_600_000)}{}]`
      assert.ok(Buffer.byteLength(text) < DECLARED_SPEC_MAX_FILE_BYTES)
      const opts = {
        maxPayloadBytes: DECLARED_SPEC_MAX_FILE_BYTES,
        timeoutMs: 20,
        signal: undefined,
      }
      await assert.rejects(
        pool.run('parse_json_or_yaml', { text }, opts),
        UntrustedComputeTimeoutError,
      )
    } finally {
      await pool.close()
    }
  })
})

test('Phase-0 references: operation servers attach only to origins the grant can read', async t => {
  const [APP, API, OUTSIDE] = [
    'https://app.example.com',
    'https://api.example.com',
    'https://outside.example.net',
  ]
  const content = JSON.stringify({
    openapi: '3.0.0',
    servers: [{ url: `${APP}/v1` }],
    paths: {
      '/a': { get: {}, put: { servers: [{ url: `${API}/v2` }, { url: `${OUTSIDE}/v3` }] } },
    },
  })
  const dir = mkdtempSync(join(tmpdir(), 'kovo-declared-surface-'))
  const reposDir = join(dir, 'repos')
  mkdirSync(join(reposDir, 'app-a'), { recursive: true })
  writeFileSync(join(reposDir, 'app-a', 'schema.graphql'), 'type Query {\n  me: String\n}\n')
  const storage = new Store(join(dir, 'data'))
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const seeds = [APP, API]
  const project = storage.createProject(
    newProject.parse({ requestId: randomUUID(), name: 'app-a', seeds }),
  )
  storage.importProjectSpec({
    requestId: randomUUID(),
    projectId: project.id,
    kind: 'openapi',
    name: 'api',
    content,
  })
  const { id: runId } = storage.createRun(
    newRun.parse({ requestId: randomUUID(), projectId: project.id, goal: 'declared surface' }),
  )
  const summary = await ingestDeclaredSurface({
    storage,
    runId,
    scopeRevision: storage.run(runId).scopeRevision,
    origins: seeds,
    grant: { canRead: o => seeds.includes(o) },
    reposDir,
    staticSnapshot: undefined,
    signal: new AbortController().signal,
  })
  const rows = storage.listEndpoints(runId)
  assert.deepEqual(
    rows
      .filter(r => r.source === 'openapi')
      .map(r => `${r.method} ${r.origin}${r.pathTemplate}`)
      .sort(),
    [`GET ${APP}/v1/a`, `PUT ${API}/v2/a`].sort(),
  )
  assert.deepEqual(summary.endpointsByOrigin, { [APP]: 1, [API]: 1 })
  // Repo GraphQL operations are kept on every target origin, not on the first one only.
  const sdl = rows.filter(r => r.pathTemplate.endsWith('#gql:query:me')).map(r => r.origin)
  assert.deepEqual([...new Set(sdl)].sort(), [...seeds].sort())
})
