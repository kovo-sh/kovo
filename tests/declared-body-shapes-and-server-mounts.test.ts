/**
 * Declared request bodies keep every media type, array item keys and an honest completeness flag; a server whose host
 * alone is unknown keeps its path prefix; and whatever a declared read leaves out reaches the Phase-0 summary.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'
import { newProject, newRun } from '../src/domain.ts'
import { DECLARED_SPEC_MAX_FILE_BYTES } from '../src/server/core/budgets/run-safety-budgets-repo-topology.ts'
import {
  placeDeclaredRoute,
  readDeclaredSpecDocument,
  resolveOpenApiServerMounts,
} from '../src/server/discovery/graph/world-graph-openapi.ts'
import { declaredBodyFieldPaths } from '../src/server/discovery/graph/world-graph-openapi-body.ts'
import {
  declaredReadWarnings,
  ingestDeclaredSurface,
} from '../src/server/discovery/providers/phase0/declared-surface.ts'
import type { DeclaredSurfaceSummary } from '../src/server/discovery/providers/phase0/types.ts'
import {
  servedSpecOpsOf,
  servedSpecRoutesOf,
} from '../src/server/engine/coding-swarm/served-openapi-ops.ts'
import { runAllRunDisposers } from '../src/server/run-disposers.ts'
import { closeSharedUntrustedComputePool } from '../src/server/runtime/sandbox/untrusted-compute-pool.ts'
import { Store } from '../src/server/store.ts'

after(closeSharedUntrustedComputePool)

const ORIGIN = 'https://app-a.example.com'
const objectOf = (...keys: string[]) => ({
  type: 'object',
  properties: Object.fromEntries(keys.map(k => [k, { type: 'string' }])),
})
const single = { kind: 'single_document' } as const
const readBody = (content: Record<string, unknown>, extra: Record<string, unknown> = {}) => {
  const doc = {
    openapi: '3.1.0',
    paths: { '/x': { post: { requestBody: { content } } } },
    ...extra,
  }
  const read = readDeclaredSpecDocument(doc, single)
  return { read, bodies: read.operations[0]?.bodies ?? [] }
}
const json = (schema: unknown) => ({ 'application/json': { schema } })

describe('declared request bodies', () => {
  test('every media type keeps its keys at its own location', () => {
    const { bodies } = readBody({
      ...json(objectOf('title')),
      'multipart/form-data': { schema: objectOf('title', 'file') },
    })
    assert.deepEqual(declaredBodyFieldPaths(bodies), [
      { name: 'title', location: 'json' },
      { name: 'title', location: 'form' },
      { name: 'file', location: 'form' },
    ])
  })

  test('an array of objects keeps its item keys', () => {
    const { bodies } = readBody(json({ type: 'array', items: objectOf('id', 'ownerId') }))
    assert.deepEqual(bodies, [
      {
        location: 'json',
        shape: { kind: 'array_of_objects', itemKeys: ['id', 'ownerId'], complete: true },
        fieldPaths: ['id', 'ownerId'],
      },
    ])
  })

  test('single-or-bulk bodies declare both shapes', () => {
    const { bodies } = readBody(
      json({ oneOf: [objectOf('id'), { type: 'array', items: objectOf('id') }] }),
    )
    assert.deepEqual(
      bodies.map(b => b.shape.kind),
      ['object', 'array_of_objects'],
    )
  })

  test('composition is read at any depth and a cycle terminates', () => {
    const deep = Array.from({ length: 8 }).reduce<unknown>(s => ({ allOf: [s] }), objectOf('deep'))
    assert.deepEqual(declaredBodyFieldPaths(readBody(json(deep)).bodies), [
      { name: 'deep', location: 'json' },
    ])
    const node = { ...objectOf('name'), allOf: [{ $ref: '#/components/schemas/Node' }] }
    const cyclic = readBody(json({ $ref: '#/components/schemas/Node' }), {
      components: { schemas: { Node: node } },
    })
    assert.deepEqual(
      cyclic.bodies.map(b => b.shape),
      [{ kind: 'object', keys: ['name'], complete: true }],
    )
  })

  test('a body that could not be read in full says so; a scalar or empty one is complete', () => {
    const partial = readBody(json({ allOf: [objectOf('a'), { $ref: '#/missing' }] }))
    assert.deepEqual(
      partial.bodies.map(b => b.shape),
      [{ kind: 'object', keys: ['a'], complete: false }],
    )
    assert.equal(partial.read.incompleteBodies, 1)
    const reasonOf = (schema: unknown) => {
      const { read, bodies } = readBody(json(schema))
      const shape = bodies[0]?.shape
      return [shape?.kind === 'opaque' ? shape.reason : shape?.kind, read.incompleteBodies]
    }
    assert.deepEqual(reasonOf({ $ref: '#/missing' }), ['unreadable', 1])
    assert.deepEqual(reasonOf({ type: 'string' }), ['scalar', 0])
    assert.deepEqual(reasonOf({ type: 'object' }), ['no_properties', 0])
  })

  test('a gap below the top level leaves the whole body incomplete', () => {
    const { read, bodies } = readBody(json({ properties: { a: {}, b: { $ref: '#/missing' } } }))
    assert.deepEqual(bodies, [
      {
        location: 'json',
        shape: { kind: 'object', keys: ['a', 'b'], complete: false },
        fieldPaths: ['a', 'b'],
      },
    ])
    assert.deepEqual([read.incompleteBodies, read.operations[0]?.paramRead], [1, 'partial'])
  })

  test('Swagger 2 bodies travel in every declared `consumes` location', () => {
    const parameters = [{ in: 'body', name: 'payload', schema: objectOf('id') }]
    const doc = {
      swagger: '2.0',
      consumes: ['application/json', 'application/xml'],
      paths: { '/x': { post: { parameters } } },
    }
    const [op] = readDeclaredSpecDocument(doc, single).operations
    assert.deepEqual(declaredBodyFieldPaths(op?.bodies ?? []), [
      { name: 'id', location: 'json' },
      { name: 'id', location: 'xml' },
    ])
  })

  const swagger2 = (pathItem: Record<string, unknown>) => ({
    swagger: '2.0',
    paths: { '/x/{id}': pathItem },
  })
  const bodyParam = (name: string, schema: unknown) => ({ in: 'body', name, schema })

  test('a Swagger 2 body declared on the path item reaches every operation', () => {
    const parameters = [bodyParam('payload', objectOf('ownerId')), { in: 'path', name: 'id' }]
    const { operations } = readDeclaredSpecDocument(
      swagger2({ parameters, post: {}, put: { parameters: [{ in: 'query', name: 'dry' }] } }),
      single,
    )
    const shape = { kind: 'object', keys: ['ownerId'], complete: true }
    assert.deepEqual(
      operations.map(o => [o.method, o.bodies, o.params.map(p => p.name)]),
      [
        ['POST', [{ location: 'json', shape, fieldPaths: ['ownerId'] }], ['id']],
        ['PUT', [{ location: 'json', shape, fieldPaths: ['ownerId'] }], ['id', 'dry']],
      ],
    )
  })

  test('an unreadable path-item body is counted, never dropped', () => {
    const parameters = [bodyParam('payload', { $ref: '#/missing' })]
    const read = readDeclaredSpecDocument(swagger2({ parameters, post: {} }), single)
    assert.equal(read.incompleteBodies, 1)
  })

  test('an operation parameter replaces its path-item twin, each read against its own file', () => {
    // Both files spell `#/definitions/Payload`: only the declaring document tells the two apart.
    const files: Record<string, unknown> = {
      'item.json': {
        definitions: { Payload: objectOf('fromItem') },
        parameters: [
          bodyParam('payload', { $ref: '#/definitions/Payload' }),
          { in: 'path', name: 'id' },
          { in: 'query', name: 'id' },
        ],
        get: {},
        post: { $ref: 'op.json#/post' },
      },
      'op.json': {
        definitions: { Payload: objectOf('fromOperation') },
        // A body is replaced whatever its name; `path` id is replaced, `query` id is another parameter.
        post: {
          parameters: [
            bodyParam('other', { $ref: '#/definitions/Payload' }),
            { in: 'path', name: 'id' },
          ],
        },
      },
    }
    const { operations, unresolvedPathRefs } = readDeclaredSpecDocument(
      swagger2({ $ref: 'item.json' }),
      { kind: 'repo_file', path: 'swagger.json', load: path => files[path] ?? null },
    )
    assert.equal(unresolvedPathRefs, 0)
    assert.deepEqual(
      operations.map(o => [o.method, declaredBodyFieldPaths(o.bodies).map(s => s.name)]),
      [
        ['GET', ['fromItem']],
        ['POST', ['fromOperation']],
      ],
    )
    assert.deepEqual(operations[1]?.params.map(p => `${p.location}:${p.name}`).sort(), [
      'path:id',
      'query:id',
    ])
  })
})

describe('declared server mounts', () => {
  const at = (url: unknown) => resolveOpenApiServerMounts({ servers: [{ url }] })

  test('a host variable without a default keeps the path prefix', () => {
    const gaps = ['variable_without_default']
    for (const url of [
      'https://{region}.app-a.example/api/v2',
      'https://{host}/api/v2',
      'https://app-a.example:{port}/api/v2/',
    ])
      assert.deepEqual(
        at(url),
        { mounts: [{ kind: 'unknown_host', basePrefix: '/api/v2' }], gaps },
        url,
      )
    const doc = {
      openapi: '3.0.3',
      servers: [{ url: 'https://{region}.app-a.example/api/v2' }],
      paths: { '/users': { get: {} } },
    }
    const read = readDeclaredSpecDocument(doc, single)
    assert.deepEqual(read.serverMountGaps, gaps)
    const [op] = read.operations
    assert.ok(op)
    assert.deepEqual(
      placeDeclaredRoute(op, [ORIGIN], () => true).routes.map(r => r.origin + r.routePath),
      [`${ORIGIN}/api/v2/users`],
    )
  })

  test('clean twin: a server with no readable prefix is reported, never guessed', () => {
    const root = [{ kind: 'relative', basePrefix: '' }]
    for (const [url, gap] of [
      ['https://app-a.example/{base}/v2', 'variable_without_default'],
      ['https://app-a.example{base}', 'variable_without_default'],
      ['{server}/api', 'variable_without_default'],
      ['http://[bad', 'unparseable_url'],
      ['ftp://app-a.example/api', 'non_http_scheme'],
      ['/[persona:u1:secret]/api', 'redacted_shape'],
      [7, 'not_a_server_object'],
    ] as const)
      assert.deepEqual(at(url), { mounts: root, gaps: [gap] }, String(url))
  })

  test('clean twin: no servers, or fully read ones, leave no gap', () => {
    assert.deepEqual(resolveOpenApiServerMounts({}).gaps, [])
    assert.deepEqual(at('/api'), { mounts: [{ kind: 'relative', basePrefix: '/api' }], gaps: [] })
    assert.deepEqual(resolveOpenApiServerMounts({ basePath: '/v1' }), {
      mounts: [{ kind: 'relative', basePrefix: '/v1' }],
      gaps: [],
    })
  })

  test('a served spec mounts under the kept prefix and counts its gaps', t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-served-gap-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const content = json({ $ref: '#/missing' })
    const body = JSON.stringify({
      openapi: '3.0.3',
      servers: [{ url: 'https://{region}.app-a.example/api/v2' }],
      paths: { '/users': { post: { requestBody: { content } } } },
    })
    const served = servedSpecRoutesOf(body, '/kovo-scratch/exchanges/x.body', {
      served: ORIGIN,
      target: ORIGIN,
    })
    assert.equal(served.mount, '/api/v2')
    assert.deepEqual(
      served.rows.map(r => r.op),
      ['POST /api/v2/users'],
    )
    writeFileSync(join(dir, 'x.body'), body)
    const counters: string[] = []
    const archive = {
      origin: ORIGIN,
      artifact: '/kovo-scratch/exchanges/x.body',
      bodyTruncated: false,
    }
    const exchanges = [{ status: 200, bodyDigest: 'd', archive }] as unknown as Parameters<
      typeof servedSpecOpsOf
    >[0]['exchanges']
    servedSpecOpsOf(
      { exchanges, exchangesDir: dir, plane: dir },
      {
        target: ORIGIN,
        wireOrigins: new Set([ORIGIN]),
        digests: new Set(),
        recordMount: () => {},
        counter: name => void counters.push(name),
      },
    )
    assert.ok(counters.includes('route_ledger.served_spec_incomplete_bodies'))
    assert.ok(
      counters.includes('route_ledger.served_spec_server_mount_gap.variable_without_default'),
    )
  })
})

describe('Phase-0 declared surface completeness', () => {
  const ingest = async (
    t: { after: (fn: () => void) => void },
    spec: unknown,
    oversizeSdl: boolean,
  ): Promise<{ summary: DeclaredSurfaceSummary; paths: string[] }> => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-declared-completeness-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const reposDir = join(dir, 'repos')
    mkdirSync(join(reposDir, 'app-a'), { recursive: true })
    writeFileSync(join(reposDir, 'app-a', 'schema.graphql'), 'type Query { me: String }\n')
    if (oversizeSdl)
      writeFileSync(
        join(reposDir, 'app-a', 'big.graphql'),
        '#'.repeat(DECLARED_SPEC_MAX_FILE_BYTES + 1),
      )
    const storage = new Store(join(dir, 'data'))
    t.after(() => storage.close())
    const project = storage.createProject(
      newProject.parse({ requestId: randomUUID(), name: 'app-a', seeds: [ORIGIN] }),
    )
    storage.importProjectSpec({
      requestId: randomUUID(),
      projectId: project.id,
      kind: 'openapi',
      name: 'api',
      content: JSON.stringify(spec),
    })
    const run = storage.createRun(
      newRun.parse({ requestId: randomUUID(), projectId: project.id, goal: 'declared' }),
    )
    try {
      const summary = await ingestDeclaredSurface({
        storage,
        runId: run.id,
        scopeRevision: 1,
        origins: [ORIGIN],
        grant: { canRead: origin => origin === ORIGIN },
        reposDir,
        mountedRepos: [],
        signal: new AbortController().signal,
      })
      const paths = storage
        .listEndpoints(run.id)
        .filter(e => e.source === 'openapi')
        .map(e => e.pathTemplate)
      return { summary, paths }
    } finally {
      runAllRunDisposers(run.id)
    }
  }

  test('a partial read names everything it may be missing', async t => {
    const { summary, paths } = await ingest(
      t,
      {
        openapi: '3.0.3',
        servers: [{ url: 'https://{region}.app-a.example/api/v2' }],
        paths: { '/users': { post: { requestBody: { content: json({ $ref: 'user.json' }) } } } },
      },
      true,
    )
    assert.deepEqual(paths, ['/api/v2/users'])
    assert.deepEqual(summary.completeness, {
      kind: 'partial',
      unresolvedRefs: 1,
      incompleteBodies: 1,
      serverMountGaps: ['variable_without_default'],
      refusedPathKeys: 0,
      unreadSdlDocuments: 1,
    })
    assert.equal(declaredReadWarnings(summary.completeness).length, 4)
  })

  test('clean twin: a fully read surface is complete, and upload fields are kept', async t => {
    const { summary } = await ingest(
      t,
      {
        openapi: '3.0.3',
        paths: {
          '/files': {
            post: {
              requestBody: {
                content: {
                  ...json(objectOf('title')),
                  'multipart/form-data': { schema: objectOf('file') },
                },
              },
            },
          },
        },
      },
      false,
    )
    assert.deepEqual(summary.completeness, { kind: 'complete' })
    assert.deepEqual(declaredReadWarnings(summary.completeness), [])
    assert.equal(summary.params, 2)
    assert.equal(summary.sdlRoutes, 1)
  })
})
