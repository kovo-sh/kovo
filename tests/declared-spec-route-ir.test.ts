/**
 * Declared-spec route IR (the single production `RouteGuardIRRecord` producer after the framework route extractors
 * were retired).
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, it } from 'node:test'
import { extractDeclaredRouteIR } from '../src/server/discovery/route-ir/declared-spec-routes.ts'

const OPENAPI_JSON = JSON.stringify(
  {
    openapi: '3.0.3',
    security: [{ bearerAuth: [] }],
    components: {
      parameters: { Limit: { name: 'limit', in: 'query' } },
      schemas: {
        NewDoc: {
          type: 'object',
          properties: { title: { type: 'string' }, ownerId: { type: 'string' } },
        },
      },
    },
    paths: {
      '/docs/{docId}': {
        parameters: [{ name: 'docId', in: 'path', required: true }],
        get: {
          parameters: [
            { $ref: '#/components/parameters/Limit' },
            { name: 'x-trace', in: 'header' },
          ],
        },
        delete: { security: [] },
      },
      '/docs': {
        post: {
          requestBody: {
            content: { 'application/json': { schema: { $ref: '#/components/schemas/NewDoc' } } },
          },
        },
      },
    },
  },
  null,
  2,
)

const SWAGGER_YAML = [
  'swagger: "2.0"',
  'paths:',
  '  /admin/users/{id}:',
  '    put:',
  '      security:',
  '        - apiKey: []',
  '      parameters:',
  '        - name: id',
  '          in: path',
  '        - name: body',
  '          in: body',
  '          schema:',
  '            properties:',
  '              role:',
  '                type: string',
  '',
].join('\n')

const asSourceFiles = (entries: Iterable<readonly [string, string]>) =>
  [...entries].map(([path, content]) => ({ path, content }))

function repo(files: Record<string, string>): { root: string; [Symbol.dispose](): void } {
  const root = mkdtempSync(join(tmpdir(), 'declared-spec-ir-'))
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return { root, [Symbol.dispose]: () => rmSync(root, { recursive: true, force: true }) }
}

const requires = (scheme: string) => ({
  kind: 'required',
  alternatives: [[{ scheme, scopes: [] }]],
  allowsAnonymous: false,
})

describe('extractDeclaredRouteIR', () => {
  it('projects every OpenAPI operation with declared slots, security labels, and its spec-line anchor', () => {
    using r = repo({
      'api/openapi.json': OPENAPI_JSON,
      'package.json': '{"name":"app","version":"1.0.0"}',
    })
    const res = extractDeclaredRouteIR({
      source: { kind: 'root', root: r.root },
      signal: null,
    })
    assert.deepEqual(
      res.records.map(rec => rec.opKey),
      ['http:DELETE /docs/:docId', 'http:GET /docs/:docId', 'http:POST /docs'],
    )
    const get = res.records.find(rec => rec.opKey === 'http:GET /docs/:docId')!
    assert.equal(get.framework, 'openapi')
    assert.equal(get.sourceFile, 'api/openapi.json')
    assert.equal(
      get.line,
      OPENAPI_JSON.split('\n').findIndex(l => l.includes('"/docs/{docId}"')) + 1,
    )
    assert.deepEqual(get.security, requires('bearerAuth'))
    // Header params are kept like on the project-spec ingest path (one shared `in` -> location mapping).
    assert.deepEqual(get.paramSlots, [
      { name: 'docId', location: 'path' },
      { name: 'limit', location: 'query' },
      { name: 'x-trace', location: 'header' },
    ])
    assert.equal(get.provenance, 'proven')
    assert.deepEqual(
      res.records.find(rec => rec.method === 'DELETE')!.security,
      { kind: 'anonymous_only' },
      'operation-level `security: []`',
    )
    assert.deepEqual(res.records.find(rec => rec.method === 'POST')!.paramSlots, [
      { name: 'title', location: 'body' },
      { name: 'ownerId', location: 'body' },
    ])
    assert.equal(res.diagnostics.parseFailures, 0)
  })

  it('reads YAML Swagger 2.0 body parameters and counts a version-marked non-document as a parse failure', () => {
    using r = repo({
      'swagger.yaml': SWAGGER_YAML,
      'broken.json': '{"openapi": "3.1.0", "info": {}}',
    })
    const res = extractDeclaredRouteIR({
      source: { kind: 'root', root: r.root },
      signal: null,
    })
    assert.equal(res.records.length, 1)
    const put = res.records[0]!
    assert.equal(put.opKey, 'http:PUT /admin/users/:id')
    assert.deepEqual(put.security, requires('apiKey'))
    assert.deepEqual(put.paramSlots, [
      { name: 'id', location: 'path' },
      { name: 'role', location: 'body' },
    ])
    assert.equal(put.line, 3)
    assert.equal(res.diagnostics.parseFailures, 1)
  })

  it('in-memory sources go through the same declared-spec eligibility filter', () => {
    const mem = extractDeclaredRouteIR({
      source: {
        kind: 'files',
        files: asSourceFiles([
          ['spec/swagger.yml', SWAGGER_YAML],
          ['src/app.ts', 'export {}'],
        ]),
      },
      signal: null,
    })
    assert.deepEqual(
      mem.records.map(rec => `${rec.opKey}@${rec.sourceFile}`),
      ['http:PUT /admin/users/:id@spec/swagger.yml'],
    )
    assert.equal(mem.filesScanned, 1, 'source files are not declared-spec candidates')
  })

  it('mounts every pathTemplate under the declared servers[].url path / Swagger 2 basePath', () => {
    const spec = (head: Record<string, unknown>, path: string): string =>
      JSON.stringify({ ...head, paths: { [path]: { get: { responses: {} } } } })
    const mem = extractDeclaredRouteIR({
      source: {
        kind: 'files',
        files: asSourceFiles([
          [
            'oas3-relative.json',
            spec({ openapi: '3.0.3', servers: [{ url: '/api/v1/' }] }, '/users/{id}'),
          ],
          [
            'oas3-absolute.json',
            spec({ openapi: '3.1.0', servers: [{ url: 'https://example.com/api/v2' }] }, '/orgs'),
          ],
          [
            'oas3-root.json',
            spec({ openapi: '3.0.0', servers: [{ url: 'https://example.com/' }] }, '/health'),
          ],
          [
            'oas3-templated.json',
            spec({ openapi: '3.0.0', servers: [{ url: '{scheme}://h/x' }] }, '/raw'),
          ],
          ['swagger2.json', spec({ swagger: '2.0', basePath: '/api' }, '/items/{itemId}')],
        ]),
      },
      signal: null,
    })
    assert.deepEqual(mem.records.map(rec => `${rec.pathTemplate}@${rec.sourceFile}`).sort(), [
      '/api/items/:itemId@swagger2.json',
      '/api/v1/users/:id@oas3-relative.json',
      '/api/v2/orgs@oas3-absolute.json',
      '/health@oas3-root.json',
      '/raw@oas3-templated.json',
    ])
    const users = mem.records.find(rec => rec.sourceFile === 'oas3-relative.json')
    assert.equal(users?.opKey, 'http:GET /api/v1/users/:id')
    assert.deepEqual(users?.paramSlots, [{ name: 'id', location: 'path' }])
    assert.equal(users?.line, 1, 'line anchor still resolves the raw `paths` key')
  })

  it('fails closed on an aborted run signal', () => {
    using r = repo({ 'openapi.json': OPENAPI_JSON })
    const ac = new AbortController()
    ac.abort(new Error('run aborted'))
    assert.throws(
      () =>
        extractDeclaredRouteIR({
          source: { kind: 'root', root: r.root },
          signal: ac.signal,
        }),
      /run aborted/,
    )
  })
})
