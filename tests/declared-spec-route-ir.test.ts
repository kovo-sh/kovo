/**
 * Declared-spec route IR (the single production `RouteGuardIRRecord` producer after the framework route extractors
 * were retired) plus the two framework-agnostic AST helpers that outlived them: the `'use server'` declaration scanner
 * and the syntactic passthrough-middleware test.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, it } from 'node:test'
import ts from 'typescript'
import { isPassthroughMiddlewareFn } from '../src/server/discovery/audit/middleware-passthrough.ts'
import { compileSinkHypotheses } from '../src/server/discovery/audit/sink-hypothesis-compiler.ts'
import { extractDeclaredRouteIR } from '../src/server/discovery/route-ir/declared-spec-routes.ts'
import {
  extractRepoServerActionDeclarations,
  extractServerActionDeclarations,
} from '../src/server/discovery/server-action-declarations.ts'
import { pairStaticServerActions } from '../src/server/engine/app-knowledge-static-ops.ts'
import { extractServerActionParamShapesFromRepo } from '../src/server/engine/next-action-hydrate.ts'
import { staticCreateRecipesFromSurface } from '../src/server/orchestration/run-session-static-recipes.ts'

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

function repo(files: Record<string, string>): { root: string; [Symbol.dispose](): void } {
  const root = mkdtempSync(join(tmpdir(), 'declared-spec-ir-'))
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return { root, [Symbol.dispose]: () => rmSync(root, { recursive: true, force: true }) }
}

describe('extractDeclaredRouteIR', () => {
  it('projects every OpenAPI operation with declared slots, security labels, and its spec-line anchor', () => {
    using r = repo({
      'api/openapi.json': OPENAPI_JSON,
      'package.json': '{"name":"app","version":"1.0.0"}',
    })
    const res = extractDeclaredRouteIR({
      source: { kind: 'root', root: r.root, allowedRelRoots: null },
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
    assert.deepEqual(get.guardChain, ['bearerAuth'])
    assert.deepEqual(get.paramSlots, [
      { name: 'docId', location: 'path' },
      { name: 'limit', location: 'query' },
    ])
    assert.equal(get.provenance, 'proven')
    assert.deepEqual(
      res.records.find(rec => rec.method === 'DELETE')!.guardChain,
      [],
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
      source: { kind: 'root', root: r.root, allowedRelRoots: null },
      signal: null,
    })
    assert.equal(res.records.length, 1)
    const put = res.records[0]!
    assert.equal(put.opKey, 'http:PUT /admin/users/:id')
    assert.deepEqual(put.guardChain, ['apiKey'])
    assert.deepEqual(put.paramSlots, [
      { name: 'id', location: 'path' },
      { name: 'role', location: 'body' },
    ])
    assert.equal(put.line, 3)
    assert.equal(res.diagnostics.parseFailures, 1)
  })

  it('honours deployed workspace roots and in-memory sources through the same eligibility filter', () => {
    using r = repo({
      'apps/api/openapi.json': OPENAPI_JSON,
      'apps/admin/swagger.yaml': SWAGGER_YAML,
    })
    const scoped = extractDeclaredRouteIR({
      source: { kind: 'root', root: r.root, allowedRelRoots: ['apps/api'] },
      signal: null,
    })
    assert.ok(scoped.records.length > 0)
    assert.ok(scoped.records.every(rec => rec.sourceFile === 'apps/api/openapi.json'))
    const mem = extractDeclaredRouteIR({
      source: {
        kind: 'files',
        files: new Map([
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

  it('declared-spec records never reach the sink compiler as unresolved code entry points', () => {
    using r = repo({
      'openapi.json': OPENAPI_JSON,
      'src/server.ts': 'export const handler = () => 1\n',
    })
    const ir = extractDeclaredRouteIR({
      source: { kind: 'root', root: r.root, allowedRelRoots: null },
      signal: null,
    })
    assert.equal(ir.records.length, 3)
    const report = compileSinkHypotheses({ repoDir: r.root, routeIr: ir.records })
    assert.equal(report.entrypoints, 0)
    assert.equal(report.unresolvedEntrypoints, 0)
  })

  it('mounts every pathTemplate under the declared servers[].url path / Swagger 2 basePath', () => {
    const spec = (head: Record<string, unknown>, path: string): string =>
      JSON.stringify({ ...head, paths: { [path]: { get: { responses: {} } } } })
    const mem = extractDeclaredRouteIR({
      source: {
        kind: 'files',
        files: new Map([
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
          source: { kind: 'root', root: r.root, allowedRelRoots: null },
          signal: ac.signal,
        }),
      /run aborted/,
    )
  })
})

describe('extractServerActionDeclarations', () => {
  it('lists file-level `use server` exports and inline `use server` functions with their lines', () => {
    const fileLevel = [
      "'use server'",
      'export async function createDoc(form) {}',
      'export const removeDoc = withAuth(async id => {})',
      'const rename = async () => {}',
      'export { rename }',
    ].join('\n')
    assert.deepEqual(extractServerActionDeclarations('app/actions.ts', fileLevel), [
      { name: 'createDoc', line: 2 },
      { name: 'removeDoc', line: 3 },
      { name: 'rename', line: 5 },
    ])
    const inline = [
      'export default function Page() {',
      '  async function save(data) {',
      "    'use server'",
      '  }',
      '  return null',
      '}',
    ].join('\n')
    assert.deepEqual(extractServerActionDeclarations('app/page.tsx', inline), [
      { name: 'save', line: 2 },
    ])
    assert.deepEqual(extractServerActionDeclarations('lib/util.ts', 'export const x = 1'), [])
  })
})

describe('static server actions: repo declarations -> live pairing -> create recipe', () => {
  it('pairs a live action by export name, attaches its colocated page and object fields, and mints a recipe', () => {
    using r = repo({
      'app/projects/[projectId]/actions.ts': [
        "'use server'",
        'export async function createTask(input: { title: string; projectId: string }) { return input }',
        'export async function archiveTask(input: { taskId: string }) { return input }',
      ].join('\n'),
      'lib/plain.ts': 'export const createTask = 1',
    })
    const ac = new AbortController()
    const { declarations, truncated } = extractRepoServerActionDeclarations({
      root: r.root,
      allowedRelRoots: null,
      signal: ac.signal,
    })
    assert.deepEqual(truncated, [])
    assert.deepEqual(
      declarations.map(d => `${d.file}:${d.line}:${d.name}`),
      [
        'app/projects/[projectId]/actions.ts:2:createTask',
        'app/projects/[projectId]/actions.ts:3:archiveTask',
      ],
    )
    const actionId = 'a'.repeat(40)
    const live = {
      origin: 'http://app.test',
      actionId,
      exportName: 'createTask',
      pageRoute: '/projects/p-1',
    }
    const paired = pairStaticServerActions(
      [live],
      declarations,
      extractServerActionParamShapesFromRepo(r.root),
    )
    assert.equal(paired.live[0]!.source?.page, '/projects/:projectId')
    assert.deepEqual(paired.live[0]!.source?.bodyParams, ['title', 'projectId'])
    assert.deepEqual(
      paired.sourceOnly.map(s => [s.symbol, s.pathTemplate]),
      [['archiveTask', '/projects/:projectId']],
    )
    const recipes = staticCreateRecipesFromSurface(
      { routeIr: [], serverActions: paired },
      'http://app.test',
    )
    assert.deepEqual(
      recipes.map(rec => [rec.path, rec.body, rec.protocolHeaders]),
      [
        [
          '/projects/p-1',
          JSON.stringify([{ title: 'kovo', projectId: 'kovo' }]),
          { 'next-action': actionId },
        ],
      ],
    )
  })
})

describe('isPassthroughMiddlewareFn', () => {
  const fnOf = (src: string): ts.FunctionLikeDeclaration => {
    const sf = ts.createSourceFile('m.ts', src, ts.ScriptTarget.Latest, true)
    let hit: ts.FunctionLikeDeclaration | undefined
    const visit = (n: ts.Node): void => {
      if (!hit && (ts.isArrowFunction(n) || ts.isFunctionExpression(n))) hit = n
      ts.forEachChild(n, visit)
    }
    visit(sf)
    return hit!
  }

  it('accepts a body that only calls next and rejects one that denies', () => {
    assert.equal(
      isPassthroughMiddlewareFn(fnOf('const m = async (c, next) => { c.log(); await next() }')),
      true,
    )
    assert.equal(isPassthroughMiddlewareFn(fnOf('const m = (c, next) => next()')), true)
    assert.equal(
      isPassthroughMiddlewareFn(
        fnOf('const m = async (c, next) => { if (!c.user) return c.json({}, 429); return next() }'),
      ),
      true,
    )
    assert.equal(
      isPassthroughMiddlewareFn(
        fnOf('const m = async (c, next) => { if (!c.user) return c.json({}, 401); await next() }'),
      ),
      false,
    )
    assert.equal(
      isPassthroughMiddlewareFn(
        fnOf('const m = async (c, next) => { if (!c.user) throw new Error("x"); await next() }'),
      ),
      false,
    )
    assert.equal(
      isPassthroughMiddlewareFn(
        fnOf('const m = async (c, next) => { if (!c.user) return; await next() }'),
      ),
      false,
    )
  })
})
