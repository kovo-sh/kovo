/**
 * Workspace scope: the host never guesses which monorepo app a live origin deploys, so single-app repos, monorepos and
 * repos-dir layouts all fail open with full route parity (routes come from each app's declared OpenAPI document); the
 * route-IR `source` walk reads JS/TS only, so polyglot trees never consume its byte / file budget.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test, { after, describe } from 'node:test'
import { extractCodeRoutesDelta } from '../src/server/discovery/providers/code-routes.ts'
import { extractDeclaredRouteIR } from '../src/server/discovery/route-ir/declared-spec-routes.ts'
import {
  DEFAULT_ROUTE_IR_BUDGET,
  walkRouteIRFiles,
} from '../src/server/discovery/route-ir/walker.ts'
import type { SurfaceDelta } from '../src/server/discovery/spi.ts'

const ORIGIN = 'https://app.example.test'
const roots: string[] = []
after(() => {
  for (const r of roots) rmSync(r, { recursive: true, force: true })
})

function fixture(files: Record<string, string>, base?: string): string {
  const root = base ?? mkdtempSync(join(tmpdir(), 'kovo-ws-scope-'))
  if (!base) roots.push(root)
  for (const [rel, content] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), content)
  }
  return root
}

const pkg = (name: string, dependencies: Record<string, string> = {}): string =>
  JSON.stringify({ name, dependencies })

/** Minimal OpenAPI 3 document declaring `methods` per path (`{id}` templates). */
const oas = (paths: Record<string, readonly string[]>): string =>
  JSON.stringify({
    openapi: '3.0.0',
    paths: Object.fromEntries(
      Object.entries(paths).map(([p, ms]) => [
        p,
        Object.fromEntries(ms.map(m => [m, { responses: {} }])),
      ]),
    ),
  })

/** Three workspace apps + a shared `packages/lib`; each app declares its HTTP routes in an `openapi.json`. */
const MONOREPO: Record<string, string> = {
  'package.json': JSON.stringify({
    name: 'fx',
    private: true,
    workspaces: ['apps/*', 'packages/*'],
  }),
  Dockerfile:
    'FROM node:22\nCOPY apps/web ./apps/web\nCOPY packages ./packages\nCMD ["node","apps/web/server.js"]\n',
  'apps/web/package.json': pkg('@fx/web', {
    '@remix-run/node': '2',
    '@trpc/server': '11',
    express: '4',
    '@fx/lib': 'workspace:*',
  }),
  'apps/web/app/routes/projects.$id.tsx':
    'export async function loader() { return null }\nexport default function P() { return null }\n',
  'apps/web/server.ts':
    "import express from 'express'\nconst app = express()\n" +
    "app.get('/api/projects/:id', (req, res) => res.json({}))\napp.post('/api/projects', (req, res) => res.json({}))\napp.listen(3000)\n",
  'apps/web/openapi.json': oas({ '/api/projects/{id}': ['get'], '/api/projects': ['post'] }),
  'apps/web/src/tenant.ts':
    "export const h = (req: { headers: Record<string, string> }) => req.headers['x-org-id']\n",
  'apps/aux/package.json': pkg('@fx/aux', { hono: '4' }),
  'apps/aux/src/index.ts':
    "import { Hono } from 'hono'\nconst app = new Hono()\napp.get('/aux/jobs', c => c.json({}))\nexport default app\n",
  'apps/aux/openapi.json': oas({ '/aux/jobs': ['get'] }),
  'apps/aux/src/tenant.ts':
    "export const h = (req: { headers: Record<string, string> }) => req.headers['x-workspace-id']\n",
  'apps/docs/package.json': pkg('@fx/docs', { next: '15', react: '19' }),
  'apps/docs/app/guides/page.tsx': 'export default function G() { return null }\n',
  'apps/docs/app/api/search/route.ts': 'export async function GET() { return Response.json({}) }\n',
  'apps/docs/openapi.json': oas({ '/api/search': ['get'] }),
  'packages/lib/package.json': pkg('@fx/lib'),
  'packages/lib/src/auth.ts':
    "import jwt from 'jsonwebtoken'\nexport const check = (t: string) => jwt.verify(t, 'k')\n",
}

function codeRoutes(
  root: string,
  origins: readonly string[],
  readable: readonly string[] = origins,
): SurfaceDelta {
  const grant = { canRead: (o: string) => readable.includes(o) }
  const delta = extractCodeRoutesDelta({ root }, origins, grant, new AbortController().signal)
  assert.ok(delta)
  return delta
}

describe('code-routes workspace scope', () => {
  test('single-origin monorepo fails open: every workspace app keeps its declared routes', () => {
    const root = fixture(MONOREPO)
    const delta = codeRoutes(root, [ORIGIN])
    const files = new Set(
      delta.endpoints.map(e => (e.code?.file ?? '').split('/').slice(0, 2).join('/')),
    )
    assert.deepEqual([...files].sort(), ['apps/aux', 'apps/docs', 'apps/web'])
    assert.ok(delta.endpoints.every(e => e.origin === ORIGIN))
    assert.ok(!delta.truncations.some(t => t.budget === 'workspaceScope'))
  })

  test('single-app repo keeps 100% route parity with the unscoped walk', () => {
    const root = fixture({
      'package.json': pkg('solo', { express: '4' }),
      'openapi.json': oas({ '/a': ['get'], '/b/{id}': ['put'], '/c/{id}': ['delete'] }),
    })
    const unscoped = extractDeclaredRouteIR({
      source: { kind: 'root', root },
      signal: null,
    }).records.filter(r => r.protocol === 'http')
    const delta = codeRoutes(root, [ORIGIN])
    assert.equal(unscoped.length, 3)
    assert.equal(delta.endpoints.length, unscoped.length)
    assert.ok(!delta.truncations.some(t => t.budget === 'workspaceScope'))
  })
})

describe('code-routes multi-origin attribution', () => {
  const API = 'http://api.test'
  const rows = (delta: SurfaceDelta) =>
    delta.endpoints.map(e => `${e.method} ${e.origin}${e.routeTemplate}`).sort()

  test('a multi-origin repo keeps its declared routes on every approved origin', () => {
    const root = fixture({ 'openapi.json': oas({ '/a': ['get'] }) })
    const delta = codeRoutes(root, [ORIGIN, API])
    assert.deepEqual(rows(delta), [`GET ${API}/a`, `GET ${ORIGIN}/a`].sort())
    assert.deepEqual(delta.truncations, [])
  })

  test('operation servers pick their origin; an unreadable origin never receives a row', () => {
    const spec = JSON.stringify({
      openapi: '3.0.0',
      servers: [{ url: `${ORIGIN}/v1` }],
      paths: {
        '/a': {
          get: {},
          post: { servers: [{ url: `${API}/v2` }, { url: 'http://outside.test/v3' }] },
        },
      },
    })
    const root = fixture({ 'openapi.json': spec })
    assert.deepEqual(
      rows(codeRoutes(root, [ORIGIN, API])),
      [`GET ${ORIGIN}/v1/a`, `POST ${API}/v2/a`].sort(),
    )
    // Approved but no longer readable: the grant alone decides.
    const revoked = codeRoutes(root, [ORIGIN, API], [ORIGIN])
    assert.ok(revoked.endpoints.every(e => e.origin === ORIGIN))
    const none = codeRoutes(root, [ORIGIN, API], [])
    assert.deepEqual(none.endpoints, [])
    assert.deepEqual(
      none.truncations.map(t => [t.budget, t.dropped]),
      [['originAttribution', 2]],
    )
  })
})

describe('code-routes operation declared by two documents', () => {
  const patchUser = (path: string, keys: readonly string[]): string =>
    JSON.stringify({
      openapi: '3.0.0',
      paths: {
        [path]: {
          patch: {
            requestBody: {
              content: {
                'application/json': {
                  schema: {
                    type: 'object',
                    properties: Object.fromEntries(keys.map(k => [k, { type: 'string' }])),
                  },
                },
              },
            },
          },
        },
      },
    })
  const slots = (delta: SurfaceDelta) =>
    delta.params.map(p => `${p.method} ${p.routeTemplate} ${p.location}:${p.name}`).sort()

  test('one endpoint row carries the union of both documents body slots', () => {
    const root = fixture({
      'docs/a-public.yaml': patchUser('/users/{id}', ['name']),
      'docs/b-internal.yaml': patchUser('/users/{id}', ['name', 'role', 'tenantId']),
    })
    const delta = codeRoutes(root, [ORIGIN])
    assert.deepEqual(
      delta.endpoints.map(e => [e.method, e.routeTemplate, e.code?.file]),
      [['PATCH', '/users/:id', 'docs/a-public.yaml']],
    )
    assert.deepEqual(slots(delta), [
      'PATCH /users/:id json:name',
      'PATCH /users/:id json:role',
      'PATCH /users/:id json:tenantId',
      'PATCH /users/:id path:id',
    ])
    assert.deepEqual(delta.truncations, [])
  })

  test('a repeated document adds nothing, and a renamed path parameter is no second slot', () => {
    const root = fixture({
      'docs/a.yaml': patchUser('/users/{id}', ['name']),
      'docs/b.yaml': patchUser('/users/{id}', ['name']),
      'docs/c.yaml': patchUser('/users/{userId}', ['name']),
    })
    const delta = codeRoutes(root, [ORIGIN])
    assert.equal(delta.endpoints.length, 1)
    assert.deepEqual(slots(delta), ['PATCH /users/:id json:name', 'PATCH /users/:id path:id'])
  })
})

describe('code-routes declared path fidelity', () => {
  test('a dotted RPC path segment stays a declared route', () => {
    const root = fixture({ 'openapi.json': oas({ '/rpc/org.acme.getSummary': ['get'] }) })
    assert.deepEqual(
      codeRoutes(root, [ORIGIN]).endpoints.map(e => `${e.method} ${e.routeTemplate}`),
      ['GET /rpc/org.acme.getSummary'],
    )
  })
})

describe('route-IR declared-spec walk', () => {
  test('non-spec documents never consume the maxFiles budget', () => {
    const files: Record<string, string> = {
      'tsconfig.json': '{}',
      'README.md': '# app\n',
      'z/a.json': JSON.stringify({ openapi: '3.0.0', paths: {} }),
      'z/b.yaml': 'openapi: 3.0.0\npaths: {}\n',
      'a/f.yml': 'swagger: "2.0"\npaths: {}\n',
    }
    const root = fixture(files)
    const walk = walkRouteIRFiles(root, { ...DEFAULT_ROUTE_IR_BUDGET, maxFiles: 2 })
    assert.deepEqual(
      walk.files.map(f => f.path),
      ['a/f.yml', 'z/a.json'],
    )
    assert.deepEqual(walk.truncated, [{ budget: 'maxFiles', limit: 2, dropped: 1 }])
  })
})
