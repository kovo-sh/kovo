/**
 * Workspace scope: the host never guesses which monorepo app a live origin deploys, so single-app repos, monorepos and
 * repos-dir layouts all fail open with full route parity (routes come from each app's declared OpenAPI document); the
 * route-IR walker still prunes explicit `allowedRelRoots` before out-of-scope trees consume the `maxFiles` budget.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test, { after, describe } from 'node:test'
import { codeRoutesProviders } from '../src/server/discovery/providers/code-routes.ts'
import { extractDeclaredRouteIR } from '../src/server/discovery/route-ir/declared-spec-routes.ts'
import {
  DEFAULT_ROUTE_IR_BUDGET,
  isPathInRelRoots,
  walkRouteIRFiles,
} from '../src/server/discovery/route-ir/walker.ts'
import type { DiscoveryEnv, SurfaceDelta } from '../src/server/discovery/spi.ts'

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

async function codeRoutes(root: string, origins: readonly string[]): Promise<SurfaceDelta> {
  const [provider] = codeRoutesProviders({ root })
  assert.ok(provider)
  return provider.discover({ runId: 'ws-scope', origins: [...origins] }, {
    signal: new AbortController().signal,
  } as DiscoveryEnv)
}

describe('code-routes provider workspace scope', () => {
  test('single-origin monorepo fails open: every workspace app keeps its declared routes', async () => {
    const root = fixture(MONOREPO)
    const delta = await codeRoutes(root, [ORIGIN])
    const files = new Set(
      delta.endpoints.map(e => (e.code?.file ?? '').split('/').slice(0, 2).join('/')),
    )
    assert.deepEqual([...files].sort(), ['apps/aux', 'apps/docs', 'apps/web'])
    assert.ok(delta.endpoints.every(e => e.origin === ORIGIN))
    assert.ok(!delta.truncations.some(t => t.budget === 'workspaceScope'))
  })

  test('single-app repo keeps 100% route parity with the unscoped walk', async () => {
    const root = fixture({
      'package.json': pkg('solo', { express: '4' }),
      'openapi.json': oas({ '/a': ['get'], '/b/{id}': ['put'], '/c/{id}': ['delete'] }),
    })
    const unscoped = extractDeclaredRouteIR({
      source: { kind: 'root', root, allowedRelRoots: null },
      signal: null,
    }).records.filter(r => r.protocol === 'http')
    const delta = await codeRoutes(root, [ORIGIN])
    assert.equal(unscoped.length, 3)
    assert.equal(delta.endpoints.length, unscoped.length)
    assert.ok(!delta.truncations.some(t => t.budget === 'workspaceScope'))
  })
})

describe('route-IR walker allowedRelRoots', () => {
  test('excluded sibling app trees never consume the maxFiles budget', () => {
    const files: Record<string, string> = {
      'tsconfig.json': '{}',
      'apps/web/a.ts': 'export const a = 1\n',
      'apps/web/b.ts': 'export const b = 1\n',
    }
    for (let i = 0; i < 40; i++) files[`apps/aaa-sibling/f${i}.ts`] = 'export const x = 1\n'
    const root = fixture(files)
    const budget = { ...DEFAULT_ROUTE_IR_BUDGET, maxFiles: 2 }
    const unscoped = walkRouteIRFiles(root, 'source', budget)
    assert.ok(unscoped.truncated.some(t => t.budget === 'maxFiles'))
    assert.ok(!unscoped.files.some(f => f.path.startsWith('apps/web/')))
    const scoped = walkRouteIRFiles(root, 'source', budget, undefined, ['apps/web'])
    assert.deepEqual(
      scoped.files.map(f => f.path),
      ['apps/web/a.ts', 'apps/web/b.ts'],
    )
    assert.deepEqual(scoped.truncated, [])
    assert.deepEqual(
      scoped.configs.map(c => c.path),
      ['tsconfig.json'],
    )
  })

  test('isPathInRelRoots admits scoped trees + ancestor-level config, rejects sibling apps', () => {
    const r = ['apps/web', 'packages/lib']
    assert.equal(isPathInRelRoots('apps/web/src/x.ts', r, false), true)
    assert.equal(isPathInRelRoots('apps', r, true), true)
    assert.equal(isPathInRelRoots('tsconfig.json', r, false), true)
    assert.equal(isPathInRelRoots('apps/webhooks', r, true), false)
    assert.equal(isPathInRelRoots('apps/docs/page.tsx', r, false), false)
    assert.equal(isPathInRelRoots('scripts', r, true), false)
    assert.equal(isPathInRelRoots('anything/at/all.ts', null, false), true)
  })
})
