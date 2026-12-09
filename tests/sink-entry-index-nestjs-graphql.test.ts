/**
 * Sink entrypoint resolution for reference-bound handlers (resolver-map identifiers, barrel re-exports, tsconfig path
 * aliases, middleware chains, handler factories): hand-built route records resolve through the call-graph binder; a
 * handler-less outbound call stays unresolved and non-handler values classify by AST value kind.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, test } from 'node:test'
import { buildSinkCallGraph } from '../src/server/discovery/audit/sink-callgraph-binder.ts'
import {
  buildSinkEntryIndex,
  resolveEntryHandler,
} from '../src/server/discovery/audit/sink-entry-index.ts'
import { compileSinkHypotheses } from '../src/server/discovery/audit/sink-hypothesis-compiler.ts'
import type { RouteGuardIRRecord } from '../src/server/discovery/route-ir/types.ts'

const tmpRoots: string[] = []
after(() => {
  for (const r of tmpRoots) rmSync(r, { recursive: true, force: true })
})

function writeRepo(files: Readonly<Record<string, string>>): string {
  const root = mkdtempSync(join(tmpdir(), 'sink-entry-nest-'))
  tmpRoots.push(root)
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return root
}

const pkg = (name: string): string => JSON.stringify({ name, private: true })

// ---- Reference-bound handlers -------------------------------------------------------------------------------------

const REF_REPO: Record<string, string> = {
  'package.json': pkg('ref-root'),
  'packages/api/package.json': pkg('api'),
  'packages/api/tsconfig.json': JSON.stringify({
    compilerOptions: { baseUrl: '.', paths: { '@/*': ['src/*'] } },
  }),
  'packages/api/src/db.ts': `export const db = { widget: { findUnique: async (_: unknown) => null } }
`,
  'packages/api/src/handlers/update-widget.ts': `import { db } from '../db'

export async function updateWidget(_parent: unknown, args: { id: string }) {
  return db.widget.findUnique({ where: { id: args.id } })
}
`,
  'packages/api/src/handlers/index.ts': `export { updateWidget } from './update-widget'
`,
  'packages/api/src/resolvers.ts': `import { updateWidget } from './handlers'

const widgetById = async (_parent: unknown, args: { id: string }) => args.id

export const resolvers = {
  Query: {
    widget: widgetById,
    widgetConfig: {
      resolve: async (_parent: unknown, args: { id: string }) => args.id,
    },
  },
  Mutation: {
    updateWidget,
  },
}
`,
  'packages/api/src/platform/forwarding-route.ts': `export function createForwardingRoute(config: { target: string }) {
  const limiter = () => true
  return async function handle(request: Request) {
    if (!limiter()) return new Response(null, { status: 429 })
    return fetch(config.target, { method: 'POST', body: await request.text() })
  }
}
`,
  'packages/api/src/platform/index.ts': `export * from './forwarding-route'
`,
  'packages/api/src/app/api/forward/route.ts': `import { createForwardingRoute } from '@/platform'

export const POST = createForwardingRoute({
  target: 'https://upstream.invalid/hook',
})
`,
  'packages/api/src/server.ts': `import { requireUser } from './auth'
import { updateWidget } from './handlers'

router.post('/widgets/:id', requireUser, updateWidget)
http.get(remoteUrl, { responseType: 'arraybuffer' })
`,
  'packages/api/src/auth.ts': `export function requireUser(req: any, _res: any, next: () => void) {
  if (!req.user) throw new Error('unauthorized')
  next()
}
`,
}

function lineOf(text: string, needle: string): number {
  const idx = text.indexOf(needle)
  assert.ok(idx >= 0, needle)
  return text.slice(0, idx).split('\n').length
}

function rec(sourceFile: string, needle: string, method = 'POST'): RouteGuardIRRecord {
  return {
    opKey: `test:${method} ${sourceFile}#${needle}`,
    protocol: 'http',
    framework: 'express',
    method,
    pathTemplate: `/${needle}`,
    sourceFile,
    line: lineOf(REF_REPO[sourceFile]!, needle),
    mountChain: [],
    guardChain: [],
    paramSlots: [],
    provenance: 'inferred',
    confidence: 0.4,
  }
}

describe('reference-bound handler resolution (AST + binder symbol resolution, no name tables)', () => {
  const root = writeRepo(REF_REPO)
  const records = [
    rec('packages/api/src/resolvers.ts', 'widget: widgetById'),
    rec('packages/api/src/resolvers.ts', 'widgetConfig: {'),
    rec('packages/api/src/resolvers.ts', 'updateWidget,'),
    rec('packages/api/src/app/api/forward/route.ts', 'export const POST'),
    rec('packages/api/src/server.ts', 'router.post('),
    rec('packages/api/src/server.ts', 'http.get(', 'GET'),
  ]
  const index = buildSinkEntryIndex({ repoDir: root, routeIr: records })
  const g = buildSinkCallGraph(root, index.files)
  const resolve = (r: RouteGuardIRRecord) => resolveEntryHandler(g, r.sourceFile, r.line)
  const at = (r: RouteGuardIRRecord): string => {
    const h = resolve(r)
    if (h.kind !== 'handler') return h.kind
    const sf = h.node.getSourceFile()
    return `${h.file}:${sf.getLineAndCharacterOfPosition(h.node.getStart(sf)).line + 1}:${h.name}`
  }
  const file = (rel: string, needle: string): string => `${rel}:${lineOf(REF_REPO[rel]!, needle)}`

  test('resolver-map identifiers resolve locally and through a barrel re-export', () => {
    const resolvers = 'packages/api/src/resolvers.ts'
    assert.equal(at(records[0]!), `${file(resolvers, 'async (_parent: unknown, args')}:widget`)
    assert.equal(at(records[1]!), `${file(resolvers, 'resolve: async')}:widgetConfig`)
    const target = 'packages/api/src/handlers/update-widget.ts'
    assert.equal(at(records[2]!), `${file(target, 'export async function')}:updateWidget`)
  })

  test('a handler factory behind a tsconfig path alias + barrel resolves to the function it returns', () => {
    const factory = 'packages/api/src/platform/forwarding-route.ts'
    assert.equal(at(records[3]!), `${file(factory, 'async function handle')}:POST`)
  })

  test('a middleware chain resolves its last handler argument across files', () => {
    const target = 'packages/api/src/handlers/update-widget.ts'
    assert.equal(at(records[4]!), `${file(target, 'export async function')}:updateWidget`)
  })

  test('an outbound client call with no handler argument stays unresolved (never guessed)', () => {
    assert.equal(at(records[5]!), 'unresolved')
  })

  test('compile counts: referenced handlers are entrypoints; only the handler-less call is unresolved', () => {
    const report = compileSinkHypotheses({ repoDir: root, routeIr: records })
    assert.equal(report.entrypoints, 5)
    assert.equal(report.unresolvedEntrypoints, 1)
    assert.equal(report.nonHandlerRecords, 0)
    // The barrel-resolved handler reads by a caller id with no scope: a source-grounded lead in its own file.
    const hit = report.hypotheses.find(
      h => h.kind === 'unscoped_orm_access' && h.entrypointLine === records[2]!.line,
    )
    assert.ok(hit, JSON.stringify(report.byKind))
    assert.equal(hit.file, 'packages/api/src/handlers/update-widget.ts')
  })
})
