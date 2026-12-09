/**
 * Swarm hypothesis cutover surface invariants (hermetic, <1s):
 * - The REPL `ExploreProtocolSurface` built from the session's ONE `SessionStaticSurface` lists only invocable
 *   (live-id) Server Actions plus static IR tRPC procedures and SDL GraphQL operations.
 * - No pipeline flag rides along (`scripts/pipeline-flags-baseline.json` stays `[]`).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import type { CompiledSinkHypothesis } from '../src/server/discovery/audit/sink-hypothesis-compiler.ts'
import type { RouteGuardIRRecord } from '../src/server/discovery/route-ir/types.ts'
import type { AppKnowledgeStaticSurface } from '../src/server/engine/app-knowledge-index.ts'
import { buildExploreProtocolSurface } from '../src/server/engine/app-knowledge-unit-dossier.ts'
import type { GridRoute } from '../src/server/engine/proxy-grid.ts'
import type { SessionStaticSurface } from '../src/server/orchestration/session-static-surface.ts'
import { PIPELINE_FLAG_RE } from '../scripts/check-seam-reachability.ts'

const ORIGIN = 'http://127.0.0.1:4791'
const route = (method: string, pathTemplate: string): GridRoute => ({
  routeKey: `${ORIGIN} ${method} ${pathTemplate}`,
  origin: ORIGIN,
  method,
  pathTemplate,
  authSchemes: ['cookie'],
  isMutation: method !== 'GET',
  isAuthInfra: false,
  authoritative: true,
})
const ROUTES = [
  route('POST', '/api/orders'),
  route('GET', '/api/orders/{id}'),
  route('POST', '/api/trpc/team.delete'),
  route('POST', '/graphql'),
]
const SDL = [{ type: 'Mutation' as const, field: 'renameProject', file: 'schema.graphql', line: 3 }]
const LIVE_ACTION = {
  origin: ORIGIN,
  actionId: 'abc123',
  exportName: 'saveOrder',
  pageRoute: '/orders',
}

const hypothesis = (over: Partial<CompiledSinkHypothesis>): CompiledSinkHypothesis => ({
  id: 'sink_x',
  family: 'orm_tenant_scope',
  kind: 'unscoped_orm_access',
  file: 'src/orders.ts',
  line: 12,
  entrypointFile: 'src/orders.ts',
  entrypointLine: 4,
  entrypointKind: 'http',
  operationKey: 'http:POST /api/orders',
  hops: 0,
  unboundParams: ['orderId'],
  codeSlice: 'return db.order.update({ where: { id: orderId }, data })',
  suggestedOracle: 'tenancy_canary',
  summary: 'ORM write keyed by a caller-controlled id without a tenant predicate',
  ...over,
})

const SINKS: readonly CompiledSinkHypothesis[] = [
  hypothesis({ id: 'sink_orm' }),
  hypothesis({
    id: 'sink_role',
    family: 'role_guard_tier',
    kind: 'weak_or_missing_role_guard',
    entrypointKind: 'server_action',
    operationKey: 'POST /orders#next-action:abc123',
    unboundParams: [],
    hops: 1,
  }),
  hypothesis({
    id: 'sink_ssrf',
    family: 'outbound_ssrf',
    kind: 'outbound_ssrf_sink',
    file: 'src/settings/actions.ts',
    line: 30,
    entrypointFile: 'src/settings/actions.ts',
    entrypointLine: 8,
    entrypointKind: 'server_action',
    operationKey: 'server_action:POST /settings#action:updateWebhook',
    unboundParams: ['url'],
    suggestedOracle: 'ssrf',
  }),
]

const SOURCE_ONLY = [
  {
    id: 'action-src:src/settings/actions.ts:8:updateWebhook',
    pathTemplate: '/settings',
    file: 'src/settings/actions.ts',
    line: 8,
    symbol: 'updateWebhook',
    summary:
      'server action updateWebhook on /settings (source only; live Next-Action id not harvested)',
  },
  {
    id: 'action-src:src/settings/actions.ts:20:deleteWorkspace',
    pathTemplate: '/settings',
    file: 'src/settings/actions.ts',
    line: 20,
    symbol: 'deleteWorkspace',
    summary:
      'server action deleteWorkspace on /settings (source only; live Next-Action id not harvested)',
  },
]

const IR: readonly RouteGuardIRRecord[] = [
  {
    opKey: 'trpc:MUTATION #trpc:project.archive',
    protocol: 'trpc',
    method: 'MUTATION',
    pathTemplate: '#trpc:project.archive',
    sourceFile: 'src/server/routers/project.ts',
    line: 5,
  } as unknown as RouteGuardIRRecord,
]

/** The session surface the index consumes: `SessionStaticSurface` must stay structurally assignable to it. */
const STATIC_SURFACE: AppKnowledgeStaticSurface = {
  routeIr: IR,
  sinkHypotheses: SINKS,
  serverActions: { sourceOnly: SOURCE_ONLY },
}
const sessionSurfaceCompat = (s: SessionStaticSurface): AppKnowledgeStaticSurface => s

describe('swarm hypothesis cutover surface', () => {
  it('the REPL catalog lists only invocable (live-id) actions plus static IR tRPC procedures', () => {
    const explore = buildExploreProtocolSurface({
      routes: ROUTES,
      serverActions: [LIVE_ACTION],
      sdlOperations: SDL,
      staticSurface: STATIC_SURFACE,
    })
    assert.deepEqual(
      explore.serverActions?.map(a => a.actionId),
      ['abc123'],
    )
    assert.ok(
      explore.trpcProcedures?.some(p => p.procedure === 'project.archive' && p.kind === 'mutation'),
    )
    assert.ok(explore.graphqlOperations?.some(o => o.field === 'renameProject'))
  })

  it('rides no pipeline flag (baseline stays []) and the cutover files mint no KOVO_ pipeline toggle', () => {
    const baseline = JSON.parse(readFileSync('scripts/pipeline-flags-baseline.json', 'utf8')) as {
      pipelineFlags: string[]
    }
    assert.deepEqual(baseline.pipelineFlags, [])
    for (const file of [
      'src/server/engine/app-knowledge-index.ts',
      'src/server/engine/swarm-blackboard.ts',
      'src/server/engine/swarm-worker.ts',
      'src/server/engine/live-adapters.ts',
    ]) {
      const tokens = readFileSync(file, 'utf8').match(/KOVO_[A-Z0-9_]+/g) ?? []
      assert.deepEqual(
        tokens.filter(t => PIPELINE_FLAG_RE.test(t)),
        [],
        file,
      )
    }
  })
})
