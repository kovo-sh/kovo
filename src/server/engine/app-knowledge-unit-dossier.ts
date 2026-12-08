/**
 * Per-unit sink dossiers + the REPL exploration catalog (split from `app-knowledge-index.ts`).
 *
 *   - `buildUnitSinkDossier`: the full, risk-ranked sink dossier a swarm hunter's kickoff carries for its work unit
 *     (`hyp/*` group + co-located sibling families, `proto/*` transport, or route module), bounded only by the
 *     context-window ceiling.
 *   - `buildExploreProtocolSurface`: the `ExploreRpcServer` `ctx.actions()` / `ctx.nextAction` / `ctx.trpc` catalog over
 *     the run session's already-built inputs (I/O-free: no repo re-walk), with `trpcSuperjson` detected from captured
 *     wire (working templates / captured frames) so `ctx.trpc` frames tRPC v11 + SuperJSON targets on the first call.
 */
import type { GraphqlSdlOperation } from '../discovery/audit/data-access-obligations.ts'
import type { MissingRoleGuardLead } from '../discovery/audit/policy-model-extractor.ts'
import {
  detectTrpcSuperjson,
  type ExploreProtocolFrame,
  type ExploreProtocolSurface,
} from '../verify/rpc/explore-rpc-protocol.ts'
import { wireExemplarProtocolFrames } from './app-knowledge-briefing.ts'
import { buildProtocolSurface, type AppKnowledgeStaticSurface } from './app-knowledge-index.ts'
import { getServerActionShapes, type ServerActionParamShape } from './next-action-hydrate.ts'
import type { RuntimeServerAction } from './probing-helpers.ts'
import type { GridRoute } from './proxy-grid.ts'
import { resolveTrpcMountPrefix } from './trpc-mount-prefix.ts'
import type { WireExemplar } from './wire-template-catalog.ts'

// ---- REPL exploration catalog (`ExploreRpcServer` `ctx.actions()` / `ctx.nextAction` / `ctx.trpc`) ----------------

const TRPC_IR_MARK = '#trpc:'

/** Secret-free `ctx.actions()` param shape (names only; no file paths, no values): `[{ surveyId }]` -> object fields. */
function exploreParamShape(shape: ServerActionParamShape): Record<string, unknown> {
  const positional = (shape.positionalParams ?? []).map(p => ({
    name: p.name,
    ...(p.isObject ? { objectFields: [...(p.objectFields ?? [])] } : {}),
  }))
  return {
    paramKind: shape.paramKind,
    paramNames: [...shape.paramNames],
    ...(positional.length > 0 ? { positionalParams: positional } : {}),
    isMutating: shape.isMutating,
  }
}

/**
 * The `ExploreRpcServer` protocol catalog for the REPL: live Server Actions (static exports paired by name), tRPC
 * procedures from live routes + the session route IR, GraphQL operations on their resolved mounts, and the resolved
 * tRPC mount. I/O-free (no repo re-walk): it reads only the session's already-built inputs. `trpcSuperjson` is set only
 * when captured tRPC wire (`wireTemplates` / `capturedFrames`) carries a framing signal; otherwise the explore server
 * detects it from the frames it records.
 */
export function buildExploreProtocolSurface(input: {
  readonly routes: readonly GridRoute[]
  readonly serverActions?: readonly RuntimeServerAction[]
  readonly sdlOperations?: readonly GraphqlSdlOperation[]
  readonly policyLeads?: readonly MissingRoleGuardLead[]
  readonly staticSurface?: AppKnowledgeStaticSurface | null
  readonly wireTemplates?: readonly WireExemplar[]
  readonly capturedFrames?: readonly ExploreProtocolFrame[]
}): ExploreProtocolSurface {
  const surface = buildProtocolSurface({
    routes: input.routes,
    repoDir: null,
    ...(input.serverActions ? { serverActions: input.serverActions } : {}),
    ...(input.sdlOperations ? { sdlOperations: input.sdlOperations } : {}),
    ...(input.policyLeads ? { policyLeads: input.policyLeads } : {}),
  })
  const mount = resolveTrpcMountPrefix(input.routes).primary
  const trpc = new Map<string, { procedure: string; kind: 'query' | 'mutation'; path: string }>()
  for (const t of surface.trpcProcedures)
    trpc.set(`${t.kind}|${t.procedure}`, { procedure: t.procedure, kind: t.kind, path: t.path })
  for (const r of input.staticSurface?.routeIr ?? []) {
    const mark = r.pathTemplate.indexOf(TRPC_IR_MARK)
    if (r.protocol !== 'trpc' || mark < 0) continue
    const procedure = r.pathTemplate.slice(mark + TRPC_IR_MARK.length).split(/[?#]/)[0] ?? ''
    const kind = r.method.toUpperCase() === 'MUTATION' ? 'mutation' : 'query'
    const key = `${kind}|${procedure}`
    if (procedure && !trpc.has(key))
      trpc.set(key, { procedure, kind, path: `${mount}/${procedure}` })
  }
  const superjson = detectTrpcSuperjson([
    ...wireExemplarProtocolFrames(input.wireTemplates ?? []),
    ...(input.capturedFrames ?? []),
  ])
  const shapeByName = new Map<string, ServerActionParamShape>()
  for (const sh of getServerActionShapes(input.routes)) {
    const key = sh.actionName.toLowerCase()
    if (!shapeByName.has(key)) shapeByName.set(key, sh)
  }
  return {
    serverActions: surface.serverActions
      .filter(a => !a.sourceOnly)
      .map(a => {
        const shape = a.exportName ? shapeByName.get(a.exportName.toLowerCase()) : undefined
        return {
          actionId: a.actionId,
          origin: a.origin,
          ...(a.exportName ? { exportName: a.exportName } : {}),
          ...(a.page ? { page: a.page } : {}),
          ...(shape ? { paramShape: exploreParamShape(shape) } : {}),
        }
      }),
    trpcProcedures: [...trpc.values()],
    graphqlOperations: surface.graphqlOperations.map(op => ({
      type: op.type,
      field: op.field,
      mount: op.mount,
    })),
    trpcMount: mount,
    ...(superjson !== undefined ? { trpcSuperjson: superjson } : {}),
  }
}
