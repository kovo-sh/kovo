/**
 * C17 read-only App Knowledge Index (Move 4, seam C17-E9).
 *
 * Aggregates the host-known static + Phase-0 picture of the target (live routes, AuthXRay routes and guard
 * asymmetries, ORM data-access obligations, policy role premises, GraphQL SDL operations, Next.js Server
 * Actions, CodeGraph route-handler bindings) and the run session's ONE `SessionStaticSurface` (route IR,
 * route-bound sink hypotheses, every static `'use server'` export incl. source-only ones) into:
 *
 *   - a risk-ranked **T=0 Architecture Map** every swarm worker sees in its stable prefix (sink hypotheses first);
 *   - per-unit sink dossiers (`buildUnitSinkDossier`) injected into each hunter's kickoff;
 *   - a structured `queryAppKnowledgeIndex(index, query)` lookup that backs the worker `repo_search` tool.
 *
 * Rendering is bounded only by the physical context-window ceiling `APP_KNOWLEDGE_BRIEFING_MAX_CHARS`
 * (`run-safety-budgets.ts`), allocated across map lanes by `allocatePromptBudget`; every row it drops is counted
 * and stays reachable via `repo_search`.
 *
 * The index is strictly read-only and frozen: it exposes NO work queue and never enqueues leads. Static
 * entries are reference material a worker may consult; they are never auto-promoted into swarm work, so
 * unverified static leads cannot flood Flash's queue. Ranking is purely structural (path / symbol token
 * overlap and field filters) — no vocabulary lists or semantic regexes.
 */
import type { GraphqlSdlOperation } from '../discovery/audit/data-access-obligations.ts'
import {
  bindServerActionsToPolicyLeads,
  type MissingRoleGuardLead,
} from '../discovery/audit/policy-model-extractor.ts'
import type { CompiledSinkHypothesis } from '../discovery/audit/sink-hypothesis-compiler.ts'
import type { RouteGuardIRRecord } from '../discovery/route-ir/types.ts'
import { decodeProtocolRequest } from '../protocol/operation-ir.ts'
import { type TurnOneBriefingStats } from './app-knowledge-briefing.ts'
import { type SourceOnlyActionDraft } from './app-knowledge-static-ops.ts'
import type { CamAdvisoryLead } from './code-auditor-missions.ts'
import { rankGraphqlOperations, type RankedGraphqlOperation } from './graphql-op-priority.ts'
import { resolveGraphqlSurface } from './matrix-sweep-graphql-ops.ts'
import { enrichMatrixSweepRoutes } from './static-obligation-sweep.ts'
import {
  resolveStaticTenantHeaderSurface,
  type StaticTenantHeaderHint,
} from './matrix-sweep-tenant-headers.ts'
import { mergeServerActions } from './next-action-hydrate.ts'
import type { RuntimeServerAction } from './probing-helpers.ts'
import type { GridRoute } from './proxy-grid.ts'
import { sinkHypothesisRisk } from './swarm-blackboard.ts'
import { orderHypothesisUnitsByFamilyDiversity } from './swarm-hypothesis-unit-order.ts'
import { resolveTrpcMountPrefix } from './trpc-mount-prefix.ts'
import {
  buildHostRolePremisesFromPolicy,
  type IntraTenantRolePremise,
} from '../verify/inline/live-tenancy-verifier.ts'

export type AppKnowledgeKind =
  | 'live_route'
  | 'static_route'
  | 'guard_asymmetry'
  | 'orm_obligation'
  | 'role_premise'
  | 'sdl_operation'
  | 'server_action'
  | 'route_handler'
  | 'tenant_header'
  | 'sink_hypothesis'

/**
 * Structural subset of the run session's `SessionStaticSurface` (`orchestration/session-static-surface.ts`) the index
 * consumes: the scoped route IR, route-bound sink hypotheses, and the static Server Action pairing (live + source-only).
 */
export interface AppKnowledgeStaticSurface {
  readonly routeIr: readonly RouteGuardIRRecord[]
  readonly sinkHypotheses: readonly CompiledSinkHypothesis[]
  readonly serverActions: { readonly sourceOnly: readonly SourceOnlyActionDraft[] }
  /** Advisory guard-level / cohort policy leads (Code Auditor missions only; never `hostRolePremises`). */
  readonly advisoryPolicyLeads?: readonly CamAdvisoryLead[]
}

export interface AppKnowledgeEntry {
  readonly id: string
  readonly kind: AppKnowledgeKind
  readonly origin?: string
  readonly method?: string
  readonly pathTemplate?: string
  readonly module?: string
  readonly file?: string
  readonly line?: number
  readonly symbol?: string
  readonly summary: string
  readonly tokens: readonly string[]
  /** `static_route`: the source declares no route / mount guard at all (empty guard chain). */
  readonly unguarded?: boolean
}

export interface AppKnowledgeIndexStats {
  readonly byKind: Readonly<Partial<Record<AppKnowledgeKind, number>>>
  readonly origins: readonly string[]
  /** Static `'use server'` exports indexed (paired with a live Next-Action id + source-only). */
  readonly staticActionsCount: number
}

export interface AppKnowledgeIndex {
  readonly entries: readonly AppKnowledgeEntry[]
  readonly stats: AppKnowledgeIndexStats
  readonly architectureMap: string
  /** Host-known protocol surfaces, resolved by the SAME primitives the `--no-llm` matrix sweep consumes. */
  readonly surface: ProtocolSurface
  /** Real transport mount per GraphQL op (`mutation:<field>` -> `/metadata`); briefings render ops on it. */
  readonly graphqlMountByOp: ReadonlyMap<string, string>
  /** Deterministic, run-wide byte-stable Turn-1 briefing (worker kickoff head; KV-prefix shared by every worker). */
  readonly turnOneBriefing: string
  readonly briefingStats: TurnOneBriefingStats
  /** Scoped declared-spec route IR the index was built over (Code Auditor mission planning; empty without a repo). */
  readonly routeIr?: readonly RouteGuardIRRecord[]
  /** Advisory policy leads for Code Auditor missions, kept apart from the kernel's host role premises. */
  readonly advisoryPolicyLeads?: readonly CamAdvisoryLead[]
}

// ---- Shared protocol surface + Turn-1 Action/World Briefing ----------------------------------------------------------

export interface BriefingServerAction {
  readonly actionId: string
  readonly origin: string
  readonly exportName?: string
  readonly page?: string
  /** A white-box role-guard lead binds to this action (`bindServerActionsToPolicyLeads`). */
  readonly policyBound: boolean
  /** Static `'use server'` export no harvested live Next-Action id paired with (`actionId` is empty). */
  readonly sourceOnly?: true
  readonly file?: string
  readonly line?: number
  /** Route-bound sink hypotheses whose entrypoint is this action (absent when none). */
  readonly sinkHypotheses?: number
}

export interface BriefingTrpcProcedure {
  readonly procedure: string
  readonly kind: 'mutation' | 'query'
  readonly origin: string
  readonly method: string
  readonly path: string
}

export interface BriefingRolePremise {
  /** `policy_lead`: a white-box missing-guard lead; `session_premise`: a session host premise no lead covers. */
  readonly source: 'policy_lead' | 'session_premise'
  readonly leadId: string
  readonly operationKey: string
  readonly requiredRoles: readonly string[]
  readonly reason: MissingRoleGuardLead['reason'] | IntraTenantRolePremise['kind']
  readonly confidence: MissingRoleGuardLead['confidence']
  /** True when `buildHostRolePremisesFromPolicy` (the kernel's premise builder) accepts the lead's premise. */
  readonly hostVerified: boolean
  readonly file: string
  readonly line: number
}

export interface ProtocolSurface {
  readonly serverActions: readonly BriefingServerAction[]
  readonly trpcProcedures: readonly BriefingTrpcProcedure[]
  readonly graphqlMounts: readonly string[]
  readonly graphqlOperations: readonly RankedGraphqlOperation[]
  readonly tenantHeaders: readonly StaticTenantHeaderHint[]
  readonly rolePremises: readonly BriefingRolePremise[]
  /** Route-bound sink hypotheses, risk-ranked (`sinkHypothesisRisk`); Tier-0 `hyp/*` units + dossiers read these. */
  readonly sinkHypotheses: readonly CompiledSinkHypothesis[]
}

export interface ProtocolSurfaceInput {
  readonly routes: readonly GridRoute[]
  readonly policyLeads?: readonly MissingRoleGuardLead[]
  readonly sdlOperations?: readonly GraphqlSdlOperation[]
  readonly serverActions?: readonly RuntimeServerAction[]
  readonly observedTenantHeaders?: readonly string[]
  readonly hostRolePremises?: readonly IntraTenantRolePremise[]
  readonly repoDir?: string | null
  /** Static `'use server'` exports no live id paired with (`SessionStaticSurface.serverActions.sourceOnly`). */
  readonly staticServerActions?: readonly SourceOnlyActionDraft[]
  /** Live action id (lower-cased) -> paired static export `file:line` (`pairStaticServerActions(...).live`). */
  readonly pairedLiveSources?: ReadonlyMap<string, { readonly file: string; readonly line: number }>
  readonly sinkHypotheses?: readonly CompiledSinkHypothesis[]
}

const TRPC_SCHEME = 'trpc:'
const TRPC_SUFFIX = '#trpc:'
const TRPC_MOUNT_PARAM_START = new Set(['{', '[', ':', '$', '*'])
const cmp = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0)
const MUTATING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE', 'MUTATION'])

/**
 * Procedure list of every canonical tRPC route form the extractors emit: `/api/trpc/<proc>` / `/trpc/<proc>` (live +
 * enriched static), `trpc:<proc>` (static route matrix), and `<mount>#trpc:<proc>` (Operation IR suffix).
 */
function trpcProceduresOfRoute(pathTemplate: string): string | undefined {
  const t = pathTemplate.trim()
  if (t.startsWith(TRPC_SCHEME)) return t.slice(TRPC_SCHEME.length).split(/[?#]/)[0]
  const suffix = t.indexOf(TRPC_SUFFIX)
  if (suffix >= 0) return t.slice(suffix + TRPC_SUFFIX.length).split(/[?#]/)[0]
  // Live / enriched mounts: THE Operation IR transport rule (`decodeProtocolRequest`), never a private path regex.
  const decoded = decodeProtocolRequest({ path: t })
  if (decoded.transport !== 'trpc') return undefined
  return (decoded.subOperations ?? [decoded.opId]).map(op => op.slice(TRPC_SCHEME.length)).join(',')
}

function surfaceTrpcProcedures(routes: readonly GridRoute[]): BriefingTrpcProcedure[] {
  const out = new Map<string, BriefingTrpcProcedure>()
  // A bare static `trpc:<proc>` row renders on the SAME resolved live mount the matrix sweep sends to.
  const mount = resolveTrpcMountPrefix(routes).primary
  for (const r of routes) {
    if (r.isAuthInfra) continue
    const raw = trpcProceduresOfRoute(r.pathTemplate)
    if (raw === undefined) continue
    const method = r.method.toUpperCase()
    const kind = r.isMutation || MUTATING_METHODS.has(method) ? 'mutation' : 'query'
    for (const procedure of (raw ?? '').split(',').map(p => p.trim())) {
      const key = `${r.origin}|${kind}|${procedure}`
      // A catch-all mount (`/api/trpc/{trpc}`, `[trpc]`, `:path`, `$trpc`) is a handler, never a procedure.
      if (!procedure || TRPC_MOUNT_PARAM_START.has(procedure[0]!) || out.has(key)) continue
      const path = r.pathTemplate.trim().startsWith(TRPC_SCHEME)
        ? `${mount}/${procedure}`
        : r.pathTemplate
      out.set(key, { procedure, kind, origin: r.origin, method, path })
    }
  }
  return [...out.values()].sort(
    (a, b) => cmp(a.kind, b.kind) || cmp(a.procedure, b.procedure) || cmp(a.origin, b.origin),
  )
}

function sessionPremiseRow(p: IntraTenantRolePremise): BriefingRolePremise {
  const where =
    p.kind === 'whitebox_guard'
      ? { file: p.file, line: p.line }
      : { file: p.kind === 'schema_role_annotation' ? p.schemaRef : '', line: 0 }
  return {
    source: 'session_premise',
    leadId: `premise:${p.kind}:${p.operationKey}:${p.requiredRole}`,
    operationKey: p.operationKey,
    requiredRoles: [p.requiredRole],
    reason: p.kind,
    confidence: 'high',
    hostVerified: p.hostVerified,
    ...where,
  }
}

function surfaceRolePremises(
  leads: readonly MissingRoleGuardLead[],
  sessionPremises: readonly IntraTenantRolePremise[],
): BriefingRolePremise[] {
  const out: BriefingRolePremise[] = leads.map(lead => {
    const host = buildHostRolePremisesFromPolicy([lead.rolePremise])[0]
    return {
      source: 'policy_lead',
      leadId: lead.id,
      operationKey: host?.operationKey ?? lead.routeHint ?? lead.operationHint,
      requiredRoles: [...lead.requiredRoles],
      reason: lead.reason,
      confidence: lead.confidence,
      hostVerified: host !== undefined,
      file: lead.file,
      line: lead.line,
    }
  })
  const covered = new Set(
    out.flatMap(p => p.requiredRoles.map(r => `${p.operationKey}|${r}`.toLowerCase())),
  )
  for (const p of sessionPremises) {
    const key = `${p.operationKey}|${p.requiredRole}`.toLowerCase()
    if (covered.has(key)) continue
    covered.add(key)
    out.push(sessionPremiseRow(p))
  }
  const rank = (p: BriefingRolePremise): number =>
    (p.hostVerified ? 0 : 4) +
    (p.confidence === 'high' ? 0 : 2) +
    (p.reason === 'privileged_sibling_divergence' ? 0 : 1)
  return out.sort(
    (a, b) => rank(a) - rank(b) || cmp(a.operationKey, b.operationKey) || cmp(a.leadId, b.leadId),
  )
}

/**
 * Family-diversified sink hypothesis order (the Tier-0 unit invariant, `orderHypothesisUnitsByFamilyDiversity`, applied
 * per hypothesis): round-robin across sink families, rarest family first, riskiest (`sinkHypothesisRisk`) then `id`
 * within a family. A bulk family (dozens of ORM rows) can never bury a single CWE-306 lead on every downstream surface
 * (index, Turn-1 briefing, architecture map, dossiers). Byte-stable for identical input.
 */
export function orderSinkHypothesesByFamilyDiversity<
  T extends Pick<
    CompiledSinkHypothesis,
    | 'id'
    | 'family'
    | 'hops'
    | 'unboundParams'
    | 'operationKey'
    | 'requestShapeHint'
    | 'routeMatchTier'
  >,
>(hs: readonly T[]): T[] {
  const groups = hs.map(h => ({
    h,
    module: h.id,
    family: h.family,
    risk: sinkHypothesisRisk(h),
    ids: 1,
  }))
  return orderHypothesisUnitsByFamilyDiversity(groups).map(g => g.h)
}

/**
 * Resolve the host-known protocol surfaces through the SAME primitives the `--no-llm` matrix sweep uses
 * (`mergeServerActions` + `bindServerActionsToPolicyLeads`, `withSuffixGraphqlOperations` via `resolveGraphqlSurface`,
 * `resolveStaticTenantHeaderSurface`, `buildHostRolePremisesFromPolicy`), so the agentic briefing can never silently
 * drop a capability the deterministic floor sees. Output order is stable (no input-order or locale dependence).
 */
export function buildProtocolSurface(input: ProtocolSurfaceInput): ProtocolSurface {
  const actions = mergeServerActions(input.serverActions)
  const leads = input.policyLeads ? bindServerActionsToPolicyLeads(input.policyLeads, actions) : []
  const boundIds = new Set(
    leads.map(l => l.nextActionId?.trim().toLowerCase()).filter((id): id is string => !!id),
  )
  const sinkHypotheses = orderSinkHypothesesByFamilyDiversity(input.sinkHypotheses ?? [])
  // Sink hypotheses per action entrypoint: live ids via `#next-action:<id>`, static exports via `file:line`.
  const sinksAt = new Map<string, number>()
  const bump = (key: string): void => void sinksAt.set(key, (sinksAt.get(key) ?? 0) + 1)
  for (const h of sinkHypotheses) {
    if (h.entrypointKind !== 'server_action') continue
    const mark = h.operationKey.indexOf('#next-action:')
    if (mark >= 0) bump(`id:${h.operationKey.slice(mark + '#next-action:'.length).toLowerCase()}`)
    else bump(`at:${h.entrypointFile}:${h.entrypointLine}`)
  }
  const sinkCount = (n: number | undefined) => (n ? { sinkHypotheses: n } : {})
  const live: BriefingServerAction[] = actions.map(a => {
    const page = a.pageRoute ?? a.pagePath
    const id = a.actionId.trim().toLowerCase()
    const src = input.pairedLiveSources?.get(id)
    return {
      actionId: a.actionId,
      origin: a.origin,
      ...(a.exportName ? { exportName: a.exportName } : {}),
      ...(page ? { page } : {}),
      policyBound: boundIds.has(id),
      ...(src ? { file: src.file, line: src.line } : {}),
      ...sinkCount(
        sinksAt.get(`id:${id}`) ?? (src ? sinksAt.get(`at:${src.file}:${src.line}`) : undefined),
      ),
    }
  })
  // Every static `'use server'` export is part of the surface, even when no live Next-Action id was harvested.
  const primaryOrigin =
    input.routes.find(r => !r.isAuthInfra)?.origin ?? input.routes[0]?.origin ?? ''
  const sourceOnly: BriefingServerAction[] = (input.staticServerActions ?? []).map(d => ({
    actionId: '',
    origin: primaryOrigin,
    exportName: d.symbol,
    ...(d.pathTemplate ? { page: d.pathTemplate } : {}),
    policyBound: false,
    sourceOnly: true,
    file: d.file,
    line: d.line,
    ...sinkCount(sinksAt.get(`at:${d.file}:${d.line}`)),
  }))
  // Risk-ranked: role-guard-bound, then sink-bound (more hypotheses first), then live before source-only.
  const risk = (a: BriefingServerAction): number =>
    (a.policyBound ? 1_000 : 0) + (a.sinkHypotheses ?? 0) * 10 + (a.sourceOnly ? 0 : 1)
  const serverActions = [...live, ...sourceOnly].sort(
    (a, b) =>
      risk(b) - risk(a) ||
      cmp(a.page ?? '', b.page ?? '') ||
      cmp(a.actionId || (a.exportName ?? ''), b.actionId || (b.exportName ?? '')) ||
      cmp(a.file ?? '', b.file ?? ''),
  )
  const graphql = resolveGraphqlSurface({
    routes: input.routes,
    ...(input.sdlOperations ? { sdlOperations: input.sdlOperations } : {}),
    ...(input.policyLeads ? { policyLeads: input.policyLeads } : {}),
  })
  // Observed ledger header names merge exactly as `planTenantHeaderSwapSlots` merges them with the static scan.
  const tenant = resolveStaticTenantHeaderSurface({
    repoDir: input.repoDir ?? null,
    ...(input.observedTenantHeaders ? { staticHeaders: input.observedTenantHeaders } : {}),
  })
  const rolePremises = surfaceRolePremises(leads, input.hostRolePremises ?? [])
  // Guard-bound (role-guard lead / role premise) privileged mutations rank first on every downstream surface.
  const graphqlOperations = rankGraphqlOperations(
    graphql.operations,
    input.policyLeads ?? [],
    rolePremises.map(p => p.operationKey),
  )
  return Object.freeze({
    serverActions: Object.freeze(serverActions),
    trpcProcedures: Object.freeze(surfaceTrpcProcedures(trpcSurfaceRoutes(input))),
    graphqlMounts: Object.freeze([...graphql.mounts]),
    graphqlOperations: Object.freeze(graphqlOperations),
    tenantHeaders: Object.freeze([...tenant.hints]),
    rolePremises: Object.freeze(rolePremises),
    sinkHypotheses: Object.freeze(sinkHypotheses),
  })
}

/**
 * Routes the tRPC surface reads: with a repo, the SAME `enrichMatrixSweepRoutes` primitive the `--no-llm` sweep runs
 * (static `trpc:<proc>` procedures projected onto the app's live `/api/trpc` or `/trpc` mount), so the agentic
 * briefing never lists `0` procedures for a tRPC app whose procedures only the static extractor sees.
 */
function trpcSurfaceRoutes(input: ProtocolSurfaceInput): readonly GridRoute[] {
  if (!input.repoDir) return input.routes
  return enrichMatrixSweepRoutes({
    baseRoutes: input.routes,
    primaryOrigin: input.routes.find(r => !r.isAuthInfra)?.origin ?? input.routes[0]?.origin,
    repoDir: input.repoDir,
  })
}
