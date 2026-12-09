/**
 * C17 read-only host protocol surface (Move 4, seam C17-E9).
 *
 * `buildProtocolSurface` resolves the host-known protocol picture of the target from the run session's inputs (live
 * routes, policy role-guard leads, GraphQL SDL operations, runtime Server Actions, observed tenant headers, host role
 * premises, route-bound sink hypotheses) into ONE frozen, byte-stable `ProtocolSurface`. Both turn sources record it
 * (`session.protocol_surface` telemetry) and the REPL exploration catalog (`buildExploreProtocolSurface`) reads it.
 *
 * Strictly read-only: it never enqueues work and never pre-harvests the repo. Ranking is purely structural (guard
 * evidence, sink counts, stable ordering) — no vocabulary lists or semantic regexes.
 */
import type { GraphqlSdlOperation } from '../discovery/audit/data-access-obligations.ts'
import {
  bindServerActionsToPolicyLeads,
  type MissingRoleGuardLead,
} from '../discovery/audit/policy-model-extractor.ts'
import type { CompiledSinkHypothesis } from '../discovery/audit/sink-hypothesis-compiler.ts'
import type { RouteGuardIRRecord } from '../discovery/route-ir/types.ts'
import { decodeProtocolRequest } from '../protocol/operation-ir.ts'
import { rankGraphqlOperations, type RankedGraphqlOperation } from './graphql-op-priority.ts'
import { resolveGraphqlSurface } from './matrix-sweep-graphql-ops.ts'
import type { RuntimeServerAction } from './probing-helpers.ts'
import type { GridRoute } from './proxy-grid.ts'
import { sinkHypothesisRisk } from './swarm-blackboard.ts'
import { orderHypothesisUnitsByFamilyDiversity } from './swarm-hypothesis-unit-order.ts'
import { resolveTrpcMountPrefix } from './trpc-mount-prefix.ts'
import {
  buildHostRolePremisesFromPolicy,
  type IntraTenantRolePremise,
} from '../verify/inline/live-tenancy-verifier.ts'

/**
 * Structural subset of the run session's `SessionStaticSurface` (`orchestration/session-static-surface.ts`) the live
 * seam consumes: the scoped declared-spec route IR.
 */
export interface AppKnowledgeStaticSurface {
  readonly routeIr: readonly RouteGuardIRRecord[]
}

export interface BriefingServerAction {
  readonly actionId: string
  readonly origin: string
  readonly exportName?: string
  readonly page?: string
  /** A white-box role-guard lead binds to this action (`bindServerActionsToPolicyLeads`). */
  readonly policyBound: boolean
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
  /** Tenant-context header names observed on the wire / persona ledger (lower-cased, sorted, deduped). */
  readonly tenantHeaders: readonly string[]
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
  readonly sinkHypotheses?: readonly CompiledSinkHypothesis[]
}

const TRPC_SCHEME = 'trpc:'
const TRPC_SUFFIX = '#trpc:'
const TRPC_MOUNT_PARAM_START = new Set(['{', '[', ':', '$', '*'])
const cmp = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0)
const MUTATING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE', 'MUTATION'])

/**
 * Procedure list of every canonical tRPC route form the extractors emit: `/api/trpc/<proc>` / `/trpc/<proc>` (live +
 * enriched static), bare `trpc:<proc>` logical rows, and `<mount>#trpc:<proc>` (Operation IR suffix).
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

/** Runtime Server Actions deduplicated by normalized `actionId` (first wins; later rows fill missing export/page). */
function dedupeServerActions(list: readonly RuntimeServerAction[]): RuntimeServerAction[] {
  const byId = new Map<string, RuntimeServerAction>()
  for (const a of list) {
    const id = a.actionId.trim().toLowerCase()
    if (!id) continue
    const ex = byId.get(id)
    byId.set(id, ex ? { ...a, ...ex, exportName: ex.exportName || a.exportName } : a)
  }
  return [...byId.values()]
}

/**
 * Resolve the host-known protocol surfaces (`bindServerActionsToPolicyLeads`, `withSuffixGraphqlOperations` via
 * `resolveGraphqlSurface`, observed ledger tenant headers, `buildHostRolePremisesFromPolicy`) over the session inputs
 * both turn sources share. Output order is stable (no input-order or locale dependence).
 */
export function buildProtocolSurface(input: ProtocolSurfaceInput): ProtocolSurface {
  const actions = dedupeServerActions(input.serverActions ?? [])
  const leads = input.policyLeads ? bindServerActionsToPolicyLeads(input.policyLeads, actions) : []
  const boundIds = new Set(
    leads.map(l => l.nextActionId?.trim().toLowerCase()).filter((id): id is string => !!id),
  )
  const sinkHypotheses = orderSinkHypothesesByFamilyDiversity(input.sinkHypotheses ?? [])
  // Sink hypotheses per live action entrypoint (`#next-action:<id>`).
  const sinksAt = new Map<string, number>()
  for (const h of sinkHypotheses) {
    const mark = h.operationKey.indexOf('#next-action:')
    if (h.entrypointKind !== 'server_action' || mark < 0) continue
    const key = `id:${h.operationKey.slice(mark + '#next-action:'.length).toLowerCase()}`
    sinksAt.set(key, (sinksAt.get(key) ?? 0) + 1)
  }
  const sinkCount = (n: number | undefined) => (n ? { sinkHypotheses: n } : {})
  const live: BriefingServerAction[] = actions.map(a => {
    const page = a.pageRoute ?? a.pagePath
    const id = a.actionId.trim().toLowerCase()
    return {
      actionId: a.actionId,
      origin: a.origin,
      ...(a.exportName ? { exportName: a.exportName } : {}),
      ...(page ? { page } : {}),
      policyBound: boundIds.has(id),
      ...sinkCount(sinksAt.get(`id:${id}`)),
    }
  })
  // Risk-ranked: role-guard-bound, then sink-bound (more hypotheses first).
  const risk = (a: BriefingServerAction): number =>
    (a.policyBound ? 1_000 : 0) + (a.sinkHypotheses ?? 0) * 10
  const serverActions = live.sort(
    (a, b) => risk(b) - risk(a) || cmp(a.page ?? '', b.page ?? '') || cmp(a.actionId, b.actionId),
  )
  const graphql = resolveGraphqlSurface({
    routes: input.routes,
    ...(input.sdlOperations ? { sdlOperations: input.sdlOperations } : {}),
    ...(input.policyLeads ? { policyLeads: input.policyLeads } : {}),
  })
  // Tenant headers are only what personas actually sent (wire/ledger observations), never a static source guess.
  const tenantHeaders = [
    ...new Set(
      (input.observedTenantHeaders ?? []).map(h => h.trim().toLowerCase()).filter(Boolean),
    ),
  ].sort()
  const rolePremises = surfaceRolePremises(leads, input.hostRolePremises ?? [])
  // Guard-bound (role-guard lead / role premise) privileged mutations rank first on every downstream surface.
  const graphqlOperations = rankGraphqlOperations(
    graphql.operations,
    input.policyLeads ?? [],
    rolePremises.map(p => p.operationKey),
  )
  return Object.freeze({
    serverActions: Object.freeze(serverActions),
    trpcProcedures: Object.freeze(surfaceTrpcProcedures(input.routes)),
    graphqlMounts: Object.freeze([...graphql.mounts]),
    graphqlOperations: Object.freeze(graphqlOperations),
    tenantHeaders: Object.freeze(tenantHeaders),
    rolePremises: Object.freeze(rolePremises),
    sinkHypotheses: Object.freeze(sinkHypotheses),
  })
}
