/**
 * C17 Live Bootstrap Helpers — Phase-0 route/catalog/SDL merging, principal scope projection,
 * and shared `LiveRunGraph` / `LiveRunSession` contracts (split from `live-adapters.ts` to keep every module <= 500L).
 */
import type { RunDisposableObjectPort } from '../boundary/transport/run-disposable-objects.ts'
import {
  declaredParentTenantOf,
  httpMethods,
  type HttpMethod,
  type RunCoverageOpenObligation,
} from '../../domain.ts'
import type { PostWorkerAdjudicator } from '../core/ports/post-worker-adjudicator.ts'
import type { PersonaAuthManager } from '../boundary/auth/persona-auth.ts'
import type { ScopedBrowser } from '../boundary/browser/scoped-browser.ts'
import type { ResolvedPersona } from '../boundary/custody/vault.ts'
import type { Grant, RequestBroker } from '../boundary/transport/broker.ts'
import type { CanaryBroker } from '../boundary/transport/canary-broker.ts'
import type { RunGraph } from '../core/ports/run-graph.ts'
import type { HostFactLog } from '../host-fact-log.ts'
import { declaredGridRoleOf } from '../core/auth/declared-grid-role.ts'
import { isUnauthenticatedPersonaId } from '../core/auth/unauthenticated-persona.ts'
import { isCrudMutationMethod } from '../core/http/crud-methods.ts'
import type { GraphqlSdlOperation } from '../discovery/route-ir/graphql-sdl.ts'
import { classifyPersonaMetadata } from '../persona-privilege.ts'
import type { LabRunner } from '../lab-runner.ts'
import type { NamedSecret } from '../redact.ts'
import type { FrontierBacking } from '../storage/repos/frontier-store.ts'
import { latestRunCoverageSummary } from '../storage/repos/run-coverage-reads.ts'
import type { ResolvedModelProfile } from '../runtime/llm/model-settings.ts'
import type { ProviderTestSeams } from '../runtime/llm/provider-core-options.ts'
import type { LabExtResolverMap } from '../runtime/lab/lab-ext-resolver.ts'
import type { WorkerBackend } from '../runtime/sandbox/worker-backend.ts'
import type { Assignment, Run, Store } from '../store.ts'
import type { RecordedRequestExchange } from '../core/ports/recorded-exchange.ts'
import type { recordWireExchange } from '../verify/exchange-recorder.ts'
import type { createFindingSink, FindingSink } from '../verify/finding-sink.ts'
import type { OobTargetScope } from '../verify/coding-prove/oob-round-drain.ts'
import type { IntraTenantRolePremise } from '../kernel/oracles/intra-tenant-rbac.ts'
import type { ConfirmedOperationLedger } from '../verify/leads/lead-admission.ts'
import type { LiveRoleDenialLedger } from './live-role-denial-ledger.ts'
import type { AssetFrontierStoreOptions, CrownJewelAsset } from './engine-types.ts'
import type { OriginBudgetBreaker } from '../boundary/transport/origin-budget-breaker.ts'
import {
  v9PersonaOriginScope,
  type V9CoverageLedger,
  type V9CoverageRecorder,
  type V9PriorQuarantine,
} from './live-seam-helpers.ts'
import type { V9TurnTimeoutOverrides } from './live-turn-driver.ts'
import type { RunHardStop } from './provider-stall-credit.ts'
import { resolveMatrixSweepActors } from './principal-topology.ts'
import type { ArmScopedPrincipalPolicy } from './engine-contracts.ts'
import type { RuntimeServerAction } from './probing-helpers.ts'
import { armOnlyPrincipalIdsOf } from './prompt-views.ts'
import type { GridPersonaPrincipal, GridPrincipal, GridRoute } from './proxy-grid.ts'
import type { WireTemplateCatalog } from './wire-template-catalog.ts'
import type {
  ProveDbSnapshotPort,
  ProveForkUniversePort,
  ProvePlaneCapturePort,
} from '../verify/coding-prove/prove-host-ports.ts'

export type V9TerminationReason = 'completed' | 'budget_exhausted' | 'timed_out' | 'aborted'

export interface V9LiveMetrics {
  probesSent: number
  costUsd: number
  tokens: number
  confirmedPersisted: number
  startedAt: number
  terminationReason: V9TerminationReason
}

/** Where a run's lab forks come from: this process's LabRunner, or an embedder's own port (the boundary seam). */
export type RunForkSource =
  | { readonly kind: 'lab_runner' }
  | {
      readonly kind: 'port'
      readonly source: Pick<LabRunner, 'forkPortFor' | 'disposeAttachForks' | 'disposeBootedForks'>
    }

export interface LiveRunConfig {
  readonly maxDurationMs: number
  readonly turnTimeouts: V9TurnTimeoutOverrides
  /** Provider wire seams of the run's turn driver (`noProviderTestSeams`: the egress gateway). */
  readonly providerSeams: ProviderTestSeams
  /** The outer abort timer's hard stop the run's driver owns (CLI `--timeout-sec`); `null`: none (never clamped). */
  readonly hardStop: RunHardStop | null
  readonly forkSource: RunForkSource
}
export interface RunFindingSinkSlot {
  bind(
    deps: Omit<Parameters<typeof createFindingSink>[0], 'storage' | 'run' | 'runtime'>,
  ): FindingSink
  readonly bound: FindingSink | null
}
export interface RunExchangeRecorder {
  record(input: Omit<Parameters<typeof recordWireExchange>[1], 'run'>): { readonly id: string }
}
export type LiveRunGraph = RunGraph<{
  readonly config: LiveRunConfig
  readonly storage: Store
  readonly broker: RequestBroker
  readonly browser: ScopedBrowser | null
  readonly personaAuth: PersonaAuthManager
  readonly canaryBroker: CanaryBroker
  readonly backend: WorkerBackend | null
  readonly profiles: readonly ResolvedModelProfile[]
  readonly run: Run
  readonly assignment: Assignment
  readonly quarantine: V9PriorQuarantine
  readonly coverageRecorder: V9CoverageRecorder
  readonly originBudgetBreaker: OriginBudgetBreaker
  readonly frontierStore: AssetFrontierStoreOptions
  readonly findingSink: RunFindingSinkSlot
  readonly exchangeRecorder: RunExchangeRecorder
}>
/**
 * DJBLH W0-C: a run's sensor custody. `signingKey` is the run's fresh 256-bit host key (its ONE fact log signs every
 * exchange with it); `admit` seals the run's lab sensor envelope under it into that log (telemetry only; non-lab: no-op).
 */
export interface LiveRunLabSensors {
  readonly signingKey: string
  admit(factLog: Pick<HostFactLog, 'admitSensorEnvelope'>): void
}

export interface LiveRunSessionClose {
  readonly workerStatus: 'complete' | 'failed'
  readonly workerOutcome: string
  readonly turnsUsed: number
  readonly partialReport: boolean
  readonly runStatus: 'complete' | 'failed' | 'budget_paused' | null
  readonly threatModel: {
    readonly assets: readonly CrownJewelAsset[]
    readonly confirmedOrigins: ReadonlySet<string>
  } | null
  readonly sweep: {
    readonly exchanges: readonly RecordedRequestExchange[]
    readonly completed: boolean
    readonly terminationReason: string
  } | null
  /** The read-only live broker past `engine.run` (`closeRunSession` disposes it once the Judged pass settled). */
  readonly adjudicator: PostWorkerAdjudicator
}
export interface LiveRunSession {
  readonly graph: LiveRunGraph
  readonly run: Run
  readonly assignment: Assignment
  readonly metrics: V9LiveMetrics
  readonly deadlineMs: number
  readonly maxDurationMs: number
  readonly personas: ReadonlyMap<string, ResolvedPersona>
  readonly principals: GridPrincipal[]
  readonly scopePolicy: ArmScopedPrincipalPolicy
  readonly secrets: NamedSecret[]
  readonly grant: Grant
  /** P24-BS1b: the run's host-attested disposable-object custody (fed by live egress, read by the local-lab grant). */
  readonly disposableObjects: RunDisposableObjectPort
  readonly wireCatalog: WireTemplateCatalog
  readonly coverage: V9CoverageLedger
  readonly findingSink: FindingSink
  readonly approvedOrigins: readonly string[]
  readonly approvedCandidateOrigins: readonly string[]
  readonly primaryOrigin: string
  readonly routes: GridRoute[]
  readonly repoDir: string | null
  readonly runtimeServerActions: readonly RuntimeServerAction[]
  readonly sdlOperations: readonly GraphqlSdlOperation[]
  readonly policyLeads: readonly [] // retired static extractor (`SessionStaticSurface.policyLeads`)
  readonly hostRolePremises: readonly IntraTenantRolePremise[]
  readonly confirmedOperations: ConfirmedOperationLedger // Tier 2: committed Tier 1 confirmations (lead selector)
  /** C32 W1: same-tenant live role-denial evidence (Plane-1 replay + swarm egress taps; both modes share it). */
  readonly liveRoleDenialLedger: LiveRoleDenialLedger
  /** The run's host-attested OOB target scope (`LabRunner.oobPeerTopologyFor`): the broker port's routability + admission. */
  readonly oobTarget: OobTargetScope
  /** The run's lab external-service resolver map (`LabRunner.extResolverFor`; empty when none): Mode 2 cross-site upstreams. */
  readonly labExtResolverMap: LabExtResolverMap
  /** DJ-DBDIFF: the run's lab DB row snapshot port (`seam.v9DbSnapshot`; `unavailable`: no lab DB reachable). */
  readonly dbSnapshot: ProveDbSnapshotPort
  /** P8B-1: the run's lab ext capture planes (`LabRunner.extPlaneCapturesFor`; `unavailable`: no ext host bound). */
  readonly planeCaptures: ProvePlaneCapturePort
  /** DJBLH W0-C: the run's fact-log signing key + lab sensor envelope admission (`orchestration/run-lab-sensors.ts`). */
  readonly labSensors: LiveRunLabSensors
  /** P5C: the run's lab fork universe (`LabRunner.forkPortFor`; `unavailable`: no lab runner). */
  readonly forkUniverse: ProveForkUniversePort
  close(input: LiveRunSessionClose): void
}

export interface Phase0RuntimeOpenApiOp {
  readonly method: string
  readonly path: string
  readonly serviceOrigin?: string
  readonly operationId?: string
}
export interface Phase0RuntimeApiDep {
  readonly producer: string
  readonly consumer: string
  readonly resourceKey: string
  readonly producerOrigin?: string
  readonly consumerOrigin?: string
}
export interface Phase0RuntimeCatalogs {
  readonly sdlOperations: readonly GraphqlSdlOperation[]
  readonly openApiOperations: readonly Phase0RuntimeOpenApiOp[]
  readonly apiDependencies: readonly Phase0RuntimeApiDep[]
  readonly graphqlEndpoints: ReadonlyArray<{ readonly origin: string; readonly endpoint: string }>
  /** API calls the Phase-0 SPA crawl observed per page (`runtime_spa_routes` facts), as live route candidates. */
  readonly spaApiCalls?: ReadonlyArray<{
    readonly origin: string
    readonly method: string
    readonly path: string
  }>
}

const isHttpMethod = (method: string): method is HttpMethod =>
  (httpMethods as readonly string[]).includes(method)
const GQL_KIND_TO_SDL_TYPE: Readonly<Record<string, GraphqlSdlOperation['type']>> = {
  query: 'Query',
  mutation: 'Mutation',
  subscription: 'Subscription',
}
const V9_ROUTE_PAGE = 500
const MAX_V9_BOOTSTRAP_ENDPOINTS = 5000

const strTrim = (v: unknown): string => (typeof v === 'string' ? v.trim() : '')
export const tryJson = (raw?: string): unknown => {
  const t = raw?.trim()
  if (!t || (t[0] !== '{' && t[0] !== '[')) return undefined
  try {
    return JSON.parse(t)
  } catch {
    return undefined
  }
}

export const effectiveV9DurationMs = (run: Run, fallbackMaxMs: number): number => {
  const cap = Number((run as { maxDurationMs?: number }).maxDurationMs)
  return Number.isFinite(cap) && cap > 0
    ? cap
    : Number.isFinite(fallbackMaxMs) && fallbackMaxMs > 0
      ? fallbackMaxMs
      : 30 * 60_000
}
/** Drain/finalize reserve every normal-length run keeps between its swarm deadline and its outer hard stop. */
// kovo-cap: physical:V9_DRAIN_RESERVE (worker drain + Root settlement + report persistence before the hard stop)
const V9_DRAIN_RESERVE_MS = 60_000
/** Runs shorter than this (synthetic / test cells) scale the reserve down proportionally (no cliff at the boundary). */
const V9_DRAIN_RESERVE_FULL_FROM_MS = 150_000

/**
 * Swarm deadline = start + duration - drain reserve. Runs >= 150s keep the full 60s reserve, so a run whose
 * provider-stall credit reached its ceiling (the horizon caps it at `hardStopMs - wrapReserveMs`) still drains its
 * children (bounded by `SWARM_DRAIN_FLUSH_GRACE_MS`), persists `v9.option7.completed` and starts Tier 2 before the
 * outer hard stop; shorter runs scale it linearly (a 30s run keeps 12s), so a toy run is never reserve-only.
 */
export const computeV9DeadlineMs = (startedAt: number, maxDurationMs: number): number => {
  const effective =
    Number.isFinite(maxDurationMs) && maxDurationMs > 0 ? maxDurationMs : 30 * 60_000
  const scale = Math.min(1, effective / V9_DRAIN_RESERVE_FULL_FROM_MS)
  return startedAt + effective - Math.floor(V9_DRAIN_RESERVE_MS * scale)
}

function extractOpenApiSpecRoutes(
  storage: Store,
  run: Run,
  approvedOrigins: readonly string[],
): GridRoute[] {
  const out: GridRoute[] = []
  let specs: ReturnType<Store['listProjectSpecsFull']> = []
  try {
    specs = storage.listProjectSpecsFull(run.projectId)
  } catch {
    return out
  }
  for (const spec of specs) {
    const parsed = tryJson(spec.content)
    const paths =
      parsed && typeof parsed === 'object' && !Array.isArray(parsed)
        ? (parsed as { paths?: unknown }).paths
        : null
    const origin = (
      spec.origin && approvedOrigins.includes(spec.origin) ? spec.origin : approvedOrigins[0]
    )?.toLowerCase()
    if (!origin || !paths || typeof paths !== 'object' || Array.isArray(paths)) continue
    for (const [pathTemplate, ops] of Object.entries(paths as Record<string, unknown>)) {
      if (!pathTemplate.startsWith('/') || !ops || typeof ops !== 'object' || Array.isArray(ops))
        continue
      for (const verb of Object.keys(ops as Record<string, unknown>)) {
        const method = verb.toUpperCase()
        if (isHttpMethod(method)) {
          out.push({
            routeKey: `${origin} ${method} ${pathTemplate}`,
            origin,
            method,
            pathTemplate,
            authSchemes: [],
            isMutation: isCrudMutationMethod(method),
            isAuthInfra: false,
            authoritative: true,
          })
        }
      }
    }
  }
  return out
}

export function mergeGraphqlSdlOperations(
  primary: readonly GraphqlSdlOperation[],
  secondary: readonly GraphqlSdlOperation[],
): GraphqlSdlOperation[] {
  const out: GraphqlSdlOperation[] = [],
    seen = new Set<string>()
  for (const op of [...primary, ...secondary]) {
    const field = op.field.trim(),
      key = `${op.type}:${field}`
    if (!field || seen.has(key)) continue
    seen.add(key)
    out.push(field === op.field ? op : { ...op, field })
  }
  return out
}

export function loadPhase0RuntimeCatalogsFromStorage(
  storage: {
    listFacts?: (
      runId: string,
      filter?: { includeTainted?: boolean; kind?: string; limit?: number },
    ) => ReadonlyArray<{
      id: string
      kind: string
      origin?: string | null
      data?: Record<string, unknown> | null
      tainted?: boolean
    }>
  },
  runId: string,
): Phase0RuntimeCatalogs {
  const sdlOperations: GraphqlSdlOperation[] = [],
    openApiOperations: Phase0RuntimeOpenApiOp[] = []
  const apiDependencies: Phase0RuntimeApiDep[] = [],
    graphqlEndpoints: Array<{ readonly origin: string; readonly endpoint: string }> = []
  const spaApiCalls: Array<{
    readonly origin: string
    readonly method: string
    readonly path: string
  }> = []
  const seenSdl = new Set<string>(),
    seenEp = new Set<string>(),
    seenOa = new Set<string>(),
    seenDep = new Set<string>(),
    seenSpa = new Set<string>()
  try {
    for (const fact of storage.listFacts?.(runId, {
      includeTainted: false,
      kind: 'note',
      limit: 500,
    }) ?? []) {
      const data = !fact.tainted && fact.data && typeof fact.data === 'object' ? fact.data : null
      if (!data || typeof data.subkind !== 'string') continue
      const fbOrigin = (strTrim(data.origin) || strTrim(fact.origin)).toLowerCase()
      if (
        data.subkind === 'runtime_graphql_catalog' &&
        data.graphqlCatalog &&
        typeof data.graphqlCatalog === 'object'
      ) {
        const cat = data.graphqlCatalog as Record<string, unknown>
        const ep = strTrim(cat.endpoint).startsWith('/') ? strTrim(cat.endpoint) : '/graphql'
        const origin = (strTrim(cat.serviceOrigin) || fbOrigin).toLowerCase()
        if (origin && !seenEp.has(`${origin}|${ep}`)) {
          seenEp.add(`${origin}|${ep}`)
          graphqlEndpoints.push({ origin, endpoint: ep })
        }
        for (const raw of Array.isArray(cat.fields) ? cat.fields : []) {
          if (!raw || typeof raw !== 'object') continue
          const f = raw as Record<string, unknown>,
            field = strTrim(f.name),
            type = GQL_KIND_TO_SDL_TYPE[strTrim(f.kind).toLowerCase()]
          if (field && type && !seenSdl.has(`${type}:${field}`)) {
            seenSdl.add(`${type}:${field}`)
            sdlOperations.push({ type, field, file: `runtime:${ep}`, line: 0 })
          }
        }
      } else if (
        data.subkind === 'runtime_openapi_catalog' &&
        Array.isArray(data.openApiOperations)
      ) {
        for (const raw of data.openApiOperations) {
          if (!raw || typeof raw !== 'object') continue
          const op = raw as Record<string, unknown>,
            method = strTrim(op.method).toUpperCase(),
            path = strTrim(op.path)
          const serviceOrigin = (strTrim(op.serviceOrigin) || fbOrigin).toLowerCase(),
            operationId = strTrim(op.operationId) || undefined
          if (
            isHttpMethod(method) &&
            path.startsWith('/') &&
            !seenOa.has(`${serviceOrigin}|${method}|${path}`)
          ) {
            seenOa.add(`${serviceOrigin}|${method}|${path}`)
            openApiOperations.push({
              method,
              path,
              ...(serviceOrigin ? { serviceOrigin } : {}),
              ...(operationId ? { operationId } : {}),
            })
          }
        }
      } else if (data.subkind === 'runtime_spa_routes' && Array.isArray(data.spaRoutes)) {
        for (const rawRoute of data.spaRoutes) {
          if (!rawRoute || typeof rawRoute !== 'object') continue
          const route = rawRoute as Record<string, unknown>
          const routeOrigin = strTrim(route.serviceOrigin).toLowerCase() || fbOrigin
          for (const rawCall of Array.isArray(route.apiCalls) ? route.apiCalls : []) {
            if (!rawCall || typeof rawCall !== 'object') continue
            const call = rawCall as Record<string, unknown>,
              method = strTrim(call.method).toUpperCase(),
              path = strTrim(call.path)
            const origin = strTrim(call.serviceOrigin).toLowerCase() || routeOrigin
            const k = `${origin}|${method}|${path}`
            if (origin && isHttpMethod(method) && path.startsWith('/') && !seenSpa.has(k)) {
              seenSpa.add(k)
              spaApiCalls.push({ origin, method, path })
            }
          }
        }
      } else if (
        data.subkind === 'runtime_api_dependencies' &&
        Array.isArray(data.apiDependencies)
      ) {
        for (const raw of data.apiDependencies) {
          if (!raw || typeof raw !== 'object') continue
          const d = raw as Record<string, unknown>,
            producer = strTrim(d.producer),
            consumer = strTrim(d.consumer),
            resourceKey = strTrim(d.resourceKey)
          const producerOrigin = (strTrim(d.producerOrigin) || fbOrigin).toLowerCase(),
            consumerOrigin = (strTrim(d.consumerOrigin) || fbOrigin).toLowerCase()
          const k = `${producerOrigin}|${producer}|${consumerOrigin}|${consumer}|${resourceKey}`
          if (producer && consumer && resourceKey && !seenDep.has(k)) {
            seenDep.add(k)
            apiDependencies.push({
              producer,
              consumer,
              resourceKey,
              ...(producerOrigin ? { producerOrigin } : {}),
              ...(consumerOrigin ? { consumerOrigin } : {}),
            })
          }
        }
      }
    }
  } catch {
    /* additive */
  }
  return { sdlOperations, openApiOperations, apiDependencies, graphqlEndpoints, spaApiCalls }
}

export function mergePhase0CatalogRoutes(
  baseRoutes: readonly GridRoute[],
  catalogs: Phase0RuntimeCatalogs,
  approvedOrigins: readonly string[],
): GridRoute[] {
  const approvedSet = new Set(approvedOrigins.map(o => o.trim().toLowerCase()).filter(Boolean))
  const seen = new Set(baseRoutes.map(r => r.routeKey)),
    out: GridRoute[] = [...baseRoutes]
  const addOp = (originRaw: string | undefined, methodRaw: string, pathRaw: string): void => {
    const origin = originRaw?.trim().toLowerCase() ?? '',
      method = methodRaw.trim().toUpperCase(),
      pathTemplate = pathRaw.trim()
    const routeKey = `${origin} ${method} ${pathTemplate}`
    if (
      !origin ||
      !approvedSet.has(origin) ||
      !isHttpMethod(method) ||
      !pathTemplate.startsWith('/') ||
      seen.has(routeKey)
    )
      return
    seen.add(routeKey)
    out.push({
      routeKey,
      origin,
      method,
      pathTemplate,
      authSchemes: [],
      isMutation: isCrudMutationMethod(method),
      isAuthInfra: false,
      authoritative: true,
    })
  }
  for (const ep of catalogs.graphqlEndpoints) addOp(ep.origin, 'POST', ep.endpoint)
  for (const op of catalogs.openApiOperations) addOp(op.serviceOrigin, op.method, op.path)
  for (const call of catalogs.spaApiCalls ?? []) addOp(call.origin, call.method, call.path)
  for (const dep of catalogs.apiDependencies) {
    for (const [spec, origin] of [
      [dep.producer, dep.producerOrigin],
      [dep.consumer, dep.consumerOrigin],
    ] as const) {
      const m = /^([A-Za-z]+)\s+(\/\S*)$/.exec(spec)
      if (m) addOp(origin, m[1]!, m[2]!)
    }
  }
  return out
}

export function bootstrapV9Routes(storage: Store, run: Run): GridRoute[] {
  const approvedOrigins = run.candidates.filter(c => run.approved.includes(c.id)).map(c => c.origin)
  const seen = new Set<string>(),
    routes: GridRoute[] = []
  const add = (r: GridRoute): void => {
    if (!seen.has(r.routeKey)) {
      seen.add(r.routeKey)
      routes.push(r)
    }
  }
  for (
    let offset = 0, page = storage.listEndpoints(run.id, { limit: V9_ROUTE_PAGE, offset });
    page.length > 0 && offset < MAX_V9_BOOTSTRAP_ENDPOINTS;
    offset += V9_ROUTE_PAGE,
      page =
        page.length < V9_ROUTE_PAGE
          ? []
          : storage.listEndpoints(run.id, { limit: V9_ROUTE_PAGE, offset })
  ) {
    for (const ep of page) {
      const origin = ep.origin.toLowerCase(),
        method = ep.method.toUpperCase()
      add({
        routeKey: `${origin} ${method} ${ep.pathTemplate}`,
        origin,
        method,
        pathTemplate: ep.pathTemplate,
        // Phase-0 auth requirement projected verbatim (none persisted -> none invented; no host relabeling).
        authSchemes: ep.authRequirement?.trim() ? [ep.authRequirement.trim()] : [],
        isMutation: isCrudMutationMethod(method),
        isAuthInfra: false,
        authoritative: true,
        ...(ep.pathTemplate.includes('#') ? { operationKey: `${method} ${ep.pathTemplate}` } : {}),
      })
    }
  }
  for (const r of extractOpenApiSpecRoutes(storage, run, approvedOrigins)) add(r)
  const covered = new Set(routes.map(r => r.origin))
  for (const rawOrigin of approvedOrigins) {
    const origin = rawOrigin.toLowerCase()
    if (!covered.has(origin))
      add({
        routeKey: `${origin} GET /`,
        origin,
        method: 'GET',
        pathTemplate: '/',
        authSchemes: [],
        isMutation: false,
        isAuthInfra: false,
        authoritative: true,
      })
  }
  return routes
}

function mapPrivilegeTier(
  p: ResolvedPersona,
  elevated: boolean,
  multiTenant: boolean,
): GridPrincipal['privilegeTier'] {
  if (isUnauthenticatedPersonaId(p.handle)) return 'anon'
  if (multiTenant && !elevated) return 'low'
  return p.privilege === 'admin' || p.privilege === 'owner' || elevated ? 'high' : 'low'
}

export function splitV9PrincipalScope(authPrincipals: readonly GridPersonaPrincipal[]): {
  readonly allowedPrincipalIds: string[]
  readonly armOnlyPrincipalIds: string[]
} {
  const named = (t: string | undefined): string => {
    const n = (t ?? '').trim().toLowerCase().replace(/_/g, '-')
    return n === 'unresolved' || n === 'public' ? '' : n
  }
  const victimId = resolveMatrixSweepActors(authPrincipals).victimOwner?.id
  const homeTenant = named(authPrincipals.find(p => p.id === victimId)?.tenantId)
  const isCrossTenant = (p: GridPrincipal): boolean =>
    Boolean(homeTenant && named(p.tenantId) && named(p.tenantId) !== homeTenant)
  const probeIds = authPrincipals
    .filter(
      p =>
        p.authState === 'revoked' ||
        p.multiTenant ||
        p.privilegeTier !== 'high' ||
        isCrossTenant(p),
    )
    .map(p => p.id)
  const principalIds = [
    'anon',
    'anonymous',
    ...(probeIds.length > 0 ? probeIds : authPrincipals.map(p => p.id)),
  ]
  const allowedPrincipalIds = [...new Set(principalIds)]
  return {
    allowedPrincipalIds,
    armOnlyPrincipalIds: armOnlyPrincipalIdsOf(authPrincipals, allowedPrincipalIds),
  }
}

/** The persona's vault-attested parent tenant as a grid field; omitted when none is declared. */
function parentTenantIdOf(p: ResolvedPersona): Pick<GridPrincipal, 'parentTenantId'> {
  const parentTenantId = declaredParentTenantOf(p.parentTenantRef)
  return parentTenantId ? { parentTenantId } : {}
}

/** The persona's typed vault privilege + platform scope as grid fields; each omitted unless the host declared it. */
function declaredPrivilegeOf(
  p: ResolvedPersona,
): Pick<GridPrincipal, 'platformScope' | 'privilege'> {
  return {
    ...(p.privilege ? { privilege: p.privilege } : {}),
    ...(p.platformScope === true ? { platformScope: true } : {}),
  }
}

export function projectV9Principals(personas: ReadonlyMap<string, ResolvedPersona>): {
  readonly principals: GridPrincipal[]
  readonly scopePolicy: ArmScopedPrincipalPolicy
} {
  const authPrincipals: GridPersonaPrincipal[] = [...personas.values()].map(p => {
    const cls = classifyPersonaMetadata({
      handle: p.handle,
      roleLabel: p.roleLabel,
      privilege: p.privilege,
      tenantRef: p.tenantRef,
    })
    return {
      id: p.handle,
      tenantId: p.tenantRef?.trim() || cls.tenants[0] || 'unresolved',
      role: declaredGridRoleOf(p, cls.elevated),
      privilegeTier: mapPrivilegeTier(p, cls.elevated, cls.multiTenant),
      authState: cls.revokedStale ? 'revoked' : 'active',
      multiTenant: cls.multiTenant,
      ...parentTenantIdOf(p),
      ...declaredPrivilegeOf(p),
      ...v9PersonaOriginScope(p),
    }
  })
  const hasAnon = authPrincipals.some(p => isUnauthenticatedPersonaId(p.id))
  const principals: GridPrincipal[] = hasAnon
    ? authPrincipals
    : [
        {
          id: 'anon',
          tenantId: 'public',
          role: 'unauthenticated',
          privilegeTier: 'anon',
          authState: 'active',
          multiTenant: false,
        },
        ...authPrincipals,
      ]
  const { allowedPrincipalIds, armOnlyPrincipalIds } = splitV9PrincipalScope(authPrincipals)
  return {
    principals,
    scopePolicy: {
      allowedPrincipalIds,
      ...(armOnlyPrincipalIds.length > 0 ? { armOnlyPrincipalIds } : {}),
      policyName: 'v9-live-run-scope',
      stage: 'option7',
    },
  }
}

export const normalizeHttpMethod = (raw?: string): HttpMethod => {
  const u = (raw ?? 'GET').trim().toUpperCase()
  return isHttpMethod(u) ? u : 'GET'
}

/**
 * C39-W0-E `--resume-run` loader: the OPEN obligations a prior run saved in its latest report
 * (`reports.body.coverageSummary.openFrontierSnapshot`). `null` when that run has no report, or its report predates C39
 * (legacy body without a summary) or carries a malformed summary; `[]` when it closed with nothing open.
 */
export function loadResumeRunOpenFrontier(
  storage: Pick<Store, 'db'>,
  priorRunId: string,
): readonly RunCoverageOpenObligation[] | null {
  const summary = latestRunCoverageSummary(storage.db, priorRunId)
  return summary ? (summary.openFrontierSnapshot ?? []) : null
}

/** Saved body JSON text back to a value; a redaction-dropped (`null`) or corrupt body hydrates as `null`. */
function parseSavedPayload(payloadJson: string | null): unknown {
  if (payloadJson === null) return null
  try {
    return JSON.parse(payloadJson) as unknown
  } catch {
    return null // fail closed: the obligation row still resumes; its engine re-derives the body
  }
}

/**
 * Hydrate saved OPEN obligations into the resumed run's durable frontier. A row already present (settled or reopened by
 * this run) is never overwritten, so settled work is never re-probed and attempt counts are carried, not reset.
 */
export function hydrateResumeRunFrontier(
  frontier: Pick<FrontierBacking, 'get' | 'put' | 'transaction'>,
  snapshot: readonly RunCoverageOpenObligation[],
): { readonly hydrated: number; readonly alreadyPresent: number } {
  return frontier.transaction(() => {
    let hydrated = 0
    let alreadyPresent = 0
    for (const item of snapshot) {
      if (frontier.get(item.itemKey)) {
        alreadyPresent += 1
        continue
      }
      const { payloadJson, ...row } = item
      frontier.put({
        ...row,
        features: { ...item.features },
        payload: parseSavedPayload(payloadJson),
      })
      hydrated += 1
    }
    return { hydrated, alreadyPresent }
  })
}
