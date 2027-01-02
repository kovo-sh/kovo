/**
 * C17 Live Bootstrap Helpers — Phase-0 route bootstrap, principal projection,
 * and shared `LiveRunGraph` / `LiveRunSession` contracts (split from `live-adapters.ts` to keep every module <= 500L).
 */
import type { ProveStatementJournalPort } from '../verify/coding-prove/prove-statement-probe.ts'
import { runDeadlineReserveMs } from '../core/budgets/run-safety-budgets-deadline.ts'
import type { RunDisposableObjectPort } from '../boundary/transport/run-disposable-objects.ts'
import { declaredParentTenantOf, httpMethods, type HttpMethod } from '../../domain.ts'
import type { PersonaAuthManager } from '../boundary/auth/persona-auth.ts'
import type { ScopedBrowser } from '../boundary/browser/scoped-browser.ts'
import type { ResolvedPersona } from '../boundary/custody/vault.ts'
import type { Grant, RequestBroker } from '../boundary/transport/broker.ts'
import type { CanaryBroker } from '../boundary/transport/canary-broker.ts'
import type { LabCopyPort } from '../core/ports/lab-copy-state.ts'
import type { RunGraph } from '../core/ports/run-graph.ts'
import type { HostFactLog } from '../host-fact-log.ts'
import { declaredGridRoleOf } from '../core/auth/declared-grid-role.ts'
import { isUnauthenticatedPersonaId } from '../core/auth/unauthenticated-persona.ts'
import { isCrudMutationMethod } from '../core/http/crud-methods.ts'
import { classifyPersonaMetadata } from '../persona-privilege.ts'
import { assertNever } from '../run-status.ts'
import type { LabRunner } from '../lab-runner.ts'
import type { NamedSecret } from '../redact.ts'
import type { ResolvedModelProfile } from '../runtime/llm/model-settings.ts'
import type { ProviderTestSeams } from '../runtime/llm/provider-core-options.ts'
import type { LabExtResolverMap } from '../runtime/lab/lab-ext-resolver.ts'
import type { WorkerBackend } from '../runtime/sandbox/worker-backend.ts'
import type { Assignment, Run, Store } from '../store.ts'
import type { RecordedRequestExchange } from '../core/ports/recorded-exchange.ts'
import type { recordWireExchange } from '../verify/exchange-recorder.ts'
import type { createFindingSink, FindingSink } from '../verify/finding-sink.ts'
import type { OobTargetScope } from '../verify/coding-prove/oob/custody-snapshot.ts'
import type { ConfirmedOperationLedger } from '../verify/leads/lead-admission.ts'
import type { SeamFsSentinelBinding } from './coding-swarm/seam-kernel-port.ts'
import type { LiveRoleDenialLedger } from './live-role-denial-ledger.ts'
import type { AssetFrontierStoreOptions } from './engine-types.ts'
import type { OriginBudgetBreaker } from '../boundary/transport/origin-budget-breaker.ts'
import {
  v9PersonaOriginScope,
  type V9CoverageLedger,
  type V9CoverageRecorder,
  type V9PriorQuarantine,
} from './live-seam-helpers.ts'
import type { V9TurnTimeoutOverrides } from './live-turn-driver.ts'
import type { RunHardStop } from './provider-stall-credit.ts'
import {
  endpointSourceProvenance,
  type GridPersonaPrincipal,
  type GridPrincipal,
  type GridRoute,
} from './proxy-grid.ts'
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
  /** `paused`: the server stopped under the run, which can be resumed. */
  readonly runStatus: 'complete' | 'failed' | 'budget_paused' | 'paused' | null
  /** `rank_hosts`: the report ranks each approved host by the run's stored confirmed findings. */
  readonly threatModel: 'rank_hosts' | null
  readonly sweep: {
    readonly exchanges: readonly RecordedRequestExchange[]
    readonly completed: boolean
    readonly terminationReason: string
  } | null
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
  readonly repoDir: string
  readonly confirmedOperations: ConfirmedOperationLedger // Tier 2: committed Tier 1 confirmations (lead selector)
  /** C32 W1: same-tenant live role-denial evidence (Plane-1 replay + swarm egress taps; both modes share it). */
  readonly liveRoleDenialLedger: LiveRoleDenialLedger
  /** The run's host-attested OOB target scope (`LabRunner.oobPeerTopologyFor`): the broker port's routability + admission. */
  readonly oobTarget: OobTargetScope
  /** The run's lab external-service resolver map (`LabRunner.extResolverFor`; empty when none): Mode 2 cross-site upstreams. */
  readonly labExtResolverMap: LabExtResolverMap
  /** The run's FS sentinel binding (`seam.v9FsSentinel`): its lab mount, else `unavailable` (never a host temp dir). */
  readonly fsSentinel: SeamFsSentinelBinding
  /** DJ-DBDIFF: the run's lab DB row snapshot port (`seam.v9DbSnapshot`; `unavailable`: no lab DB reachable). */
  readonly dbSnapshot: ProveDbSnapshotPort
  /** P8B-1: the run's lab ext capture planes (`LabRunner.extPlaneCapturesFor`; `unavailable`: no ext host bound). */
  readonly planeCaptures: ProvePlaneCapturePort
  /** DJBLH W0-C: the run's fact-log signing key + lab sensor envelope admission (`orchestration/run-lab-sensors.ts`). */
  readonly labSensors: LiveRunLabSensors
  /** P5C: the run's lab fork universe (`LabRunner.forkPortFor`; `unavailable`: no lab runner). */
  readonly forkUniverse: ProveForkUniversePort
  /** Whether the run's first lab copy is still being prepared (the Root's `lab_copy` footer fact). */
  readonly labCopy: LabCopyPort
  /** Council 2 M2: the run's DB statement journals (`LabRunner.statementLogsFor`; `unavailable`: no lab runner). */
  readonly statementJournal: ProveStatementJournalPort
  close(input: LiveRunSessionClose): void
}

const isHttpMethod = (method: string): method is HttpMethod =>
  (httpMethods as readonly string[]).includes(method)
const V9_ROUTE_PAGE = 500
const MAX_V9_BOOTSTRAP_ENDPOINTS = 5000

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
/**
 * Swarm deadline = start + duration - the run's ONE deadline reserve (`runDeadlineReserveMs`): in-flight proofs settle,
 * children drain and `v9.option7.completed` persists inside it, before the outer hard stop. An unusable duration falls
 * back to 30 minutes.
 */
export const computeV9DeadlineMs = (startedAt: number, maxDurationMs: number): number => {
  const effective =
    Number.isFinite(maxDurationMs) && maxDurationMs > 0 ? maxDurationMs : 30 * 60_000
  return startedAt + effective - runDeadlineReserveMs(effective)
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
        // Only wire-observed sources are owed coverage; a stored spec / AST row is still only declared.
        provenance: endpointSourceProvenance(ep.source),
        ...(ep.pathTemplate.includes('#') ? { operationKey: `${method} ${ep.pathTemplate}` } : {}),
      })
    }
  }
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
        provenance: 'placeholder',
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
  if (elevated) return 'high'
  switch (p.privilege) {
    case 'admin':
    case 'owner':
      return 'high'
    case 'viewer':
    case 'member':
    case 'editor':
    case null:
    case undefined:
      return 'low'
    default:
      return assertNever(p.privilege, 'PersonaPrivilege')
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
} {
  const authPrincipals: GridPersonaPrincipal[] = [...personas.values()].map(p => {
    const cls = classifyPersonaMetadata({
      handle: p.handle,
      roleLabel: p.roleLabel,
      privilege: p.privilege ?? null,
      tenantRef: p.tenantRef ?? null,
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
  return { principals }
}

export const normalizeHttpMethod = (raw?: string): HttpMethod => {
  const u = (raw ?? 'GET').trim().toUpperCase()
  return isHttpMethod(u) ? u : 'GET'
}
