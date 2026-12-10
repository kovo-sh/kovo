/**
 * Phase-0 surface tail (W2-B). `finalizePhase0DiscoverySurface` runs BEFORE `updateRunPhase0Completed`: it folds the
 * run's `OperationLedger` (WireTap-observed / policy-denied operations, keyed by true origin) and the repository's
 * declared-spec RouteGuardIR (`extractCodeRoutesDelta` -> `persistSurfaceDelta`) into `endpoints` /
 * `endpoint_params`, so every downstream consumer (Option7, MatrixSweep) sees them. Zero network.
 */
import type { EndpointSource, ParamLocation } from '../../../domain.ts'
import { operationLedgerForRun } from '../../boundary/ledger/operation-ledger.ts'
import type { Grant } from '../../boundary/transport/broker.ts'
import type { OperationLedgerRow } from '../../core/discovery/operation-ledger-types.ts'
import { normalizeRouteTemplate } from '../../core/url/route-template.ts'
import type { Store } from '../../store.ts'
import type { Phase0TruncationRecord, SurfaceDelta } from '../spi.ts'
import { extractCodeRoutesDelta, repoRelativeCodeLocation } from './code-routes.ts'

/** Phase-0 classifiers injected by the caller (risk score + CSRF / object-id / usefulness param predicates). */
export interface Phase0SurfaceClassifier {
  readonly riskOf: (method: string, pathTemplate: string) => number
  readonly isCsrf: (name: string) => boolean
  readonly isObjectId: (name: string) => boolean
  readonly isUseful: (name: string, location: ParamLocation) => boolean
}

type Phase0SurfaceStore = Pick<Store, 'upsertEndpoint' | 'upsertEndpointParam' | 'event'>

export interface Phase0SurfaceFinalizeInput {
  readonly runId: string
  /** Approved in-scope origins; declared routes are attributed only when exactly one is approved. */
  readonly origins: readonly string[]
  readonly grant: Grant
  readonly signal: AbortSignal
  /** Repository root + in-memory sources for the route IR (`code-routes`); either attaches a repository. */
  readonly repoRoot?: string
  readonly sourceFiles?: ReadonlyMap<string, string>
  readonly storage: Phase0SurfaceStore
  readonly scopeRevision?: number
  /** Mounted repos (`owner/repo`) used to make `codeLocation.file` repo-relative. */
  readonly mountedRepos?: readonly string[]
  readonly classify: Phase0SurfaceClassifier
}

/** Value-free counts of what the Phase-0 tail folded into `endpoints` / `endpoint_params`. */
export interface Phase0SurfacePersisted {
  readonly ledger: { readonly rows: number; readonly endpoints: number; readonly params: number; readonly truncated: boolean }
  readonly spi: { readonly endpoints: number; readonly params: number }
}

const LEDGER_FOLD_DISPOSITIONS: ReadonlySet<OperationLedgerRow['disposition']> = new Set(['sent', 'denied_policy'])

function ledgerParamLocation(row: OperationLedgerRow, slot: OperationLedgerRow['bodyShape'][number]): ParamLocation | null {
  if (slot.location === 'query') return 'query'
  if (slot.location !== 'body') return null // path slots are positional (`path[2]`; the template already carries `:id`); headers are names only
  const ct = row.contentType ?? ''
  return ct.includes('xml') ? 'xml' : ct.startsWith('multipart/') || ct === 'application/x-www-form-urlencoded' ? 'form' : 'json'
}

function upsertSurfaceParam(input: Phase0SurfaceFinalizeInput, endpointId: string, name: string, location: ParamLocation, source: string): boolean {
  if (!name || !input.classify.isUseful(name, location)) return false
  input.storage.upsertEndpointParam({ runId: input.runId, endpointId, name, location, isCsrf: input.classify.isCsrf(name), isObjectId: input.classify.isObjectId(name), source })
  return true
}

function upsertSurfaceEndpoint(input: Phase0SurfaceFinalizeInput, origin: string, method: string, rawTemplate: string, source: EndpointSource, code?: { readonly file: string; readonly line: number }): string | null {
  const pathTemplate = normalizeRouteTemplate(rawTemplate)
  if (!input.grant.canRead(origin) || !pathTemplate.startsWith('/')) return null
  const codeLocation = code ? { ...repoRelativeCodeLocation(code.file, input.mountedRepos ?? []), startLine: Math.max(1, code.line), endLine: Math.max(1, code.line) + 3 } : null
  const upper = method.toUpperCase()
  return input.storage.upsertEndpoint({ runId: input.runId, scopeRevision: input.scopeRevision, origin, method: upper, pathTemplate, source, riskScore: input.classify.riskOf(upper, pathTemplate), ...(codeLocation ? { codeLocation } : {}) }).id
}

/**
 * Fold the run's `OperationLedger` snapshot (WireTap-observed `sent` + `denied_policy` rows; zero raw values) into
 * `endpoints` / `endpoint_params` keyed by each row's TRUE origin. Only REST rows contribute argument slots
 * (GraphQL / tRPC / RPC args are operation variables, never top-level params). Bounded by the ledger's byte budget.
 */
export function foldOperationLedgerIntoSurface(input: Phase0SurfaceFinalizeInput): Phase0SurfacePersisted['ledger'] {
  const snapshot = operationLedgerForRun(input.runId).snapshot()
  const endpointIds = new Map<string, string | null>()
  let endpoints = 0, params = 0
  for (const row of snapshot.rows) {
    if (!LEDGER_FOLD_DISPOSITIONS.has(row.disposition)) continue
    const key = `${row.origin} ${row.method} ${row.routeTemplate}`
    if (!endpointIds.has(key)) {
      const id = upsertSurfaceEndpoint(input, row.origin, row.method, row.routeTemplate, 'spa_crawl')
      endpointIds.set(key, id)
      if (id) endpoints += 1
    }
    const endpointId = endpointIds.get(key)
    if (!endpointId || row.transport !== 'rest') continue
    for (const slot of row.bodyShape) {
      const location = ledgerParamLocation(row, slot)
      if (location && upsertSurfaceParam(input, endpointId, slot.name, location, 'operation_ledger')) params += 1
    }
  }
  return { rows: snapshot.rows.length, endpoints, params, truncated: snapshot.truncation !== null }
}

/** Upsert the declared-spec delta into `endpoints` / `endpoint_params`. */
function persistSurfaceDelta(input: Phase0SurfaceFinalizeInput, delta: SurfaceDelta): Phase0SurfacePersisted['spi'] {
  const endpointIds = new Map<string, string>()
  for (const ep of delta.endpoints) {
    const id = upsertSurfaceEndpoint(input, ep.origin, ep.method, ep.routeTemplate, 'repo_ast', ep.code)
    if (id) endpointIds.set(`${ep.origin} ${ep.method.toUpperCase()} ${normalizeRouteTemplate(ep.routeTemplate)}`, id)
  }
  let params = 0
  for (const p of delta.params) {
    const endpointId = endpointIds.get(`${p.origin} ${p.method.toUpperCase()} ${normalizeRouteTemplate(p.routeTemplate)}`)
    if (endpointId && upsertSurfaceParam(input, endpointId, p.name, p.location, p.source)) params += 1
  }
  return { endpoints: endpointIds.size, params }
}

/** Value-free `phase0.surface_fold` truncation telemetry: one row per (provider, budget, reason), so the row count is bounded by the route-IR extraction budgets (never an ad-hoc cap). */
export interface Phase0SurfaceTruncationSummary {
  /** Raw truncation records (RouteGuardIR origin-attribution drops, extraction ceilings). */
  readonly truncationCount: number
  readonly truncations: ReadonlyArray<Phase0TruncationRecord & { readonly records: number }>
}

function summarizeSurfaceTruncations(truncations: readonly Phase0TruncationRecord[]): Phase0SurfaceTruncationSummary {
  const groups = new Map<string, Phase0TruncationRecord & { readonly records: number }>()
  for (const t of truncations) {
    const key = JSON.stringify([t.providerId, t.budget, t.reason ?? null]), prev = groups.get(key)
    groups.set(key, prev
      ? { ...prev, limit: Math.max(prev.limit, t.limit), dropped: prev.dropped + t.dropped, records: prev.records + 1 }
      : { providerId: t.providerId, budget: t.budget, limit: t.limit, dropped: t.dropped, ...(t.reason ? { reason: t.reason } : {}), records: 1 })
  }
  return { truncationCount: truncations.length, truncations: [...groups.values()] }
}

/**
 * Phase-0 tail (call BEFORE `updateRunPhase0Completed`): fold the operation ledger and persist the declared-spec
 * RouteGuardIR surface so ledger operations / declared routes are in `endpoints` when Phase-0 is marked complete.
 */
export function finalizePhase0DiscoverySurface(input: Phase0SurfaceFinalizeInput): void {
  const ledger = foldOperationLedgerIntoSurface(input)
  const source = { ...(input.repoRoot ? { root: input.repoRoot } : {}), ...(input.sourceFiles ? { files: input.sourceFiles } : {}) }
  const delta = extractCodeRoutesDelta(source, input.origins, input.signal)
  const persisted: Phase0SurfacePersisted = { ledger, spi: delta ? persistSurfaceDelta(input, delta) : { endpoints: 0, params: 0 } }
  input.storage.event(input.runId, 'phase0.surface_fold', 'Phase-0 folded operation-ledger + declared RouteGuardIR surface into endpoints.', {
    ...persisted, ...summarizeSurfaceTruncations(delta?.truncations ?? []),
  })
}
