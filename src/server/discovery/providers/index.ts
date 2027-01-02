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
import { bodyParamLocationOfMediaType } from '../../core/http/body-media-location.ts'
import type { RunEventWriter } from '../../core/redact/hidden-text.ts'
import type { PathReading } from '../../core/url/lead-operation-key.ts'
import { normalizeRouteTemplate } from '../../core/url/route-template.ts'
import { MULTIPLEXED_OP_ID_PROTOCOLS, splitOperationSuffix, withOperationSuffix } from '../../protocol/operation-key.ts'
import type { StorePart } from '../../store.ts'
import type { Phase0TruncationRecord, SurfaceDelta } from '../spi.ts'
import { extractCodeRoutesDelta, repoRelativeCodeLocation } from './code-routes.ts'
import { upsertSurfaceParam } from './phase0/surface-classifier.ts'

type Phase0SurfaceStore = StorePart<'upsertEndpoint' | 'upsertEndpointParam'> & RunEventWriter

export interface Phase0SurfaceFinalizeInput {
  readonly runId: string
  /** Approved in-scope origins; a declared route attaches to each unless its servers name a readable one. */
  readonly origins: readonly string[]
  readonly grant: Grant
  readonly signal: AbortSignal
  /** Repository root for the route IR (`code-routes`): walked under the declared-spec budget (one selection path). */
  readonly repoRoot?: string
  readonly storage: Phase0SurfaceStore
  readonly scopeRevision: number
  /** Mounted repos (`owner/repo`) used to make `codeLocation.file` repo-relative. */
  readonly mountedRepos?: readonly string[]
}

type SurfacePersistCounts = { readonly endpoints: number; readonly params: number }

/** Value-free counts of what the Phase-0 tail folded into `endpoints` / `endpoint_params`. */
export interface Phase0SurfacePersisted {
  readonly ledger: { readonly rows: number; readonly endpoints: number; readonly params: number; readonly truncated: boolean }
  /** Declared-spec rows; `endpointsByOrigin` keys them by origin (the runtime spec probe's per-origin static gate). */
  readonly spi: SurfacePersistCounts & { readonly endpointsByOrigin: Readonly<Record<string, number>> }
}

/** Ledger dispositions folded into the surface: exhaustive over the union, so a new disposition is a compile error. */
const LEDGER_FOLD_DISPOSITIONS: Readonly<Record<OperationLedgerRow['disposition'], boolean>> = {
  sent: true,
  denied_policy: true,
  negotiated: false,
  budget_exhausted: false,
  quarantined: false,
  failed_network: false,
}

function ledgerParamLocation(row: OperationLedgerRow, slot: OperationLedgerRow['bodyShape'][number]): ParamLocation | null {
  if (slot.location === 'query') return 'query'
  if (slot.location !== 'body') return null // path slots are positional (`path[2]`; the template already carries `:id`); headers are names only
  return bodyParamLocationOfMediaType(row.contentType ?? '')
}

/** What persisting a surface delta needs (the finalize input minus the route-IR sources). */
type SurfacePersistInput = Pick<Phase0SurfaceFinalizeInput, 'runId' | 'grant' | 'storage' | 'scopeRevision' | 'mountedRepos'>

/**
 * Where a declared-spec delta came from: a repo document (`repo_ast` rows anchored at their `file:line`) or a document
 * the origin served at runtime (`openapi` rows; the synthetic route-IR source path is not a repo location).
 */
type SurfaceDeltaProvenance = 'repo_declared_spec' | 'runtime_declared_spec'

/**
 * Surface path template: the normalized route path plus any protocol `#<opId>` suffix it carries (never stripped). A
 * `concrete` (observed) path folds its id-shaped segments; a declared `template` keeps its literals.
 */
function surfaceRouteTemplate(rawTemplate: string, reading: PathReading): string {
  const split = splitOperationSuffix(rawTemplate)
  return withOperationSuffix(normalizeRouteTemplate(split.path, { collapseConcreteIds: reading === 'concrete' }), split.opId)
}

/**
 * Per-operation surface template of a multiplexed ledger row (`/graphql#gql:mutation:x`, `/rpc#jsonrpc:m`,
 * `/page#next-action:<id>`), read from the row's canonical `opKey`; `null` for REST / path-encoded tRPC rows and opIds
 * outside the multiplexed-protocol registry (e.g. the `oversized_body` marker), which have no operation of their own.
 */
function ledgerOperationTemplate(row: OperationLedgerRow, transportTemplate: string): string | null {
  const { opId } = splitOperationSuffix(row.opKey)
  if (!MULTIPLEXED_OP_ID_PROTOCOLS.has(opId.slice(0, opId.indexOf(':')))) return null
  const template = withOperationSuffix(transportTemplate, opId)
  return template === transportTemplate ? null : template
}

function upsertSurfaceEndpoint(
  input: SurfacePersistInput, origin: string, method: string, pathTemplate: string, source: EndpointSource,
  code?: { readonly file: string; readonly line: number },
): string | null {
  if (!input.grant.canRead(origin) || !pathTemplate.startsWith('/')) return null
  const codeLocation = code ? { ...repoRelativeCodeLocation(code.file, input.mountedRepos ?? []), startLine: Math.max(1, code.line), endLine: Math.max(1, code.line) + 3 } : null
  const upper = method.toUpperCase()
  const { runId, scopeRevision } = input
  const row = { runId, scopeRevision, origin, method: upper, pathTemplate, source }
  return input.storage.upsertEndpoint({ ...row, ...(codeLocation ? { codeLocation } : {}) }).id
}

/**
 * Fold the run's `OperationLedger` snapshot (WireTap-observed `sent` + `denied_policy` rows; zero raw values) into
 * `endpoints` / `endpoint_params` keyed by each row's TRUE origin. A multiplexed row (GraphQL / JSON-RPC / Server
 * Action) lands on the shared transport row AND its own `#<opId>` operation row, so distinct operations on one URL
 * never collapse into one endpoint. Only REST rows contribute argument slots (GraphQL / tRPC / RPC args are operation
 * variables, never top-level params). Bounded by the ledger's byte budget.
 */
export function foldOperationLedgerIntoSurface(input: Phase0SurfaceFinalizeInput): Phase0SurfacePersisted['ledger'] {
  const snapshot = operationLedgerForRun(input.runId).snapshot()
  const endpointIds = new Map<string, string | null>()
  let endpoints = 0, params = 0
  const foldEndpoint = (row: OperationLedgerRow, template: string): string | null => {
    const key = `${row.origin} ${row.method.toUpperCase()} ${template}`
    if (!endpointIds.has(key)) {
      const id = upsertSurfaceEndpoint(input, row.origin, row.method, template, 'spa_crawl')
      endpointIds.set(key, id)
      if (id) endpoints += 1
    }
    return endpointIds.get(key) ?? null
  }
  for (const row of snapshot.rows) {
    if (!LEDGER_FOLD_DISPOSITIONS[row.disposition]) continue
    const transportTemplate = surfaceRouteTemplate(row.routeTemplate, 'concrete')
    const endpointId = foldEndpoint(row, transportTemplate)
    const operationTemplate = ledgerOperationTemplate(row, transportTemplate)
    if (operationTemplate) foldEndpoint(row, operationTemplate)
    if (!endpointId || row.transport !== 'rest') continue
    for (const slot of row.bodyShape) {
      const location = ledgerParamLocation(row, slot)
      const param = location ? { runId: input.runId, endpointId, name: slot.name, location, source: 'operation_ledger' } : null
      if (param && upsertSurfaceParam(input.storage, param)) params += 1
    }
  }
  return { rows: snapshot.rows.length, endpoints, params, truncated: snapshot.truncation !== null }
}

/** Upsert the declared-spec delta into `endpoints` / `endpoint_params`. */
function persistSurfaceDelta(
  input: SurfacePersistInput, delta: SurfaceDelta, provenance: SurfaceDeltaProvenance,
): Phase0SurfacePersisted['spi'] {
  const endpointIds = new Map<string, string>()
  const endpointsByOrigin = new Map<string, number>()
  for (const ep of delta.endpoints) {
    const template = surfaceRouteTemplate(ep.routeTemplate, 'template')
    const id = provenance === 'repo_declared_spec'
      ? upsertSurfaceEndpoint(input, ep.origin, ep.method, template, 'repo_ast', ep.code)
      : upsertSurfaceEndpoint(input, ep.origin, ep.method, template, 'openapi')
    const key = `${ep.origin} ${ep.method.toUpperCase()} ${template}`
    if (!id || endpointIds.has(key)) continue
    endpointIds.set(key, id)
    endpointsByOrigin.set(ep.origin, (endpointsByOrigin.get(ep.origin) ?? 0) + 1)
  }
  let params = 0
  for (const p of delta.params) {
    const endpointId = endpointIds.get(`${p.origin} ${p.method.toUpperCase()} ${surfaceRouteTemplate(p.routeTemplate, 'template')}`)
    const param = endpointId ? { runId: input.runId, endpointId, name: p.name, location: p.location, source: p.source } : null
    if (param && upsertSurfaceParam(input.storage, param)) params += 1
  }
  return { endpoints: endpointIds.size, params, endpointsByOrigin: Object.fromEntries(endpointsByOrigin) }
}

/** Persist the declared-spec delta of a runtime-served OpenAPI / Swagger document (`runtime-spec-discovery.ts`). */
export function persistRuntimeSpecSurface(input: SurfacePersistInput, delta: SurfaceDelta): SurfacePersistCounts {
  // the hit is keyed by the serving origin; rows may sit on another readable origin the document's servers name
  const { endpoints, params } = persistSurfaceDelta(input, delta, 'runtime_declared_spec')
  return { endpoints, params }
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
 * Returns the persisted counts (the repo declared-spec rows feed the runtime-spec `static_coverage` decision).
 */
export function finalizePhase0DiscoverySurface(input: Phase0SurfaceFinalizeInput): Phase0SurfacePersisted {
  const ledger = foldOperationLedgerIntoSurface(input)
  const delta = input.repoRoot ? extractCodeRoutesDelta({ root: input.repoRoot }, input.origins, input.grant, input.signal) : null
  const spi = delta ? persistSurfaceDelta(input, delta, 'repo_declared_spec') : { endpoints: 0, params: 0, endpointsByOrigin: {} }
  const persisted: Phase0SurfacePersisted = { ledger, spi }
  input.storage.event(input.runId, 'phase0.surface_fold', 'Phase-0 folded operation-ledger + declared RouteGuardIR surface into endpoints.', {
    ...persisted, ...summarizeSurfaceTruncations(delta?.truncations ?? []),
  })
  return persisted
}
