/**
 * Phase-0 universal host primitive (zero LLM, runs before Turn 1). The host owns only what a strong human researcher
 * cannot do with general tools: scope-checked wire custody and the facts that gate the run.
 *
 *   1. Declared surface (offline, every tier): project OpenAPI / Swagger references through the canonical
 *      `declaredSpecDocumentOperations` reader + mounted-repo GraphQL SDL operation routes.
 *   2. Origin liveness (Tier >= 1): one raw anonymous `GET /` per origin (+ nonce calibration paths only when the root
 *      is not a self-served 2xx) -> dead-host and vendor-neutral edge-wall facts for the quarantine.
 *   3. Surface tail (`finalizePhase0DiscoverySurface`): operation ledger + declared RouteGuardIR folded into `endpoints`
 *      BEFORE `phase0CompletedAt` is set. An aborted run never marks Phase 0 complete, so a resume re-runs it.
 *   4. Runtime declared specs (`projectRuntimeDeclaredSpecs`, Tier >= 1, only when the static surface is empty): the
 *      conventional spec locations of each live origin through the same declared-spec codec, plus the raw
 *      `static_coverage` fact (`phase0.static_coverage`).
 *
 * Navigation, ID resolution, parameter discovery and payload synthesis belong to the agent (`kovo.get`, `kovo.browser`,
 * `/repos` `rg` / `ast-grep`), never to a pre-LLM crawler.
 */
import { existsSync } from 'node:fs'
import { UntrustedComputeAbortedError } from '../../core/ports/runtime-discovery.ts'
import { resolvePrepassRequestCeiling } from '../../run-safety-budgets.ts'
import { getOrBuildStaticWorkspaceSnapshot, type StaticWorkspaceSnapshot } from '../../static-workspace-snapshot.ts'
import { finalizePhase0DiscoverySurface } from './index.ts'
import { mapOriginsWithConcurrency } from './phase0-concurrency.ts'
import { resolvePhase0RequestTimeoutMs } from './phase0-timeout.ts'
import { ingestDeclaredSurface } from './phase0/declared-surface.ts'
import { phase0MountedRepos } from './phase0/repo-files.ts'
import { probeOriginLiveness, type Phase0ProbeLedger, type Phase0ProbeStopReason } from './phase0/root-probe.ts'
import { projectRuntimeDeclaredSpecs } from './phase0/runtime-spec-probe.ts'
import type {
  DeclaredSurfaceSummary, EdgeProtectedOriginRecord, Phase0DeadHostRecord, Phase0ReconParams, Phase0ReconResult,
} from './phase0/types.ts'

// kovo-cap: physical:STATIC_SNAPSHOT_MAX_FILES_CLAMP (equals the snapshot builder's own hard clamp; byte caps bound the cache)
const STATIC_SNAPSHOT_MAX_FILES = 20_000

function normalizeOrigins(raw: readonly string[]): string[] {
  return [...new Set(raw.filter(o => URL.canParse(o)).map(o => new URL(o).origin))]
}

/** One StaticWorkspaceSnapshot per run (SDL routes + RouteGuardIR sources); an unreadable repo mount is reported, not fatal. */
function resolveStaticSnapshot(params: Phase0ReconParams): StaticWorkspaceSnapshot | undefined {
  if (params.staticSnapshot) return params.staticSnapshot
  if (!params.reposDir || !existsSync(params.reposDir)) return undefined
  try {
    return getOrBuildStaticWorkspaceSnapshot(params.reposDir, undefined, { maxFiles: STATIC_SNAPSHOT_MAX_FILES, signal: params.signal })
  } catch (err) {
    if (params.signal.aborted || err instanceof UntrustedComputeAbortedError) throw err
    params.storage.event(params.runId, 'phase0.static_snapshot_failed', 'Phase-0 could not snapshot the mounted repositories.', {
      error: err instanceof Error ? err.name : typeof err,
    })
    return undefined
  }
}

interface Phase0Counts {
  readonly origins: number
  readonly requestsUsed: number
  readonly endpointsDiscovered: number
  readonly paramsDiscovered: number
}

function emitStage(params: Phase0ReconParams, stage: 'static_ast' | 'host_fingerprint', label: string, counts: Phase0Counts, extra: {
  origin?: string
  hostsDone: number
}): void {
  params.storage.event(params.runId, 'phase0.stage', label, {
    stage, label, ...(extra.origin ? { origin: extra.origin } : {}), hostsDone: extra.hostsDone, hostsTotal: counts.origins,
    endpointsDiscovered: counts.endpointsDiscovered, paramsDiscovered: counts.paramsDiscovered, requestsUsed: counts.requestsUsed,
  })
}

/** Run the Phase-0 primitive for `params.origins` (see module doc). */
export async function runPhase0Recon(params: Phase0ReconParams): Promise<Phase0ReconResult> {
  const { storage, runId, signal } = params
  const origins = normalizeOrigins(params.origins)
  const staticSnapshot = resolveStaticSnapshot(params)
  const ledger: Phase0ProbeLedger = {
    requestsUsed: 0,
    ceiling: resolvePrepassRequestCeiling({ runBudgetRequests: params.budgetRequests })?.ceiling ?? Number.POSITIVE_INFINITY,
    truncations: [],
  }
  const declared: DeclaredSurfaceSummary = await ingestDeclaredSurface({
    storage, runId, scopeRevision: params.scopeRevision, origins, reposDir: params.reposDir, staticSnapshot, signal,
  })
  const counts = (): Phase0Counts => ({
    origins: origins.length, requestsUsed: ledger.requestsUsed,
    endpointsDiscovered: declared.endpoints + declared.sdlRoutes, paramsDiscovered: declared.params,
  })
  emitStage(params, 'static_ast', 'Ingested declared API references and repository GraphQL SDL routes.', counts(), { hostsDone: 0 })
  if (declared.specs > 0 || declared.sdlRoutes > 0) {
    storage.event(runId, 'phase0.declared_surface', 'Phase-0 declared surface ingested.', declared)
  }

  const skippedDeadHosts: Phase0DeadHostRecord[] = []
  const edgeProtectedOrigins: EdgeProtectedOriginRecord[] = []
  const stops: Array<{ origin: string; reason: Phase0ProbeStopReason }> = []
  const liveOrigins: string[] = []
  const timeoutMs = resolvePhase0RequestTimeoutMs(params.requestTimeoutMs)
  if (params.tier > 0) {
    let hostsDone = 0
    await mapOriginsWithConcurrency(origins, async origin => {
      const outcome = await probeOriginLiveness(params, origin, ledger, timeoutMs)
      hostsDone += 1
      if (outcome.kind === 'stopped') stops.push({ origin, reason: outcome.reason })
      else if (outcome.liveness.kind === 'live') liveOrigins.push(origin)
      else if (outcome.liveness.kind === 'dead') {
        skippedDeadHosts.push({ origin, reason: outcome.liveness.reason, requestsUsed: outcome.requestsUsed })
      }
      else if (outcome.liveness.kind === 'edge_wall') {
        const { reason, status } = outcome.liveness
        edgeProtectedOrigins.push({ origin, reason, status, requestsUsed: outcome.requestsUsed })
      }
      emitStage(params, 'host_fingerprint', `Probed origin liveness for ${origin}.`, counts(), { origin, hostsDone })
    }, { shouldStop: () => signal.aborted })
  }
  if (ledger.truncations.length > 0) {
    const label = `Phase-0 hit ${ledger.truncations.length} finite ceiling(s).`
    storage.event(runId, 'phase0.truncation', label, { truncations: ledger.truncations })
  }
  storage.event(runId, 'phase0.discovery', 'Phase-0 discovery counts.', {
    ...counts(), frameworksDetected: declared.sdlRoutes > 0 ? ['graphql'] : [], declaredSurface: declared,
    skippedDeadHosts, edgeProtectedOrigins, stops,
  })
  if (signal.aborted) return { skippedDeadHosts, edgeProtectedOrigins }
  const mountedRepos = phase0MountedRepos(params.reposDir, staticSnapshot)
  const surface = finalizePhase0DiscoverySurface({
    storage, scopeRevision: params.scopeRevision, mountedRepos, runId, origins, grant: params.grant, signal,
    ...(params.reposDir ? { repoRoot: params.reposDir } : {}),
    ...(staticSnapshot ? { sourceFiles: staticSnapshot.sourceByPath } : {}),
  })
  await projectRuntimeDeclaredSpecs({
    params, liveOrigins: origins.filter(o => liveOrigins.includes(o)), ledger, timeoutMs,
    staticRows: declared.endpoints + declared.sdlRoutes + surface.spi.endpoints,
    surface: { storage, scopeRevision: params.scopeRevision, mountedRepos, runId, grant: params.grant },
  })
  if (!signal.aborted) storage.updateRunPhase0Completed(runId, Date.now())
  return { skippedDeadHosts, edgeProtectedOrigins }
}
