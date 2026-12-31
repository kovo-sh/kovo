/**
 * Phase-0 universal host primitive (zero LLM, runs before Turn 1). The host owns only what a strong human researcher
 * cannot do with general tools: scope-checked wire custody and the facts that gate the run.
 *
 *   1. Declared surface (offline, every tier): project OpenAPI / Swagger references through the canonical
 *      `readDeclaredSpecDocument` reader + mounted-repo GraphQL SDL operation routes.
 *   2. Origin reachability (Tier >= 1): one raw anonymous `GET /` per origin (+ nonce calibration paths only when the
 *      root is not a self-served 2xx) -> the 2-variant `Phase0OriginReachability`; only `transport_dead` and
 *      `broker_denied` origins leave the active-discovery hand-off; a budget / circuit stop never drops an origin.
 *   3. Surface tail (`finalizePhase0DiscoverySurface`): operation ledger + declared RouteGuardIR folded into `endpoints`
 *      BEFORE `phase0CompletedAt` is set. An aborted run never marks Phase 0 complete, so a resume re-runs it.
 *   4. Active-discovery hand-off (`Phase0ReconResult.activeDiscovery`): non-excluded origins, static row count, pre-pass
 *      requests used, the same-origin root-redirect landing paths (mount-prefix evidence) and the root's
 *      `Link: rel="service-desc"` targets. Phase-0 stays passive (one root probe per live origin); the runtime declared-spec projection
 *      (`runRuntimeDeclaredSpecDiscovery`) consumes the hand-off only after Phase-0 completes.
 *
 * Navigation, ID resolution, parameter discovery and payload synthesis belong to the agent (`kovo.get`, `kovo.browser`,
 * `/repos` `rg` / `ast-grep`), never to a pre-LLM crawler.
 */
import { existsSync } from 'node:fs'
import { assertNever } from '../../../shared/run-status.ts'
import { UntrustedComputeAbortedError } from '../../core/ports/runtime-discovery.ts'
import type { MountPrefixEvidence } from '../../core/url/mount-prefix.ts'
import { resolvePrepassRequestCeiling } from '../../run-safety-budgets.ts'
import { getOrBuildStaticWorkspaceSnapshot, type StaticWorkspaceSnapshot } from '../../static-workspace-snapshot.ts'
import { finalizePhase0DiscoverySurface } from './index.ts'
import { mapOriginsWithConcurrency } from './phase0-concurrency.ts'
import { resolvePhase0RequestTimeoutMs } from './phase0-timeout.ts'
import { declaredReadWarnings, ingestDeclaredSurface } from './phase0/declared-surface.ts'
import { phase0MountedRepos } from './phase0/repo-files.ts'
import { isSdlSourcePath } from '../route-ir/graphql-sdl.ts'
import { probeOriginLiveness, type Phase0ProbeLedger, type Phase0ProbeStopReason } from './phase0/root-probe.ts'
import { recordSkippedStep, recordUnstartedProbe, traceOriginProbe, traceRepositoryRead } from './phase0/surface-map-trace.ts'
import type {
  DeclaredSurfaceSummary, Phase0DeadHostRecord, Phase0ReconParams, Phase0ReconResult,
} from './phase0/types.ts'

// kovo-cap: physical:STATIC_SNAPSHOT_MAX_FILES_CLAMP (equals the snapshot builder's own hard clamp; byte caps bound the cache)
const STATIC_SNAPSHOT_MAX_FILES = 20_000

function normalizeOrigins(raw: readonly string[]): string[] {
  return [...new Set(raw.filter(o => URL.canParse(o)).map(o => new URL(o).origin))]
}

/** One StaticWorkspaceSnapshot per run (SDL routes + mounted repos); an unreadable repo mount is reported, not fatal. */
function resolveStaticSnapshot(params: Phase0ReconParams): StaticWorkspaceSnapshot | undefined {
  const { staticSnapshot, reposDir, timeline } = params
  if (staticSnapshot) return traceRepositoryRead(timeline, () => staticSnapshot)
  if (!reposDir || !existsSync(reposDir)) {
    recordSkippedStep(timeline, 'mounted_repos_read', 'no_repository')
    return undefined
  }
  try {
    return traceRepositoryRead(timeline, () => getOrBuildStaticWorkspaceSnapshot(reposDir, undefined, {
      maxFiles: STATIC_SNAPSHOT_MAX_FILES, signal: params.signal, retainSource: isSdlSourcePath,
    }))
  } catch (err) {
    if (params.signal.aborted || err instanceof UntrustedComputeAbortedError) throw err
    params.storage.event(params.runId, 'phase0.static_snapshot_failed', 'Phase-0 could not snapshot the mounted repositories.', {
      error: err instanceof Error ? err.name : typeof err,
    })
    return undefined
  }
}

/** The route-IR repo root: the mounted repos dir, else the snapshot's own walk root (never its narrower source cache). */
function repoRootOf(reposDir: string | undefined, snapshot: StaticWorkspaceSnapshot | undefined): { repoRoot?: string } {
  const root = reposDir ?? snapshot?.reposDir
  return root ? { repoRoot: root } : {}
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
  const { storage, runId, signal, timeline } = params
  const origins = normalizeOrigins(params.origins)
  const staticSnapshot = resolveStaticSnapshot(params)
  const ledger: Phase0ProbeLedger = {
    requestsUsed: 0,
    ceiling: resolvePrepassRequestCeiling({ runBudgetRequests: params.budgetRequests })?.ceiling ?? Number.POSITIVE_INFINITY,
    truncations: [],
  }
  const declared: DeclaredSurfaceSummary = await timeline.attempt.trace({
    atom: { kind: 'declared_surface_loaded' },
    run: () => ingestDeclaredSurface({
      storage, runId, scopeRevision: params.scopeRevision, origins, grant: params.grant, reposDir: params.reposDir, staticSnapshot, signal,
    }),
    succeeded: loaded => ({
      kind: 'declared_surface_loaded',
      result: {
        kind: 'ran', specCount: loaded.specs, unparsedSpecCount: loaded.unparsedSpecs, endpointCount: loaded.endpoints,
        parameterCount: loaded.params, graphqlRouteCount: loaded.sdlRoutes,
        warnings: declaredReadWarnings(loaded.completeness),
      },
    }),
    failed: () => null,
    scrub: timeline.scrub,
  })
  const counts = (): Phase0Counts => ({
    origins: origins.length, requestsUsed: ledger.requestsUsed,
    endpointsDiscovered: declared.endpoints + declared.sdlRoutes, paramsDiscovered: declared.params,
  })
  emitStage(params, 'static_ast', 'Ingested declared API references and repository GraphQL SDL routes.', counts(), { hostsDone: 0 })
  if (declared.specs > 0 || declared.sdlRoutes > 0 || declared.completeness.kind === 'partial') {
    storage.event(runId, 'phase0.declared_surface', 'Phase-0 declared surface ingested.', declared)
  }

  const skippedDeadHosts: Phase0DeadHostRecord[] = []
  const stops: Array<{ origin: string; reason: Phase0ProbeStopReason }> = []
  /** Proven negatives only (`transport_dead`, `broker_denied`); an origin without one stays in the hand-off. */
  const excludedOrigins = new Set<string>()
  const observedPathsByOrigin = new Map<string, readonly MountPrefixEvidence[]>()
  const rootServiceDescPathsByOrigin = new Map<string, readonly string[]>()
  if (params.tier > 0) {
    const timeoutMs = resolvePhase0RequestTimeoutMs(params.requestTimeoutMs)
    let hostsDone = 0
    await mapOriginsWithConcurrency(origins, async origin => {
      const outcome = await traceOriginProbe(timeline, origin, () => probeOriginLiveness(params, origin, ledger, timeoutMs))
      hostsDone += 1
      observedPathsByOrigin.set(origin, outcome.rootRedirectPaths.map(path => ({ kind: 'root_redirect', path })))
      rootServiceDescPathsByOrigin.set(origin, outcome.rootServiceDescPaths)
      if (outcome.kind === 'stopped') {
        const { reason } = outcome
        stops.push({ origin, reason })
        switch (reason) {
          case 'broker_denied': excludedOrigins.add(origin); break
          // A spent budget, an open circuit, a rate-limit deferral or an abort says nothing about the origin: it stays live.
          case 'request_ceiling': case 'circuit_open': case 'throttled': case 'aborted': break
          default: assertNever(reason, 'Phase0ProbeStopReason')
        }
      } else {
        const { reachability, requestsUsed } = outcome
        // Any answered origin (401/403/52x roots, followed foreign redirects) stays reachable for active discovery.
        switch (reachability.kind) {
          case 'reachable': break
          case 'transport_dead':
            excludedOrigins.add(origin)
            skippedDeadHosts.push({ origin, reason: reachability.reason, requestsUsed })
            break
          default: assertNever(reachability, 'Phase0OriginReachability.kind')
        }
      }
      emitStage(params, 'host_fingerprint', `Probed origin liveness for ${origin}.`, counts(), { origin, hostsDone })
    }, { shouldStop: () => signal.aborted })
    for (const origin of origins) if (!observedPathsByOrigin.has(origin)) await recordUnstartedProbe(timeline, origin)
  }
  if (ledger.truncations.length > 0) {
    const label = `Phase-0 hit ${ledger.truncations.length} finite ceiling(s).`
    storage.event(runId, 'phase0.truncation', label, { truncations: ledger.truncations })
  }
  storage.event(runId, 'phase0.discovery', 'Phase-0 discovery counts.', {
    ...counts(), frameworksDetected: declared.sdlRoutes > 0 ? ['graphql'] : [], declaredSurface: declared,
    skippedDeadHosts, stops,
    // The snapshot walk outcome (file-budget deferral, enumeration cap, cause-coded unreadable subtrees), never silent.
    staticWorkspace: staticSnapshot ? staticSnapshot.walkStats : null,
  })
  // static rows per TARGET origin (coverage telemetry): a reference attached to a foreign (IdP / API) origin counts for none
  const handoff = (repoSpecRowsByOrigin: Readonly<Record<string, number>>) => ({
    // Tier 0 sends no live request, so it hands off no origin.
    liveOrigins: params.tier > 0 ? origins.filter(o => !excludedOrigins.has(o)) : [],
    staticRowsByOrigin: Object.fromEntries(origins.map(o =>
      [o, (declared.endpointsByOrigin[o] ?? 0) + (repoSpecRowsByOrigin[o] ?? 0)])),
    prepassRequestsUsed: ledger.requestsUsed,
    observedPathsByOrigin: Object.fromEntries(observedPathsByOrigin),
    rootServiceDescPathsByOrigin: Object.fromEntries(rootServiceDescPathsByOrigin),
  })
  if (signal.aborted) return { skippedDeadHosts, activeDiscovery: handoff({}) }
  const surface = timeline.attempt.trace({
    atom: { kind: 'endpoint_map_saved' },
    run: () => {
      const saved = finalizePhase0DiscoverySurface({
        storage, scopeRevision: params.scopeRevision,
        mountedRepos: phase0MountedRepos(params.reposDir, staticSnapshot), runId, origins, grant: params.grant, signal,
        // Every snapshot carries the root it walked, so each configuration feeds the one declared-spec root walk.
        ...(repoRootOf(params.reposDir, staticSnapshot)),
      })
      if (!signal.aborted) storage.updateRunPhase0Completed(runId, Date.now())
      return saved
    },
    succeeded: ({ ledger: observed, spi }) => ({
      kind: 'endpoint_map_saved',
      result: {
        kind: 'ran', endpointCount: observed.endpoints + spi.endpoints, parameterCount: observed.params + spi.params,
        warnings: observed.truncated ? ['the list of observed operations was cut at its size limit'] : [],
      },
    }),
    failed: () => null,
    scrub: timeline.scrub,
  })
  return { skippedDeadHosts, activeDiscovery: handoff(surface.spi.endpointsByOrigin) }
}
