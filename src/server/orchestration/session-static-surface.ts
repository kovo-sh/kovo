/**
 * C21 W1-A `SessionStaticSurface`: the run's ONE deterministic declared-spec pass, built by `openRunSession` for BOTH
 * turn sources (`agentic` and `--no-llm` see the identical surface; `tests/mode-parity-run-session.test.ts`).
 *
 * Every workspace unit of the mounted repo(s) stays in scope (the host never guesses which sub-app an origin deploys).
 *   1. declared-spec route IR (the repo's OpenAPI / Swagger documents);
 *   2. declared GraphQL SDL operations, from the file list of the same walk (`discovery/surface-topology.ts`);
 *   3. on local-lab runs, the lab persona / custody-sentinel provisioning provenance (`lab-persona-provisioner.ts`).
 *
 * Source reading (routes, guards, tenancy) is the LLM's job (bash over the warm repo plane).
 *
 * Every stage is advisory: a degraded stage is one structured `session.advisory_stage.degraded` event and contributes
 * an empty slice; a stage the run's deadline or abort overtook degrades (`aborted`) before it starts. Telemetry is
 * counts only (no routes, files, or source). `reposIndexed` counts the mounted repos whose declared
 * documents (route IR or SDL) the session actually read.
 */
import { defaultRuntimeEnv } from '../core/fx/runtime-env.ts'
import {
  attempt as attemptStage,
  degradeTo,
  reportDegradedStages,
  type StageResult,
} from '../core/result/stage-result.ts'
import { readSdlDocuments } from '../discovery/providers/phase0/static-routes.ts'
import { buildSurfaceTopology, type SurfaceTopology } from '../discovery/surface-topology.ts'
import {
  groupSdlDocuments,
  type GroupedSdlOperation,
} from '../discovery/route-ir/graphql-sdl-groups.ts'
import type { RouteGuardIRRecord } from '../discovery/route-ir/types.ts'
import type { LiveRunGraph } from '../engine/live-adapters.ts'
import {
  readLabProvisioning,
  type LabProvisioningMetadata,
} from '../runtime/lab/lab-persona-provisioner.ts'
import { memoizedStaticPass } from './session-static-memo.ts'
import type { Run } from '../store.ts'

export interface SessionStaticSurface {
  /** Declared-spec (OpenAPI / Swagger) route IR of the mounted repo(s). */
  readonly routeIr: readonly RouteGuardIRRecord[]
  /** Root operations of the repo's declared GraphQL SDL documents. */
  readonly diskSdlOperations: readonly GroupedSdlOperation[]
}

export interface BuildSessionStaticSurfaceInput {
  readonly graph: LiveRunGraph
  readonly run: Run
  readonly assignmentId: string
  readonly repoDir: string
  /** Mounted repos as `owner/repo` (`phase0MountedRepos`); two or more mean `repoDir` is their shared parent. */
  readonly mountedRepos: readonly string[]
  /**
   * The run's session deadline (`RunSession.deadlineMs`). The walks are synchronous, so neither a deadline timer nor a
   * timer-driven abort can preempt them: every stage re-checks it (and `graph.signal`) before starting.
   */
  readonly deadlineMs: number
}

function emptySurface(): SessionStaticSurface {
  return { routeIr: [], diskSdlOperations: [] }
}

/** `attempt` gated on the live run: a passed deadline / abort degrades the stage (`aborted`) without running it. */
function gatedAttempt(signal: AbortSignal, deadlineMs: number) {
  return <T>(stage: string, fn: () => T): StageResult<T> =>
    attemptStage(stage, () => {
      if (signal.aborted) throw stageStop(`run aborted before ${stage}`)
      if (Date.now() >= deadlineMs) throw stageStop(`run deadline passed before ${stage}`)
      return fn()
    })
}

/** The repo's declared GraphQL SDL operations over the surface walk's file list, truncation reported (never silent). */
function declaredSdlOperations(
  repoDir: string,
  topology: SurfaceTopology,
): {
  readonly operations: readonly GroupedSdlOperation[]
  readonly walkedRels: readonly string[]
  readonly truncated: boolean
  readonly groupingConflicts: number
} {
  const { documents, unread } = readSdlDocuments(repoDir, topology)
  const { operations, conflictCount } = groupSdlDocuments(documents)
  return {
    operations,
    walkedRels: documents.map(d => d.rel),
    truncated: topology.digest.telemetry.truncated > 0 || unread > 0,
    groupingConflicts: conflictCount,
  }
}

/** The repo-derived part of the static pass (route IR, declared SDL), memoizable by content. */
function analyzeRepoStatics(repoDir: string, deadlineMs: number, signal: AbortSignal) {
  const attempt = gatedAttempt(signal, deadlineMs)
  let walked: SurfaceTopology | null = null
  // Both stages read one walk; a stage whose predecessor failed to build it tries again and reports its own cause.
  const topology = (): SurfaceTopology => (walked ??= buildSurfaceTopology(repoDir, signal))
  const routeIrStage = degradeTo(
    attempt('session.route_ir', () => topology().openapiRoutes),
    null,
  )
  const sdlStage = degradeTo(
    attempt('session.graphql_sdl', () => declaredSdlOperations(repoDir, topology())),
    null,
  )
  return { routeIrStage, sdlStage }
}
type RepoStaticAnalysis = ReturnType<typeof analyzeRepoStatics>

/** A complete, deterministic analysis (every stage ok); anything else is re-analysed by the next run. */
function reusableAnalysis(a: RepoStaticAnalysis): boolean {
  return a.routeIrStage.status === 'ok' && a.sdlStage.status === 'ok'
}

/** Build the session's static surface ONCE (empty on an aborted graph). */
export function buildSessionStaticSurface(
  input: BuildSessionStaticSurfaceInput,
): SessionStaticSurface {
  const { graph, run, assignmentId, repoDir } = input
  if (graph.signal.aborted) return emptySurface()
  const event = (kind: string, message: string, detail: Record<string, unknown>): void => {
    graph.storage.event(run.id, kind, message, { assignmentId, ...detail })
  }
  const memo = memoizedStaticPass({
    repoDir,
    options: { env: defaultRuntimeEnv().env },
    live: !graph.signal.aborted && Date.now() < input.deadlineMs,
    compute: () => analyzeRepoStatics(repoDir, input.deadlineMs, graph.signal),
    reusable: reusableAnalysis,
  })
  if (memo.outcome.kind !== 'off')
    event('session.static_surface.memo', 'session static pass memo consulted', memo.outcome)
  const { routeIrStage, sdlStage } = memo.value
  // The walk may be shared with other readers (`buildSurfaceTopology`): the session owns a copy of the list.
  const routeIr = [...(routeIrStage.value?.records ?? [])]
  reportDegradedStages([routeIrStage, sdlStage], (message, detail) =>
    event('session.advisory_stage.degraded', message, detail),
  )
  // Lab provisioning provenance, read ONCE (counts only; `undefined` off-lab or once the lab stopped).
  const lab = readLabProvisioning(run.id)
  const surface: SessionStaticSurface = {
    routeIr,
    diskSdlOperations: sdlStage.value?.operations ?? [],
  }
  event('session.static_surface.built', 'Run session static surface built', {
    ...repoCoverage(input.mountedRepos, routeIr, sdlStage.value?.walkedRels ?? []),
    routeIrRecords: routeIr.length,
    routeIrTruncated: (routeIrStage.value?.truncated.length ?? 0) > 0,
    // Counts-only walk coverage (`emptyReason` tells a no-spec-file repo from a degraded walk); null when degraded.
    routeIrCoverage: routeIrStage.value?.coverage ?? null,
    routeIrUnresolvedPathRefs: routeIrStage.value?.diagnostics.unresolvedPathRefs ?? null,
    routeIrIncompleteBodies: routeIrStage.value?.diagnostics.incompleteBodies ?? null,
    routeIrServerMountGaps: routeIrStage.value?.diagnostics.serverMountGaps ?? null,
    routeIrRefusedPathKeys: routeIrStage.value?.diagnostics.refusedPathKeys ?? null,
    sdlOperations: surface.diskSdlOperations.length,
    sdlTruncated: sdlStage.value?.truncated ?? false,
    sdlGroupingConflicts: sdlStage.value?.groupingConflicts ?? 0,
    ...labProvisioningCounts(lab),
  })
  if (lab)
    event('lab.provisioning.attested_tenants', 'Lab provisioning attested tenants', {
      tenants: lab.tenants,
      personas: lab.personas,
    })
  return surface
}

/** `AbortError`-named stop so `attempt` classifies the skipped stage as `aborted` (never a generic exception). */
function stageStop(message: string): Error {
  const err = new Error(message)
  err.name = 'AbortError'
  return err
}

/** C27-E14 counts-only lab provisioning provenance (persona topology + FS custody sentinels); `{}` off-lab. */
function labProvisioningCounts(lab: LabProvisioningMetadata | undefined): Record<string, number> {
  if (!lab) return {}
  return {
    labPersonas: lab.personas,
    labTenants: lab.tenants,
    labCustodySentinels: lab.fsCustodySentinels,
  }
}

/** Counts-only coverage: host-mounted repos, and how many of them the session's walks (route IR, SDL) reached. */
function repoCoverage(
  mountedRepos: readonly string[],
  routeIr: readonly RouteGuardIRRecord[],
  walkedRels: readonly string[],
): { reposDetected: number; reposIndexed: number } {
  const rels = [...routeIr.map(r => r.sourceFile), ...walkedRels]
  if (mountedRepos.length < 2) return { reposDetected: 1, reposIndexed: rels.length > 0 ? 1 : 0 }
  const indexed = mountedRepos.filter(repo => rels.some(rel => rel.startsWith(`${repo}/`)))
  return { reposDetected: mountedRepos.length, reposIndexed: indexed.length }
}
