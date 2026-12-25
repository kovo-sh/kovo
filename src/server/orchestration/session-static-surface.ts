/**
 * C21 W1-A `SessionStaticSurface`: the run's ONE deterministic declared-spec pass, built by `openRunSession` for BOTH
 * turn sources (`agentic` and `--no-llm` see the identical surface; `tests/mode-parity-run-session.test.ts`).
 *
 * Every workspace unit of the mounted repo(s) stays in scope (the host never guesses which sub-app an origin deploys).
 *   1. declared-spec route IR (the repo's OpenAPI / Swagger documents), walked once;
 *   2. declared GraphQL SDL operations (the repo's `.graphql` / `.gql` documents), walked once;
 *   3. on local-lab runs, the lab persona / custody-sentinel provisioning provenance (`lab-persona-provisioner.ts`).
 *
 * Source reading (routes, guards, tenancy) is the LLM's job (bash over the warm repo plane); the retired static policy / ORM
 * extractors leave `policyLeads` and `hostRolePremises` empty in both modes.
 *
 * Every stage is advisory: a degraded stage is one structured `session.advisory_stage.degraded` event and contributes
 * an empty slice; a stage the run's deadline or abort overtook degrades (`aborted`) before it starts. Telemetry is
 * counts only (no routes, files, or source). `reposIndexed` counts the mounted repos the session's bounded walks
 * actually reached (route IR or SDL walk).
 */
import { defaultRuntimeEnv } from '../core/fx/runtime-env.ts'
import {
  attempt as attemptStage,
  degradeTo,
  reportDegradedStages,
  type StageResult,
} from '../core/result/stage-result.ts'
import { buildRepoSourceIndex } from '../discovery/repo-walk.ts'
import { extractDeclaredRouteIR } from '../discovery/route-ir/declared-spec-routes.ts'
import {
  parseGraphqlSdlOperations,
  type GraphqlSdlOperation,
} from '../discovery/route-ir/graphql-sdl.ts'
import type { RouteGuardIRRecord } from '../discovery/route-ir/types.ts'
import type { LiveRunGraph } from '../engine/live-adapters.ts'
import { detectRepoLayout, repoForRelPath } from '../engine/multirepo-layout.ts'
import { resolveDataAccessObligationScanBudgets } from '../run-safety-budgets.ts'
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
  readonly diskSdlOperations: readonly GraphqlSdlOperation[]
  /** Retired static extractor: always empty (source reading is the LLM's job). */
  readonly policyLeads: readonly []
  /** Retired static extractor: always empty (source reading is the LLM's job). */
  readonly hostRolePremises: readonly []
}

export interface BuildSessionStaticSurfaceInput {
  readonly graph: LiveRunGraph
  readonly run: Run
  readonly assignmentId: string
  readonly repoDir: string | null
  /**
   * The run's session deadline (`RunSession.deadlineMs`). The walks are synchronous, so neither a deadline timer nor a
   * timer-driven abort can preempt them: every stage re-checks it (and `graph.signal`) before starting.
   */
  readonly deadlineMs: number
}

function emptySurface(): SessionStaticSurface {
  return { routeIr: [], diskSdlOperations: [], policyLeads: [], hostRolePremises: [] }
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

/** GraphQL SDL document extensions: the declared wire schema, read verbatim (never code-first source heuristics). */
const SDL_EXTS: Readonly<Record<string, true>> = { '.graphql': true, '.gql': true }

/** The repo's declared GraphQL SDL operations: one bounded walk, truncation reported (never silent). */
function declaredSdlOperations(repoDir: string): {
  readonly operations: readonly GraphqlSdlOperation[]
  readonly walkedRels: readonly string[]
  readonly truncated: boolean
} {
  const index = buildRepoSourceIndex(repoDir, resolveDataAccessObligationScanBudgets({}), {
    exts: new Set(Object.keys(SDL_EXTS)),
  })
  return {
    operations: index.files.flatMap(f => parseGraphqlSdlOperations(f.text, f.rel)),
    walkedRels: index.files.map(f => f.rel),
    truncated: index.truncated || index.oversizeSkipped > 0,
  }
}

/** The repo-derived part of the static pass (route IR, declared SDL), memoizable by content. */
function analyzeRepoStatics(repoDir: string, deadlineMs: number, signal: AbortSignal) {
  const attempt = gatedAttempt(signal, deadlineMs)
  const routeIrStage = degradeTo(
    attempt('session.route_ir', () =>
      extractDeclaredRouteIR({ source: { kind: 'root', root: repoDir }, signal }),
    ),
    null,
  )
  const sdlStage = degradeTo(
    attempt('session.graphql_sdl', () => declaredSdlOperations(repoDir)),
    null,
  )
  return { routeIrStage, sdlStage }
}
type RepoStaticAnalysis = ReturnType<typeof analyzeRepoStatics>

/** A complete, deterministic analysis (every stage ok); anything else is re-analysed by the next run. */
function reusableAnalysis(a: RepoStaticAnalysis): boolean {
  return a.routeIrStage.status === 'ok' && a.sdlStage.status === 'ok'
}

/** Build the session's static surface ONCE (empty on black-box runs or an aborted graph). */
export function buildSessionStaticSurface(
  input: BuildSessionStaticSurfaceInput,
): SessionStaticSurface {
  const { graph, run, assignmentId, repoDir } = input
  if (!repoDir || graph.signal.aborted) return emptySurface()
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
  const routeIr = routeIrStage.value?.records ?? []
  reportDegradedStages([routeIrStage, sdlStage], (message, detail) =>
    event('session.advisory_stage.degraded', message, detail),
  )
  // Lab provisioning provenance, read ONCE (counts only; `undefined` off-lab or once the lab stopped).
  const lab = readLabProvisioning(run.id)
  const surface: SessionStaticSurface = {
    routeIr,
    diskSdlOperations: sdlStage.value?.operations ?? [],
    policyLeads: [],
    hostRolePremises: [],
  }
  event('session.static_surface.built', 'Run session static surface built', {
    ...repoCoverage(repoDir, routeIr, sdlStage.value?.walkedRels ?? []),
    routeIrRecords: routeIr.length,
    routeIrTruncated: (routeIrStage.value?.truncated.length ?? 0) > 0,
    // Counts-only walk coverage (`emptyReason` tells a no-spec-file repo from a degraded walk); null when degraded.
    routeIrCoverage: routeIrStage.value?.coverage ?? null,
    routeIrUnresolvedPathRefs: routeIrStage.value?.diagnostics.unresolvedPathRefs ?? null,
    sdlOperations: surface.diskSdlOperations.length,
    sdlTruncated: sdlStage.value?.truncated ?? false,
    ...labProvisioningCounts(lab),
  })
  if (lab)
    event('lab.provisioning.attested_tenants', 'Lab provisioning attested tenants', {
      tenants: lab.tenants,
      personas: lab.personas,
      crossTenantPairs: lab.crossTenantPairs,
      intraTenantRolePairs: lab.intraTenantRolePairs,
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
    labCrossTenantPairs: lab.crossTenantPairs,
    labIntraTenantRolePairs: lab.intraTenantRolePairs,
    labCustodySentinels: lab.fsCustodySentinels,
  }
}

/**
 * Counts-only multi-repo coverage from the walked repo topology: mounted repos detected, and how many of them any
 * session walk reached (declared-spec route IR source files plus the SDL walk's indexed files).
 */
function repoCoverage(
  repoDir: string,
  routeIr: readonly RouteGuardIRRecord[],
  walkedRels: readonly string[],
): { reposDetected: number; reposIndexed: number } {
  const layout = detectRepoLayout(repoDir)
  if (layout.kind !== 'repo_parent')
    return { reposDetected: 1, reposIndexed: routeIr.length + walkedRels.length > 0 ? 1 : 0 }
  const indexed = new Set<string>()
  for (const rel of [...routeIr.map(r => r.sourceFile), ...walkedRels]) {
    const repo = repoForRelPath(layout, rel)
    if (repo) indexed.add(repo.relRoot)
  }
  return { reposDetected: layout.repos.length, reposIndexed: indexed.size }
}
