/**
 * C21 W1-A `SessionStaticSurface`: the run's ONE static white-box pass, built by `openRunSession` for BOTH turn sources
 * (`agentic` and `--no-llm` see the identical surface; `tests/mode-parity-run-session.test.ts`).
 *
 * Every workspace unit of the mounted repo(s) stays in scope (the host never guesses which sub-app an origin deploys).
 *   1. declared-spec route IR (the repo's OpenAPI / Swagger documents), walked once;
 *   2. policy model (walked ONCE per session; runtime Server Action records feed its action bindings) + ORM
 *      data-access obligations (counts-only telemetry) + disk GraphQL SDL operations. Both read ONE run-scoped polyglot
 *      syntax index (one grammar parse per file), closed once the obligation stage is done;
 *   3. on local-lab runs, the lab persona / custody-sentinel provisioning provenance (`lab-persona-provisioner.ts`).
 *
 * Every stage is advisory: a degraded stage is one structured `session.advisory_stage.degraded` event and contributes
 * an empty slice; a stage the run's deadline or abort overtook degrades (`aborted`) before it starts. Telemetry is
 * counts only (no routes, files, or source). `reposIndexed` counts the mounted repos the
 * session's bounded walks actually reached (route IR, policy walk, or obligation walk), so an OpenAPI-less repo whose
 * source the walkers indexed still counts as indexed.
 */
import { runtimeConfigEnv } from '../core/config/index.ts'
import { defaultRuntimeEnv } from '../core/fx/runtime-env.ts'
import { ensureRunScratchRoot } from '../core/scratch/run-scratch-root.ts'
import {
  attempt as attemptStage,
  degradeTo,
  reportDegradedStages,
  type StageDegraded,
  type StageOk,
  type StageResult,
} from '../core/result/stage-result.ts'
import {
  obligationWalkExts,
  collectDataAccessObligations,
} from '../discovery/audit/data-access-obligations.ts'
import { buildRepoSourceIndex, type RepoSourceFile } from '../discovery/repo-walk.ts'
import type { GraphqlSdlOperation } from '../discovery/route-ir/graphql-sdl.ts'
import { POLYGLOT_ORM_ADAPTERS } from '../discovery/audit/orm-adapters/polyglot-ruby-go-java.ts'
import { pythonDjangoSqlaAdapter } from '../discovery/audit/orm-adapters/python-django-sqla.ts'
import { tsPrismaTypeormAdapter } from '../discovery/audit/orm-adapters/ts-prisma-typeorm.ts'
import {
  extractPolicyModel,
  type MissingRoleGuardLead,
} from '../discovery/audit/policy-model-extractor.ts'
import {
  buildPolicySourceIndex,
  withUnifiedPolicyWalk,
} from '../discovery/audit/policy-source-walk.ts'
import { extractDeclaredRouteIR } from '../discovery/route-ir/declared-spec-routes.ts'
import type { PolicyModel } from '../discovery/audit/policy-model-types.ts'
import type { RouteGuardIRRecord } from '../discovery/route-ir/types.ts'
import { ENTRYPOINT_SINK_INDEX_MAX_BYTES } from '../core/budgets/run-safety-budgets-whitebox.ts'
import {
  buildEntrypointSinkIndex,
  writeEntrypointSinkIndex,
  type EntrypointSinkIndex,
} from '../discovery/surface-entrypoint-sink-index.ts'
import { createPolyglotSyntaxIndex, type PolyglotSyntaxIndex } from '../discovery/syntax/index.ts'
import type { ParsedSyntaxFile } from '../discovery/syntax/polyglot-ir.ts'
import {
  closePolyglotParseClient,
  createPolyglotLowerFn,
  polyglotParseClientStats,
  type PolyglotParseClientStats,
} from '../discovery/syntax/polyglot-client.ts'
import type { LiveRunGraph } from '../engine/live-adapters.ts'
import type { RuntimeServerAction } from '../engine/probing-helpers.ts'
import { detectRepoLayout, repoForRelPath } from '../engine/multirepo-layout.ts'
import { diffOrmQueryScoping } from '../engine/sibling-guard-diff.ts'
import {
  resolveDataAccessObligationScanBudgets,
  resolvePolicyModelScanBudget,
} from '../run-safety-budgets.ts'
import {
  readLabProvisioning,
  type LabProvisioningMetadata,
} from '../runtime/lab/lab-persona-provisioner.ts'
import { resolveRunScratchRoot } from '../runtime/sandbox/worker-backend-mounts.ts'
import { memoizedStaticPass } from './session-static-memo.ts'
import type { Run } from '../store.ts'
import {
  buildHostRolePremisesFromPolicy,
  type IntraTenantRolePremise,
} from '../verify/coding-prove/support/host-tenancy-helpers.ts'
const SESSION_ORM_ADAPTERS = [
  tsPrismaTypeormAdapter,
  pythonDjangoSqlaAdapter,
  ...POLYGLOT_ORM_ADAPTERS,
]

export interface SessionStaticSurface {
  /** Declared-spec (OpenAPI / Swagger) route IR of the mounted repo(s). */
  readonly routeIr: readonly RouteGuardIRRecord[]
  readonly diskSdlOperations: readonly GraphqlSdlOperation[]
  /**
   * From the run's ONE policy model, walked once over the mounted repo(s) (never published to a process-global registry).
   */
  readonly policyLeads: readonly MissingRoleGuardLead[]
  readonly hostRolePremises: readonly IntraTenantRolePremise[]
}

export interface BuildSessionStaticSurfaceInput {
  readonly graph: LiveRunGraph
  readonly run: Run
  readonly assignmentId: string
  readonly repoDir: string | null
  readonly runtimeServerActions: readonly RuntimeServerAction[]
  /**
   * The run's session deadline (`RunSession.deadlineMs`). The walks are synchronous, so neither a deadline timer nor a
   * timer-driven abort can preempt them: every stage re-checks it (and `graph.signal`) before starting.
   */
  readonly deadlineMs: number
}

function emptySurface(): SessionStaticSurface {
  return {
    routeIr: [],
    diskSdlOperations: [],
    policyLeads: [],
    hostRolePremises: [],
  }
}

/** Counts-only grammar worker telemetry of one phase (the client's counters are process-wide and monotonic). */
function polyglotPhaseStats(
  before: PolyglotParseClientStats,
  after: PolyglotParseClientStats,
): Record<string, unknown> & { readonly calls: number } {
  return {
    spawns: after.spawns - before.spawns,
    calls: after.calls - before.calls,
    faults: after.faults - before.faults,
    recycles: after.recycles - before.recycles,
    breakerTrips: after.breakerTrips - before.breakerTrips,
    clippedSubtrees: after.clippedSubtrees - before.clippedSubtrees,
    lastLiveTrees: after.lastLiveTrees,
    lastWasmMemory: after.lastWasmMemory,
  }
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

export interface RepoPolicyIndexInput {
  readonly repoDir: string
  readonly runtimeServerActions: readonly RuntimeServerAction[]
  /** Wall-clock deadline (`Number.POSITIVE_INFINITY` = operator-unbounded); grammar calls and index files honor it. */
  readonly deadlineMs: number
  readonly signal: AbortSignal
}

/** One run-scoped polyglot syntax phase: its index, then its counts-only grammar worker telemetry once closed. */
interface RepoSyntaxPhase<T> {
  readonly value: T
  readonly parse: Record<string, unknown> & { readonly calls: number }
  /**
   * Files of the phase a bound or fault left unparsed (`budget_exceeded` / `parse_fault`). A call timeout or a
   * worker-side parse cancel lands here WITHOUT bumping the client's fault counter, so this is the phase's one
   * wall-clock-residue witness (fail closed: deterministic size bounds count too).
   */
  readonly boundedUnparsed: number
}

/**
 * Run `fn` inside one syntax phase over `repoDir`: grammar calls bounded by `deadlineMs`; on return the index is
 * disposed and the grammar worker retired (before a stale pool attach timer can fire and reset the phase breaker).
 */
function withRepoSyntaxPhase<T>(
  repoDir: string,
  deadlineMs: number,
  fn: (host: PolyglotSyntaxIndex) => T,
): RepoSyntaxPhase<T> {
  const lower = createPolyglotLowerFn({ deadlineAtMs: deadlineMs })
  let boundedUnparsed = 0
  const host = createPolyglotSyntaxIndex((source, key) => {
    const file = lower(source, key)
    if (file.kind === 'unparsed' && file.reason !== 'unsupported_language') boundedUnparsed++
    return file
  })
  const before = polyglotParseClientStats()
  let value: T
  try {
    value = fn(host)
  } finally {
    host.dispose()
    closePolyglotParseClient().then(
      () => undefined,
      (err: unknown) =>
        console.warn(`[session-static-surface] polyglot_parse_close_failed ${String(err)}`),
    )
  }
  return {
    value,
    parse: polyglotPhaseStats(before, polyglotParseClientStats()),
    boundedUnparsed,
  }
}

/** The policy walk, its policy model and the Track d index built over the SAME walk + polyglot IR. */
export interface RepoPolicyIndex {
  readonly policyStage: StageOk<PolicyModel | null> | StageDegraded<PolicyModel | null>
  readonly sinkIndexStage:
    | StageOk<EntrypointSinkIndex | null>
    | StageDegraded<EntrypointSinkIndex | null>
  /** Repo-relative files the policy walk reached (repo topology only; never telemetry). */
  readonly walkedRels: readonly string[]
  /** Counts-only grammar worker telemetry of the policy phase. */
  readonly parse: Record<string, unknown> & { readonly calls: number }
}
type RepoPolicyPass = Omit<RepoPolicyIndex, 'parse'>

/**
 * ONE builder for the session static pass (`buildSessionStaticSurface`) and the standalone `$0` `kovo index` CLI, so
 * both emit a byte-identical `entrypoint-sink-index.jsonl`. A degraded policy model (its stage carries the failure) does
 * NOT drop the index: the walk's files and whatever IR the grammar worker lowered are indexed with `policy: null`
 * (no guard rows, `policyGuards: null`).
 */
export function buildRepoPolicyIndex(input: RepoPolicyIndexInput): RepoPolicyIndex {
  const phase = withRepoSyntaxPhase(input.repoDir, input.deadlineMs, host =>
    repoPolicyPass(input, host),
  )
  return { ...phase.value, parse: phase.parse }
}

/** The policy walk + Track d index over the caller's live syntax index (the caller owns its phase). */
function repoPolicyPass(input: RepoPolicyIndexInput, host: PolyglotSyntaxIndex): RepoPolicyPass {
  const { repoDir, deadlineMs, signal } = input
  const attempt = gatedAttempt(signal, deadlineMs)
  const actions = input.runtimeServerActions
  const actionInput = actions.length > 0 ? { runtimeServerActions: actions } : {}
  const walkedRels: string[] = []
  // The policy walk's files + the IR the policy walk lowered (the index never sees files a later stage lowers).
  let indexFiles: readonly RepoSourceFile[] = []
  let syntaxFiles: readonly ParsedSyntaxFile[] = []
  const policyStage = degradeTo(
    attempt('session.policy_model', () => {
      const { env } = defaultRuntimeEnv() // the extractor's own budget source (operator `KOVO_POLICY_*` pins)
      const walk = withUnifiedPolicyWalk(resolvePolicyModelScanBudget({ env }), env).walk
      const index = buildPolicySourceIndex(repoDir, walk)
      for (const f of index.files) walkedRels.push(f.rel)
      indexFiles = index.files
      try {
        const syntax = { kind: 'syntax_index', host, repoRoot: repoDir } as const
        return extractPolicyModel({ repoRoot: repoDir, index, syntax, ...actionInput })
      } finally {
        syntaxFiles = host.parsedFiles()
      }
    }),
    null,
  )
  // Track d `$0` advisory entrypoint -> guard -> id -> sink index over the SAME walk + IR (zero extra grammar parses).
  const sinkIndexStage = degradeTo(
    attempt('session.entrypoint_sink_index', () =>
      buildEntrypointSinkIndex({
        files: indexFiles,
        syntaxFiles,
        policy: policyStage.value,
        maxBytes: ENTRYPOINT_SINK_INDEX_MAX_BYTES,
        shouldStop: () => signal.aborted || Date.now() >= deadlineMs,
      }),
    ),
    null,
  )
  return { policyStage, sinkIndexStage, walkedRels }
}

/** The repo-derived part of the static pass (route IR, policy walk + index, obligations), memoizable by content. */
function analyzeRepoStatics(
  repoDir: string,
  input: Pick<BuildSessionStaticSurfaceInput, 'runtimeServerActions' | 'deadlineMs'>,
  signal: AbortSignal,
) {
  const attempt = gatedAttempt(signal, input.deadlineMs)
  const routeIrStage = degradeTo(
    attempt('session.route_ir', () =>
      extractDeclaredRouteIR({ source: { kind: 'root', root: repoDir }, signal }),
    ),
    null,
  )
  // Repo-relative files each bounded walk reached (repo topology for `reposIndexed`; never emitted as telemetry).
  const walkedRels: string[] = []
  // ONE syntax phase for the policy walk and the obligation stage: ORM adapters reuse the policy walk's lowered IR.
  const shared = withRepoSyntaxPhase(repoDir, input.deadlineMs, host => {
    const pass = repoPolicyPass(
      {
        repoDir,
        runtimeServerActions: input.runtimeServerActions,
        deadlineMs: input.deadlineMs,
        signal,
      },
      host,
    )
    walkedRels.push(...pass.walkedRels)
    // The obligation stage's own walker (one bounded walk of the mounted repo).
    const budgets = resolveDataAccessObligationScanBudgets({})
    const data = degradeTo(
      attempt('session.data_access_obligations', () => {
        const index = buildRepoSourceIndex(repoDir, budgets, {
          exts: obligationWalkExts(SESSION_ORM_ADAPTERS),
        })
        for (const f of index.files) walkedRels.push(f.rel)
        return collectDataAccessObligations(repoDir, {
          adapters: SESSION_ORM_ADAPTERS,
          scopingDiff: diffOrmQueryScoping,
          signal,
          budgets,
          index,
          syntax: { kind: 'syntax_index', host, repoRoot: repoDir },
        })
      }),
      null,
    )
    return { pass, data }
  })
  return { routeIrStage, walkedRels, shared }
}
type RepoStaticAnalysis = ReturnType<typeof analyzeRepoStatics>

/**
 * A complete, deterministic analysis: every stage ok, no grammar fault / breaker trip, no file a grammar bound or
 * fault left unparsed (a call timeout / worker parse cancel is wall-clock shaped yet never a counted fault) and no
 * index file the deadline skipped. Anything else is re-analysed by the next run (never reused).
 */
function reusableAnalysis(a: RepoStaticAnalysis): boolean {
  const { pass, data } = a.shared.value
  const stages = [a.routeIrStage, pass.policyStage, pass.sinkIndexStage, data]
  return (
    stages.every(s => s.status === 'ok') &&
    a.shared.parse.faults === 0 &&
    a.shared.parse.breakerTrips === 0 &&
    a.shared.boundedUnparsed === 0 &&
    (pass.sinkIndexStage.value?.counts.filesSkipped ?? 0) === 0
  )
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
    options: { runtimeServerActions: input.runtimeServerActions, env: defaultRuntimeEnv().env },
    live: !graph.signal.aborted && Date.now() < input.deadlineMs,
    compute: () => analyzeRepoStatics(repoDir, input, graph.signal),
    reusable: reusableAnalysis,
  })
  if (memo.outcome.kind !== 'off')
    event('session.static_surface.memo', 'session static pass memo consulted', memo.outcome)
  const { routeIrStage, walkedRels, shared } = memo.value
  const routeIr = routeIrStage.value?.records ?? []
  // A hit ran no grammar phase: its cached counts are never re-reported as this run's grammar work.
  if (memo.outcome.kind !== 'hit' && shared.parse.calls > 0)
    event('session.polyglot_parse', 'polyglot grammar worker phase closed', shared.parse)
  const { policyStage, sinkIndexStage } = shared.value.pass
  const dataStage = shared.value.data
  const policyModel = policyStage.value
  const sinkIndex = sinkIndexStage.value
  if (sinkIndex) stageEntrypointSinkIndex(graph, run, sinkIndex, event)
  const diskSdlOperations = dataStage.value?.sdlOperations ?? []
  // An aborted policy walk already reports the abort; the index stage it starved is its consequence, not a new one.
  const policyAborted =
    policyStage.status === 'degraded' && policyStage.failures.every(f => f.code === 'aborted')
  const indexStages = policyAborted && sinkIndexStage.value === null ? [] : [sinkIndexStage]
  const stages = [routeIrStage, policyStage, ...indexStages, dataStage]
  reportDegradedStages(stages, (message, detail) =>
    event('session.advisory_stage.degraded', message, detail),
  )
  // Lab provisioning provenance, read ONCE (counts only; `undefined` off-lab or once the lab stopped).
  const lab = readLabProvisioning(run.id)
  const surface: SessionStaticSurface = {
    routeIr,
    diskSdlOperations,
    policyLeads: policyModel?.missingGuardLeads ?? [],
    hostRolePremises: policyModel ? buildHostRolePremisesFromPolicy(policyModel.rolePremises) : [],
  }
  event('session.static_surface.built', 'Run session static surface built', {
    ...repoCoverage(repoDir, routeIr, walkedRels),
    routeIrRecords: routeIr.length,
    routeIrTruncated: (routeIrStage.value?.truncated.length ?? 0) > 0,
    // Counts-only walk coverage (`emptyReason` tells a no-spec-file repo from a degraded walk); null when degraded.
    routeIrCoverage: routeIrStage.value?.coverage ?? null,
    obligations: dataStage.value?.obligations.length ?? 0,
    // Obligation-stage truncation and adapter faults (counts + adapter stage ids only, never fault text / repo paths).
    obligationsTruncated: dataStage.value?.truncated ?? false,
    obligationsDropped: dataStage.value?.obligationsDropped ?? 0,
    obligationAdapterErrors: dataStage.value?.adapterErrors.length ?? 0,
    obligationAdapterFaults: (dataStage.value?.adapterErrors ?? []).map(e =>
      e.slice(0, e.indexOf(':')),
    ),
    // Counts-only IR coverage of the files ORM adapters read from the shared syntax index; null when degraded.
    obligationSyntaxCoverage: dataStage.value?.syntaxCoverage ?? null,
    policyLeads: surface.policyLeads.length,
    // Counts-only syntax coverage of the policy walk (`parsed` / `unparsed.<reason>` per file); null when degraded.
    policySyntaxCoverage: policyModel?.syntaxCoverage ?? null,
    // Counts-only Track d index coverage (rows per kind, clipped rows, deadline-skipped files); null when degraded.
    entrypointSinkIndex: sinkIndex?.counts ?? null,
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

/**
 * Stage the Track d index in the run scratch root (`resolveRunScratchRoot`, the same root the live seam's sandbox gets),
 * from where `seam-workspace.ts` publishes it onto `/kovo-shared` when the plane is prepared. Counts-only events: a run
 * id that is no custody token or a failed write is one `session.entrypoint_sink_index.unstaged` event (never silent).
 */
function stageEntrypointSinkIndex(
  graph: LiveRunGraph,
  run: Run,
  index: EntrypointSinkIndex,
  event: (kind: string, message: string, detail: Record<string, unknown>) => void,
): void {
  const unstaged = (reason: string, code: string | null): void =>
    event('session.entrypoint_sink_index.unstaged', 'Entrypoint sink index not staged', {
      reason,
      code,
    })
  try {
    const root = resolveRunScratchRoot(graph.storage.directory, run.id, runtimeConfigEnv())
    if (root === null) return unstaged('run_id_not_custody_token', null)
    writeEntrypointSinkIndex(index, ensureRunScratchRoot(root))
    event('session.entrypoint_sink_index.staged', 'Entrypoint sink index staged', index.counts)
  } catch (err) {
    const code =
      (err as NodeJS.ErrnoException).code ?? (err instanceof Error ? err.name : 'unknown')
    unstaged('write_failed', code)
  }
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
 * session walk reached (declared-spec route IR source files plus the policy / obligation walks' indexed files).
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
