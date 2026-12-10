/**
 * C21 W1-A `SessionStaticSurface`: the run's ONE static white-box pass, built by `openRunSession` for BOTH turn sources
 * (`agentic` and `--no-llm` see the identical surface; `tests/mode-parity-run-session.test.ts`).
 *
 * Every workspace unit of the mounted repo(s) stays in scope (the host never guesses which sub-app an origin deploys).
 *   1. declared-spec route IR (the repo's OpenAPI / Swagger documents), walked once;
 *   2. Next.js Server Actions: live Phase-0 action ids paired with their AST `'use server'` declarations (colocated
 *      `app/` page templates), plus the source-only declarations no live id paired with;
 *   3. policy model (walked ONCE and reused by `verify_finding` premise resolution) + ORM data-access obligations
 *      (+ disk GraphQL SDL operations);
 *   4. route-bound sink hypotheses (`compileSinkHypotheses`, kernel leads, never findings) over that same IR;
 *   5. on local-lab runs, the lab persona / custody-sentinel provisioning provenance (`lab-persona-provisioner.ts`).
 *
 * Every stage is advisory: a degraded stage is one structured `session.advisory_stage.degraded` event and contributes
 * an empty slice. Telemetry is counts only (no routes, files, sink text, or source).
 */
import { defaultRuntimeEnv } from '../core/fx/runtime-env.ts'
import { attempt, degradeTo, reportDegradedStages } from '../core/result/stage-result.ts'
import {
  buildRepoSourceIndex,
  collectDataAccessObligations,
  type DataAccessObligation,
  type GraphqlSdlOperation,
  type RepoSourceIndex,
} from '../discovery/audit/data-access-obligations.ts'
import { walkRelRoots } from '../discovery/audit/sink-callgraph-binder.ts'
import { projectStaticSurfaceIndex } from '../discovery/audit/sink-digest.ts'
import { collectPhpFieldAuthorityFacts } from '../discovery/audit/orm-adapters/php-laravel-eloquent.ts'
import {
  collectGoFieldAuthorityFacts,
  collectJavaFieldAuthorityFacts,
  collectRubyFieldAuthorityFacts,
  POLYGLOT_ORM_ADAPTERS,
} from '../discovery/audit/orm-adapters/polyglot-ruby-go-java.ts'
import {
  collectDjangoFieldAuthorityFacts,
  pythonDjangoSqlaAdapter,
} from '../discovery/audit/orm-adapters/python-django-sqla.ts'
import {
  collectTsFieldAuthorityFacts,
  tsPrismaTypeormAdapter,
} from '../discovery/audit/orm-adapters/ts-prisma-typeorm.ts'
import {
  extractRestrictedFieldPremises,
  type FieldAuthorityCollector,
  type StaticRestrictedFieldPremise,
} from '../discovery/audit/restricted-field-premises.ts'
import { buildMountPrefixResolver } from '../discovery/audit/policy-framework-prefixes.ts'
import {
  extractPolicyModel,
  type MissingRoleGuardLead,
  type PolicyModel,
} from '../discovery/audit/policy-model-extractor.ts'
import {
  buildPolicySourceIndex,
  withUnifiedPolicyWalk,
} from '../discovery/audit/policy-source-walk.ts'
import {
  compileSinkHypotheses,
  type CompiledSinkHypothesis,
} from '../discovery/audit/sink-hypothesis-compiler.ts'
import { extractDeclaredRouteIR } from '../discovery/route-ir/declared-spec-routes.ts'
import { extractRepoServerActionDeclarations } from '../discovery/server-action-declarations.ts'
import type { RouteGuardIRRecord } from '../discovery/route-ir/types.ts'
import { pairStaticServerActions } from '../engine/app-knowledge-static-ops.ts'
import type { CamAdvisoryLead } from '../engine/code-auditor-missions.ts'
import type { LiveRunGraph } from '../engine/live-adapters.ts'
import type { RuntimeServerAction } from '../engine/probing-helpers.ts'
import { detectRepoLayout, repoForRelPath } from '../engine/multirepo-layout.ts'
import { diffOrmQueryScoping } from '../engine/sibling-guard-diff.ts'
import { attachSessionPolicySurface } from '../engine/tools/verify-finding-premises.ts'
import {
  resolveDataAccessObligationScanBudgets,
  resolvePolicyModelScanBudget,
} from '../run-safety-budgets.ts'
import { readLabProvisioning } from '../runtime/lab/lab-persona-provisioner.ts'
import { bindRunFunnelLedger } from '../storage/repos/run-funnel-ledger.ts'
import type { Run } from '../store.ts'
import {
  buildHostRolePremisesFromPolicy,
  type IntraTenantRolePremise,
} from '../verify/inline/live-tenancy-verifier.ts'
import {
  buildPolicyOperationIndex,
  type PolicyOperationIndex,
} from '../verify/inline/role-premise-coverage.ts'

const SESSION_ORM_ADAPTERS = [
  tsPrismaTypeormAdapter,
  pythonDjangoSqlaAdapter,
  ...POLYGLOT_ORM_ADAPTERS,
]
/** Per-adapter field-authority grammar collectors (restricted-field premises for the mass-assignment lane). */
const SESSION_FIELD_AUTHORITY_COLLECTORS: readonly FieldAuthorityCollector[] = [
  collectTsFieldAuthorityFacts,
  collectDjangoFieldAuthorityFacts,
  collectRubyFieldAuthorityFacts,
  collectGoFieldAuthorityFacts,
  collectJavaFieldAuthorityFacts,
  collectPhpFieldAuthorityFacts,
]

export interface SessionStaticSurface {
  /** Declared-spec (OpenAPI / Swagger) route IR of the mounted repo(s). */
  readonly routeIr: readonly RouteGuardIRRecord[]
  /** Live Phase-0 actions paired with their static export, and the static exports no live id paired with. */
  readonly serverActions: ReturnType<typeof pairStaticServerActions>
  readonly obligations: readonly DataAccessObligation[]
  readonly diskSdlOperations: readonly GraphqlSdlOperation[]
  /**
   * From the run's ONE policy model, walked once over the mounted repo(s); `verify_finding` premise resolution reads
   * that same model (`attachSessionPolicySurface`, detached on release), never a second repo walk.
   */
  readonly policyLeads: readonly MissingRoleGuardLead[]
  readonly hostRolePremises: readonly IntraTenantRolePremise[]
  /**
   * Advisory weak-guard tier leads + cross-file cohort leads of the same policy model, for Code Auditor missions only
   * (never kernel / host role premises: `hostRolePremises` is built from `rolePremises` alone).
   */
  readonly advisoryPolicyLeads: readonly CamAdvisoryLead[]
  /** Static restricted-field premises (OpenAPI read-only / closed input, ORM field authority joined with binds). */
  readonly restrictedFieldPremises: readonly StaticRestrictedFieldPremise[]
  /** Read-only guarded / unguarded operation keys of the policy model (RBAC premise-miss coverage telemetry). */
  readonly policyOperationIndex: PolicyOperationIndex
  readonly sinkHypotheses: readonly CompiledSinkHypothesis[]
  /** Detach the session policy surface and its funnel binding (idempotent; called by session close). */
  release(): void
}

export interface BuildSessionStaticSurfaceInput {
  readonly graph: LiveRunGraph
  readonly run: Run
  readonly assignmentId: string
  readonly repoDir: string | null
  /** Live (stored + Phase-0 catalog) route paths the sink compiler binds hypotheses to. */
  readonly livePaths: readonly string[]
  readonly runtimeServerActions: readonly RuntimeServerAction[]
}

function emptySurface(): SessionStaticSurface {
  return {
    routeIr: [],
    serverActions: { live: [], sourceOnly: [] },
    obligations: [],
    diskSdlOperations: [],
    policyLeads: [],
    hostRolePremises: [],
    advisoryPolicyLeads: [],
    restrictedFieldPremises: [],
    policyOperationIndex: buildPolicyOperationIndex(null),
    sinkHypotheses: [],
    release: () => {},
  }
}

/** Build the session's static surface ONCE (empty on black-box runs or an aborted graph). */
export function buildSessionStaticSurface(
  input: BuildSessionStaticSurfaceInput,
): SessionStaticSurface {
  const { graph, run, assignmentId, repoDir } = input
  const funnel = bindRunFunnelLedger(run.id, graph.storage) // the swarm's unit ledger flushes through it (black-box too)
  if (!repoDir || graph.signal.aborted) return { ...emptySurface(), release: funnel.release }
  const event = (kind: string, message: string, detail: Record<string, unknown>): void => {
    graph.storage.event(run.id, kind, message, { assignmentId, ...detail })
  }
  const actions = input.runtimeServerActions
  const actionInput = actions.length > 0 ? { runtimeServerActions: actions } : {}

  const routeIrStage = degradeTo(
    attempt('session.route_ir', () =>
      extractDeclaredRouteIR({
        source: { kind: 'root', root: repoDir, allowedRelRoots: null },
        signal: graph.signal,
      }),
    ),
    null,
  )
  const routeIr = routeIrStage.value?.records ?? []
  const actionDeclStage = degradeTo(
    attempt('session.server_action_declarations', () =>
      extractRepoServerActionDeclarations({
        root: repoDir,
        allowedRelRoots: null,
        signal: graph.signal,
      }),
    ),
    null,
  )
  let mountPrefixes: readonly string[] = []
  const policyStage = degradeTo(
    attempt('session.policy_model', () => {
      const { env } = defaultRuntimeEnv() // the extractor's own budget source (operator `KOVO_POLICY_*` pins)
      const walk = withUnifiedPolicyWalk(resolvePolicyModelScanBudget({ env }), env).walk
      const index = walkRelRoots({ repoDir }, walk, buildPolicySourceIndex)
      mountPrefixes = buildMountPrefixResolver(index.files).prefixes
      return extractPolicyModel({ repoRoot: repoDir, index, ...actionInput })
    }),
    null,
  )
  const policyModel = policyStage.value
  const detachPolicy = policyModel
    ? attachSessionPolicySurface(repoDir, { policyModel, mountPrefixes })
    : () => {}
  // The sink index's own walker (one bounded walk of the mounted repo).
  const budgets = resolveDataAccessObligationScanBudgets({})
  let sourceIndex: RepoSourceIndex | null = null
  const dataStage = degradeTo(
    attempt('session.data_access_obligations', () => {
      const index = walkRelRoots({ repoDir }, budgets, buildRepoSourceIndex)
      sourceIndex = index
      return collectDataAccessObligations(repoDir, {
        adapters: SESSION_ORM_ADAPTERS,
        scopingDiff: diffOrmQueryScoping,
        signal: graph.signal,
        budgets,
        index,
      })
    }),
    null,
  )
  const diskSdlOperations = dataStage.value?.sdlOperations ?? []
  // The obligation stage's bounded index (read through a closure: TS keeps the `let` un-narrowed there).
  const premiseIndex = ((): RepoSourceIndex | null => sourceIndex)()
  const premiseStage = degradeTo(
    attempt('session.restricted_field_premises', () =>
      extractRestrictedFieldPremises({
        repoRoot: repoDir,
        files: premiseIndex?.files ?? [],
        obligations: dataStage.value?.obligations ?? [],
        collectors: SESSION_FIELD_AUTHORITY_COLLECTORS,
        budgets,
      }),
    ),
    null,
  )
  // Route-bound 0-2 hop sink hypotheses over the SAME scoped IR, disk SDL operations and Phase-0 action bindings.
  const sinkStage = degradeTo(
    attempt('session.sink_hypotheses', () =>
      compileSinkHypotheses({
        repoDir,
        routeIr,
        sdlOperations: diskSdlOperations,
        livePaths: input.livePaths,
        ...actionInput,
      }),
    ),
    null,
  )
  reportDegradedStages(
    [routeIrStage, actionDeclStage, policyStage, dataStage, premiseStage, sinkStage],
    (message, detail) => event('session.advisory_stage.degraded', message, detail),
  )

  const premiseReport = premiseStage.value
  if (premiseReport) {
    // Counts only: premise kinds, fact / spec totals, truncation (no fields, models, routes, or files).
    event(
      'discovery.restricted_field_premises_extracted',
      `${premiseReport.premises.length} restricted-field premises extracted`,
      {
        count: premiseReport.premises.length,
        byKind: { ...premiseReport.byKind },
        fieldFacts: premiseReport.fieldFacts,
        specFiles: premiseReport.specFiles,
        truncated: premiseReport.truncated,
        premisesDropped: premiseReport.premisesDropped,
        scanTruncations: { ...premiseReport.scanTruncations },
        collectorErrors: premiseReport.collectorErrors.length,
      },
    )
  }
  const sinkReport = sinkStage.value
  if (sinkReport) {
    // Structured, secret-free bind telemetry: counts by hypothesis kind only (no routes, files, or sink text).
    event(
      'session.sink_compiler.hypotheses_bound',
      `${sinkReport.hypotheses.length} sink hypotheses bound`,
      {
        count: sinkReport.hypotheses.length,
        byKind: { ...sinkReport.byKind },
        entrypoints: sinkReport.entrypoints,
        templateEntrypoints: sinkReport.templateEntrypoints,
        unresolvedEntrypoints: sinkReport.unresolvedEntrypoints,
        truncated: sinkReport.truncated,
        walkTruncated: sinkReport.walkTruncated,
        templateWalkTruncated: sinkReport.templateWalkTruncated,
        templateBindTruncated: sinkReport.templateBindTruncated,
        oversizeSkipped: sinkReport.oversizeSkipped,
        templateSitesRouted: sinkReport.templateSitesRouted,
        templateSitesUnrouted: sinkReport.templateSitesUnrouted,
        slicesDropped: sinkReport.slicesDropped,
        reachFanoutTruncated: sinkReport.reachFanoutTruncated,
        goHelperHopTruncated: sinkReport.goHelperHopTruncated,
        sliceHeadersTruncated: sinkReport.sliceHeadersTruncated,
      },
    )
    // Route-bound 6-stack high-impact leads: counts by kind and CVSS potential tier only (no files, routes, or text).
    const highImpact = sinkReport.hypotheses.filter(h => h.family === 'high_impact')
    const byTier: Record<string, number> = {}
    for (const h of highImpact)
      byTier[h.cvssPotentialTier ?? 'high'] = (byTier[h.cvssPotentialTier ?? 'high'] ?? 0) + 1
    event(
      'session.sink_compiler.high_impact_hypotheses',
      `${highImpact.length} high-impact sink hypotheses bound`,
      {
        count: highImpact.length,
        byKind: Object.fromEntries(highImpact.map(h => [h.kind, sinkReport.byKind[h.kind] ?? 0])),
        byTier,
      },
    )
  }
  const release = (): void => {
    detachPolicy()
    funnel.release()
  }
  const serverActions = pairStaticServerActions(actions, actionDeclStage.value?.declarations ?? [])
  const surface: SessionStaticSurface = {
    routeIr,
    serverActions,
    obligations: dataStage.value?.obligations ?? [],
    diskSdlOperations,
    policyLeads: policyModel?.missingGuardLeads ?? [],
    hostRolePremises: policyModel ? buildHostRolePremisesFromPolicy(policyModel.rolePremises) : [],
    advisoryPolicyLeads: advisoryPolicyLeadsOf(policyModel),
    restrictedFieldPremises: premiseReport?.premises ?? [],
    policyOperationIndex: buildPolicyOperationIndex(policyModel),
    sinkHypotheses: sinkReport?.hypotheses ?? [],
    release,
  }
  const staticIndex = projectStaticSurfaceIndex(routeIrStage.value, sinkReport, premiseIndex)
  funnel.persistStaticSurface(staticIndex, event)
  event('session.static_surface.built', 'Run session static surface built', {
    ...repoCoverage(repoDir, routeIr),
    routeIrRecords: routeIr.length,
    routeIrTruncated: (routeIrStage.value?.truncated.length ?? 0) > 0,
    serverActionWalkTruncated: (actionDeclStage.value?.truncated.length ?? 0) > 0,
    serverActionsPaired: serverActions.live.filter(a => a.source !== undefined).length,
    serverActionsSourceOnly: serverActions.sourceOnly.length,
    ...serverActionPairingFunnel(serverActions.live),
    obligations: surface.obligations.length,
    // Obligation-stage truncation and adapter faults (counts + adapter stage ids only, never fault text / repo paths).
    obligationsTruncated: dataStage.value?.truncated ?? false,
    obligationsDropped: dataStage.value?.obligationsDropped ?? 0,
    obligationAdapterErrors: dataStage.value?.adapterErrors.length ?? 0,
    obligationAdapterFaults: (dataStage.value?.adapterErrors ?? []).map(e =>
      e.slice(0, e.indexOf(':')),
    ),
    policyLeads: surface.policyLeads.length,
    advisoryPolicyLeads: surface.advisoryPolicyLeads.length,
    policyMountPrefixes: mountPrefixes.length,
    restrictedFieldPremises: surface.restrictedFieldPremises.length,
    sinkHypotheses: surface.sinkHypotheses.length,
    ...labProvisioningCounts(run.id),
  })
  return surface
}

/**
 * Advisory Code Auditor leads of the policy model: every weak-guard tier lead plus every cross-file cohort lead (each
 * keeps its cohort kind and structural evidence: cohort key, wider roles, guarded siblings, route / action binding).
 */
function advisoryPolicyLeadsOf(model: PolicyModel | null): CamAdvisoryLead[] {
  if (!model) return []
  const guardLevel = model.guardLevelLeads.map(l => ({
    id: l.id,
    kind: 'guard_level' as const,
    file: l.file,
    line: l.line,
    operationHint: l.operationHint,
  }))
  const cohort = (model.cohortLeads ?? []).map(l => ({
    id: l.id,
    kind: l.kind,
    file: l.file,
    line: l.line,
    operationHint: l.routeHint ?? l.enclosingSymbol,
    cohort: {
      cohort: l.cohort,
      guardedSiblings: l.guardedSiblings,
      summary: l.summary,
      ...(l.widerRoles ? { widerRoles: l.widerRoles } : {}),
      ...(l.routeHint ? { routeHint: l.routeHint } : {}),
      ...(l.nextActionId ? { nextActionId: l.nextActionId } : {}),
    },
  }))
  return [...guardLevel, ...cohort]
}

/** C27-E14 counts-only lab provisioning provenance (persona topology + FS custody sentinels); `{}` off-lab. */
function labProvisioningCounts(runId: string): Record<string, number> {
  const lab = readLabProvisioning(runId)
  if (!lab) return {}
  return {
    labPersonas: lab.personas,
    labPlanCoverage: lab.planCoverage,
    labTenants: lab.tenants,
    labCrossTenantPairs: lab.crossTenantPairs,
    labIntraTenantRolePairs: lab.intraTenantRolePairs,
    labCustodySentinels: lab.fsCustodySentinels,
  }
}

/**
 * Counts-only Server Action pairing funnel: separates "live ids never harvested" (low `serverActionsLive`) from
 * "harvested but unnamed" (no export name to pair on) and "named but no static export matched" (name drift).
 */
export function serverActionPairingFunnel(live: SessionStaticSurface['serverActions']['live']): {
  serverActionsLive: number
  serverActionsLiveNamed: number
  serverActionsLiveUnnamed: number
  serverActionsLiveNamedUnmatched: number
  serverActionsLiveWithPageRoute: number
} {
  const named = live.filter(a => Boolean(a.action.exportName))
  return {
    serverActionsLive: live.length,
    serverActionsLiveNamed: named.length,
    serverActionsLiveUnnamed: live.length - named.length,
    serverActionsLiveNamedUnmatched: named.filter(a => a.source === undefined).length,
    serverActionsLiveWithPageRoute: live.filter(a =>
      Boolean(a.action.pageRoute ?? a.action.pagePath),
    ).length,
  }
}

/** Counts-only multi-repo coverage: mounted repos detected, and how many of them the route IR indexed. */
function repoCoverage(
  repoDir: string,
  routeIr: readonly RouteGuardIRRecord[],
): { reposDetected: number; reposIndexed: number } {
  const layout = detectRepoLayout(repoDir)
  if (layout.kind !== 'repo_parent')
    return { reposDetected: 1, reposIndexed: routeIr.length > 0 ? 1 : 0 }
  const indexed = new Set<string>()
  for (const r of routeIr) {
    const repo = repoForRelPath(layout, r.sourceFile)
    if (repo) indexed.add(repo.relRoot)
  }
  return { reposDetected: layout.repos.length, reposIndexed: indexed.size }
}
