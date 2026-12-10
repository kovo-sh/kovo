/**
 * C21 W1-A `SessionStaticSurface`: the run's ONE static white-box pass, built by `openRunSession` for BOTH turn sources
 * (`agentic` and `--no-llm` see the identical surface; `tests/mode-parity-run-session.test.ts`).
 *
 * Every workspace unit of the mounted repo(s) stays in scope (the host never guesses which sub-app an origin deploys).
 *   1. declared-spec route IR (the repo's OpenAPI / Swagger documents), walked once;
 *   2. Next.js Server Actions: live Phase-0 action ids paired with their AST `'use server'` declarations (colocated
 *      `app/` page templates), plus the source-only declarations no live id paired with;
 *   3. policy model (walked ONCE per session) + ORM data-access obligations (counts-only telemetry)
 *      + disk GraphQL SDL operations;
 *   4. on local-lab runs, the lab persona / custody-sentinel provisioning provenance (`lab-persona-provisioner.ts`).
 *
 * Every stage is advisory: a degraded stage is one structured `session.advisory_stage.degraded` event and contributes
 * an empty slice. Telemetry is counts only (no routes, files, or source). `reposIndexed` counts the mounted repos the
 * session's bounded walks actually reached (route IR, policy walk, or obligation walk), so an OpenAPI-less repo whose
 * source the walkers indexed still counts as indexed.
 */
import { defaultRuntimeEnv } from '../core/fx/runtime-env.ts'
import { attempt, degradeTo, reportDegradedStages } from '../core/result/stage-result.ts'
import {
  buildRepoSourceIndex,
  collectDataAccessObligations,
  type GraphqlSdlOperation,
  type RepoSourceIndex,
} from '../discovery/audit/data-access-obligations.ts'
import { projectStaticSurfaceIndex } from '../discovery/audit/sink-digest.ts'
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
import { extractRepoServerActionDeclarations } from '../discovery/server-action-declarations.ts'
import type { RouteGuardIRRecord } from '../discovery/route-ir/types.ts'
import { pairStaticServerActions } from '../engine/app-knowledge-static-ops.ts'
import type { LiveRunGraph } from '../engine/live-adapters.ts'
import type { RuntimeServerAction } from '../engine/probing-helpers.ts'
import { detectRepoLayout, repoForRelPath } from '../engine/multirepo-layout.ts'
import { diffOrmQueryScoping } from '../engine/sibling-guard-diff.ts'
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

export interface SessionStaticSurface {
  /** Declared-spec (OpenAPI / Swagger) route IR of the mounted repo(s). */
  readonly routeIr: readonly RouteGuardIRRecord[]
  /** Live Phase-0 actions paired with their static export, and the static exports no live id paired with. */
  readonly serverActions: ReturnType<typeof pairStaticServerActions>
  readonly diskSdlOperations: readonly GraphqlSdlOperation[]
  /**
   * From the run's ONE policy model, walked once over the mounted repo(s) (never published to a process-global registry).
   */
  readonly policyLeads: readonly MissingRoleGuardLead[]
  readonly hostRolePremises: readonly IntraTenantRolePremise[]
  /** Read-only guarded / unguarded operation keys of the policy model (RBAC premise-miss coverage telemetry). */
  readonly policyOperationIndex: PolicyOperationIndex
  /** Detach the session policy surface and its funnel binding (idempotent; called by session close). */
  release(): void
}

export interface BuildSessionStaticSurfaceInput {
  readonly graph: LiveRunGraph
  readonly run: Run
  readonly assignmentId: string
  readonly repoDir: string | null
  readonly runtimeServerActions: readonly RuntimeServerAction[]
}

function emptySurface(): SessionStaticSurface {
  return {
    routeIr: [],
    serverActions: { live: [], sourceOnly: [] },
    diskSdlOperations: [],
    policyLeads: [],
    hostRolePremises: [],
    policyOperationIndex: buildPolicyOperationIndex(null),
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
        source: { kind: 'root', root: repoDir },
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
        signal: graph.signal,
      }),
    ),
    null,
  )
  // Repo-relative files each bounded walk reached (repo topology for `reposIndexed`; never emitted as telemetry).
  const walkedRels: string[] = []
  const policyStage = degradeTo(
    attempt('session.policy_model', () => {
      const { env } = defaultRuntimeEnv() // the extractor's own budget source (operator `KOVO_POLICY_*` pins)
      const walk = withUnifiedPolicyWalk(resolvePolicyModelScanBudget({ env }), env).walk
      const index = buildPolicySourceIndex(repoDir, walk)
      for (const f of index.files) walkedRels.push(f.rel)
      return extractPolicyModel({ repoRoot: repoDir, index, ...actionInput })
    }),
    null,
  )
  const policyModel = policyStage.value
  // The obligation stage's own walker (one bounded walk of the mounted repo).
  const budgets = resolveDataAccessObligationScanBudgets({})
  let sourceIndex: RepoSourceIndex | null = null
  const dataStage = degradeTo(
    attempt('session.data_access_obligations', () => {
      const index = buildRepoSourceIndex(repoDir, budgets)
      for (const f of index.files) walkedRels.push(f.rel)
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
  const staticSourceIndex = ((): RepoSourceIndex | null => sourceIndex)()
  reportDegradedStages([routeIrStage, actionDeclStage, policyStage, dataStage], (message, detail) =>
    event('session.advisory_stage.degraded', message, detail),
  )
  const release = (): void => {
    funnel.release()
  }
  const serverActions = pairStaticServerActions(actions, actionDeclStage.value?.declarations ?? [])
  const surface: SessionStaticSurface = {
    routeIr,
    serverActions,
    diskSdlOperations,
    policyLeads: policyModel?.missingGuardLeads ?? [],
    hostRolePremises: policyModel ? buildHostRolePremisesFromPolicy(policyModel.rolePremises) : [],
    policyOperationIndex: buildPolicyOperationIndex(policyModel),
    release,
  }
  // Residual Heuristic (Debt): legacy sink_hypothesis schema column — drop on next kovo.sqlite schema bump
  const staticIndex = projectStaticSurfaceIndex(routeIrStage.value, null, staticSourceIndex)
  funnel.persistStaticSurface(staticIndex, event)
  event('session.static_surface.built', 'Run session static surface built', {
    ...repoCoverage(repoDir, routeIr, walkedRels),
    routeIrRecords: routeIr.length,
    routeIrTruncated: (routeIrStage.value?.truncated.length ?? 0) > 0,
    serverActionWalkTruncated: (actionDeclStage.value?.truncated.length ?? 0) > 0,
    serverActionsPaired: serverActions.live.filter(a => a.source !== undefined).length,
    serverActionsSourceOnly: serverActions.sourceOnly.length,
    ...serverActionPairingFunnel(serverActions.live),
    obligations: dataStage.value?.obligations.length ?? 0,
    // Obligation-stage truncation and adapter faults (counts + adapter stage ids only, never fault text / repo paths).
    obligationsTruncated: dataStage.value?.truncated ?? false,
    obligationsDropped: dataStage.value?.obligationsDropped ?? 0,
    obligationAdapterErrors: dataStage.value?.adapterErrors.length ?? 0,
    obligationAdapterFaults: (dataStage.value?.adapterErrors ?? []).map(e =>
      e.slice(0, e.indexOf(':')),
    ),
    policyLeads: surface.policyLeads.length,
    ...labProvisioningCounts(run.id),
  })
  return surface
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
