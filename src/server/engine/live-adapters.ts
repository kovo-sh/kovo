/**
 * C17 Live Host Adapters — connects the Flash Swarm engine to Kovo's real production services:
 * `providerPool`, `RequestBroker` (`live-egress.ts`), the pure `shell_exec` `WorkerShellPool` (no `/kovo-rpc`),
 * unified `verify_finding` (AuthZ + all 10 Wave 3 Non-AuthZ
 * oracles), and native `Store` persistence + `FindingSink` + terminal run closure.
 */
import { runtimeConfigEnv } from '../core/config/index.ts'
import { countSeamCounter, isSeamCounter } from '../core/ports/run-graph.ts'
import { resolveSandboxReplPoolSize, SANDBOX_REPL_POOL_BOUNDS } from '../core/budgets/run-safety-budgets-llm.ts'
import { parseBoundedBudgetEnv } from '../core/budgets/run-safety-budgets-bounds.ts'
import { RUN_WORKER_CONCURRENCY_HARD_CEILINGS } from '../run-safety-budgets.ts'
import { resolvePoolMinContextWindow, resolveProviderRuntimePolicy } from '../provider-runtime-policy.ts'
import { resolveRunScratchRoot } from '../runtime/sandbox/worker-backend-mounts.ts'
import {
  resolveProfilePoolForRole,
  type ResolvedModelProfile,
} from '../runtime/llm/model-settings.ts'
import type { Run, Store } from '../store.ts'
import type { RecordedRequestExchange } from '../trace-proof-compiler.ts'
import { createHostFactLog } from '../verify/compiler/trace-to-kernel.ts'
import { bindLiveSeamBrowser } from './live-seam-browser.ts'
import { isNonAuthzOracle, NON_AUTHZ_ORACLE_FAMILY } from '../verify/compiler/non-authz-trace-verify.ts'
import { llmConcurrencyGovernorTotals } from '../runtime/llm/llm-concurrency-governor.ts'
import { hostOobCollectorFromBroker } from '../verify/compiler/oob-custody-trace-assembly.ts'
import { bindBrokerOobCustody } from '../verify/coding-prove/prove-oob-custody.ts'
import {
  mintTenancyCanaryIntoLedger,
  seedHostMintLedgerFromGrant,
} from '../verify/inline/live-tenancy-verifier.ts'
import { liveKisSink } from '../verify/replay/live-kis-sink.ts'
import type { AppKnowledgeStaticSurface } from './app-knowledge-index.ts'
import type { HostExchangeCustodyMeta } from './exchange-custody-helpers.ts'
import type { V9Option7ExecutionSeam } from './index.ts'
import {
  bootstrapV9Routes,
  computeV9DeadlineMs,
  effectiveV9DurationMs,
  loadPhase0RuntimeCatalogsFromStorage,
  mergeGraphqlSdlOperations,
  mergePhase0CatalogRoutes,
  projectV9Principals,
  splitV9PrincipalScope,
  type LiveRunConfig,
  type LiveRunGraph,
  type LiveRunSession,
  type LiveRunSessionClose,
  type Phase0RuntimeApiDep,
  type Phase0RuntimeCatalogs,
  type Phase0RuntimeOpenApiOp,
  type RunExchangeRecorder,
  type RunFindingSinkSlot,
  type V9LiveMetrics,
  type V9TerminationReason,
} from './live-bootstrap.ts'
import {
  assertRunLimit,
  checkRunLimit,
  createV9BrokerRaceTransport,
  createV9BrokerTransport,
  createV9BrokerWebSocketTransport,
  executeV9BrokerWebSocket,
  toBrokerRequest,
  type V9CsrfMode,
  type V9EgressCtx,
  type V9EngineHttpRequest,
  type V9WebSocketCapableBroker,
  type V9WebSocketRequest,
  type V9WebSocketTransport,
} from './live-egress.ts'
import { createVerifyFindingTransport } from './verify-finding-transport.ts'
import {
  createV9RoundTracker,
  v9Wave2RoundOf,
} from './live-seam-helpers.ts'
import { createV9TurnDriver } from './live-turn-driver.ts'
import { bindCodeAuditorReasoningPool } from './swarm-impact-rank.ts'
import { resolveMatrixSweepActors } from './principal-topology.ts'
import type {
  NonProbeArm,
  Option7FactRecord,
  Option7PreSwarmHandoff,
  Option7RunResult,
  Option7TurnDriver,
} from './engine-contracts.ts'
import type { GridPrincipal } from './proxy-grid.ts'
import { resolveV9RepoDir } from './multirepo-layout.ts'
import { createWorkerShellPool, type WorkerShellPool } from './worker-shell-pool.ts'
import {
  executeVerifyFinding,
  type LiveVerifyFindingDeps,
  type VerifyFindingArgs,
  type VerifyFindingOutcome,
} from './tools/verify-finding.ts'
import { projectCamGuardAnchors } from './tools/verify-finding-cam-anchors.ts'
import { getRunCanaryRegistry, type RunEntityFactory } from './entity-factory.ts'
import type { PersonaObjectLedger } from './persona-object-ledger.ts'
import type { RuntimeServerAction } from './probing-helpers.ts'
import type { WireTemplateCatalog } from './wire-template-catalog.ts'
import type { WorldSetupTransport } from './engine-types.ts'
import type { CapturedWireVaultPort } from '../core/ports/run-graph.ts'
import { resolveSwarmContextBudget } from './swarm-worker.ts'
import { createSessionLeadTap, factLogExchangeResolver, settleVerifyFindingRejection } from './verify-reject-leads.ts'
import {
  brokerVerifyQuiesceCustody, verifyWindowTelemetry, withVerifyQuiesceCustody, type HeldVerifyWindow,
  type VerifyQuiesceCustody,
} from '../verify/adjudicator/verify-quiesce-custody.ts'
import type { PolicyOperationIndex } from '../verify/inline/role-premise-coverage.ts'
import { proveArtifactStorageRow } from '../verify/coding-prove/prove-artifact.ts'
import { bindHostReceiptPersistence } from './coding-swarm/seam-host-receipt.ts'

export {
  bootstrapV9Routes,
  computeV9DeadlineMs,
  createV9BrokerTransport,
  effectiveV9DurationMs,
  executeV9BrokerWebSocket,
  loadPhase0RuntimeCatalogsFromStorage,
  mergeGraphqlSdlOperations,
  mergePhase0CatalogRoutes,
  projectV9Principals,
  resolveV9RepoDir,
  splitV9PrincipalScope,
  toBrokerRequest,
}
export type {
  LiveRunConfig,
  LiveRunGraph,
  LiveRunSession,
  LiveRunSessionClose,
  Phase0RuntimeApiDep,
  Phase0RuntimeCatalogs,
  Phase0RuntimeOpenApiOp,
  RunExchangeRecorder,
  RunFindingSinkSlot,
  V9CsrfMode,
  V9EgressCtx,
  V9EngineHttpRequest,
  V9LiveMetrics,
  V9TerminationReason,
  V9WebSocketCapableBroker,
  V9WebSocketRequest,
  V9WebSocketTransport,
}
export {
  buildV9Grant,
  V9_STATE_CHANGE_DENIAL_CODE,
  type V9CoverageEntry,
  type V9CoverageRecorder,
  type V9PriorQuarantine,
} from './live-seam-helpers.ts'

export const V9_MODEL_REQUIRED_CODE = 'V9_MODEL_REQUIRED'

export function assertV9ModelConfigured(
  storage: Pick<Store, 'event'>,
  run: Pick<Run, 'id'>,
  profiles: readonly ResolvedModelProfile[],
): void {
  if (resolveProfilePoolForRole('tactical', profiles).length > 0) return
  const message = `${V9_MODEL_REQUIRED_CODE}: Kovo Swarm needs an enabled model profile (tactical role); configure an AI model provider in Settings, or run with --no-llm.`
  try {
    storage.event(run.id, 'v9.option7.unconfigured', message, {
      code: V9_MODEL_REQUIRED_CODE,
      role: 'tactical',
      enabledProfiles: profiles.filter(p => p.enabled).length,
    })
  } catch {
    /* ignore */
  }
  throw new Error(message)
}

/** Session the live seam reads: the shared `RunSession` plus its static surface (incl. live Server Action pairing). */
type LiveSeamSession = LiveRunSession & {
  readonly staticSurface?: AppKnowledgeStaticSurface & Pick<LiveVerifyFindingDeps, 'restrictedFieldPremises'> & {
    readonly policyOperationIndex?: PolicyOperationIndex
    /** Live action ids paired with their static `'use server'` export (`SessionStaticSurface.serverActions.live`). */
    readonly serverActions: { readonly live?: readonly { readonly action: RuntimeServerAction }[] }
  }
}
/** Finished pre-swarm `$0` stage handoff. */
interface LiveSeamHandoff {
  readonly preSwarm?: Option7PreSwarmHandoff
  readonly executed?: readonly RecordedRequestExchange[]
}

/** Live Server Action id -> export name over the runtime actions and the static surface's live pairings. */
function liveSeamActionExports(session: LiveSeamSession): Map<string, string> {
  const paired = (session.staticSurface?.serverActions.live ?? []).map(l => l.action)
  return liveActionExportNames([...session.runtimeServerActions, ...paired])
}

/**
 * Build the live C17 Swarm execution seam over the shared `RunSession` (and its ONE `SessionStaticSurface`). `handoff`
 * is the session's finished pre-swarm `$0` stage: its frozen result and the exchanges it sent (they close coverage with
 * the swarm's own).
 */
export function buildV9LiveSeam(session: LiveSeamSession, handoff: LiveSeamHandoff = {}): V9Option7ExecutionSeam {
  const { graph: host, run, assignment, metrics, deadlineMs, maxDurationMs, grant, secrets, principals, scopePolicy } = session
  const { personaLedger, wireCatalog, findingSink, approvedOrigins, routes, hostRolePremises, policyLeads } = session
  const { sdlOperations, runtimeServerActions, repoDir: v9RepoDir } = session
  assertV9ModelConfigured(host.storage, run, host.profiles)
  const { pool, reasoningGov } = bindCodeAuditorReasoningPool(host.profiles, run, maxDurationMs, metrics, resolveProfilePoolForRole)
  const rounds = createV9RoundTracker(host.storage, run.id)
  rounds.observe(0)
  const recordedExchanges: RecordedRequestExchange[] = [...(handoff.executed ?? [])]
  const exchangeMeta = new Map<string, HostExchangeCustodyMeta>()
  const nonProbeArms = new Map<string, NonProbeArm>()
  const hostMintLedger = seedHostMintLedgerFromGrant(grant.personas)
  const factLog = createHostFactLog()
  const credentialProvenance = host.credentialProvenance
  const breaker = host.originBudgetBreaker
  const principalTiers = new Map<string, GridPrincipal['privilegeTier']>(principals.map(p => [p.id.trim().toLowerCase(), p.privilegeTier]))
  const egress: V9EgressCtx = {
    host, run, assignmentId: assignment.id, grant, secrets, metrics, recordedExchanges, exchangeMeta,
    nonProbeArms, principalTiers, deadlineMs, breaker, factLog, personaLedger, wireCatalog, hostMintLedger, credentialProvenance,
    liveRoleDenialLedger: session.liveRoleDenialLedger,
  }
  const v9Transport = createV9BrokerTransport(egress)
  const v9RaceTransport = createV9BrokerRaceTransport(egress)
  const v9WebSocketTransport = createV9BrokerWebSocketTransport(egress)
  // C25 W1-A: ONE run entity factory behind verify_finding victim auto-seeding, field-scope pre-seeding and REPL
  // `ctx.setupVictim`; default setup sends ride the broker as `arm: 'setup'`, canaries land in the run mint ledger.
  const actionExports = liveSeamActionExports(session)
  const entityFactory = createLiveEntityFactory({
    runId: run.id,
    personaLedger,
    actionExports, // Server Action entity kinds (`createSurveyAction` -> `survey`) for live-learned action recipes
    wireCatalog,
    vault: host.capturedWireVault,
    // Static create recipes the session factory learned from source (Phase-0 may never have captured a create).
    fallbackRecipes: session.entityFactory,
    allowedOrigins: [...approvedOrigins],
    transport: async req => {
      const res = await v9Transport({ ...req, arm: 'setup' })
      return {
        status: res.status,
        exchangeId: res.exchangeId,
        headers: res.headers ?? {},
        bodyText: res.bodyText ?? '',
      }
    },
    mintCanary: (persona, purpose) =>
      mintTenancyCanaryIntoLedger(
        {
          purpose: purpose === 'attacker_mutation' ? purpose : 'victim_seed',
          principalId: persona,
        },
        grant.personas,
        hostMintLedger,
      )?.token ?? '',
  })
  const observedTenantHeaders = (): string[] => [
    ...new Set(personaLedger.listTenantHeaders().map(h => h.headerName)),
  ]
  const baseTurnDriver = reasoningGov.wrap((k, m, d) => onEvent(k, m, d), createV9TurnDriver({
    storage: host.storage, signal: host.signal, run, pool, secrets, metrics, deadlineMs, maxDurationMs,
    turnTimeouts: host.config.turnTimeouts, ...reasoningGov.driverDeps,
    checkRunLimit: () => checkRunLimit(host, run.id, metrics, deadlineMs),
    assertRunLimit: () => assertRunLimit(host, run.id, metrics, deadlineMs),
  }))
  const v9TurnDriver: Option7TurnDriver = req => { rounds.observe(v9Wave2RoundOf(req.messages)); return baseTurnDriver(req) }
  const onEvent = (kind: string, message: string, detail: Record<string, unknown>): void => {
    if (isSeamCounter(kind)) host.trace.count(kind)
    try { host.storage.event(run.id, kind, message, { assignmentId: assignment.id, ...detail }) } catch { /* ignore */ }
  }
  const exportCount = actionExports.size
  if (exportCount > 0) onEvent('verify.entity_factory.action_export_bound', 'Live factory bound Server Action exports.', { exportCount })
  // C22: ONE pool-minimum runtime policy sizes every worker's ContextCompactor, prefix and tool-result budgets.
  const poolMinContextWindow = resolvePoolMinContextWindow(pool)
  const runtimePolicy = resolveProviderRuntimePolicy(pool[0], { role: 'tactical', purpose: 'worker', poolMinContextWindow })
  const contextBudget = resolveSwarmContextBudget(runtimePolicy.contextBudget)
  onEvent('llm.runtime_profile.resolved', `LLM runtime profile resolved (${runtimePolicy.model}, window ${contextBudget.effectiveContextWindow})`, {
    model: runtimePolicy.model, cacheStrategy: runtimePolicy.cacheStrategy, poolSize: pool.length, ...contextBudget,
  })
  const leadTap = createSessionLeadTap(session, recordedExchanges, onEvent) // C19 W1 silent rejection tap
  const victimOwner = resolveMatrixSweepActors(principals).victimOwner
  // The run's pure shell pool: `/repos` + sticky `/kovo-scratch` / `/kovo-shared` worker sessions (no `/kovo-rpc`).
  const workerShellPool: WorkerShellPool | null = host.backend
    ? createWorkerShellPool({
        backend: host.backend,
        assignmentId: assignment.id,
        runId: run.id,
        reposDir: v9RepoDir ?? null,
        // One lazily-opened warm slot per agent the Root topology can run (operator env override still wins).
        capacity: resolveLiveSandboxReplCapacity(),
        onCloseFailed: err => onEvent('v9.worker_shell_pool.close_failed', 'Worker shell session close failed', {
          error: err instanceof Error ? err.message : String(err),
        }),
      })
    : null

  // C47-MWPI W2-S1: a stateful verify holds its cited origins EXCLUSIVE_PROVE on the run quiesce barrier (its witness
  // hops re-enter the hold as the assignment worker); stateless oracles (host-minted per-call canaries) hold nothing.
  const quiesceGate = createVerifyQuiesceGate(
    brokerVerifyQuiesceCustody(host.broker, run.id, assignment.id), host.signal, onEvent)
  const reportGovernor = createLlmGovernorRunReporter(onEvent)
  const verifyTransportFor = (window: HeldVerifyWindow | null) => window === null
    ? createVerifyFindingTransport(v9Transport)
    : createVerifyFindingTransport(req => {
        const leaseToken = window.leaseTokenFor(req.origin)
        return v9Transport(leaseToken === null ? req : { ...req, quiesce: { workerId: assignment.id, leaseToken } })
      })
  const lookupFactExchange = factLogExchangeResolver(factLog) // REPL-cited ids live only in the fact log
  // C32-E5: the session route-guard IR (the CAM guard contracts' source) as host-verifiable guard anchors, projected once.
  const camGuardAnchors = projectCamGuardAnchors(session.staticSurface?.routeIr ?? [])
  const verifyFinding = async (args: VerifyFindingArgs): Promise<VerifyFindingOutcome> => {
    const citedIds = args.exchangeIds ?? []
    const origins = factLog.orderedExchanges(citedIds).map(ex => ex.origin)
    const out = await quiesceGate(args, origins, window => executeVerifyFinding(args, {
      factLog, personas: grant.personas ?? new Map(), runId: run.id, repoRoot: v9RepoDir,
      entityFactory: entityFactory.port, personaLedger, observedTenantHeaders: observedTenantHeaders(),
      // Plane-1 Phase-0 / pre-swarm working reads: witness readback templates when the session log offers none.
      // Next-Action frames stay in: the witness admits read-shaped Flight actions (codec marks every action a mutation).
      capturedReadTemplates: () => host.capturedWireVault.listReplayable()
        .filter(f => (!f.isMutation || f.transport === 'next-action') && f.status >= 200 && f.status < 300),
      transport: verifyTransportFor(window), // never follows redirects: a 307 -> login IS the anon control's denial
      sink: findingSink, secrets, hostRolePremises: [...hostRolePremises],
      restrictedFieldPremises: session.staticSurface?.restrictedFieldPremises ?? [], // mass_assignment premise gate
      ...(runtimeServerActions.length > 0 ? { runtimeServerActions } : {}),
      // Mode A/B ssrf / xxe / blind_oob: the run's canary broker is the host OOB collector (receipts + run binding).
      oobCollector: hostOobCollectorFromBroker(host.canaryBroker, run.id, () => factLog.orderedExchanges()),
      ...(victimOwner?.id ? { privilegedPersona: victimOwner.id } : {}),
      emit: ev => onEvent(ev.type, ev.type, { ...ev }), kisSink: () => liveKisSink(host.storage, run.id),
      // C32-E6/E7: the run's live same-tenant denial ledger (fed by broker egress) + trace counters for premise fallback.
      liveRoleDenialLedger: session.liveRoleDenialLedger, camGuardAnchors, count: (m, n) => void countSeamCounter(host.trace, m, n),
    } satisfies LiveVerifyFindingDeps))
    const settled = settleVerifyFindingRejection(session.coverage, leadTap, args, out, citedIds, recordedExchanges,
      session.staticSurface?.policyOperationIndex, lookupFactExchange) // C19 coverage + tap
    onEvent('v9.option7.verify_result', `verify_finding ${out.verified ? 'confirmed' : 'rejected'}`, {
      verified: out.verified, outcome: out.verified ? 'confirmed' : 'rejected', mode: out.mode,
      ...(out.verified
        ? { oracleId: out.oracleId, vulnClass: out.vulnClass, findingId: out.findingId, roundsConfirmed: out.roundsConfirmed }
        : {
            failedStage: out.failureCode, rejectedBy: out.rejectedBy, offendingKey: out.offendingKey,
            reason: settled?.reason ?? out.failureCode, oracleId: settled?.oracleId ?? args.oracle ?? null,
            operationKey: settled?.operationKey ?? null, ...(settled ? { family: settled.family, rejectClass: settled.rejectClass } : {}),
            ...(settled?.premiseCoverage ? { premiseCoverage: settled.premiseCoverage } : {}),
            ...(settled?.premiseBasis ? { premiseBasis: settled.premiseBasis } : {}),
          }),
    })
    return out
  }

  const onFact = (fact: Option7FactRecord): void => {
    try { host.storage.addFact(run, assignment, { kind: fact.kind, origin: fact.origin.startsWith('http://') || fact.origin.startsWith('https://') ? fact.origin : session.primaryOrigin, summary: fact.summary.slice(0, 320), ...(fact.data ? { data: fact.data } : {}), secrets }) } catch { /* ignore */ }
  }
  const finalizeRun = (result: Option7RunResult | null, failedError?: string): void => {
    const turns = result?.turnsExecuted ?? 0, reason = metrics.terminationReason
    const hasProgress = metrics.probesSent > 0 || metrics.tokens > 0 || turns > 0
    const markComplete = !failedError || reason === 'budget_exhausted' || reason === 'timed_out' || hasProgress
    const { confirmedPersisted: confirmed, probesSent: probes } = metrics
    reportGovernor()
    const outcome = !failedError
      ? `Kovo Swarm completed (${confirmed} confirmed finding(s), ${probes} probe(s), ${reason}).`
      : markComplete ? `Kovo Swarm finished with partial progress (${confirmed} confirmed, ${probes} probe(s)): ${failedError.slice(0, 180)}` : failedError
    session.close({
      workerStatus: markComplete ? 'complete' : 'failed', workerOutcome: outcome, turnsUsed: turns,
      partialReport: Boolean(failedError) || reason !== 'completed',
      runStatus: !markComplete ? 'failed' : reason === 'budget_exhausted' ? 'budget_paused' : 'complete',
      threatModel: result
        ? {
            assets: result.assets,
            confirmedOrigins: new Set(result.confirmedFindings.map(f => f.terminal.origin.toLowerCase())),
          }
        : null,
      sweep: {
        exchanges: recordedExchanges,
        completed: !failedError && reason === 'completed',
        terminationReason: failedError ? 'failed' : reason,
      },
    })
  }

  return {
    storage: host.storage, v9Transport, v9RaceTransport,
    v9Llm: { turnDriver: v9TurnDriver, model: runtimePolicy.model, contextWindow: contextBudget.effectiveContextWindow },
    ...(v9WebSocketTransport ? { v9WebSocketTransport } : {}),
    browser: bindLiveSeamBrowser(host.browser, grant, [...approvedOrigins]), // real rendered visits (`rt.browser`)
    v9RepoDir, routes, allowedOrigins: [...approvedOrigins],
    personaLedger, wireCatalog, credentialProvenance, frontierStore: host.frontierStore,
    capturedWireVault: host.capturedWireVault, ...(handoff.preSwarm ? { preSwarm: handoff.preSwarm } : {}),
    swarmRuntime: {
      factLog,
      workerShellPool,
      // DooD-aware worker scratch for the run-file viewer
      runScratchDir: resolveRunScratchRoot(host.storage.directory, run.id, runtimeConfigEnv()),
      ...(workerShellPool ? { closeWorkerShellPool: () => workerShellPool.close() } : {}),
      verifyFinding,
      hostBreaker: breaker,
      personas: grant.personas ?? new Map(),
      liveRoleDenialLedger: session.liveRoleDenialLedger, // RBAC premise witnesses for the coding prove host
      leadTap, // rejected proof rounds -> review leads (same tap as verify_finding rejections)
      oobCustody: bindBrokerOobCustody(host.canaryBroker, run.id, [...approvedOrigins][0]), // real kovo.mint('oobCanary')
      persistProveArtifact: (findingId, artifact) => // confirmed proof scripts -> Gate-6 retest artifacts
        host.storage.findingsRepo.recordProveArtifact(run.id, findingId, proveArtifactStorageRow(artifact)),
      // Terminal file-boundary / account-takeover prove receipts persist directly (no verify_finding oracle re-settles them).
      persistHostConfirmedReceipt: bindHostReceiptPersistence({ sink: findingSink, factLog, secrets }),
    },
    ...(session.obligations.length > 0 ? { dataAccessObligations: session.obligations } : {}),
    ...(policyLeads.length > 0 ? { policyLeads } : {}),
    hostRolePremises: [...hostRolePremises],
    ...(sdlOperations.length > 0 ? { sdlOperations } : {}),
    ...(runtimeServerActions.length > 0 ? { runtimeServerActions } : {}),
    principals, principalScopePolicy: scopePolicy, signal: host.signal,
    deadlineMs, ...(session.edgeProtectedOrigins.length > 0 ? { edgeProtectedOrigins: [...session.edgeProtectedOrigins] } : {}),
    shouldStop: () => checkRunLimit(host, run.id, metrics, deadlineMs), onFact, onEvent,
    getMetrics: () => ({ ...metrics, elapsedMs: Date.now() - metrics.startedAt }),
    transcript: { directory: host.storage.directory, sessionId: assignment.sessionId, secrets },
    onTurn: record => { try { host.storage.updateWorker(assignment.id, { turnsUsed: record.turnsExecuted }) } catch { /* ignore */ } },
    onComplete: result => finalizeRun(result),
    onError: err => finalizeRun(null, err instanceof Error ? err.message : String(err)),
  }
}

/**
 * C47-MWPI W2-S1: run one `verify_finding` in its origin quiesce window, emitting the window telemetry. A `stateless`
 * oracle holds nothing (`window = null`); every other verify holds its cited origins exclusively until it settles.
 */
function createVerifyQuiesceGate(
  custody: VerifyQuiesceCustody,
  signal: AbortSignal,
  onEvent: (kind: string, message: string, detail: Record<string, unknown>) => void,
): <T>(args: VerifyFindingArgs, origins: readonly string[], fn: (window: HeldVerifyWindow | null) => Promise<T>) => Promise<T> {
  const grants = { none: 0, origin_exclusive: 0 }
  let inFlight = 0
  return async (args, origins, fn) => {
    const tier = verifyCustodyOracleClass(args.oracle) === 'stateless' ? 'none' : 'origin_exclusive'
    grants[tier]++
    inFlight++
    try {
      if (tier === 'none') return await fn(null)
      const held = await withVerifyQuiesceCustody(custody, origins, window => fn(window), signal)
      onEvent('custody.verify_quiesce_window', `verify_finding quiesce window ${tier}`, {
        tier, concurrentVerifies: inFlight, grants: { ...grants }, oracleId: args.oracle ?? null,
        ...verifyWindowTelemetry(held.windows),
      })
      return held.value
    } finally {
      inFlight--
    }
  }
}

/** C26 W0: AIMD LLM governor deltas since seam build, reported as structured run events at run end. */
function createLlmGovernorRunReporter(
  onEvent: (kind: string, message: string, detail: Record<string, unknown>) => void,
): () => void {
  const base = llmConcurrencyGovernorTotals()
  return () => {
    const gov = llmConcurrencyGovernorTotals()
    onEvent('llm.governor_permits_granted', 'LLM AIMD governor permits granted during the run.', {
      permitsGranted: gov.permitsGranted - base.permitsGranted, reclaimed: gov.reclaimed - base.reclaimed,
    })
    onEvent('llm.governor_adjusted', 'LLM AIMD governor limit adjustments during the run.', {
      decreases: gov.decreases - base.decreases, increases: gov.increases - base.increases,
      limits: Object.fromEntries(Object.entries(gov.profiles).map(([id, p]) => [id, p.limit])),
    })
  }
}

/** Quiesce custody class of a `verify_finding` oracle (`stateless` = no origin hold). */
export type VerifyCustodyOracleClass = 'stateless' | 'origin_window'

/**
 * Structural quiesce custody class of a `verify_finding` oracle: non-AuthZ differential / sink families and the
 * isolated-session `step_up_bypass` claim are `stateless` (host-minted per-call canaries, nothing to quiesce);
 * protocol-state, AuthZ (incl. auto-selected), `flow_canary` and the remaining host-claim oracles judge a
 * seed -> probe -> control window a foreign mutation would taint, so they hold their cited origins.
 */
export function verifyCustodyOracleClass(oracle: string | undefined): VerifyCustodyOracleClass {
  const id = oracle?.trim() ?? ''
  const family = isNonAuthzOracle(id) ? NON_AUTHZ_ORACLE_FAMILY[id] : undefined
  if (family) return family === 'protocol_state' ? 'origin_window' : 'stateless'
  return id === 'step_up_bypass' ? 'stateless' : 'origin_window'
}

/**
 * Live sandbox REPL pool width: `KOVO_SANDBOX_REPL_CONCURRENCY` when the operator pins it, else one lazily-opened warm
 * slot per agent the Root topology can ever run (`resolveMaxSubWorkers` hard ceiling: `maxWorkerConcurrency + 1`),
 * capped at the REPL hard max. Slots open only on concurrent demand, so the budget-scaled topology governs real width.
 */
export function resolveLiveSandboxReplCapacity(env?: Readonly<Record<string, string | undefined>>): number {
  const { envKey, hardMax } = SANDBOX_REPL_POOL_BOUNDS
  if (parseBoundedBudgetEnv(envKey, env) !== undefined) return resolveSandboxReplPoolSize(hardMax, env)
  return Math.min(hardMax, RUN_WORKER_CONCURRENCY_HARD_CEILINGS.maxWorkerConcurrency + 1)
}

/** Lower-case Server Action id -> export name over live actions (first export wins), for the factory's action kinds. */
export function liveActionExportNames(
  actions: readonly Pick<RuntimeServerAction, 'actionId' | 'exportName'>[],
): Map<string, string> {
  const out = new Map<string, string>()
  for (const a of actions) {
    const id = a.actionId?.trim().toLowerCase(), name = a.exportName?.trim()
    if (id && name && !out.has(id)) out.set(id, name)
  }
  return out
}

/**
 * Run entity factory port used by the live seam (verify_finding auto-seeding + REPL `ctx.setupVictim`): mints, list
 * baselines, and live create-recipe learning from host-recorded facts (REPL / witness traffic the vault never saw).
 */
export type LiveEntityFactoryPort = Pick<RunEntityFactory, 'mintAndBind' | 'harvestBaselinePair' | 'learnFromExchanges'>

/** Live run entity factory + its recipe-refreshing port (Plane-1 vault and wire catalog re-learned before each mint). */
export function createLiveEntityFactory(input: {
  readonly runId: string
  readonly personaLedger: PersonaObjectLedger
  readonly wireCatalog: WireTemplateCatalog | null
  readonly vault: Pick<CapturedWireVaultPort, 'listTemplates'> | null
  /** Recipe source consulted only when neither the wire catalog nor the vault taught this factory the kind. */
  readonly fallbackRecipes?: Pick<RunEntityFactory, 'recipeFor'> | null
  readonly allowedOrigins: readonly string[]
  readonly transport: WorldSetupTransport
  readonly mintCanary: (persona: string, purpose: string) => string
  /** Static Server Action surface (lower-case action id -> export name): Next-Action create recipes get entity kinds. */
  readonly actionExports?: ReadonlyMap<string, string>
}): { readonly factory: RunEntityFactory; readonly port: LiveEntityFactoryPort } {
  const factory = getRunCanaryRegistry(input.runId).createFactory({
    ledger: input.personaLedger,
    transport: input.transport,
    allowedOrigins: input.allowedOrigins,
    catalog: input.wireCatalog,
    mintCanary: input.mintCanary,
    ...(input.actionExports && input.actionExports.size > 0 ? { actionExports: input.actionExports } : {}),
  })
  const port: LiveEntityFactoryPort = {
    mintAndBind: (persona, kind, ...rest) => {
      factory.learnFromCatalog()
      factory.learnFromVault(input.vault)
      // The fallback recipe still runs through THIS factory: origin allowlist, canary binding and transport unchanged.
      const fallback = typeof kind === 'string' && !factory.recipeFor(kind) ? input.fallbackRecipes?.recipeFor(kind) : undefined
      return factory.mintAndBind(persona, fallback ?? kind, ...rest)
    },
    harvestBaselinePair: (...a) => factory.harvestBaselinePair(...a),
    learnFromExchanges: exchanges => factory.learnFromExchanges(exchanges),
  }
  return { factory, port }
}
