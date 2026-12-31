/**
 * C17 Live Host Adapters — connects the Flash Swarm engine to Kovo's real production services:
 * `providerPool`, `RequestBroker` (`live-egress.ts`), the pure `shell_exec` `WorkerShellPool` (no `/kovo-rpc`),
 * the coding prove host's custody ports, and native `Store` persistence + `FindingSink` + terminal run closure.
 */
import { randomBytes, randomUUID } from 'node:crypto'
import { runSettleGraceMs } from '../core/budgets/run-safety-budgets-deadline.ts'
import { runtimeConfigEnv } from '../core/config/index.ts'
import { isSeamCounter } from '../core/ports/run-graph.ts'
import { uncoveredOriginsOf } from '../core/scope/uncovered-origins.ts'
import type { RuntimeSourceLead } from '../core/ports/kovo-scan-runtime.ts'
import { type NamedSecret, redact } from '../redact.ts'
import { encodeInertHtmlText } from '../core/redact/redact-variants.ts'
import {
  resolveSandboxReplPoolSize,
  SANDBOX_REPL_POOL_BOUNDS,
} from '../core/budgets/run-safety-budgets-llm.ts'
import { parseBoundedBudgetEnv } from '../core/budgets/run-safety-budgets-bounds.ts'
import { RUN_WORKER_CONCURRENCY_HARD_CEILINGS } from '../run-safety-budgets.ts'
import {
  resolvePoolMinContextWindow,
  resolveProviderRuntimePolicy,
} from '../provider-runtime-policy.ts'
import { resolveRunScratchRoot } from '../runtime/sandbox/worker-backend-mounts.ts'
import { SLOW_WORKER_START } from '../runtime/sandbox/worker-create-wait.ts'
import { runHostOrderClock } from '../runtime/lab/physical-sensor-envelope.ts'
import { readExternalReportIntake } from '../discovery/external-report-intake.ts'
import { readSeedManifestIntake } from './coding-swarm/seed-manifest-intake.ts'
import { projectSpecOpenapiRowsOf } from './coding-swarm/served-openapi-ops.ts'
import { phase0ServedSpecsOf } from './coding-swarm/phase0-served-spec-rows.ts'
import { readFocusEndpointsIntake } from '../discovery/focus-endpoints-intake.ts'
import {
  resolveProfilePoolForRole,
  type ResolvedModelProfile,
} from '../runtime/llm/model-settings.ts'
import type { Run, Store, StorePart } from '../store.ts'
import { MAIN_PART_STOPPED_AT_BUDGET_EVENT } from '../core/ports/llm-spend.ts'
import type { RecordedRequestExchange } from '../core/ports/recorded-exchange.ts'
import {
  createHostFactLog,
  seedHostMintLedgerFromGrant,
} from '../verify/coding-prove/support/host-tenancy-helpers.ts'
import {
  deriveVaultAuthCustodyFacts,
  deriveVaultProberIdentities,
  mergeAuthCustodyFacts,
} from '../boundary/auth/vault-auth-custody-facts.ts'
import {
  brokerFailureDetailOf,
  classifyBrokerFailure,
} from '../boundary/transport/broker-denial.ts'
import { readCompleteBrokerBody } from '../boundary/transport/broker-response-custody.ts'
import { sessionScopeKey } from '../core/auth/principal-binding.ts'
import { carriesBrokerCutMark } from '../core/http/stream-horizon.ts'
import { projectLabGateway } from '../boundary/custody/lab-gateway.ts'
import { projectLabDataStores, projectLabNotes } from '../boundary/custody/lab-vendor-routes.ts'
import { deriveObservedAuthCustodyFacts } from '../boundary/auth/observed-custody-manifest.ts'
import { bindProberIdentityPort } from '../verify/fact-log-prober-identity.ts'
import {
  bindLiveSeamBrowser,
  bindLiveSeamCrossOriginRead,
  bindLiveSeamCrossSiteOrigin,
} from './live-seam-browser.ts'
import { LIVE_DENIAL_LEDGER_BROWSER_UNATTESTED_DROPPED } from './live-role-denial-alive.ts'
import { createBrowserVisitRecorder } from './live-browser-visit-recorder.ts'
import { llmConcurrencyGovernorTotals } from '../runtime/llm/llm-concurrency-governor.ts'
import { bindBrokerOobCustody } from '../verify/coding-prove/oob/carrier-mint.ts'
import { shareScanDispatches } from '../verify/scan-dispatch-feed.ts'
import { listSignIns } from '../verify/scan-sign-in-marks.ts'
import { deferRunCleanup } from '../run-disposers.ts'
import type { HostExchangeCustodyMeta } from './exchange-custody-helpers.ts'
import type { HostPassiveIntrospectBinding, V9Option7ExecutionSeam, V9SeamLlm } from './index.ts'
import {
  bootstrapV9Routes,
  computeV9DeadlineMs,
  effectiveV9DurationMs,
  projectV9Principals,
  type LiveRunConfig,
  type LiveRunGraph,
  type LiveRunSession,
  type LiveRunSessionClose,
  type RunExchangeRecorder,
  type RunFindingSinkSlot,
  type V9LiveMetrics,
  type V9TerminationReason,
} from './live-bootstrap.ts'
import {
  assertRunLimit,
  checkRunLimit,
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
import { createV9TurnDriver } from './live-turn-driver.ts'
import type { NonProbeArm, Option7RunResult } from './engine-contracts.ts'
import type { GridPrincipal } from './proxy-grid.ts'
import { phase0MountedRepos } from '../discovery/providers/phase0/repo-files.ts'
import { projectReposDir } from '../remediation/github-connector.ts'
import { resolveV9RepoDir } from './multirepo-layout.ts'
import { createWorkerShellPool, type WorkerShellPool } from './worker-shell-pool.ts'
import { resolveSwarmContextBudget } from './swarm-worker.ts'
import { proveArtifactStorageRow } from '../verify/coding-prove/prove-artifact.ts'
import { bindHostReceiptPersistence } from './coding-swarm/seam-host-receipt.ts'
import { sessionTargetLogs } from './coding-swarm/seam-logs-port.ts'
import {
  assertNever,
  createStallCreditedRunTimeHorizon,
  type RunLlmBinding,
} from './coding-swarm/seam-contracts.ts'
import {
  settlementFailsClosed,
  swarmRunFailureSettlement,
  type SwarmRunFailureSettlement,
} from './coding-swarm/run-failure-settlement.ts'
import type { RunHardStop } from './provider-stall-credit.ts'
import { openingMoneyOf } from './llm-spend-ledger.ts'
import { leastBudgetOf } from './scan-least-budget.ts'
import { budgetTooSmall } from '../../shared/scan-budget.ts'

export {
  bootstrapV9Routes,
  computeV9DeadlineMs,
  createV9BrokerTransport,
  effectiveV9DurationMs,
  executeV9BrokerWebSocket,
  projectV9Principals,
  resolveV9RepoDir,
  toBrokerRequest,
}
export type {
  LiveRunConfig,
  LiveRunGraph,
  LiveRunSession,
  LiveRunSessionClose,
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

/** An engine failure as `finalizeRun` settles it: its message and typed settlement. */
interface SeamRunFailure {
  readonly error: string
  readonly settlement: SwarmRunFailureSettlement
}

export const V9_MODEL_REQUIRED_CODE = 'V9_MODEL_REQUIRED'

export function assertV9ModelConfigured(
  storage: StorePart<'event'>,
  run: Pick<Run, 'id'>,
  profiles: readonly ResolvedModelProfile[],
): void {
  if (resolveProfilePoolForRole('tactical', profiles).length > 0) return
  const message = `${V9_MODEL_REQUIRED_CODE}: Kovo Swarm needs an enabled model profile (tactical role); configure an AI model provider in Settings.`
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

/**
 * How the live seam serves its LLM port (the `live` / `disabled_no_llm` members of the canonical `RunLlmBinding`):
 * `live` binds the run's tactical provider pool (fail fast without one); `disabled_no_llm` binds none: the seam's
 * host ports still work, but a coding-swarm run over it fails closed (`NO_LLM_RETIRED`).
 */
export type LiveSeamLlmBinding = Extract<
  RunLlmBinding,
  { readonly kind: 'live' | 'disabled_no_llm' }
>

/** The live binding: the strict default every agentic seam root builds with (it asserts a tactical profile). */
const LIVE_LLM_BINDING: LiveSeamLlmBinding = { kind: 'live' }

/** Says that the budget of a run which found nothing to judge was too small from the start. `null`: it was not. */
function tooSmallForRun(
  runId: string,
  budgetUsd: number,
  profiles: readonly ResolvedModelProfile[],
): string | null {
  const [profile] = resolveProfilePoolForRole('tactical', profiles)
  if (profile === undefined) return null
  const { hasCases, ...money } = openingMoneyOf(runId, profile.model)
  return hasCases ? null : budgetTooSmall(budgetUsd, leastBudgetOf({ profile, ...money }))
}

function mainPartStoppedMessage(
  { spentUsd, budgetUsd }: Pick<Run, 'spentUsd' | 'budgetUsd'>,
  tooSmall: string | null,
): string {
  const spent = `($${spentUsd.toFixed(2)} of $${budgetUsd.toFixed(2)} spent)`
  const stopped = `The main part of the scan stopped at the budget ${spent}`
  return tooSmall === null
    ? `${stopped}. The rest is kept to judge what it found.`
    : `${stopped} before anything was judged or reported. ${tooSmall}`
}

type SeamEventSink = (kind: string, message: string, detail: Record<string, unknown>) => void

/**
 * An outer abort timer's wall-clock stop (`startedAtMs + maxDurationMs`) and the `computeV9DeadlineMs` wrap reserve
 * kept inside it. Only the timer's owner clamps the engine deadline under it: the arena cell (`armedCellConfig`) and
 * the CLI poll loop (armed at wake via `Execution.armRunHardStop`, capping the live seam's stall-credited horizon).
 * The reserve is the run's one `runDeadlineReserveMs`, so the stall-credited horizon keeps
 * `effectiveDeadlineMs <= hardStopMs - reserve` and the drain + Tier-2 start land before the CLI's `stop`.
 * An unusable duration has no known wall clock beyond the deadline itself (zero reserve).
 */
export function computeV9RunHardStop(startedAtMs: number, maxDurationMs: number): RunHardStop {
  const deadlineMs = computeV9DeadlineMs(startedAtMs, maxDurationMs)
  const hardStopMs =
    Number.isFinite(maxDurationMs) && maxDurationMs > 0 ? startedAtMs + maxDurationMs : deadlineMs
  return { hardStopMs, wrapReserveMs: hardStopMs - deadlineMs }
}

/**
 * Build the live C17 Swarm execution seam over the shared `RunSession` (and its ONE `SessionStaticSurface`). `llm`
 * selects the seam's LLM port; every other host port (broker transport, kernel custody, fact log, shell pool, browser)
 * is identical across `live` and `disabled_no_llm`.
 */
export function buildV9LiveSeam(
  session: LiveRunSession,
  llm: LiveSeamLlmBinding = LIVE_LLM_BINDING,
): V9Option7ExecutionSeam {
  const {
    graph: host,
    run,
    assignment,
    metrics,
    deadlineMs,
    maxDurationMs,
    grant,
    secrets,
    principals,
  } = session
  const { wireCatalog, findingSink, approvedOrigins, routes, repoDir: v9RepoDir } = session
  const onEvent: SeamEventSink = (kind, message, detail) => {
    if (isSeamCounter(kind)) host.trace.count(kind)
    try {
      host.storage.event(run.id, kind, message, { assignmentId: assignment.id, ...detail })
    } catch {
      /* ignore */
    }
  }
  // The run's ONE stall-credited horizon: the turn driver credits discarded provider waits, every run-limit check reads it.
  // Capped only inside a hard stop the run's driver armed (CLI `--timeout-sec`); an arena cell clamps in `armedCellConfig`.
  const { hardStop } = host.config
  const horizon = createStallCreditedRunTimeHorizon({
    baseDeadlineMs: deadlineMs,
    maxDurationMs,
    signal: host.signal,
    ...(hardStop === null ? {} : { hardStop }),
    runtime: host.runtime,
  })
  const v9Llm = bindLiveSeamLlm(llm, session, horizon, onEvent)
  const recordedExchanges: RecordedRequestExchange[] = []
  const exchangeMeta = new Map<string, HostExchangeCustodyMeta>()
  const nonProbeArms = new Map<string, NonProbeArm>()
  const seedLedger = seedHostMintLedgerFromGrant(grant.personas)
  const { mints: hostMintLedger, dropped: droppedSeedMarkers, labelFallbacks } = seedLedger
  // Persona tenants still parsed from role-label text (no typed tenantRef): counted, never silent.
  if (labelFallbacks.length > 0)
    onEvent('v9.persona_tenancy.label_fallback', 'Persona tenants parsed from role labels.', {
      labelFallbacks,
    })
  // Grant canary markers failing the host marker grammar are never seeded: surface them (persona + reason, no bytes).
  if (droppedSeedMarkers.length > 0)
    onEvent('v9.seed_marker.dropped', 'Grant canary markers failed host-marker attestation.', {
      droppedSeedMarkers,
    })
  // The run's ONE fact log binds the operator's vault login custody (custody-gated oracles settle on it).
  // Browser-login personas add their login-capture custody (traced minters + value-flow sign-in target).
  const grantPersonas = grant.personas ?? new Map()
  const loginCaptureFacts = [...grantPersonas.values()].map(persona =>
    deriveObservedAuthCustodyFacts({ manifest: persona.custodyManifest ?? null, exchanges: [] }),
  )
  const factLog = createHostFactLog({
    // P8B-1: exchanges stamp the ONE host-order clock the lab sensor journal stamps (cross-plane binds).
    orderClock: runHostOrderClock(host.runtime),
    signingKey: session.labSensors.signingKey, // W0-C: the run's fresh 256-bit key signs every exchange
    authCustodyFacts: mergeAuthCustodyFacts([
      deriveVaultAuthCustodyFacts(grantPersonas),
      ...loginCaptureFacts,
    ]),
  })
  // PGI M3 (E2): the same vault custody per persona, bound beside the log as its prober identity port.
  bindProberIdentityPort(factLog, deriveVaultProberIdentities(grant.personas ?? new Map()))
  deferRunCleanup(run.id, `sign_in_marks:${randomUUID()}`, listSignIns(run.id, grant, factLog))
  deferRunCleanup(run.id, `scan_dispatches:${randomUUID()}`, shareScanDispatches(run.id, factLog))
  const breaker = host.originBudgetBreaker
  const principalTiers = new Map<string, GridPrincipal['privilegeTier']>(
    principals.map(p => [p.id.trim().toLowerCase(), p.privilegeTier]),
  )
  const egress: V9EgressCtx = {
    host,
    run,
    assignmentId: assignment.id,
    grant,
    secrets,
    metrics,
    recordedExchanges,
    exchangeMeta,
    nonProbeArms,
    principalTiers,
    breaker,
    factLog,
    wireCatalog,
    hostMintLedger,
    liveRoleDenial: { ledger: session.liveRoleDenialLedger },
    disposableObjects: session.disposableObjects,
    // live: broker run-limit checks honor the stall credit; in-flight proof hops keep the stop gate's settle grace
    deadlineMs: { atMs: () => horizon.deadlineMs, settleGraceMs: runSettleGraceMs(maxDurationMs) },
  }
  const v9Transport = createV9BrokerTransport(egress)
  const v9WebSocketTransport = createV9BrokerWebSocketTransport(egress)
  // The run's pure shell pool: `/repos` + sticky `/kovo-scratch` / `/kovo-shared` worker sessions (no `/kovo-rpc`).
  const workerShellPool: WorkerShellPool | null = host.backend
    ? createWorkerShellPool({
        backend: host.backend,
        assignmentId: assignment.id,
        runId: run.id,
        reposDir: v9RepoDir ?? null,
        // One lazily-opened warm slot per agent the Root topology can run (operator env override still wins).
        capacity: resolveLiveSandboxReplCapacity(),
        onCloseFailed: err =>
          onEvent('v9.worker_shell_pool.close_failed', 'Worker shell session close failed', {
            error: err instanceof Error ? err.message : String(err),
          }),
        onSlowStart: () => onEvent('v9.worker_shell_pool.slow_start', SLOW_WORKER_START, {}),
      })
    : null

  const reportGovernor = createLlmGovernorRunReporter(onEvent)
  // C62: every rendered-visit hop lands in the run's ONE fact log; the ledger feed keys on its host seq (else dropped).
  const browserVisits = createBrowserVisitRecorder({
    grant,
    factLog,
    liveRoleDenial: { ledger: session.liveRoleDenialLedger },
    count: name => host.trace.count(name), // EP-W0: `dispatch_ledger.browser_dispatch_opened` per pre-send span
    persist: (exchange, forkId) =>
      host.exchangeRecorder.record({
        assignmentId: assignment.id,
        exchange,
        secrets,
        attribution: { workerId: assignment.id, ...(forkId !== undefined ? { forkId } : {}) },
      }).id,
    chargeUnrecorded: () => host.storage.chargeRequest(run.id, assignment.id),
  })

  const finalizeRun = (result: Option7RunResult | null, failure: SeamRunFailure | null): void => {
    if (result?.usdBudgetReached && metrics.terminationReason === 'completed')
      metrics.terminationReason = 'budget_exhausted'
    const failedError = failure?.error,
      turns = result?.turnsExecuted ?? 0,
      reason = metrics.terminationReason
    const hasProgress = metrics.probesSent > 0 || metrics.tokens > 0 || turns > 0
    // A provider outage before any verdict, or a dead worker sandbox (never started, died mid-run, zero / near-zero
    // shell success), settles `failed` whatever ran before it: never a GREEN partial-progress completion.
    const failClosed = failure !== null && settlementFailsClosed(failure.settlement)
    const markComplete =
      !failClosed &&
      (!failedError || reason === 'budget_exhausted' || reason === 'timed_out' || hasProgress)
    // The store pauses a run at its request budget. The USD budget ends only the main part: what it found is judged now.
    const { status, budgetUsd, spentUsd, reservedUsd, judgingUsd } = host.storage.run(run.id)
    const isPaused = status === 'budget_paused'
    if (markComplete && reason === 'budget_exhausted' && !isPaused)
      onEvent(
        MAIN_PART_STOPPED_AT_BUDGET_EVENT,
        mainPartStoppedMessage(
          { spentUsd, budgetUsd },
          metrics.confirmedPersisted > 0 || judgingUsd > 0
            ? null
            : tooSmallForRun(run.id, budgetUsd, host.profiles),
        ),
        { spentUsd, reservedUsd, budgetUsd },
      )
    const { confirmedPersisted: confirmed, probesSent: probes } = metrics
    reportGovernor()
    session.labSensors.admit(factLog) // W0-C: the run's signed lab sensor envelope (telemetry only)
    const dropped = browserVisits.dropped
    if (dropped > 0)
      onEvent(
        LIVE_DENIAL_LEDGER_BROWSER_UNATTESTED_DROPPED,
        'Unattested browser visits dropped from the role-denial ledger.',
        { dropped },
      )
    const outcome = !failedError
      ? `Kovo Swarm completed (${confirmed} confirmed finding(s), ${probes} probe(s), ${reason}).`
      : markComplete
        ? `Kovo Swarm finished with partial progress (${confirmed} confirmed, ${probes} probe(s)): ${failedError.slice(0, 180)}`
        : failedError
    session.close({
      workerStatus: markComplete ? 'complete' : 'failed',
      workerOutcome: outcome,
      turnsUsed: turns,
      partialReport: Boolean(failedError) || reason !== 'completed',
      runStatus: !markComplete ? 'failed' : isPaused ? 'budget_paused' : 'complete',
      threatModel: result
        ? {
            confirmedOrigins: new Set(
              result.confirmedFindings.map(f => f.terminal.origin.toLowerCase()),
            ),
          }
        : null,
      sweep: {
        exchanges: recordedExchanges,
        completed: !failedError && reason === 'completed',
        terminationReason: failedError ? 'failed' : reason,
      },
    })
  }

  const hostPassiveIntrospect: HostPassiveIntrospectBinding = {
    kind: 'bound',
    sendIntrospection: async ({ origin, concretePath, auth, query }) => {
      const limit = checkRunLimit(host, run.id, metrics, egress.deadlineMs)
      if (limit !== null) return { kind: 'denied', reason: limit }
      const session = sessionScopeKey({
        kind: 'frozen_jar',
        jarId: randomBytes(12).toString('hex'),
      })
      const as = auth.kind === 'anonymous' ? {} : { persona: auth.persona, session }
      try {
        const res = await host.broker.executeHttp(
          {
            ...{ origin, method: 'POST', pathAndQuery: concretePath },
            headers: { 'content-type': 'application/json', accept: 'application/json' },
            body: JSON.stringify({ query }),
            ...as,
            hopCustody: 'host_choreography',
            egress: { plane: 'script_http', roundId: null },
            ...{ followRedirects: false, disableAutoReauth: true },
            ...{ runId: run.id, assignmentId: assignment.id, scopeRevision: run.scopeRevision },
            secrets,
          },
          // For this send alone: the path answered as GraphQL, so its read-only document is admitted as a read.
          { ...grant, confirmedGraphqlEndpoints: [`${origin}${concretePath}`] },
          host.signal,
        )
        const { status } = res
        const body = readCompleteBrokerBody(res)
        return body.kind === 'truncated' || carriesBrokerCutMark(res.respHeaders)
          ? { kind: 'truncated', status }
          : { kind: 'complete', status, text: body.text }
      } catch (err) {
        const { kind } = classifyBrokerFailure(err)
        const reason = redact(brokerFailureDetailOf(err), secrets)
        return { kind: kind === 'denied' ? 'denied' : 'transport_error', reason }
      } finally {
        if (auth.kind === 'frozen_persona') host.broker.releaseRoundSessionJar(run.id, session)
      }
    },
  }

  const phase0Specs = phase0ServedSpecsOf(host.storage, run.id, [...approvedOrigins])
  return {
    storage: host.storage,
    hostRuntime: host.runtime,
    v9Transport,
    v9Llm,
    v9WebSocketTransport,
    v9TargetLogs: sessionTargetLogs(session), // `kovo.targetLogs`: the shared LabRunner's sanitized reader
    v9DbSnapshot: session.dbSnapshot, // DJ-DBDIFF: the run's lab DB row snapshot port (`kovo_lab` / attach / env map)
    v9PlaneCaptures: session.planeCaptures, // P8B-1: the run's lab ext SMTP / HTTP-sink capture planes
    v9StatementJournal: session.statementJournal, // Council 2 M2: the run's DB statement journals (SQL containment)
    v9FsSentinel: session.fsSentinel, // where `kovo.mint('fsSentinel')` plants: the run's lab mount
    v9ForkUniverse: session.forkUniverse, // P5C: the run's lab fork universe (`kovo.fork` / a `kovo.sync` probe's twins)
    v9LabCopy: session.labCopy, // the Root's `lab_copy` footer fact
    // Real rendered visits (the prove host's `kovo.browser`); each visit exchange persists through the run's canonical exchange recorder.
    browser: bindLiveSeamBrowser(host.browser, grant, [...approvedOrigins], browserVisits.record),
    // The CORS browser witness: Mode 2 cross-site reads on the same run browser + approved-origin grant.
    v9CrossOriginRead: bindLiveSeamCrossOriginRead(host.browser, grant, [...approvedOrigins]),
    // `kovo.crossSite(routes?)`: Mode 2 virtual cross-site origin on the same browser + grant; the run's lab aliases
    // (`http://mock-idp:8080`) reach their loopback mocks through the session's ONE split-horizon resolver map.
    v9CrossSiteOrigin: bindLiveSeamCrossSiteOrigin(
      host.browser,
      grant,
      [...approvedOrigins],
      session.labExtResolverMap.virtualUpstreams(),
    ),
    hostPassiveIntrospect,
    v9RepoDir,
    routes,
    allowedOrigins: [...approvedOrigins],
    wireCatalog,
    frontierStore: { kind: 'bound', options: host.frontierStore },
    swarmRuntime: {
      factLog,
      workerShellPool,
      // DooD-aware worker scratch for the run-file viewer
      runScratchDir: resolveRunScratchRoot(host.storage.directory, run.id, runtimeConfigEnv()),
      externalReport: readExternalReportIntake(host.storage, run.id), // operator `--report`: staged on /kovo-shared
      seedManifest: readSeedManifestIntake(host.storage, run.id), // verified `--seed-manifest`: /kovo-shared
      focusEndpoints: readFocusEndpointsIntake(host.storage, run.id), // dev-only `--focus-endpoint`: Root brief
      // project spec + Phase-0 served spec ops: /kovo-shared/openapi-routes.jsonl before turn 1
      runtimeSpecRows: [
        ...projectSpecOpenapiRowsOf(host.storage, run, [...approvedOrigins]),
        ...phase0Specs.rows,
      ],
      phase0SpecDocuments: phase0Specs.primaryDocuments,
      labDataStores: projectLabDataStores(host.storage, run.projectId), // `kovo lab boot`: one line of the run facts
      labGateway: projectLabGateway(host.storage, run.projectId), // one more, when the app's pages call it elsewhere
      labNotes: projectLabNotes(host.storage, run), // the same: one line each
      uncoveredOrigins: uncoveredOriginsOf(run), // what a refusal calls "not covered"
      ...(workerShellPool ? { closeWorkerShellPool: () => workerShellPool.close() } : {}),
      hostBreaker: breaker,
      personas: grant.personas ?? new Map(),
      liveRoleDenialLedger: session.liveRoleDenialLedger, // RBAC premise witnesses for the coding prove host
      persistSwarmLead: bindSwarmLeadPersistence(host.storage, run, secrets), // worker source leads -> board_messages
      // real kovo.mint('oobCanary'); the run's lab / direct scope gates callback routability + admission
      oobCustody: bindBrokerOobCustody(
        host.canaryBroker,
        run.id,
        [...approvedOrigins][0],
        session.oobTarget,
      ),
      persistProveArtifact: (findingId, artifact) =>
        // confirmed proof scripts -> Gate-6 retest artifacts
        host.storage.findingsRepo.recordProveArtifact(
          run.id,
          findingId,
          proveArtifactStorageRow(artifact),
        ),
      // Terminal file-boundary / account-takeover prove receipts persist directly (no verify_finding oracle re-settles them).
      persistHostConfirmedReceipt: bindHostReceiptPersistence({
        sink: findingSink,
        factLog,
        secrets,
      }),
      mountedRepos: phase0MountedRepos(
        projectReposDir(host.storage.directory, run.projectId),
        undefined,
      ),
    },
    principals,
    signal: host.signal,
    deadlineMs: null, // superseded by `horizon`
    horizon, // the ONE stall-credited horizon (engine stop gate + runway)
    onEvent,
    getMetrics: () => ({ ...metrics, elapsedMs: host.runtime.wallNow() - metrics.startedAt }),
    transcript: { directory: host.storage.directory, sessionId: assignment.sessionId, secrets },
    onTurn: record => {
      try {
        host.storage.updateWorker(assignment.id, { turnsUsed: record.turnsExecuted })
      } catch {
        /* ignore */
      }
    },
    onComplete: result => finalizeRun(result, null),
    onError: err =>
      finalizeRun(null, {
        error: err instanceof Error ? err.message : String(err),
        settlement: swarmRunFailureSettlement(err),
      }),
  }
}

/** The seam's LLM port per binding (`disabled_no_llm`: no port, so an engine run fails closed). */
function bindLiveSeamLlm(
  binding: LiveSeamLlmBinding,
  session: LiveRunSession,
  horizon: ReturnType<typeof createStallCreditedRunTimeHorizon>,
  onEvent: SeamEventSink,
): V9SeamLlm | null {
  switch (binding.kind) {
    case 'live':
      return bindLiveTurnDriver(session, horizon, onEvent)
    case 'disabled_no_llm':
      return null
    default:
      return assertNever(binding, 'LiveSeamLlmBinding')
  }
}

/** The run's ONE governed turn driver over its tactical pool (fails fast without an enabled tactical profile). */
function bindLiveTurnDriver(
  session: LiveRunSession,
  horizon: ReturnType<typeof createStallCreditedRunTimeHorizon>,
  onEvent: SeamEventSink,
): V9SeamLlm {
  const { graph: host, run, metrics, secrets } = session
  assertV9ModelConfigured(host.storage, run, host.profiles)
  const pool = resolveProfilePoolForRole('tactical', host.profiles)
  const turnDriver = createV9TurnDriver({
    storage: host.storage,
    runtime: host.runtime,
    providerSeams: host.config.providerSeams,
    signal: host.signal,
    run,
    pool,
    secrets,
    metrics,
    horizon,
    turnTimeouts: host.config.turnTimeouts,
    checkRunLimit: () => checkRunLimit(host, run.id, metrics, horizon.deadlineMs),
    assertRunLimit: () => assertRunLimit(host, run.id, metrics, horizon.deadlineMs),
  })
  // C22: ONE pool-minimum runtime policy sizes every worker's startup floor, prefix and tool-result budgets.
  const poolMinContextWindow = resolvePoolMinContextWindow(pool)
  const runtimePolicy = resolveProviderRuntimePolicy(pool[0], {
    role: 'tactical',
    purpose: 'worker',
    poolMinContextWindow,
  })
  const contextBudget = resolveSwarmContextBudget(runtimePolicy.contextBudget)
  const ctxWindow = contextBudget.effectiveContextWindow
  onEvent(
    'llm.runtime_profile.resolved',
    `LLM runtime profile resolved (${runtimePolicy.model}, window ${ctxWindow})`,
    {
      model: runtimePolicy.model,
      cacheStrategy: runtimePolicy.cacheStrategy,
      poolSize: pool.length,
      ...contextBudget,
    },
  )
  return {
    turnDriver,
    model: runtimePolicy.model,
    contextWindow: contextBudget.effectiveContextWindow,
  }
}

/**
 * Worker source leads (`kovo-board lead` posts, child final replies) -> the run's durable `board_messages` at emission
 * time: worker strings are redacted raw, then encoded as inert HTML text, then re-scrubbed by the storage's own custody
 * (`postBoardMessage(run, input, secrets)`) before the row is written. A system-authored `lead` post with no mentions
 * (worker text never pings roster handles). A `kovo-board attach` routes the unrouted lead's own row; one whose first
 * write failed is inserted instead.
 */
export function bindSwarmLeadPersistence(
  storage: StorePart<'postBoardMessage' | 'routeBoardLead'>,
  run: Run,
  secrets: readonly NamedSecret[],
): (lead: RuntimeSourceLead) => void {
  /** Board lead number -> its durable row (dies with the run's seam). */
  const rowOf = new Map<number, string>()
  return lead => {
    const attachedTo =
      lead.source === 'board_lead' && lead.attachedFrom !== null
        ? rowOf.get(lead.attachedFrom)
        : undefined
    if (lead.source === 'board_lead' && attachedTo !== undefined) {
      storage.routeBoardLead(attachedTo, lead, secrets)
      rowOf.set(lead.boardSeq, attachedTo)
      return
    }
    // Worker strings may quote markup excerpts (`<form>`, `<script>`): encode them as inert text so the board's raw-markup
    // rejection never drops a lead. Redact the RAW text first — the heuristic key/value credential shapes key on raw
    // quotes, which encoding turns into entities (`postBoardMessage` re-scrubs the encoded body).
    const inert = (value: string): string => encodeInertHtmlText(redact(value, secrets))
    const target = lead.targetArea === null ? '' : ` -> ${inert(lead.targetArea)}`
    const header = `[${lead.source} ${lead.workerId} (${lead.mode}) @ ${inert(lead.area)}${target}]`
    const { id } = storage.postBoardMessage(
      run,
      {
        authorHandle: 'system',
        authorRole: 'system',
        kind: 'lead',
        mentions: [],
        body: `${header}\n${inert(lead.text)}`,
        // The structured twin the Tier 3 intake reads: redacted by the store, never HTML-encoded or display-capped.
        sourceLead: {
          source: lead.source,
          area: lead.area,
          origin: lead.origin,
          route: lead.route,
          routePath: lead.routePath,
          oracle: lead.oracle,
          rawBody: lead.text,
        },
      },
      secrets,
    )
    if (lead.source === 'board_lead') rowOf.set(lead.boardSeq, id)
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
      permitsGranted: gov.permitsGranted - base.permitsGranted,
      reclaimed: gov.reclaimed - base.reclaimed,
    })
    onEvent('llm.governor_adjusted', 'LLM AIMD governor limit adjustments during the run.', {
      decreases: gov.decreases - base.decreases,
      increases: gov.increases - base.increases,
      limits: Object.fromEntries(Object.entries(gov.profiles).map(([id, p]) => [id, p.limit])),
    })
  }
}

/**
 * Live sandbox REPL pool width: `KOVO_SANDBOX_REPL_CONCURRENCY` when the operator pins it, else one lazily-opened warm
 * slot per agent the Root topology can ever run (`resolveMaxSubWorkers` hard ceiling: `maxWorkerConcurrency + 1`),
 * capped at the REPL hard max. Slots open only on concurrent demand, so the budget-scaled topology governs real width.
 */
export function resolveLiveSandboxReplCapacity(
  env?: Readonly<Record<string, string | undefined>>,
): number {
  const { envKey, hardMax } = SANDBOX_REPL_POOL_BOUNDS
  if (parseBoundedBudgetEnv(envKey, env) !== undefined)
    return resolveSandboxReplPoolSize(hardMax, env)
  return Math.min(hardMax, RUN_WORKER_CONCURRENCY_HARD_CEILINGS.maxWorkerConcurrency + 1)
}
