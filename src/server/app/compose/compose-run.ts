/**
 * Council 15 C15-2A per-run composition root.
 *
 * `composeRun(deps, run)` builds the ONE frozen, zero-optional `RunGraph` for a run:
 * the run's ONE `OriginBudgetBreaker` (shared with the broker), the durable asset `FrontierStore`
 * descriptor, the run's ONE `FindingSink` slot + `ExchangeRecorder`, the run's ONE Plane-1 `CapturedWireVault`
 * (owned by the run's `WireTemplateCatalog`), a child `RunScope` of the run's native scope, and a fresh `SeamTrace`. Both `agentic` and `--no-llm` sessions (`orchestration/run-session.ts`) run over it; every
 * default (`?? new X()`) is resolved HERE, once, never at a call site.
 */
import { createContractScope, parseRunTag, parseTripNonce } from '../../core/contracts/index.ts'
import type { ContractScope, TripAuth } from '../../core/contracts/index.ts'
import { runtimeConfigEnv } from '../../core/config/index.ts'
import { carriedAssignment } from '../../core/ids/broker-assignment.ts'
import { parseRunId } from '../../core/ids/custody-ids.ts'
import { brandPhase1AbortSignal } from '../../core/lifecycle/phase-signals.ts'
import { disposeRunFactorSteps } from '../../boundary/auth/factor-custody.ts'
import type { PersonaAuthManager } from '../../boundary/auth/persona-auth.ts'
import type { ScopedBrowser } from '../../boundary/browser/scoped-browser.ts'
import type { RequestBroker } from '../../boundary/transport/broker.ts'
import type { CanaryBroker } from '../../boundary/transport/canary-broker.ts'
import type { HostRuntime } from '../../core/fx/host-runtime.ts'
import { createRunScopePort, createSeamTrace } from '../../core/ports/run-graph.ts'
import { categoryToOwaspCoverageCategory } from '../../coverage-category.ts'
import { resolveRunOriginBudgetBreaker } from '../../boundary/transport/origin-budget-breaker.ts'
import {
  effectiveV9DurationMs,
  type LiveRunGraph,
  type RunFindingSinkSlot,
  type V9CoverageRecorder,
  type V9PriorQuarantine,
} from '../../engine/live-graph-types.ts'
import type { RunForkSource } from '../../engine/live-bootstrap.ts'
import type { V9TurnTimeoutOverrides } from '../../engine/live-turn-driver.ts'
import type { RunHardStop } from '../../engine/provider-stall-credit.ts'
import { resolveRunCapturedWireVault } from '../../engine/run-world-state.ts'
import { disposeRunCloneRestores } from '../../engine/coding-swarm/fork-boot-meter.ts'
import { disposeRunSpendHolds } from '../../engine/llm-spend-ledger.ts'
import { liveRunScope, registerRunDisposer } from '../../run-disposers.ts'
import type { ResolvedModelProfile } from '../../runtime/llm/model-settings.ts'
import {
  noProviderTestSeams,
  type ProviderTestSeams,
} from '../../runtime/llm/provider-core-options.ts'
import type { WorkerBackend } from '../../runtime/sandbox/worker-backend.ts'
import { hiddenText, hideSecrets, type RunEventWriter } from '../../core/redact/hidden-text.ts'
import type { Assignment, Run, Store } from '../../store.ts'
import { recordWireExchange } from '../../verify/exchange-recorder.ts'
import { createFindingSink, type FindingSink } from '../../verify/finding-sink.ts'

registerRunDisposer('factor-custody:spent-steps', disposeRunFactorSteps)
registerRunDisposer('fork-boot-meter:clone-restores', disposeRunCloneRestores)
registerRunDisposer('llm-spend-ledger:run-holds', disposeRunSpendHolds)

const LAB_RUNNER_FORKS: RunForkSource = Object.freeze({ kind: 'lab_runner' })

/** Composition-root inputs: app-lifetime collaborators + per-run policy hooks (defaults resolved by `composeRun`). */
export interface RunComposeDeps {
  readonly storage: Store
  readonly broker: RequestBroker
  readonly browser?: ScopedBrowser
  readonly personaAuth: PersonaAuthManager
  readonly canaryBroker: CanaryBroker
  readonly backend?: WorkerBackend
  readonly profiles: readonly ResolvedModelProfile[]
  readonly signal: AbortSignal
  readonly maxDurationMs: number
  readonly permitted: (run: Run, origin: string) => boolean
  readonly turnTimeouts?: V9TurnTimeoutOverrides
  /** Provider wire seams of an in-process embedder (default `noProviderTestSeams`: the egress gateway). */
  readonly providerSeams?: ProviderTestSeams
  /** The CLI's `--timeout-sec` hard stop armed at wake (`Execution.armRunHardStop`); absent: no outer abort timer. */
  readonly hardStop?: RunHardStop
  /** Fork source of an in-process embedder (default `lab_runner`: this process's shared LabRunner). */
  readonly forkSource?: RunForkSource
  readonly claimLiveAssignment?: (assignment: Assignment) => (() => void) | null
  readonly priorQuarantine?: (run: Run) => readonly V9PriorQuarantine[]
  readonly recordCoverage?: V9CoverageRecorder
}

/** Host coverage sink: taxonomy category -> OWASP cell, scope-gated, written through the authoritative `upsertCoverageEntry`. */
function createCoverageRecorder(
  storage: Store,
  permitted: (run: Run, origin: string) => boolean,
): V9CoverageRecorder {
  return (run, assignmentId, entry) => {
    const category = categoryToOwaspCoverageCategory(entry.category)
    if (!category) return
    const fresh = storage.run(run.id)
    const key = entry.origin.toLowerCase()
    // Report rows join on the exact approved candidate origin, so canonicalize the engine's (lower-cased) origin.
    const origin =
      fresh.candidates.find(c => fresh.approved.includes(c.id) && c.origin.toLowerCase() === key)
        ?.origin ?? entry.origin
    if (!permitted(fresh, origin)) return
    storage.upsertCoverageEntry(fresh, assignmentId, {
      origin,
      category,
      status: entry.status,
      summary: entry.summary,
      ...(entry.linkedFindingId ? { linkedFindingId: entry.linkedFindingId } : {}),
      ...(entry.proofGapReason ? { proofGapReason: entry.proofGapReason } : {}),
      ...(entry.route ? { route: entry.route } : {}),
      ...(entry.exchangeIds?.length ? { exchangeIds: entry.exchangeIds } : {}),
    })
  }
}

/** The run's ONE finding sink: bound exactly once by `openRunSession`; a second bind fails fast. */
function createFindingSinkSlot(
  storage: Store,
  run: Run,
  runtime: Pick<HostRuntime, 'wallNow'>,
): RunFindingSinkSlot {
  let sink: FindingSink | null = null
  return {
    bind(deps) {
      if (sink)
        throw new Error(`RunGraph ${run.id}: FindingSink is already bound (one sink per run).`)
      sink = createFindingSink({ storage, run, runtime, ...deps })
      return sink
    },
    get bound() {
      return sink
    },
  }
}

/** The supervisor's credentials of this attempt (`scripts/run-babysitter.mjs`): it aborts only on a line carrying both. */
function tripAuthOf(env: NodeJS.ProcessEnv): TripAuth {
  const runTag = parseRunTag(env.KOVO_RUN_TAG ?? '')
  const tripNonce = parseTripNonce(env.KOVO_TRIP_NONCE ?? '')
  return runTag === null || tripNonce === null
    ? { kind: 'unsupervised' }
    : { kind: 'supervised', runTag, tripNonce }
}

/** The run's contract scope: every trip persists as a `contract.violation` event, and an aborting one writes its trip line. */
function createRunContracts(storage: RunEventWriter, rawRunId: string): ContractScope {
  const runId = parseRunId(rawRunId)
  if (runId === null) throw new Error(`composeRun: malformed run id (${rawRunId.length} chars)`)
  return createContractScope({
    kind: 'live',
    runId,
    auth: tripAuthOf(runtimeConfigEnv()),
    persist: ({ id, severity, kind, facts }) =>
      void storage.event(
        runId,
        'contract.violation',
        hiddenText`Runtime contract ${hideSecrets(id, [])} tripped.`,
        {
          ...{ id, severity, kind, facts },
        },
      ),
    writeTripLine: line => void process.stderr.write(`${line}\n`),
  })
}

/**
 * Build the run's frozen `RunGraph`. Fails fast on a blank run id or a run whose scope teardown already started
 * (never an orphan scope).
 */
export function composeRun(deps: RunComposeDeps, run: Run): LiveRunGraph {
  const runId = run.id.trim()
  if (!runId)
    throw new Error('composeRun requires a run with a non-empty id (no detached run services).')
  const native = liveRunScope(runId, deps.signal)
  if (!native)
    throw new Error(
      `composeRun: run ${runId} is already tearing down; refusing to compose a detached RunGraph.`,
    )
  // The broker's first requests may have made it already, from the same settings.
  const originBudgetBreaker = resolveRunOriginBudgetBreaker(runId, {
    now: deps.broker.runtime.monotonicNow,
  })
  if (!originBudgetBreaker) throw new Error(`composeRun: "${runId}" names no run.`)
  const trace = createSeamTrace()
  trace.count('seam.compose.run')
  const { storage } = deps
  // Torn down with the run's catalog (`releaseV9RunWorldState` / the `v9-wire-template-catalog` run disposer).
  const capturedWireVault = resolveRunCapturedWireVault(runId)
  // A host-made identity read belongs to the run session's own assignment, whichever worker's hop asked for it.
  let sessionAssignment: Assignment | null = null
  deps.broker.bindRunHostExchanges(runId, ({ attribution: { workerId, ...told }, ...read }) => {
    const assignmentId = sessionAssignment?.id
    if (assignmentId === undefined) return null
    const sentAs = workerId === undefined ? {} : { workerId: carriedAssignment(workerId) }
    const attribution = { ...told, ...sentAs }
    return recordWireExchange(storage, { run, assignmentId, ...read, attribution }).id
  })
  const graph: LiveRunGraph = {
    runId,
    runtime: deps.broker.runtime,
    config: Object.freeze({
      maxDurationMs: effectiveV9DurationMs(run, deps.maxDurationMs),
      turnTimeouts: deps.turnTimeouts ?? {},
      providerSeams: deps.providerSeams ?? noProviderTestSeams,
      hardStop: deps.hardStop ?? null,
      forkSource: deps.forkSource ?? LAB_RUNNER_FORKS,
    }),
    storage,
    broker: deps.broker,
    browser: deps.browser ?? null,
    personaAuth: deps.personaAuth,
    canaryBroker: deps.canaryBroker,
    backend: deps.backend ?? null,
    profiles: deps.profiles,
    signal: brandPhase1AbortSignal(deps.signal),
    permitted: deps.permitted,
    claimLiveAssignment: assignment => {
      sessionAssignment = assignment
      return deps.claimLiveAssignment?.(assignment) ?? null
    },
    priorQuarantine: deps.priorQuarantine ?? (() => []),
    recordCoverage: deps.recordCoverage ?? createCoverageRecorder(storage, deps.permitted),
    originBudgetBreaker,
    frontierStore: { db: storage.client, runId },
    findingSink: createFindingSinkSlot(storage, run, deps.broker.runtime),
    exchangeRecorder: { record: input => recordWireExchange(storage, { run, ...input }) },
    capturedWireVault,
    scope: createRunScopePort(native.child(), trace),
    trace,
    contracts: createRunContracts(storage, runId),
  }
  return Object.freeze(graph)
}
