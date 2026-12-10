/**
 * The two `TurnSource`s of the shared `RunSession` (`run-session.ts`): the mode is ONLY who produces turns.
 *
 * - `createLlmTurnSource`: the live coding swarm (`runCodingSwarmOnSeam`; fails fast without a tactical model profile; the
 *   lane fan-out is the Root Agent's `concurrencyTopology`, `sessionSeamRunFields`).
 * - `createNullTurnSource`: `--no-llm` (`$0`-LLM) — the Recall v10 matrix sweep + host confirmation kernel over the SAME
 *   session personas, catalogs, breaker, `FindingSink` and `ExchangeRecorder` the agentic engine uses.
 */
import { stripNamedSecrets } from '../engine/exchange-custody-helpers.ts'
import { assertV9ModelConfigured, buildV9LiveSeam } from '../engine/live-adapters.ts'
import {
  matrixSweepStopLabel,
  type MatrixSweepConfirmResult,
  type MatrixSweepResult,
} from '../engine/engine-contracts.ts'
import { runCodingSwarmOnSeam } from '../engine/coding-swarm/index.ts'
import type { V9Option7ExecutionSeam } from '../engine/index.ts'
import { buildProtocolSurface } from '../engine/app-knowledge-index.ts'
import {
  armedRunCodeAuditorBackend,
  armRunCodeAuditorBackendFromSetting,
  disarmRunCodeAuditorBackend,
  splitCodeAuditorProfiles,
} from '../engine/code-auditor-backend.ts'
import { armedRunSeedSurface } from '../engine/seed-surface.ts'
import type { Run } from '../store.ts'
import type { RecordedRequestExchange } from '../verify/compiler/trace-proof-compiler-types.ts'
import {
  emptyPreSwarmConfirm,
  emptyPreSwarmSweep,
  runSessionPreSwarmStage,
  sessionEventSink,
  startAsyncPreSwarmStream,
} from './run-session-pre-swarm.ts'
import type { RunSession, TurnSource } from './run-session.ts'
import {
  scaleRunWorkerConcurrency,
  type ScaleRunWorkerConcurrencyInput,
} from './startup-parallel.ts'

interface MatrixNoLlmRunSummary {
  readonly sweep: MatrixSweepResult
  readonly confirm: MatrixSweepConfirmResult
  readonly probesSent: number
  readonly confirmedPersisted: number
}

/**
 * The session the live seam builds from: identity unless the run armed a Dual-Role `profile` auditor backend, whose
 * profile becomes the run's only reasoning profile (`splitCodeAuditorProfiles`; hunters stay on the tactical pool).
 * Prototype delegation keeps every live session getter / method (`closed`, `close`) bound to the real session.
 */
function codeAuditorSeamSession(session: RunSession): RunSession {
  const config = armedRunCodeAuditorBackend(session.run.id)
  if (config.kind !== 'profile') return session
  const profiles = splitCodeAuditorProfiles(session.graph.profiles, config)
  const graph = Object.create(session.graph, {
    profiles: { value: profiles },
  }) as RunSession['graph']
  return Object.create(session, { graph: { value: graph } }) as RunSession
}

/** Barrier worker identity of the concurrent pre-swarm stage's broker hops (its own quiesce telemetry bucket). */
export const PRE_SWARM_QUIESCE_WORKER = 'pre_swarm'

/**
 * The run-level seam fields both live seam roots (`driveLiveEngine`, the in-process cell) bind over the session: the
 * Root Agent topology (`workerConcurrencyOverride` -> `explicitOverride`; absent => budget/window-scaled) and the
 * prove-round custody on the run broker (exclusive quiesce leases + round session-jar disposal) under the session
 * assignment the seam transport sends as.
 */
export function sessionSeamRunFields(
  session: Pick<RunSession, 'graph' | 'assignment'>,
  concurrency: ScaleRunWorkerConcurrencyInput | undefined,
): Pick<V9Option7ExecutionSeam, 'concurrencyTopology' | 'v9ProveRoundBroker'> {
  const explicitOverride = concurrency?.explicitOverride
  return {
    concurrencyTopology: explicitOverride !== undefined ? { explicitOverride } : {},
    v9ProveRoundBroker: { workerId: session.assignment.id, broker: session.graph.broker },
  }
}

/**
 * The pre-swarm stage's session view: every broker hop it sends AND every verify-window lease it holds enters the run's
 * `OriginQuiesceBarrier` as worker `pre_swarm` (the broker's barrier identity is the request assignment), so a seam
 * prove round's exclusive hold quiesces the concurrent stage's mutations as a foreign worker, and a Plane-1 verify
 * window's held token matches its own hops. Prototype delegation keeps the live session bound.
 */
export function preSwarmQuiesceSession(session: RunSession): RunSession {
  const broker = session.graph.broker
  const executeHttp: typeof broker.executeHttp = (req, grant, signal) =>
    broker.executeHttp({ ...req, assignmentId: PRE_SWARM_QUIESCE_WORKER }, grant, signal)
  const acquireQuiesceLease: typeof broker.acquireQuiesceLease = (scope, signal) =>
    broker.acquireQuiesceLease({ ...scope, assignmentId: PRE_SWARM_QUIESCE_WORKER }, signal)
  const overrides: Readonly<Record<PropertyKey, unknown>> = { executeHttp, acquireQuiesceLease }
  const view = new Proxy(broker, {
    get: (target, key, receiver) =>
      Object.hasOwn(overrides, key) ? overrides[key] : Reflect.get(target, key, receiver),
  })
  const graph = Object.create(session.graph, { broker: { value: view } }) as RunSession['graph']
  return Object.create(session, { graph: { value: graph } }) as RunSession
}

/** Live coding-swarm turns; a seam the bridge cannot back fails the run (`v9.option7.failed`), never a silent fallback. */
export function createLlmTurnSource(
  concurrency?: ScaleRunWorkerConcurrencyInput,
): TurnSource<void> {
  return {
    kind: 'llm',
    worker: {
      title: 'Option 7 v9 Engine',
      objective:
        'Execute the v9 Option 7 dynamic asset triage, proxy grid, and confirmation-kernel verification sweep.',
    },
    prepare(graph, run) {
      assertV9ModelConfigured(graph.storage, run, graph.profiles)
      // Run-scoped disposal of the run's armed auditor backend on EVERY exit path (the graph scope drains on close).
      graph.scope.defer('code-auditor-backend', () => disarmRunCodeAuditorBackend(run.id))
      // Settings -> Code Auditor backend (an explicit CLI `--auditor-*` arming wins); a Dual-Role `profile` backend
      // must resolve to an enabled profile and an unbacked `cli_bridge` backend fails before the run starts.
      splitCodeAuditorProfiles(
        graph.profiles,
        armRunCodeAuditorBackendFromSetting(graph.storage, run.id),
      )
      return concurrency ? scaleRunWorkerConcurrency(graph.storage, run, concurrency) : run
    },
    async drive(session) {
      await driveLiveEngine(session, concurrency)
    },
  }
}

async function driveLiveEngine(
  session: RunSession,
  concurrency: ScaleRunWorkerConcurrencyInput | undefined,
): Promise<void> {
  recordSessionProtocolSurface(session)
  // C27 W1: the shared `$0` Autorize + matrix-sweep stage streams CONCURRENTLY with the T=0 swarm launch (units ride
  // the run's swarm unit stream; confirmed outcomes + the settled handoff ride the typed `PreSwarmHandle` the engine
  // receives as `deps.preSwarm` and settles before the session closes). A `--seed-surface-only` ablation scopes the run to its seeded lead, so it skips the floor.
  // Its exchanges close coverage with the swarm's.
  const executed: RecordedRequestExchange[] = []
  const seam = buildV9LiveSeam(codeAuditorSeamSession(session), { executed })
  const withFloor = armedRunSeedSurface(session.run.id)?.only !== true
  const preSwarm = withFloor
    ? startAsyncPreSwarmStream(preSwarmQuiesceSession(session), executed)
    : null
  // Settles the concurrent stage before closing the seam's resources; the outcome is reported through the seam's
  // `v9.option7.completed` / `v9.option7.failed` events + `onComplete` / `onError` (the `RunSession` close path).
  await runCodingSwarmOnSeam(
    {
      ...seam,
      ...sessionSeamRunFields(session, concurrency),
      ...(preSwarm ? { preSwarm } : {}),
    },
    session.run,
  )
}

/** `$0`-LLM turns for `--no-llm`: the Recall v10 matrix sweep is the sole null-source driver (zero LLM profiles). */
export function createNullTurnSource(): TurnSource<MatrixNoLlmRunSummary> {
  return {
    kind: 'null',
    worker: {
      title: 'V10 Matrix Sweep (--no-llm)',
      objective:
        'Execute $0-LLM deterministic multi-persona matrix sweep and host confirmation-kernel verification.',
    },
    prepare: (_graph, run) => run,
    drive: driveMatrixSweep,
  }
}

/**
 * Seam parity: BOTH turn sources record the protocol surface (Server Actions, tRPC, GraphQL mounts/ops, tenant-header
 * slots, role premises) resolved by ONE primitive over the SAME session inputs the agentic briefing and the `--no-llm`
 * sweep consume, so a mode that silently drops a capability shows up as a structured count diff between runs.
 */
function recordSessionProtocolSurface(session: RunSession): void {
  const { graph, run, assignment } = session
  const surface = buildProtocolSurface({
    routes: session.routes,
    policyLeads: session.policyLeads,
    sdlOperations: session.sdlOperations,
    serverActions: session.runtimeServerActions,
    observedTenantHeaders: session.personaLedger.listTenantHeaders().map(h => h.headerName),
    hostRolePremises: session.hostRolePremises,
  })
  const detail = {
    assignmentId: assignment.id,
    turnSource: session.turnSource,
    serverActions: surface.serverActions.length,
    trpcProcedures: surface.trpcProcedures.length,
    graphqlMounts: [...surface.graphqlMounts],
    graphqlOperations: surface.graphqlOperations.length,
    tenantHeaders: [...surface.tenantHeaders],
    rolePremiseLeads: surface.rolePremises.length,
    hostVerifiedRolePremiseLeads: surface.rolePremises.filter(p => p.hostVerified).length,
    sessionHostRolePremises: session.hostRolePremises.length,
  }
  try {
    graph.storage.event(
      run.id,
      'session.protocol_surface',
      'Session protocol surface resolved.',
      detail,
    )
  } catch {
    /* ignore if closed */
  }
}

async function driveMatrixSweep(session: RunSession): Promise<MatrixNoLlmRunSummary> {
  const { graph, run, assignment, secrets, findingSink, metrics } = session
  const { storage, signal } = graph
  const onEvent = sessionEventSink(session)
  const shouldStop = (): string | null =>
    signal.aborted ? 'aborted' : Date.now() >= session.deadlineMs ? 'timed_out' : null
  // Defaults for a session the shared stage skipped (no approved origins / aborted): no anomalies, so no leads.
  let sweep: MatrixSweepResult = emptyPreSwarmSweep('v10-matrix-sweep:empty')
  let confirm: MatrixSweepConfirmResult = emptyPreSwarmConfirm()
  let completedCleanly = false
  const executed: RecordedRequestExchange[] = []
  try {
    recordSessionProtocolSurface(session)
    // ONE authoritative pre-swarm stage for BOTH modes (Autorize replay/confirm, then enrich -> seed -> pre-sweep FK
    // confirm -> sweep -> kernel confirm) over the run's registry + breaker.
    const out = await runSessionPreSwarmStage(session, executed, { reserveForInvestigator: false })
    if (out.sweep && out.confirm && out.telemetry) {
      sweep = out.sweep
      confirm = out.confirm
      const tel = out.telemetry
      try {
        storage.addFact(run, assignment, {
          kind: tel.fact.kind,
          origin: tel.fact.origin,
          // kovo-cap: render:fact-summary-excerpt
          summary: tel.fact.summary.slice(0, 320),
          data: tel.fact.data,
          secrets,
        })
      } catch {
        /* ignore if closed */
      }
      onEvent('v10.matrix_sweep.completed', tel.note, {
        mode: 'no_llm',
        sweepId: sweep.sweepId,
        slotsPlanned: sweep.slotsPlanned,
        slotsExecuted: sweep.slotsExecuted,
        anomaliesFound: sweep.anomaliesFound,
        confirmAttempted: confirm.attempted,
        confirmRejected: confirm.rejected,
        confirmedPersisted: findingSink.confirmedPersisted,
        seededObjectsCount: sweep.seededObjectsCount ?? 0,
        probesSent: metrics.probesSent,
        policyLeadsCount: session.policyLeads.length,
        elapsedMs: Date.now() - metrics.startedAt,
      })
    }
    completedCleanly = sweep.stop.kind === 'completed' && shouldStop() === null
  } catch (err) {
    // A crashed sweep must never settle as `complete`: fail the worker (and the run unless an abort owns it), then rethrow.
    const message = stripNamedSecrets(err instanceof Error ? err.message : String(err), secrets)
    session.close({
      workerStatus: 'failed',
      turnsUsed: 0,
      runStatus: signal.aborted ? null : 'failed',
      partialReport: true,
      threatModel: null,
      sweep: { exchanges: executed, completed: false, terminationReason: 'failed' },
      // kovo-cap: render:worker-outcome-error-excerpt
      workerOutcome: `V10 matrix sweep (--no-llm) failed: ${message.slice(0, 180)}`,
    })
    throw err
  }
  session.close({
    workerStatus: 'complete',
    turnsUsed: 0,
    runStatus: 'complete',
    partialReport: !completedCleanly,
    threatModel: null,
    sweep: {
      exchanges: executed,
      completed: completedCleanly,
      terminationReason: completedCleanly
        ? 'completed'
        : (shouldStop() ?? matrixSweepStopLabel(sweep.stop)),
    },
    workerOutcome: `V10 matrix sweep (--no-llm) completed: ${findingSink.confirmedPersisted} confirmed finding(s), ${metrics.probesSent} probe(s).`,
  })
  return {
    sweep,
    confirm,
    probesSent: metrics.probesSent,
    confirmedPersisted: findingSink.confirmedPersisted,
  }
}
