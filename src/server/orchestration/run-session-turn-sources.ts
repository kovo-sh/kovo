/**
 * The two `TurnSource`s of the shared `RunSession` (`run-session.ts`): the mode is ONLY who produces turns.
 *
 * - `createLlmTurnSource`: the live coding swarm (`runCodingSwarmOnSeam`; fails fast without a tactical model profile; the
 *   lane fan-out is the Root Agent's `concurrencyTopology`, `sessionSeamRunFields`).
 * - `createNullTurnSource`: `--no-llm` (`$0`-LLM) — the SAME `runCodingSwarmOnSeam` verifier bound `disabled_no_llm`: the
 *   coding swarm's deterministic `coding-prove` floor over the SAME session personas, catalogs, breaker, `FindingSink`
 *   and `ExchangeRecorder` the agentic engine uses (no second `$0` sweep implementation).
 */
import {
  assertV9ModelConfigured,
  buildV9LiveSeam,
  type LiveSeamLlmBinding,
} from '../engine/live-adapters.ts'
import type { KovoEngine } from '../core/ports/kovo-scan-runtime.ts'
import { codingSwarmEngine } from '../engine/coding-swarm/coordinator-engine.ts'
import { runCodingSwarmOnSeam } from '../engine/coding-swarm/index.ts'
import type { V9Option7ExecutionSeam } from '../engine/index.ts'
import { buildProtocolSurface } from '../engine/app-knowledge-index.ts'
import {
  armedRunCodeAuditorBackend,
  armRunCodeAuditorBackendFromSetting,
  disarmRunCodeAuditorBackend,
  splitCodeAuditorProfiles,
} from '../engine/code-auditor-backend.ts'
import { parseEnvPhaseBConcurrencyOverride } from './assignments/exec-dispatch.ts'
import type { RunSession, TurnSource } from './run-session.ts'
import {
  scaleRunWorkerConcurrency,
  type ScaleRunWorkerConcurrencyInput,
} from './startup-parallel.ts'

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

/**
 * The run-level seam fields both live seam roots (`driveLiveEngine`, the in-process cell) bind over the session: the
 * Root Agent topology (operator ceiling `workerConcurrencyOverride` / CLI `--worker-concurrency`, else
 * `KOVO_WORKER_CONCURRENCY` -> `explicitOverride`, which pins the width and disables burn-rate re-sizing; absent =>
 * budget-scaled and burn-rate re-sized) and the prove-round custody on the run broker (exclusive quiesce leases + round
 * session-jar disposal) under the session assignment the seam transport sends as, and the run's FS sentinel binding
 * (its lab mount, `RunSession.fsSentinel`) and lab DB snapshot port (`RunSession.dbSnapshot`). Both turn sources resolve the env ceiling identically (mode parity).
 */
export function sessionSeamRunFields(
  session: Pick<RunSession, 'graph' | 'assignment' | 'fsSentinel' | 'dbSnapshot'>,
  concurrency: ScaleRunWorkerConcurrencyInput | undefined,
): Pick<
  V9Option7ExecutionSeam,
  'concurrencyTopology' | 'v9ProveRoundBroker' | 'v9FsSentinel' | 'v9DbSnapshot'
> {
  // An absent `env` reads the operator target-load env through the policy parser's own default (one env reader).
  const explicitOverride =
    concurrency?.explicitOverride ?? parseEnvPhaseBConcurrencyOverride(concurrency?.env)
  return {
    concurrencyTopology: explicitOverride !== undefined ? { explicitOverride } : {},
    v9ProveRoundBroker: { workerId: session.assignment.id, broker: session.graph.broker },
    v9FsSentinel: session.fsSentinel,
    v9DbSnapshot: session.dbSnapshot,
  }
}

/** Live coding-swarm turns; a seam the bridge cannot back fails the run (`v9.option7.failed`), never a silent fallback. */
export function createLlmTurnSource(
  concurrency?: ScaleRunWorkerConcurrencyInput,
  engine: KovoEngine = codingSwarmEngine,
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
      // must resolve to an enabled profile before the run starts.
      splitCodeAuditorProfiles(
        graph.profiles,
        armRunCodeAuditorBackendFromSetting(graph.storage, run.id),
      )
      return concurrency ? scaleRunWorkerConcurrency(graph.storage, run, concurrency) : run
    },
    async drive(session) {
      await driveLiveEngine(session, concurrency, { kind: 'live' }, engine)
    },
  }
}

/**
 * The ONE verifier both turn sources drive: the coding swarm on the session's live seam (`runCodingSwarmOnSeam`), whose
 * `v9.option7.completed` / `v9.option7.failed` events + `onComplete` / `onError` settle the run through `RunSession`
 * close. The modes differ ONLY by the seam's LLM binding (`disabled_no_llm`: the deterministic `coding-prove` floor).
 */
async function driveLiveEngine(
  session: RunSession,
  concurrency: ScaleRunWorkerConcurrencyInput | undefined,
  llm: LiveSeamLlmBinding,
  engine: KovoEngine,
): Promise<void> {
  recordSessionProtocolSurface(session)
  const seam = buildV9LiveSeam(codeAuditorSeamSession(session), llm)
  await runCodingSwarmOnSeam(
    { ...seam, ...sessionSeamRunFields(session, concurrency) },
    session.run,
    engine,
  )
}

/** `$0`-LLM turns for `--no-llm`: the same coding-swarm verifier, bound `disabled_no_llm` (zero LLM profiles). */
export function createNullTurnSource(engine: KovoEngine = codingSwarmEngine): TurnSource<void> {
  return {
    kind: 'null',
    worker: {
      title: 'Kovo Swarm deterministic floor (--no-llm)',
      objective:
        'Execute the $0-LLM coding-prove deterministic floor and host confirmation-kernel verification.',
    },
    prepare: (_graph, run) => run,
    async drive(session) {
      await driveLiveEngine(session, undefined, { kind: 'disabled_no_llm' }, engine)
    },
  }
}

/**
 * Seam parity: BOTH turn sources record the protocol surface (Server Actions, tRPC, GraphQL mounts/ops, tenant-header
 * slots, role premises) resolved by ONE primitive over the SAME session inputs the agentic briefing and the `--no-llm`
 * floor consume, so a mode that silently drops a capability shows up as a structured count diff between runs.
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
