/**
 * Council 15 C15-2A shared `RunSession`: ONE bootstrap + ONE close for BOTH `agentic` and `--no-llm` runs.
 *
 * `openRunSession(graph, run, source)` runs the exact same session bootstrap for every mode over the composition-root
 * `RunGraph` (`app/compose/compose-run.ts:composeRun`): worker assignment + live claim, persona sessions/clones +
 * principal custody, grid principals + arm scope, grant, prior-quarantine breaker seeding, persona ledger + wire
 * catalog world state, coverage ledger, the run's ONE `FindingSink`, Phase-0 runtime catalogs/routes, SDL operations
 * and the ONE `SessionStaticSurface` (`session-static-surface.ts`: workspace scope, route IR, policy
 * model, disk SDL operations, sink hypotheses). The mode is ONLY the `TurnSource`: `createLlmTurnSource` (live Option 7
 * engine) or `createNullTurnSource` (`$0`-LLM matrix sweep + host confirmation kernel). `RunSession.close` settles
 * the worker, coverage, seeded steps and run status for both, and `runRunSession` always drains `graph.scope`.
 */
import { join } from 'node:path'
import type { PersonaSessionClone } from '../boundary/auth/persona-auth.ts'
import {
  getOrCreatePrincipalCustodyStore,
  mergeRunSecretsWithCustody,
} from '../boundary/custody/principal.ts'
import {
  personaSecrets,
  resolveRunPersonas,
  type ResolvedPersona,
} from '../boundary/custody/vault.ts'
import type { NamedSecret } from '../redact.ts'
import type { RunScopeDrainReport } from '../core/ports/run-graph.ts'
import { cloneWorkerPersona } from '../session-isolation.ts'
import type { Run } from '../store.ts'
import {
  bootstrapV9Routes,
  buildV9Grant,
  computeV9DeadlineMs,
  loadPhase0RuntimeCatalogsFromStorage,
  mergeGraphqlSdlOperations,
  mergePhase0CatalogRoutes,
  projectV9Principals,
  resolveV9RepoDir,
  type LiveRunGraph,
  type LiveRunSession,
  type LiveRunSessionClose,
  type V9LiveMetrics,
  type V9PriorQuarantine,
} from '../engine/live-adapters.ts'
import { normalizeHttpMethod } from '../engine/live-bootstrap.ts'
import type { WorldSetupTransport } from '../engine/engine-types.ts'
import type { RunEntityFactory } from '../engine/entity-factory.ts'
import { capturedWireTierCounters, sealCapturedWirePhase0 } from '../engine/captured-wire-vault.ts'
import { stripNamedSecrets } from '../engine/exchange-custody-helpers.ts'
import { sendThroughHostBreaker } from '../boundary/transport/origin-budget-breaker.ts'
import {
  createV9CoverageLedger,
  markV9InvestigationPhase,
  reconIsolatedAlternativeOf,
  seedV9BreakerFromTransportDeadOrigins,
  v9TransportDeadOrigins,
} from '../engine/live-seam-helpers.ts'
import {
  hydratePersonaLedgerFromStorage,
  type PersonaObjectLedger,
} from '../engine/persona-object-ledger.ts'
import {
  LiveRoleDenialLedger,
  personaCustodyIdentifiers,
} from '../engine/live-role-denial-ledger.ts'
import {
  loadRuntimeServerActionsFromStorage,
  type RuntimeServerAction,
} from '../engine/probing-helpers.ts'
import { resumeRunFrontierOnOpen } from './run-coverage-summary.ts'
import { openRunDisposableObjects } from './run-disposable-objects-seed.ts'
import { closeRunSession } from './run-session-close.ts'
import { startLiveTier2JudgedPass } from './run-session-judged.ts'
import { bindRunLabSensors, type RunLabSensors } from './run-lab-sensors.ts'
import { seedAttachBootFacts } from './run-attach-boot-facts.ts'
import { createConfirmedOperationLedger } from '../verify/leads/lead-admission.ts'
import { adoptV9RunWorldState } from '../engine/run-world-state.ts'
import { buildSessionStaticSurface, type SessionStaticSurface } from './session-static-surface.ts'
import { pinRepoIntake, type RepoIntakePin } from '../verify/policy-corroboration/span-attestor.ts'
import { emitLabFsSentinelAvailability } from '../runtime/lab/lab-fs-sentinel-handoff.ts'
import { peekSharedLabRunner } from '../lab-runner.ts'
import { labRunAttachScope, type LabRunAttachScope } from '../runtime/lab/lab-attach-fork.ts'
import type { LabRunner } from '../lab-runner.ts'
import { LabExtResolverMap } from '../runtime/lab/lab-ext-resolver.ts'
import type { SeamFsSentinelBinding } from '../engine/coding-swarm/seam-kernel-port.ts'
import { hardStopCappedDeadlineMs } from '../engine/coding-swarm/seam-contracts.ts'
import type { LabFsSentinelMount } from '../runtime/lab/lab-runner-types.ts'
import {
  labFsSentinelPortOf,
  type ProveDbSnapshotPort,
  type ProveForkUniversePort,
} from '../verify/coding-prove/prove-host-ports.ts'
import { runtimeConfigEnv } from '../core/config/index.ts'
import { createLabDbExecutor } from '../runtime/lab/db-plant-read-session.ts'
import {
  discoverKovoLabDbConnections,
  type KovoLabDbScope,
} from '../runtime/lab/lab-db-scope-kovo.ts'
import { bindLabDbSnapshotPort } from '../runtime/lab/lab-db-snapshot-binding.ts'
import { isAttachableOrigin } from '../runtime/lab/target-log-reader.ts'
import { OOB_DIRECT_TARGET, type OobTargetScope } from '../verify/coding-prove/oob-round-drain.ts'
import { backfillRoleDenialLedgerFromPhase0 } from '../verify/coding-prove/live-role-denial-backfill.ts'
import {
  classifyPreflightTargetHealth,
  renderPreflightRefusal,
  type PreflightTargetHealth,
} from './preflight-target-health.ts'

type TurnSourceKind = 'llm' | 'null'

/** The ONLY mode parameter of a run session: who produces turns (the live LLM engine, or nobody). */
export interface TurnSource<R> {
  readonly kind: TurnSourceKind
  readonly worker: { readonly title: string; readonly objective: string }
  /** Fail fast BEFORE any session state exists (model configured, worker pool scaled); returns the run to open. */
  prepare(graph: LiveRunGraph, run: Run): Run
  drive(session: RunSession): Promise<R>
}

/** Structural, secret-free session fingerprint (`tests/mode-parity-run-session.test.ts` asserts mode equality). */
interface RunSessionDigest {
  readonly principals: readonly string[]
  readonly armOnlyPrincipalIds: readonly string[]
  readonly personas: readonly string[]
  readonly custodyPersonas: readonly string[]
  readonly approvedOrigins: readonly string[]
  readonly routes: readonly string[]
  readonly sdlOperations: number
  readonly policyLeads: number
  readonly routeIrRecords: number
  readonly secrets: number
  readonly findingSinkBound: boolean
  readonly exchangeRecorder: boolean
  readonly entityFactoryBound: boolean
}

export interface RunSession extends LiveRunSession {
  readonly turnSource: TurnSourceKind
  readonly closed: boolean
  digest(): RunSessionDigest
  /** Close a session no turn source settled (resources only, run row untouched) and drain `graph.scope`. */
  dispose(): Promise<RunScopeDrainReport>
  /** C21 W1-A: the run's ONE static white-box surface (identical for every turn source; empty on black-box runs). */
  readonly staticSurface: SessionStaticSurface
  /** The mounted repo's `HEAD` pinned at session open: Tier 2 Judged citations resolve ONLY at this commit. */
  readonly repoIntake: RepoIntakePin
  /** The run's FS sentinel binding (`seam.v9FsSentinel`): its lab mount, else `unavailable` (never a host temp dir). */
  readonly fsSentinel: SeamFsSentinelBinding
  /** `$0` pre-LLM target health (`preflight-target-health.ts`): an unhealthy run is never driven. */
  readonly preflight: PreflightTargetHealth
  /** W0-C: the run's signing key + lab sensor binding (`bound` / `unbound_lab` / `unavailable_non_lab`). */
  readonly labSensors: RunLabSensors
}

/**
 * A live run's sentinel binding: the lab mount the run's LabRunner holds (writable -> `mounted_lab`, read-only ->
 * `mounted_lab_read_only`); none -> `unavailable` (`run_no_lab_fs_sentinel_mount`): a live target is remote or
 * containerized, so a host temp file would be unreachable.
 */
export function runFsSentinelBinding(mount: LabFsSentinelMount | undefined): SeamFsSentinelBinding {
  return { kind: 'mounted_lab', port: labFsSentinelPortOf(mount, 'run_no_lab_fs_sentinel_mount') }
}

/**
 * DJ-DBDIFF: a live run's lab DB row snapshot port: the containers its LabRunner booted (`kovo_lab`), else an
 * attachable loopback target's compose project; none -> `unavailable`.
 */
function runDbSnapshotBinding(
  lab: ReturnType<NonNullable<ReturnType<typeof peekSharedLabRunner>>['oobPeerTopologyFor']>,
  runId: string,
  origin: string,
  prewarmSignal: AbortSignal,
): ProveDbSnapshotPort {
  const env = runtimeConfigEnv()
  const scope: KovoLabDbScope | null =
    lab !== undefined
      ? { kind: 'kovo_lab', runId }
      : isAttachableOrigin(origin)
        ? { kind: 'attach_origin', origin }
        : null
  if (scope === null) return { kind: 'unavailable', reason: 'run_no_lab_db' }
  const exec = createLabDbExecutor(env, prewarmSignal)
  return bindLabDbSnapshotPort({
    exec,
    // Snapshots cover the discovered DBs; a gap DB has no snapshot (no diff evidence), never a forked write path.
    connections: async s => (await discoverKovoLabDbConnections(exec, scope, s)).conns,
    prewarmSignal,
  })
}

/**
 * A live run's OOB target scope: a lab this host's LabRunner booted -> `lab` (forwarder origins, live target container
 * ids, egress relay); none -> `direct` (a remote / adopted target carries no host container attribution).
 */
export function runOobTargetScope(
  lab: ReturnType<NonNullable<ReturnType<typeof peekSharedLabRunner>>['oobPeerTopologyFor']>,
): OobTargetScope {
  if (lab === undefined) return OOB_DIRECT_TARGET
  return {
    kind: 'lab',
    origins: new Set(lab.origins.map(o => o.toLowerCase())),
    targetContainers: () => new Set(lab.targetContainerIds()),
    relay: lab.egressRelay,
  }
}

/**
 * A live run's split-horizon lab resolver map: the external services the run's LabRunner bound (OIDC IdP / HTTP sink
 * aliases -> loopback mocks); no runner or none bound -> the empty map (no extra cross-site upstreams).
 */
export function runLabExtResolverMap(
  labRunner: Pick<LabRunner, 'extResolverFor'> | undefined,
  runId: string,
): LabExtResolverMap {
  return labRunner?.extResolverFor(runId) ?? new LabExtResolverMap([])
}

/**
 * P5C: a live run's lab fork universe (`LabRunner.forkPortFor`), else `unavailable`: `kovo.fork` then fails closed.
 * A bound port starts its S_0 freeze and depth-1 standby fork at once (`prewarm`) for the session's lifetime
 * (`prewarmSignal`), so the first explore-round / `kovo.fork` checkout takes a hot fork; a failed prewarm is reported
 * (`onPrewarmFailure`), never swallowed, and the next `fork` call retries the start cold.
 */
export function runForkUniverseBinding(
  labRunner: Pick<LabRunner, 'forkPortFor'> | undefined,
  runId: string,
  scope: LabRunAttachScope,
  prewarmSignal: AbortSignal,
  onPrewarmFailure: (error: unknown) => void,
): ProveForkUniversePort {
  if (labRunner === undefined) return { kind: 'unavailable', reason: 'run_no_lab_runner' }
  const port = labRunner.forkPortFor(runId, scope)
  port.prewarm(prewarmSignal).then(undefined, onPrewarmFailure)
  return { kind: 'bound', port }
}

interface SessionPersonas {
  readonly personas: Map<string, ResolvedPersona>
  readonly secrets: NamedSecret[]
  readonly disposeClones: () => void
}

/** Resolve approved personas, register principal custody, and clone per-worker run-scoped sessions (shared by both modes). */
function bootstrapSessionPersonas(
  graph: LiveRunGraph,
  run: Run,
  assignmentId: string,
): SessionPersonas {
  const resolved = resolveRunPersonas(graph.storage, run.projectId, run.approvedPersonaIds)
  const custody = getOrCreatePrincipalCustodyStore(run.id, { persistDir: graph.storage.directory })
  custody.registerPersonas(resolved)
  const clones: PersonaSessionClone[] = []
  const personas = new Map<string, ResolvedPersona>()
  for (const [handle, persona] of resolved.entries()) {
    let usedUnscoped = false
    const cloned = cloneWorkerPersona(
      persona,
      assignmentId,
      (h, wid) => {
        const scoped = graph.personaAuth.cloneSession(h, wid, run.id)
        if (scoped) return scoped
        const fallback = graph.personaAuth.cloneSession(h, wid)
        if (fallback && !fallback.runId) {
          usedUnscoped = true
          return fallback
        }
        fallback?.dispose()
        return null
      },
      h =>
        graph.personaAuth.sessions.session(h, run.id) ??
        (usedUnscoped ? graph.personaAuth.sessions.session(h) : null),
      run.id,
    )
    if (cloned) clones.push(cloned.clone)
    personas.set(handle, cloned ? cloned.persona : persona)
  }
  return {
    personas,
    secrets: mergeRunSecretsWithCustody([], personaSecrets(personas), custody),
    disposeClones: () => {
      for (const c of clones) c.dispose()
    },
  }
}

/** Open the run's ONE session over its `RunGraph`; identical for every `TurnSource` except the worker label. */
export function openRunSession(
  graph: LiveRunGraph,
  run: Run,
  source: Pick<TurnSource<unknown>, 'kind' | 'worker'>,
): RunSession {
  const { storage, trace } = graph
  const startedAt = Date.now()
  const maxDurationMs = graph.config.maxDurationMs
  // Opened after Phase-0 setup (`prepareRunForV9`), so a slow setup would push the duration-derived deadline past the
  // CLI's wake-armed hard stop: the session deadline is capped inside it (the horizon caps every stall credit too).
  const uncappedDeadlineMs = computeV9DeadlineMs(startedAt, maxDurationMs)
  const deadlineMs = hardStopCappedDeadlineMs(uncappedDeadlineMs, graph.config.hardStop)
  if (deadlineMs < uncappedDeadlineMs)
    storage.event(
      run.id,
      'v9.run_deadline.hard_stop_capped',
      'Run deadline capped inside the CLI hard stop.',
      {
        uncappedDeadlineMs,
        deadlineMs,
        hardStopMs: graph.config.hardStop?.hardStopMs ?? null,
      },
    )
  const metrics: V9LiveMetrics = {
    probesSent: 0,
    costUsd: 0,
    tokens: 0,
    confirmedPersisted: 0,
    startedAt,
    terminationReason: 'completed',
  }
  markV9InvestigationPhase(graph, run)
  resumeRunFrontierOnOpen(graph, run.id) // C39-W0-E: re-seed OPEN obligations a prior (paused) close saved
  const labRunner = peekSharedLabRunner()
  emitLabFsSentinelAvailability(
    (kind, message, detail) => storage.event(run.id, kind, message, detail),
    labRunner?.fsSentinelFor(run.id),
  )
  // The run's lab mount (booted / CLI-adopted / descriptor hand-off) is the ONE sentinel the prove host plants against.
  const fsSentinel = runFsSentinelBinding(labRunner?.fsSentinelMountFor(run.id))
  const oobTarget = runOobTargetScope(labRunner?.oobPeerTopologyFor(run.id))
  const labExtResolverMap = runLabExtResolverMap(labRunner, run.id)
  const approvedCandidateOrigins = [
    ...new Set(run.candidates.filter(c => run.approved.includes(c.id)).map(c => c.origin)),
  ]
  const approvedOrigins = [...new Set(approvedCandidateOrigins.map(o => o.toLowerCase()))]
  const primaryAsset = run.candidates.find(c => run.approved.includes(c.id)) ?? run.candidates[0]
  const assignment = storage.makeWorker(
    run,
    'investigation',
    primaryAsset,
    source.worker.title,
    source.worker.objective,
  )
  let releaseLiveClaim: (() => void) | null = null
  try {
    releaseLiveClaim = graph.claimLiveAssignment(assignment)
    if (releaseLiveClaim) storage.updateWorker(assignment.id, { status: 'running' })
  } catch {
    /* ignore if closed */
  }
  const { personas, secrets, disposeClones } = bootstrapSessionPersonas(graph, run, assignment.id)
  const { principals, scopePolicy } = projectV9Principals(personas)
  trace.count('seam.session.personas', principals.length)
  const primaryOrigin = approvedOrigins[0] ?? primaryAsset?.origin ?? 'http://127.0.0.1'
  // `kovo.fork`: the run's booted / adopted lab, else (`--local-lab --origin`) the attached stack itself.
  const forkScope = labRunAttachScope(
    labRunner?.oobPeerTopologyFor(run.id) !== undefined,
    primaryOrigin,
  )
  // Fork S_0 freeze + depth-1 standby prewarm for the session's lifetime; aborted on close.
  const forkPrewarm = new AbortController()
  const forkUniverse = runForkUniverseBinding(
    labRunner,
    run.id,
    forkScope,
    forkPrewarm.signal,
    error =>
      storage.event(run.id, 'lab.fork.prewarm_failed', 'Lab fork standby prewarm failed.', {
        assignmentId: assignment.id,
        error: error instanceof Error ? error.message : String(error),
      }),
  )
  // W0-C: the run's signing key + lab physical sensors (lab / attach + a bound ext host only; else typed absence).
  const labSensors = bindRunLabSensors(graph, labRunner, {
    runId: run.id,
    labBooted: labRunner?.oobPeerTopologyFor(run.id) !== undefined,
    primaryOrigin,
  })
  // P24-BS1b: run-created disposable objects; every pre-session world ID (seeds, samples, Phase-0 wire) is baseline.
  const disposableObjects = openRunDisposableObjects({
    environment: storage.project(run.projectId).environment,
    approvedOrigins,
    personas,
    resourceSamples: storage.listResourceSamples(run.id),
    phase0Frames: graph.capturedWireVault.listReplayable(),
  })
  const grant = buildV9Grant(
    graph,
    run,
    assignment.id,
    personas,
    secrets,
    reconIsolatedAlternativeOf(forkUniverse),
    disposableObjects,
  )
  // Phase-0 `transport_dead` origins only: they pre-trip the breaker and drive the `$0` preflight; 401 / 403 roots stay live.
  const priorQuarantine: readonly V9PriorQuarantine[] = graph.priorQuarantine(run)
  seedV9BreakerFromTransportDeadOrigins(
    graph.originBudgetBreaker,
    v9TransportDeadOrigins(priorQuarantine),
    approvedOrigins,
    (msg, detail) =>
      storage.event(run.id, 'host.quarantined', msg, { assignmentId: assignment.id, ...detail }),
  )
  const personaLedger = graph.personaLedger
  personaLedger.registerPrincipals(principals)
  const wireCatalog = adoptV9RunWorldState({
    runId: run.id,
    storage,
    approvedOrigins,
    secrets,
  })
  hydratePersonaLedgerFromStorage(personaLedger, storage, run.id, secrets)
  // Phase 0 is over once the session opens: its captures stay pinned (Tier 0) against later probe churn.
  sealCapturedWirePhase0(graph.capturedWireVault)
  emitVaultTiers(graph, run.id, assignment.id, 'sealed')
  for (const frame of graph.capturedWireVault.listReplayable()) {
    personaLedger.ingestCapturedFrame(frame, secrets)
  }
  const emitTenantHeaders = createTenantHeaderEmitter(graph, run.id, assignment.id, personaLedger)
  emitTenantHeaders()
  const liveRoleDenialLedger = new LiveRoleDenialLedger({
    count: name => trace.count(name),
    // C50: the run's vault personas are the one custody source for every ledger recording path.
    custodyOf: credKey => personaCustodyIdentifiers(personas.get(credKey)),
  })
  // C105 W0: Phase-0 principal captures reach the fresh ledger, bound to each hop's attested fingerprint + generation.
  backfillRoleDenialLedgerFromPhase0({
    ledger: liveRoleDenialLedger,
    frames: graph.capturedWireVault.listReplayable(),
    tenantOf: credKey => personas.get(credKey)?.tenantRef ?? null,
    attestationOf: id => phase0HopAttestationOf(storage, run.id, id),
    emit: (kind, outcome) =>
      storage.event(run.id, kind, `Phase-0 role-denial backfill ${outcome.kind}`, outcome),
  })
  const coverage = createV9CoverageLedger(graph, run, assignment.id)
  // Tier 2: committed Tier 1 confirmations suppress the pre-close wire selector's leads on their operation.
  const confirmedOperations = createConfirmedOperationLedger()
  const findingSink = graph.findingSink.bind({
    assignment,
    secrets,
    observers: {
      coverage,
      metrics,
      trace,
      onConfirmedOperation: (origin, method, path, opId) => {
        confirmedOperations.observe(origin, method, path, opId)
        trace.count('seam.lead.confirmed_observed')
      },
    },
  })
  const repoDir = resolveV9RepoDir(storage, run.projectId)
  const runtimeServerActions = loadRuntimeServerActionsFromStorage(storage, run.id)
  // Seam parity: Phase-0 runtime GraphQL/OpenAPI/API-dependency catalogs feed routes + SDL operations in every mode.
  const runtimeCatalogs = loadPhase0RuntimeCatalogsFromStorage(storage, run.id)
  const routes = mergePhase0CatalogRoutes(
    bootstrapV9Routes(storage, run),
    runtimeCatalogs,
    approvedOrigins,
  )
  // C21 W1-A: the ONE static white-box pass (workspace scope, route IR, policy, disk SDL).
  const statics = buildSessionStaticSurface({
    graph,
    run,
    assignmentId: assignment.id,
    repoDir,
    deadlineMs,
  })
  // Lab DB discovery + introspection prewarm for the run's lifetime (overlaps the prove scripts); aborted on close.
  const dbPrewarm = new AbortController()
  const dbSnapshot = runDbSnapshotBinding(
    labRunner?.oobPeerTopologyFor(run.id),
    run.id,
    primaryOrigin,
    dbPrewarm.signal,
  )
  const entityFactory: RunEntityFactory = graph.canaryRegistry.createFactory({
    ledger: personaLedger,
    transport: createSessionSetupTransport(graph, run.id, assignment.id, grant, secrets, metrics),
    allowedOrigins: approvedOrigins,
    actionExports: serverActionExportNames(runtimeServerActions),
  })
  const sdlOperations = mergeGraphqlSdlOperations(
    statics.diskSdlOperations,
    runtimeCatalogs.sdlOperations,
  )
  // Full-vault view: writes become create recipes, reads feed by-id / collection readback learning.
  entityFactory.learnFromVault(graph.capturedWireVault)
  const unsubscribeVault = graph.capturedWireVault.onRecord(frame => {
    const ingested = personaLedger.ingestCapturedFrame(frame, secrets)
    if (ingested.headersAdded > 0) emitTenantHeaders()
    if (frame.isMutation && frame.status >= 200 && frame.status < 400)
      entityFactory.learnFromVault(graph.capturedWireVault)
    else if (!frame.isMutation && frame.status >= 200 && frame.status < 300)
      entityFactory.learnFromVault(graph.capturedWireVault, { readback: frame })
  })
  // A `.git`-less intake is sealed under the data dir's swept `tmp/` (never the attorney's `/workspace` mount).
  const repoIntake: RepoIntakePin =
    repoDir === null
      ? { kind: 'unpinned', detail: 'no mounted repo' }
      : pinRepoIntake(repoDir, join(storage.directory, 'tmp', 'intake-pins'))
  let closed = false
  /** The close tail still running behind the Tier 2 Judged pass (`dispose` awaits it before draining the scope). */
  let closing: Promise<void> | null = null
  const close = (input: LiveRunSessionClose): void => {
    if (closed) return
    closed = true
    dbPrewarm.abort()
    forkPrewarm.abort()
    unsubscribeVault()
    emitVaultTiers(graph, run.id, assignment.id, 'closed')
    try {
      storage.event(
        run.id,
        'rbac.live_denial_ledger.summary',
        'Same-tenant live role-denial ledger closed.',
        {
          assignmentId: assignment.id,
          pairsRecorded: liveRoleDenialLedger.pairsRecorded,
        },
      )
    } catch {
      /* ignore if closed */
    }
    liveRoleDenialLedger.dispose()
    closing = closeRunSession(
      session,
      input,
      disposeClones,
      releaseLiveClaim,
      startLiveTier2JudgedPass,
    )
  }
  const session: RunSession = {
    graph,
    run,
    assignment,
    metrics,
    maxDurationMs,
    deadlineMs,
    personas,
    principals,
    scopePolicy,
    secrets,
    grant,
    disposableObjects,
    personaLedger,
    wireCatalog,
    entityFactory,
    coverage,
    findingSink,
    approvedOrigins,
    approvedCandidateOrigins,
    primaryOrigin,
    fsSentinel,
    dbSnapshot,
    planeCaptures: labSensors.planeCaptures,
    labSensors,
    forkUniverse,
    oobTarget,
    labExtResolverMap,
    routes,
    repoDir,
    runtimeServerActions,
    policyLeads: statics.policyLeads,
    hostRolePremises: statics.hostRolePremises,
    staticSurface: statics,
    repoIntake,
    confirmedOperations,
    liveRoleDenialLedger,
    sdlOperations,
    turnSource: source.kind,
    preflight: classifyPreflightTargetHealth(approvedOrigins, priorQuarantine),
    get closed() {
      return closed
    },
    close,
    digest: () => digestSession(session),
    dispose: async () => {
      close({
        workerStatus: 'failed',
        workerOutcome: 'Run session ended before its turn source settled it.',
        turnsUsed: 0,
        runStatus: null,
        partialReport: true,
        threatModel: null,
        sweep: null,
        adjudicator: { kind: 'unavailable', reason: 'session_disposed' },
      })
      if (closing !== null) await closing
      // Attach-mode forks + DB universe (a booted lab drops them on stop). A teardown fault never skips the scope
      // drain nor replaces the turn source's outcome: it surfaces on the drain report's `errors` (and stderr).
      const forkFault = await labRunner?.disposeAttachForks(run.id).then(
        () => null,
        (err: unknown) => `lab.attach_forks: ${err instanceof Error ? err.message : String(err)}`,
      )
      const report = await graph.scope.drainAndDispose()
      if (forkFault == null) return report
      console.warn(`[run-session] ${forkFault}`)
      return { ...report, errors: [...report.errors, forkFault] }
    },
  }
  return session
}

/** Lower-case Server Action id -> export name (`createSurveyAction`), for the factory's action entity kinds. */
function serverActionExportNames(actions: readonly RuntimeServerAction[]): Map<string, string> {
  const out = new Map<string, string>()
  for (const action of actions) {
    const id = action.actionId?.trim().toLowerCase()
    const name = action.exportName?.trim()
    if (id && name && !out.has(id)) out.set(id, name)
  }
  return out
}

function digestSession(session: RunSession): RunSessionDigest {
  const custody = getOrCreatePrincipalCustodyStore(session.run.id, {
    persistDir: session.graph.storage.directory,
  })
  return {
    principals: session.principals
      .map(p => `${p.id}:${p.privilegeTier}:${p.tenantId}:${p.role}:${p.authState}`)
      .sort(),
    armOnlyPrincipalIds: [...(session.scopePolicy.armOnlyPrincipalIds ?? [])].sort(),
    personas: [...session.personas.keys()].sort(),
    custodyPersonas: [...session.personas.keys()]
      .filter(h => custody.getPrincipal(h) !== null)
      .sort(),
    approvedOrigins: [...session.approvedOrigins],
    routes: session.routes.map(r => r.routeKey).sort(),
    sdlOperations: session.sdlOperations.length,
    policyLeads: session.policyLeads.length,
    routeIrRecords: session.staticSurface.routeIr.length,
    secrets: session.secrets.length,
    findingSinkBound: session.graph.findingSink.bound === session.findingSink,
    exchangeRecorder: typeof session.graph.exchangeRecorder.record === 'function',
    entityFactoryBound: typeof session.entityFactory.mintAndBind === 'function',
  }
}

/** Broker-backed setup transport for `RunSession.entityFactory` (routes through host breaker + exchange recorder). */
function createSessionSetupTransport(
  graph: LiveRunGraph,
  runId: string,
  assignmentId: string,
  grant: LiveRunSession['grant'],
  secrets: readonly NamedSecret[],
  metrics: V9LiveMetrics,
): WorldSetupTransport {
  const breaker = graph.originBudgetBreaker
  const hooks = {
    aborted: () => graph.signal.aborted,
    emitQuarantined: (msg: string, detail: Record<string, string | number>) => {
      try {
        graph.storage.event(runId, 'host.quarantined', msg, {
          assignmentId,
          workerId: assignmentId,
          ...detail,
        })
      } catch {
        /* ignore if closed */
      }
    },
  }
  return async req => {
    const method = normalizeHttpMethod(req.method)
    const res = await sendThroughHostBreaker(breaker, req.origin, hooks, () =>
      graph.broker.executeHttp(
        {
          origin: req.origin,
          method,
          pathAndQuery: req.path,
          headers: { ...req.headers },
          ...(req.body !== undefined ? { body: req.body } : {}),
          persona: req.principalId,
          // World setup writes ride the admin-mutation lane: never against a principal an active prove round measures.
          lane: 'admin_mutation',
          sessionGroupRole: req.arm === 'control' ? 'control' : 'setup',
          csrfBind: method !== 'GET' && method !== 'HEAD',
          followRedirects: req.followRedirects ?? false,
          hopCustody: 'host_choreography',
          assignmentId,
          timeoutMs: breaker.requestTimeoutMs,
          secrets,
        },
        grant,
        graph.signal,
      ),
    )
    metrics.probesSent += 1
    const saved = graph.exchangeRecorder.record({
      assignmentId,
      exchange: res,
      secrets,
      requestedPersona: req.principalId,
      attribution: { workerId: assignmentId },
    })
    return {
      status: res.status,
      exchangeId: saved.id,
      headers: res.respHeaders ?? {},
      bodyText: stripNamedSecrets(res.body ?? '', secrets),
    }
  }
}

/** Secret-free Plane-1 vault tier telemetry (`vault.phase0_evictions` must stay 0) at Phase-0 seal and session close. */
function emitVaultTiers(
  graph: LiveRunGraph,
  runId: string,
  assignmentId: string,
  stage: 'sealed' | 'closed',
): void {
  const counters = capturedWireTierCounters(graph.capturedWireVault)
  if (!counters) return
  try {
    graph.storage.event(
      runId,
      'autorize.vault.tiers',
      `Plane-1 vault ${stage}: ${counters['vault.frames_pinned']} pinned frame(s), ${counters['vault.phase0_evictions']} Phase-0 eviction(s).`,
      { assignmentId, stage, ...counters },
    )
  } catch (err) {
    console.warn(
      `[run-session] vault tier telemetry skipped: ${err instanceof Error ? err.name : 'error'}`,
    )
  }
}

/** Emit secret-free `autorize.ledger.tenant_headers_hydrated` whenever observed tenant headers grow above 0. */
function createTenantHeaderEmitter(
  graph: LiveRunGraph,
  runId: string,
  assignmentId: string,
  personaLedger: PersonaObjectLedger,
): () => void {
  let emittedCount = 0
  return () => {
    const headers = personaLedger.listTenantHeaders()
    if (headers.length <= emittedCount) return
    emittedCount = headers.length
    try {
      graph.storage.event(
        runId,
        'autorize.ledger.tenant_headers_hydrated',
        `Hydrated ${headers.length} tenant-context header(s) into PersonaObjectLedger.`,
        {
          assignmentId,
          observed: headers.length,
          count: headers.length,
          headerNames: [...new Set(headers.map(h => h.headerName))].sort(),
        },
      )
    } catch {
      /* ignore if closed */
    }
  }
}

/** Open the session, drive it with `source`, and ALWAYS close + drain the graph's scope (both modes). */
export async function runRunSession<R>(
  graph: LiveRunGraph,
  run: Run,
  source: TurnSource<R>,
): Promise<R> {
  let session: RunSession | null = null
  try {
    session = openRunSession(graph, source.prepare(graph, run), source)
    refuseUnhealthyPreflight(session)
    // Attach mode: the attached container's declared healthcheck seeds Turn 0's boot mount probe and its forks.
    await seedAttachBootFacts({
      runId: run.id,
      primaryOrigin: session.primaryOrigin,
      labBooted: peekSharedLabRunner()?.oobPeerTopologyFor(run.id) !== undefined,
      deadlineMs: session.deadlineMs,
      signal: graph.signal,
      execFor: signal => createLabDbExecutor(runtimeConfigEnv(), signal),
      event: (kind, message, detail) => graph.storage.event(run.id, kind, message, detail),
    })
    return await source.drive(session)
  } finally {
    if (session) await session.dispose()
    else await graph.scope.drainAndDispose()
  }
}

/**
 * `$0` pre-LLM preflight refusal (both turn sources): an unhealthy target is never driven, so no send and no LLM turn
 * is spent. Records the structured `run.preflight.failed` event, then throws the coded refusal that fails the run.
 */
function refuseUnhealthyPreflight(session: RunSession): void {
  const h = session.preflight
  if (h.kind === 'healthy') return
  const message = renderPreflightRefusal(h)
  session.graph.storage.event(session.run.id, 'run.preflight.failed', message, {
    assignmentId: session.assignment.id,
    code: h.code,
    origins: h.origins.map(o => o.origin),
    llmSpendUsd: 0,
  })
  throw new Error(message)
}

/** The persisted C10 fingerprint + C47 attribution of one Phase-0 hop; `null` when this run never persisted it. */
function phase0HopAttestationOf(
  storage: LiveRunGraph['storage'],
  runId: string,
  exchangeId: string,
): {
  credentialFingerprint: string | null
  authGeneration: number | null
  wireSeq: number | null
} | null {
  let row: ReturnType<LiveRunGraph['storage']['getExchange']>
  try {
    row = storage.getExchange(runId, exchangeId)
  } catch (err) {
    // Only the store's own not-found refusal means "unattested"; every other storage failure surfaces.
    if (err instanceof Error && err.message === 'Broker exchange not found.') return null
    throw err
  }
  const { credentialFingerprint, authGeneration, wireSeq } = row
  return { credentialFingerprint, authGeneration, wireSeq }
}
