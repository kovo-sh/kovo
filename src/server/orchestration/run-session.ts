/**
 * Council 15 C15-2A shared `RunSession`: ONE bootstrap + ONE close for BOTH `agentic` and `--no-llm` runs.
 *
 * `openRunSession(graph, run, source)` runs the exact same session bootstrap for every mode over the composition-root
 * `RunGraph` (`app/compose/compose-run.ts:composeRun`): worker assignment + live claim, persona sessions/clones +
 * principal custody, grid principals, grant, prior-quarantine breaker seeding, wire
 * catalog world state, coverage ledger, the run's ONE `FindingSink`, Phase-0 routes, SDL operations
 * and the ONE `SessionStaticSurface` (`session-static-surface.ts`: workspace scope, route IR, policy
 * model, disk SDL operations, sink hypotheses). The mode is ONLY the `TurnSource`: `createLlmTurnSource` (live Option 7
 * engine) or `createNullTurnSource` (`$0`-LLM matrix sweep + host confirmation kernel). `RunSession.close` settles
 * the worker, coverage, seeded steps and run status for both, and `runRunSession` always drains `graph.scope`.
 */
import { isLabProject } from '../../domain/project-inputs.ts'
import { defineContract, invariant, withContractScope } from '../core/contracts/index.ts'
import type { ProveStatementJournalPort } from '../verify/coding-prove/prove-statement-probe.ts'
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
import { assertNever } from '../../shared/run-status.ts'
import type { NamedSecret } from '../redact.ts'
import type { RunScopeDrainReport } from '../core/ports/run-graph.ts'
import { cloneWorkerPersona } from '../session-isolation.ts'
import type { Run } from '../store.ts'
import {
  bootstrapV9Routes,
  buildV9Grant,
  computeV9DeadlineMs,
  projectV9Principals,
  type LiveRunGraph,
  type LiveRunSession,
  type LiveRunSessionClose,
  type V9LiveMetrics,
  type V9PriorQuarantine,
} from '../engine/live-adapters.ts'
import { capturedWireTierCounters, sealCapturedWirePhase0 } from '../engine/captured-wire-vault.ts'
import {
  createV9CoverageLedger,
  markV9InvestigationPhase,
  reconIsolatedAlternativeOf,
  seedV9BreakerFromTransportDeadOrigins,
  v9TransportDeadOrigins,
} from '../engine/live-seam-helpers.ts'
import { LiveRoleDenialLedger } from '../engine/live-role-denial-ledger.ts'
import { resumeRunFrontierOnOpen } from './run-coverage-summary.ts'
import { requireRunSource } from './execution-grants.ts'
import { runSignInTurns } from '../boundary/browser/lab-data-turns.ts'
import { runPrimaryOriginOf, sealRunEgress } from './run-egress-seal.ts'
import { parityRunOf, withForkParity } from './run-fork-parity.ts'
import { openRunDisposableObjects } from './run-disposable-objects-seed.ts'
import {
  closeRunSession,
  holdDrainForDeadlineUnwind,
  openCloseTimeline,
  type CloseTimeline,
} from './run-session-close.ts'
import { bindLiveAttorney } from './run-session-judged.ts'
import {
  createStreamingTier2Coordinator,
  type StreamingTier2Coordinator,
} from './streaming-tier2-coordinator.ts'
import { borrowRunLabExt, type ReleaseRunLabExt } from './run-lab-ext.ts'
import { bindRunLabSensors, type RunLabSensors } from './run-lab-sensors.ts'
import { seedAttachBootFacts } from './run-attach-boot-facts.ts'
import { createConfirmedOperationLedger } from '../verify/leads/lead-admission.ts'
import { priorConfirmedOperationsOf } from './run-session-leads.ts'
import { adoptV9RunWorldState } from '../engine/run-world-state.ts'
import { phase0MountedRepos } from '../discovery/providers/phase0/repo-files.ts'
import { projectReposDir } from '../remediation/github-connector.ts'
import { buildSessionStaticSurface, type SessionStaticSurface } from './session-static-surface.ts'
import { emitLabFsSentinelAvailability } from '../runtime/lab/lab-fs-sentinel-handoff.ts'
import { peekSharedLabRunner } from '../lab-runner.ts'
import { labRunAttachScope } from '../runtime/lab/lab-fork-adapter-attach.ts'
import type { LabRunner } from '../lab-runner.ts'
import { harmlessReadsOf } from '../runtime/lab/lab-copy-answers.ts'
import { LabExtResolverMap } from '../runtime/lab/lab-ext-resolver.ts'
import type { SeamFsSentinelBinding } from '../engine/coding-swarm/seam-kernel-port.ts'
import { disposeRunCloneRestores } from '../engine/coding-swarm/fork-boot-meter.ts'
import { hardStopCappedDeadlineMs } from '../engine/coding-swarm/seam-contracts.ts'
import type { LabFsSentinelMount } from '../runtime/lab/lab-runner-types.ts'
import {
  labFsSentinelPortOf,
  type ProveDbSnapshotPort,
} from '../verify/coding-prove/prove-host-ports.ts'
import { runtimeConfigEnv } from '../core/config/index.ts'
import { textOf } from '../core/ids/lab-ids.ts'
import { createLabDbExecutor } from '../runtime/lab/db-plant-read-session.ts'
import {
  discoverKovoLabDbConnections,
  type KovoLabDbScope,
} from '../runtime/lab/lab-db-scope-kovo.ts'
import { bindLabDbSnapshotPort } from '../runtime/lab/lab-db-snapshot-binding.ts'
import { isAttachableOrigin } from '../runtime/lab/target-log-reader.ts'
import {
  OOB_DIRECT_TARGET,
  type OobTargetScope,
} from '../verify/coding-prove/oob/custody-snapshot.ts'
import { backfillVetoTranscriptFromPhase0 } from '../verify/coding-prove/live-role-denial-backfill.ts'
import {
  classifyPreflightTargetHealth,
  renderPreflightRefusal,
  type PreflightTargetHealth,
} from './preflight-target-health.ts'
import { recordRunBrowserStarts } from './run-browser-start-log.ts'
import { recordRunForkLaunches } from './run-fork-launch-log.ts'
import {
  disposeRunForksThenDrain,
  labForkDbSnapshots,
  RunLabCopy,
  runForkSourceOf,
  runForkUniverseBinding,
  startRunForkPrewarm,
} from './run-fork-prewarm.ts'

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
  readonly personas: readonly string[]
  readonly custodyPersonas: readonly string[]
  readonly approvedOrigins: readonly string[]
  readonly routes: readonly string[]
  readonly routeIrRecords: number
  readonly secrets: number
  readonly findingSinkBound: boolean
  readonly exchangeRecorder: boolean
}

export interface RunSession extends LiveRunSession {
  readonly turnSource: TurnSourceKind
  readonly closed: boolean
  /**
   * Tear down the run's forks (never rejects): the close does it before its review. `dispose` awaits the same teardown
   * and reports its faults; `onFault` is told of each one swallowed here.
   */
  readonly releaseForks: (onFault: (error: unknown) => void) => Promise<void>
  digest(): RunSessionDigest
  /** Close a session no turn source settled (resources only, run row untouched) and drain `graph.scope`. */
  dispose(): Promise<RunScopeDrainReport>
  /** C21 W1-A: the run's ONE static white-box surface (identical for every turn source). */
  readonly staticSurface: SessionStaticSurface
  /**
   * Host directory (the data dir's swept `tmp/`, never the attorney's `/workspace` mount) the Tier 2 Judged pass seals
   * the mounted repo's intake commit under, lazily when it runs: its citations resolve ONLY at that commit.
   */
  readonly intakeSnapshotParent: string
  /** `$0` pre-LLM target health (`preflight-target-health.ts`): an unhealthy run is never driven. */
  readonly preflight: PreflightTargetHealth
  /** W0-C: the run's signing key + lab sensor binding (`bound` / `unbound_lab` / `unavailable_non_lab`). */
  readonly labSensors: RunLabSensors
  /** The run's fork universe (`kovo.fork`) with its lab router's standby `prewarm` (`run-fork-prewarm.ts`). */
  readonly forkUniverse: ReturnType<typeof runForkUniverseBinding>
  readonly labCopy: RunLabCopy
  /** Aborted on close: the session-lifetime prewarms (lab DB discovery, the hot standby fork) stop with it. */
  readonly prewarmSignal: AbortSignal
  /** Ends the drain-window hold of a Phase 1 unwinding past its deadline (`holdDrainForDeadlineUnwind`). */
  readonly releaseUnwindHold: () => void
  readonly closeTimeline: CloseTimeline
  /** The run's one Tier 2 review: early reviews while the scan runs, the pass at the close. */
  readonly tier2Stream: StreamingTier2Coordinator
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
 * attachable loopback target's compose project; none -> `unavailable`. `bridgePeerIds` (the attached stack's
 * host-attested sidecars) are no database of the lab: discovery never anchors one, as the attach fork's does not.
 */
function runDbSnapshotBinding(
  runId: string,
  lab: ReturnType<NonNullable<ReturnType<typeof peekSharedLabRunner>>['oobPeerTopologyFor']>,
  origin: string,
  bridgePeerIds: ReadonlySet<string>,
  prewarmSignal: AbortSignal,
  graphScope: LiveRunGraph['scope'],
): ProveDbSnapshotPort {
  const env = runtimeConfigEnv()
  const scope: KovoLabDbScope | null =
    lab !== undefined
      ? { kind: 'kovo_lab', runId: textOf(lab.labRunId) } // the label its containers carry, also when the run adopted it
      : isAttachableOrigin(origin)
        ? { kind: 'attach_origin', runId, origin }
        : null
  if (scope === null) return { kind: 'unavailable', reason: 'run_no_lab_db' }
  const engine = createLabDbExecutor(env, prewarmSignal)
  // An aborted read stops its waiters at once, while its CLI child is still being killed: the drain outlasts the child.
  const running = new Set<Promise<string>>()
  graphScope.defer('lab-db-engine-reads', async () => void (await Promise.allSettled(running)))
  const exec: typeof engine = {
    ...engine,
    run: (argv, signal) => {
      const read = engine.run(argv, signal).finally(() => running.delete(read))
      running.add(read)
      return read
    },
  }
  return bindLabDbSnapshotPort({
    exec,
    // The gaps ride along: a gap DB has no snapshot, and every read claiming the whole lab refuses naming it.
    connections: s => discoverKovoLabDbConnections(exec, scope, s, bridgePeerIds),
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
    labRunId: lab.labRunId,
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
 * Council 2 M2: a live run's DB statement journals, read at probe time: the `kovo-db-tap` statement log of each SQL
 * dialect a started tap of the run's lab fronts (`LabRunner.statementLogsFor`), and the SQLite
 * statements the host eBPF sensor witnessed (`LabRunner.sqliteStatementLogFor`); no lab runner -> `unavailable`.
 */
export function runStatementJournalPort(
  labRunner: Pick<LabRunner, 'statementLogsFor' | 'sqliteStatementLogFor'> | undefined,
  runId: string,
): ProveStatementJournalPort {
  if (labRunner === undefined) return { kind: 'unavailable', reason: 'no_lab_runner' }
  return {
    kind: 'bound',
    journals: () => {
      const taps = labRunner
        .statementLogsFor(runId)
        .map(log => ({ kind: 'wire_tap', log }) as const)
      const log = labRunner.sqliteStatementLogFor(runId)
      return log === null ? taps : [...taps, { kind: 'host_sensor', log }]
    },
  }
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
    // The run's own pool entry, else the unscoped one; never another run's.
    const scope = graph.personaAuth.sessions.has(handle, run.id) ? run.id : undefined
    const cloned = cloneWorkerPersona(
      persona,
      assignmentId,
      (h, wid) => graph.personaAuth.cloneSession(h, wid, scope),
      h => graph.personaAuth.sessions.session(h, scope),
      run.id,
    )
    if (cloned) {
      clones.push(cloned.clone)
      const renewed = graph.personaAuth.sessions.observeRotations(scope, rotation => {
        if (rotation.handle === handle) custody.registerPersona(cloned.persona)
      })
      graph.scope.defer('persona-renewal-secrets', renewed)
    }
    personas.set(handle, cloned ? cloned.persona : persona)
  }
  // One list for the whole session, its reviews included: a login made later joins it in place.
  const secrets = mergeRunSecretsWithCustody([], personaSecrets(personas), custody)
  graph.scope.defer('run-secrets', custody.keepCurrent(secrets))
  return {
    personas,
    secrets,
    disposeClones: () => {
      for (const c of clones) c.dispose()
    },
  }
}

type RunForkTeardown = Pick<LabRunner, 'disposeAttachForks' | 'disposeBootedForks'>

/**
 * `source`'s teardowns of run `runId`, each started at most once: the run id may start again while this session still
 * reviews, and a second teardown would take the successor's forks.
 */
function forkTeardownOnceOf(source: RunForkTeardown, runId: string) {
  let attach: Promise<void> | null = null
  let booted: Promise<void> | null = null
  return {
    disposeAttachForks: () => (attach ??= (async () => source.disposeAttachForks(runId))()),
    disposeBootedForks: () => (booted ??= (async () => source.disposeBootedForks(runId))()),
  }
}

/** Where a session stands to its one close. */
type ClosePhase =
  | { readonly phase: 'open' }
  /** The synchronous part of the close is on the stack, or threw there: no tail exists to wait for. */
  | { readonly phase: 'closing' }
  /** The close goes on behind its review; `tail` ends, or fails, with it. */
  | { readonly phase: 'reviewing'; readonly tail: Promise<void> }
  /** The close was over when it returned. */
  | { readonly phase: 'closed' }

/** Open the run's ONE session over its `RunGraph`; identical for every `TurnSource` except the worker label. */
export function openRunSession(
  graph: LiveRunGraph,
  run: Run,
  source: Pick<TurnSource<unknown>, 'kind' | 'worker'>,
): RunSession {
  const { storage, trace } = graph
  const repoDir = requireRunSource(storage, run.projectId) // before the session holds anything to release
  const startedAt = graph.runtime.wallNow()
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
  const releaseLiveClaim = graph.claimLiveAssignment(assignment)
  const { personas, secrets, disposeClones } = bootstrapSessionPersonas(graph, run, assignment.id)
  const { principals } = projectV9Principals(personas)
  trace.count('seam.session.personas', principals.length)
  const primaryOrigin = runPrimaryOriginOf(run)
  // `kovo.fork`: the run's booted / adopted lab, else (`--local-lab --origin`) the attached stack itself, else the gate's
  // copies of a lab `kovo lab boot` started.
  const forkScope = labRunAttachScope(
    labRunner?.oobPeerTopologyFor(run.id) !== undefined,
    primaryOrigin,
    harmlessReadsOf(graph.capturedWireVault.listReplayable(), primaryOrigin),
  )
  const forkSource = runForkSourceOf(graph.config.forkSource, labRunner ?? null)
  const forkTeardown = forkSource === null ? null : forkTeardownOnceOf(forkSource, run.id)
  const labForks = runForkUniverseBinding(forkSource, run.id, forkScope, labForkDbSnapshots)
  // No round gets a fork before the first one answered as the live target does.
  const ofParity = { assignmentId: assignment.id, personas, secrets, grant: () => grant }
  const forkUniverse = withForkParity(labForks, parityRunOf(graph, run, primaryOrigin, ofParity))
  sealRunEgress(graph.broker, run.id, {
    authority: 'run_session',
    approvedOrigins: [primaryOrigin, ...approvedOrigins],
    ...{ personas, forkUniverse: () => forkUniverse },
  })
  // W0-C: the run's signing key + lab physical sensors (lab / attach + a bound ext host only; else typed absence).
  const labSensors = bindRunLabSensors(graph, labRunner, {
    runId: run.id,
    labBooted: labRunner?.oobPeerTopologyFor(run.id) !== undefined,
    primaryOrigin,
  })
  // P24-BS1b: run-created disposable objects; every pre-session world ID (seeds, Phase-0 wire) is baseline.
  const disposableObjects = openRunDisposableObjects({
    localLab: isLabProject(storage.project(run.projectId)),
    approvedOrigins,
    personas,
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
  // What a page of a sign-in changes in the app's data takes its turn, and is marked, from here to the session's end.
  const unbindChangeTurns = graph.personaAuth.bindRunChangeTurns(
    run.id,
    runSignInTurns({ broker: graph.broker, grant, runId: run.id }),
  )
  // Phase-0 `transport_dead` origins only: they pre-trip the breaker and drive the `$0` preflight; 401 / 403 roots stay live.
  const priorQuarantine: readonly V9PriorQuarantine[] = graph.priorQuarantine(run)
  const { originBudgetBreaker } = graph
  const sayPaused = (msg: string, detail: Record<string, string | number>) =>
    storage.event(run.id, 'host.quarantined', msg, { assignmentId: assignment.id, ...detail })
  seedV9BreakerFromTransportDeadOrigins(
    originBudgetBreaker,
    v9TransportDeadOrigins(priorQuarantine),
    approvedOrigins,
    sayPaused,
  )
  // A site the run's own first requests gave up, or finished giving up, is said here.
  for (const origin of approvedOrigins) {
    const unsaid = originBudgetBreaker.takeUnsaid(origin)
    if (unsaid) sayPaused(unsaid.message, unsaid.detail)
  }
  const wireCatalog = adoptV9RunWorldState({
    runId: run.id,
    storage,
    approvedOrigins,
    secrets,
  })
  // Phase 0 is over once the session opens: its captures stay pinned (Tier 0) against later probe churn.
  sealCapturedWirePhase0(graph.capturedWireVault)
  emitVaultTiers(graph, run.id, assignment.id, 'sealed')
  const liveRoleDenialLedger = new LiveRoleDenialLedger({
    count: name => trace.count(name),
  })
  // Phase-0 captures only ever veto: they join the same-origin transcript and never pair.
  backfillVetoTranscriptFromPhase0({
    ledger: liveRoleDenialLedger,
    frames: graph.capturedWireVault.listReplayable(),
    emit: (kind, outcome) =>
      storage.event(run.id, kind, 'Phase-0 captures joined the same-origin transcript.', outcome),
  })
  const coverage = createV9CoverageLedger(graph, run, assignment.id)
  // Tier 2: committed Tier 1 confirmations suppress the pre-close wire selector's leads on their operation.
  // A resumed run's earlier sessions confirmed theirs too: read back from committed receipts and superseded leads.
  const priorConfirmed = priorConfirmedOperationsOf(storage, run.id)
  trace.count('seam.lead.confirmed_observed', priorConfirmed.length)
  const confirmedOperations = createConfirmedOperationLedger(priorConfirmed)
  const findingSink = graph.findingSink.bind({
    assignment,
    secrets,
    observers: {
      coverage,
      metrics,
      trace,
      onConfirmedOperation: (origin, method, path, opId, vulnClass) => {
        confirmedOperations.observe(origin, method, path, opId, vulnClass)
        trace.count('seam.lead.confirmed_observed')
        tier2Stream.onConfirmedOperation()
      },
    },
  })
  const routes = bootstrapV9Routes(storage, run)
  // C21 W1-A: the ONE static white-box pass (workspace scope, route IR, policy, disk SDL).
  const statics = buildSessionStaticSurface({
    graph,
    run,
    assignmentId: assignment.id,
    repoDir,
    mountedRepos: phase0MountedRepos(projectReposDir(storage.directory, run.projectId)),
    deadlineMs,
  })
  // Lab DB discovery + introspection prewarm for the run's lifetime (overlaps the prove scripts); aborted on close.
  const dbPrewarm = new AbortController()
  const dbSnapshot = runDbSnapshotBinding(
    run.id,
    labRunner?.oobPeerTopologyFor(run.id),
    primaryOrigin,
    labRunner?.attachBridgePeersOf(run.id) ?? new Set(),
    dbPrewarm.signal,
    graph.scope,
  )
  let state: ClosePhase = { phase: 'open' }
  const close = (input: LiveRunSessionClose): void => {
    if (state.phase !== 'open') return
    state = { phase: 'closing' }
    dbPrewarm.abort()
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
    } catch (err) {
      const why = err instanceof Error ? err.name : typeof err
      console.warn(`[run-session] run ${run.id}: role-denial summary event dropped: ${why}`)
    }
    liveRoleDenialLedger.dispose()
    const tail = closeRunSession(
      session,
      input,
      () => {
        unbindChangeTurns()
        disposeClones()
      },
      releaseLiveClaim,
      (_session, reviewed, parent, released) =>
        tier2Stream.drainAndFinalize(reviewed, parent, released),
    )
    // Only a close that is over knows that it ran no review.
    if (tail === null) {
      state = { phase: 'closed' }
      tier2Stream.abandon()
    } else state = { phase: 'reviewing', tail: tail.finally(tier2Stream.abandon) }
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
    secrets,
    grant,
    disposableObjects,
    wireCatalog,
    coverage,
    findingSink,
    approvedOrigins,
    approvedCandidateOrigins,
    primaryOrigin,
    fsSentinel,
    dbSnapshot,
    planeCaptures: labSensors.planeCaptures,
    statementJournal: runStatementJournalPort(labRunner, run.id),
    labSensors,
    forkUniverse,
    labCopy: new RunLabCopy(graph.runtime.monotonicNow),
    oobTarget,
    labExtResolverMap,
    routes,
    repoDir,
    staticSurface: statics,
    intakeSnapshotParent: join(storage.directory, 'tmp', 'intake-pins'),
    confirmedOperations,
    liveRoleDenialLedger,
    turnSource: source.kind,
    preflight: classifyPreflightTargetHealth(approvedOrigins, priorQuarantine),
    prewarmSignal: dbPrewarm.signal,
    releaseUnwindHold: holdDrainForDeadlineUnwind(graph, deadlineMs),
    releaseForks: async onFault => {
      const settled = await Promise.allSettled([
        forkTeardown?.disposeAttachForks(),
        forkTeardown?.disposeBootedForks(),
      ])
      for (const s of settled) if (s.status === 'rejected') onFault(s.reason)
    },
    closeTimeline: openCloseTimeline(graph, run.id, secrets),
    get tier2Stream() {
      return tier2Stream
    },
    get closed() {
      return state.phase !== 'open'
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
      })
      switch (state.phase) {
        case 'reviewing':
          await state.tail
          break
        case 'open': // never: the close above left it
        case 'closing':
        case 'closed':
          break
        default:
          assertNever(state)
      }
      return disposeRunForksThenDrain(forkTeardown, run.id, () => graph.scope.drainAndDispose())
    },
  }
  const tier2Stream = createStreamingTier2Coordinator(session, bindLiveAttorney)
  return session
}

function digestSession(session: RunSession): RunSessionDigest {
  const custody = getOrCreatePrincipalCustodyStore(session.run.id, {
    persistDir: session.graph.storage.directory,
  })
  return {
    principals: session.principals
      .map(p => `${p.id}:${p.privilegeTier}:${p.tenantId}:${p.role}:${p.authState}`)
      .sort(),
    personas: [...session.personas.keys()].sort(),
    custodyPersonas: [...session.personas.keys()]
      .filter(h => custody.getPrincipal(h) !== null)
      .sort(),
    approvedOrigins: [...session.approvedOrigins],
    routes: session.routes.map(r => r.routeKey).sort(),
    routeIrRecords: session.staticSurface.routeIr.length,
    secrets: session.secrets.length,
    findingSinkBound: session.graph.findingSink.bound === session.findingSink,
    exchangeRecorder: typeof session.graph.exchangeRecorder.record === 'function',
  }
}

/** `diagnostic`: how much Phase 0 captures is the target's doing. */
const PHASE0_ZERO_EVICTIONS = defineContract(
  'orchestration.session.phase0_zero_evictions',
  'diagnostic',
)

/** Secret-free Plane-1 vault tier telemetry (`vault.phase0_evictions` must stay 0) at Phase-0 seal and session close. */
function emitVaultTiers(
  graph: LiveRunGraph,
  runId: string,
  assignmentId: string,
  stage: 'sealed' | 'closed',
): void {
  const counters = capturedWireTierCounters(graph.capturedWireVault)
  if (!counters) return
  const evictions = counters['vault.phase0_evictions']
  invariant(PHASE0_ZERO_EVICTIONS, evictions === 0, { evictions, closed: stage === 'closed' })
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

/**
 * Open the session, drive it with `source`, and ALWAYS close + drain the graph's scope (both modes), all of it under the
 * run's own contract scope.
 */
export function runRunSession<R>(graph: LiveRunGraph, run: Run, source: TurnSource<R>): Promise<R> {
  graph.trace.count('contract.scope.bound')
  return withContractScope(graph.contracts, () => driveRunSession(graph, run, source))
}

async function driveRunSession<R>(
  graph: LiveRunGraph,
  run: Run,
  source: TurnSource<R>,
): Promise<R> {
  let session: RunSession | null = null
  let forkPrewarm: ReturnType<typeof startRunForkPrewarm> | null = null
  let stopLaunchLog: (() => void) | null = null
  let releaseLabExt: ReleaseRunLabExt | null = null
  let forkRunId: string | null = null
  // Before the session opens: its sign-ins may need a browser too.
  const stopBrowserLog = recordRunBrowserStarts((kind, message, detail) =>
    graph.storage.event(run.id, kind, message, detail),
  )
  try {
    releaseLabExt = await borrowRunLabExt(graph, run)
    session = openRunSession(graph, source.prepare(graph, run), source)
    refuseUnhealthyPreflight(session)
    session.tier2Stream.start()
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
    // An adopted lab's forks launch under the run id it was booted with.
    const lab = peekSharedLabRunner()?.oobPeerTopologyFor(run.id)?.labRunId
    forkRunId = lab === undefined ? run.id : textOf(lab)
    stopLaunchLog = recordRunForkLaunches(forkRunId, (kind, message, detail) =>
      graph.storage.event(run.id, kind, message, detail),
    )
    // Post-seed t=0: S_0 freeze + one hot standby fork in the background (released on close).
    forkPrewarm = startRunForkPrewarm({
      runId: run.id,
      forkUniverse: session.forkUniverse,
      labCopy: session.labCopy,
      sourceKind: source.kind,
      runSignal: AbortSignal.any([graph.signal, session.prewarmSignal]),
      now: graph.runtime.monotonicNow,
      event: (kind, message, detail) => graph.storage.event(run.id, kind, message, detail),
    })
    return await source.drive(session)
  } finally {
    forkPrewarm?.stop()
    try {
      if (session) await session.dispose()
      else await graph.scope.drainAndDispose()
    } finally {
      stopBrowserLog()
      stopLaunchLog?.() // the session's teardown ended every launch
      try {
        // After the session: its close still reads the records (the sensor envelope, late proofs).
        await releaseLabExt?.()
      } finally {
        await forkPrewarm?.done
        // The run's own disposers know only `run.id`; a stopping prewarm may publish a restore until it is done.
        if (forkRunId !== null && forkRunId !== run.id) disposeRunCloneRestores(forkRunId)
      }
    }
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
