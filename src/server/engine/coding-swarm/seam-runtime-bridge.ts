/**
 * Production `V9Option7ExecutionSeam -> KovoScanRuntime` bridge (C38 W3): binds the six host-owned capability ports
 * a `KovoEngine` drives to the SAME live run-session primitives the default swarm uses — never a second copy:
 *
 *   - `broker.send`      -> `seam.v9Transport` (the run's request broker + `graph.originBudgetBreaker` + approval
 *                           grant). Broker refusals surface as a structured `{ ok: false, error }` refusal error
 *                           (`BROKER_DENIED` / `BROKER_CIRCUIT_OPEN` / ...); the bridge owns no breaker of its own.
 *                           Unconfigured personas fail closed (`UNKNOWN_PERSONA`) before any wire write; only the
 *                           shared unauthenticated aliases (`persona-aliases.ts`) canonicalise to `anonymous`.
 *   - `kernel.runProofScript` -> `CodingProveHost` whose HTTP rides the same broker transport SINGLE-HOP
 *                           (`followRedirects: false`, so a recorded exchange never pairs hop-1's request with a
 *                           followed hop's response) and whose exchanges land in the run fact log; a 2-round
 *                           confirmation persists as a host receipt (fail closed when the sink refuses it).
 *                           The kernel port (`seam-kernel-port.ts`) carries host custody stamps, live role-denial
 *                           premises and rejected-round leads. `kernel.runExploreScript` rides the same send; only an
 *                           explore hop may opt into `followRedirects` (default `false`), a proof hop never does.
 *   - responses          -> the agent wire view: the transport's raw capture with only Kovo's broker-injected persona
 *                           secrets exact-scrubbed (`projectExactScrubbedWireView`), so target-returned CSRF tokens,
 *                           JWTs, reset tokens and cookies stay readable; persisted surfaces keep heuristic redaction.
 *   - `transcript`       -> `createV9DurableTranscriptWriter(seam.transcript)` (`agent-sessions/<sessionId>.sqlite`);
 *                           every committed assistant turn also reaches `seam.onTurn` (live `turnsUsed`).
 *   - `sandbox`          -> `seam.swarmRuntime.workerShellPool` leases (`<assignmentId>-shell-<slot>` sessions),
 *                           `execBash` forwarded to the worker session's `shellExec` (`docker-proxy EXEC=0` safe);
 *                           `workspaces` runs each swarm worker over those leases and, once it needs private state, in ONE
 *                           dedicated container with its scratch at `/kovo-scratch` (`seam-workspace.ts`).
 *   - `repo`             -> jailed `readSlice` / `listFiles` (`seam-repo-port.ts`).
 *   - `surface`          -> `seam-surface.ts`: live wire templates + role denials, and the `$0` repo topology
 *                           digest seeded into the read-only run-shared `/kovo-shared` plane (the app projector's
 *                           SAME walker + writer).
 *   - `surfaceLedger`    -> the run's ONE `RunSurfaceLedger`: the engine's `RunSurfaceAdapter` records operations and
 *                           answers, this bridge every settled proof verdict; restored from the run's checkpoint row at
 *                           open and saved back at `close()` (`seam-surface-checkpoint.ts`).
 *
 * Every per-run map / set / timer is released by `close()` (idempotent); while the run is live its counters and
 * refusals are checkpointed to run events (`seam-counters-checkpoint.ts`) so a killed run keeps them.
 */
import { wireTemplateIdentity } from '../../core/coverage/obligation-priority.ts'
import { RunSurfaceLedger } from '../../core/coverage/run-surface-ledger.ts'
import type {
  KovoEngineConfig,
  KovoScanRuntime,
  RuntimeTranscriptPort,
  RuntimeTemplateProvenance,
  RuntimeWireTemplate,
} from '../../core/ports/kovo-scan-runtime.ts'
import { type CapturedWireFrame, isSeamCounter } from '../../core/ports/run-graph.ts'
import type { RuntimeConcreteGet } from '../../core/ports/runtime-concrete-get.ts'
import { TURN_ERROR_REASON_MAX_CHARS } from '../../run-safety-budgets.ts'
import {
  lookupRunTokenTelemetry,
  runLlmTelemetryCounters,
} from '../../runtime/llm/token-telemetry.ts'
import type { V9Option7ExecutionSeam, V9Option7RunRef } from '../index.ts'
import type { TranscriptDurability } from '../live-transcript-writer.ts'
import { mainPartMoney } from '../llm-spend-ledger.ts'
import {
  COUNTERS_CHECKPOINT_EVENT,
  COUNTERS_CHECKPOINT_INTERVAL_MS,
  createCountersCheckpoint,
} from './seam-counters-checkpoint.ts'
import { ForkWaitStalls } from './fork-wait-stalls.ts'
import { createRouteHopTap, type RouteHopTap } from './swarm-hop-tap.ts'
import { seamHostFactsOf, type SwarmHostFacts } from './swarm-host-facts.ts'
import { createSeamRepoPort } from './seam-repo-port.ts'
import { createSeamSurface, PLANE_PERSONAS_FILE, publishPlanePersonas } from './seam-surface.ts'
import { clipHidden, hiddenText, hideSecrets } from '../../core/redact/hidden-text.ts'
import type { NamedSecret } from '../../redact.ts'
import type { SavedResults } from '../../observability/loop-end.ts'
import { openLoopTimeline, type LoopTimeline } from '../../observability/loop-timeline.ts'
import {
  openTurn0Timeline,
  PLAIN_STEP,
  type Turn0Timeline,
} from '../../observability/turn0-timeline.ts'
import { createSeamLlmPort } from './seam-llm-port.ts'
import type { SeamBrokerRefusalCode } from './broker-refusal.ts'
import {
  readSurfaceCheckpoint,
  untestedIn,
  writeSurfaceCheckpoint,
} from './seam-surface-checkpoint.ts'
import { vaultAuthRedirectTargets } from '../../boundary/auth/vault-auth-custody-facts.ts'
import { signInMountsOf } from '../../core/http/prg-write-redirect.ts'
import { seedAuthCustodyRoutes } from './mounted-source-spelling.ts'
import { recordProveVerdict } from './seam-surface-adapter.ts'
import {
  assertNever,
  horizonEngineBounds,
  resolveCodingSwarmSeamContract,
  resolveRunWorkspacePort,
  seamContractCounters,
  type RunTimeHorizon,
} from './seam-contracts.ts'
import type { MinimalSwarmRuntime, SwarmLlmPort } from './worker-loop.ts'
import { createFindingPlaceReader } from './finding-place.ts'
import {
  createSeamKernelPort,
  type KernelBindings,
  type RelabelVerdict,
  type SeamKernelPort,
} from './seam-kernel-port.ts'
import { createConfirmedDuplicateTracker } from './seam-confirmed-duplicates.ts'
import { createConfirmedEscalation } from './seam-confirmed-escalation.ts'
import {
  bindSeamWorkspace,
  createSeamSend,
  createSeamTranscript,
  disposeSeamWorkspace,
  openSeamTranscriptWriter,
  resolveAllowedOrigins,
  resolvePersonas,
  seamWorkspaceFields,
  type SeamBridgeState,
  type SeamSwarmPersona,
} from './seam-runtime-assembly.ts'

export type { SeamBrokerRefusalCode }

export interface SeamCodingSwarmRuntime extends KovoScanRuntime, SwarmHostFacts, KernelBindings {
  readonly runId: string
  readonly allowedOrigins: readonly string[]
  readonly personas: readonly SeamSwarmPersona[]
  /** Every agent hop of the seam send, scrubbed, as it lands (`swarm-hop-tap.ts`). */
  readonly hopTap: RouteHopTap
  readonly recordProofAttempt: MinimalSwarmRuntime['recordProofAttempt']
  readonly transcript: RuntimeTranscriptPort
  /** The run's live turn driver as the swarm LLM port (`null`: the engine fails the run closed). */
  readonly llm: SwarmLlmPort | null
  readonly kernel: SeamKernelPort
  readonly repo: NonNullable<KovoScanRuntime['repo']> & {
    listFiles(prefix?: string): Promise<readonly string[]>
  }
  /** One workspace per swarm worker (`host_only` iff the `RunWorkspacePort` is `unavailable`). */
  readonly workspaces: MinimalSwarmRuntime['workspaces']
  /** The run's persistent scratch root (workspaces + host-only worker scratch land under it). */
  readonly runScratchDir: string | null
  readonly timeline: Turn0Timeline
  readonly loopTimeline: LoopTimeline
}

/** Measured bridge state projected into the run's completion contract (never estimated). */
export interface SeamBridgeSnapshot {
  readonly turnsExecuted: number
  /** Transcript rows SQLite acknowledged (`transcriptDurability.committed`), never the enqueue count. */
  readonly durableTranscriptTurns: number
  /** Recorded / committed / dropped rows + first failure: the completion contract demands `committed === recorded`. */
  readonly transcriptDurability: TranscriptDurability
  readonly originsVisited: readonly string[]
  readonly originsQuarantined: readonly string[]
  readonly originsUncovered: readonly string[]
  readonly brokerRefusals: Readonly<Record<string, number>>
  readonly counters: Readonly<Record<string, number>>
  /** Surface-ledger counts at snapshot time (the full ledger rides the checkpoint row into the run report). */
  readonly coverage: { readonly operations: number; readonly unsent: number }
}

export interface SeamRuntimeBridge {
  readonly runtime: SeamCodingSwarmRuntime
  readonly config: KovoEngineConfig
  snapshot(): SeamBridgeSnapshot
  /** Commit pending turns, close the durable transcript, abort sandbox turns, release per-run state (idempotent). */
  close(): Promise<SeamBridgeSnapshot>
}

const positive = (v: number | undefined): number | undefined =>
  typeof v === 'number' && Number.isFinite(v) && v > 0 ? v : undefined

/** `captured` outranks everything, `placeholder` nothing. */
const outranks = (a: RuntimeTemplateProvenance, b: RuntimeTemplateProvenance): boolean =>
  a !== b && (a === 'captured' || b === 'placeholder')

/** One row per key in first-seen order; a later row replaces it only with a stronger provenance (`captured` wins). */
function strongestByKey<T extends RuntimeWireTemplate>(
  rows: readonly T[],
  keyOf: (t: T) => string,
): T[] {
  const out = new Map<string, T>()
  for (const t of rows) {
    const key = keyOf(t)
    const held = out.get(key)
    if (held === undefined || outranks(t.provenance, held.provenance)) out.set(key, t)
  }
  return [...out.values()]
}

/** Host-held templates (catalog first, then `routes`), de-duplicated by `wireTemplateIdentity`, strongest provenance. */
function seamTemplates(
  catalog: V9Option7ExecutionSeam['wireCatalog'],
  allowedOrigins: readonly string[],
  routes: NonNullable<V9Option7ExecutionSeam['routes']>,
): RuntimeWireTemplate[] {
  const captured = catalog ? catalog.topTemplates(catalog.size, allowedOrigins) : []
  const rows: RuntimeWireTemplate[] = [
    ...captured.map(t => ({
      method: t.method,
      pathTemplate: t.pathTemplate,
      ...(t.operationKey ? { opId: t.operationKey } : {}),
      provenance: 'captured' as const,
    })),
    ...routes.map(r => ({
      method: r.method,
      pathTemplate: r.pathTemplate,
      provenance: r.provenance,
    })),
  ]
  return strongestByKey(rows, wireTemplateIdentity)
}

function createSeamVaultPort(
  st: SeamBridgeState,
  allowedOrigins: readonly string[],
): KovoScanRuntime['vault'] {
  return {
    listTemplates(limit) {
      const out = seamTemplates(st.seam.wireCatalog, allowedOrigins, st.seam.routes ?? [])
      return limit !== undefined && limit >= 0 ? out.slice(0, limit) : out
    },
    listConcreteGets() {
      const catalog = st.seam.wireCatalog
      if (!catalog) {
        st.bump('vault.concrete_gets_unbound') // no Plane-1 vault bound: reported, never guessed
        return []
      }
      return concreteGetsOf(
        catalog.vault.listReplayable({ method: 'GET' }),
        allowedOrigins,
        st.bump,
      )
    },
    roleDenialCount() {
      // The run's live role-denial ledger (hosted-adapter parity); a seam without one reports it, never guesses.
      const ledger = st.seam.swarmRuntime?.liveRoleDenialLedger
      if (ledger) return ledger.pairsRecorded
      st.bump('vault.role_denial_ledger_unbound')
      return 0
    },
  }
}

/**
 * Vault-attested concrete GETs (`CapturedWireFrame.pathAndQuery` of replayable frames, path untruncated) on the run's
 * in-scope origins, de-duplicated by origin + concrete path, in capture order. A concrete URL is replay-safe only when
 * the vault attests a 2xx READ of it: a URL every capture of which answered 3xx is a GET that acted and redirected
 * (an invite / confirm / approve / magic-link handler, or an auth bounce for the capturing persona) and replaying it as
 * every persona could change target state or persona identity, so it is never listed (counted, never guessed).
 */
function concreteGetsOf(
  frames: readonly CapturedWireFrame[],
  allowedOrigins: readonly string[],
  bump: (name: string, delta?: number) => void,
): RuntimeConcreteGet[] {
  const inScope = new Set(allowedOrigins.map(o => o.toLowerCase()))
  const byKey = new Map<string, { get: RuntimeConcreteGet; read2xx: boolean }>()
  for (const f of frames) {
    if (f.method !== 'GET' || f.pathTruncated || !inScope.has(f.origin)) continue
    const key = `${f.origin} ${f.pathAndQuery}`
    const read2xx = f.status >= 200 && f.status < 300
    const seen = byKey.get(key)
    if (seen) {
      seen.read2xx ||= read2xx
      continue
    }
    const get: RuntimeConcreteGet = {
      method: 'GET',
      origin: f.origin,
      pathAndQuery: f.pathAndQuery,
      pathTemplate: f.pathTemplate,
    }
    byKey.set(key, { get, read2xx })
  }
  const out: RuntimeConcreteGet[] = []
  let redirectOnly = 0
  for (const { get, read2xx } of byKey.values()) {
    if (read2xx) out.push(get)
    else redirectOnly += 1
  }
  if (redirectOnly > 0) bump('vault.concrete_gets_redirect_only_excluded', redirectOnly)
  return out
}

function resolveEngineConfig(
  seam: V9Option7ExecutionSeam,
  runId: string,
  target: string,
  horizon: RunTimeHorizon,
): KovoEngineConfig {
  const stored = seam.storage.run(runId)
  // No operator budget configured => the engine is bounded by the run deadline / broker run-limit checks only. No
  // wall-clock-derived turn ceiling either: the operator's `budgetUsd` + the deadline `AbortSignal` bound the run.
  const budgetUsd = positive(stored.budgetUsd) ?? Number.POSITIVE_INFINITY
  const topology = seam.concurrencyTopology
  // `--focus-report` rides the run's stamped `--report` intake (never benchmark-eligible): its plane doc reaches the engine.
  const report = seam.swarmRuntime?.externalReport ?? null
  // Dev-only `--focus-endpoint` rides its stamped intake (never benchmark-eligible) into the Root's Turn-0 brief.
  const focusEndpoints = seam.swarmRuntime?.focusEndpoints ?? []
  // Assigned ONTO the fresh bounds: the horizon's `deadlineMs` stays a live (stall-credited) read the stop gate re-reads.
  return Object.assign(horizonEngineBounds(horizon, seam), {
    target,
    budgetUsd,
    ...(topology ? { concurrencyTopology: topology } : {}),
    ...(report?.focusReport ? { focusReport: { sharedDoc: report.sharedDoc } } : {}),
    ...(focusEndpoints.length > 0 ? { focusEndpoints } : {}),
  })
}

/** Run event carrying the run's 20 canonical LLM telemetry counters, written once at bridge `close()`. */
const LLM_TELEMETRY_FLUSH_EVENT = 'v9.option7.llm_telemetry'

/**
 * Close-time durable flush of the run's provider telemetry into `kovo.sqlite` (a run event), read BEFORE run disposers
 * purge it. A run with no recorded telemetry flushes an explicit `unavailable` record, never zero-filled counters; a
 * failed write is counted on the bridge counters, never swallowed.
 */
function flushLlmTelemetry(st: SeamBridgeState): void {
  const lookup = lookupRunTokenTelemetry(st.runId)
  const detail =
    lookup.kind === 'measured'
      ? { kind: lookup.kind, counters: runLlmTelemetryCounters(lookup.summary) }
      : { kind: lookup.kind, reason: lookup.reason }
  try {
    st.seam.storage.event(
      st.runId,
      LLM_TELEMETRY_FLUSH_EVENT,
      `LLM telemetry (${lookup.kind}).`,
      detail,
    )
    st.bump(`telemetry.llm_flush_${lookup.kind}`)
  } catch {
    st.bump('telemetry.llm_flush_failed')
  }
}

/** Fail fast on a seam that cannot back the production ports (no silent `deterministic-no-llm`-style fallback). */
function assertSeamCapabilities(seam: V9Option7ExecutionSeam, runId: string): void {
  const missing = [
    seam.v9Transport ? null : 'v9Transport',
    seam.swarmRuntime?.factLog ? null : 'swarmRuntime.factLog',
  ].filter((m): m is string => m !== null)
  if (missing.length > 0) {
    throw new Error(`coding-swarm seam bridge: run ${runId} seam lacks ${missing.join(', ')}.`)
  }
}

/**
 * The run's one surface ledger. A resumed run (`--resume-run`, or a `budget_paused` run re-opened) reads its checkpoint
 * back; one that fails validation is counted and leaves the ledger empty, and a seam without a store says so.
 */
function openSurfaceLedger({ seam, bump }: SeamBridgeState): RunSurfaceLedger {
  const ledger = new RunSurfaceLedger()
  const { frontierStore } = seam
  if (frontierStore.kind === 'unbound') {
    bump('surface.checkpoint_unbound')
    return ledger
  }
  const prior = readSurfaceCheckpoint(frontierStore.options)
  switch (prior.kind) {
    case 'absent':
      return ledger
    case 'invalid':
      bump('surface.checkpoint_invalid')
      return ledger
    case 'loaded':
      ledger.restore(prior.surface)
      bump('surface.checkpoint_operations_resumed', prior.surface.operations.length)
      return ledger
    default:
      return assertNever(prior, 'SurfaceCheckpointRead')
  }
}

/** Close-time hand-off: the ledger onto the run's durable store, BEFORE `closeRunSession` reads it. */
function saveSurfaceCheckpoint(
  st: SeamBridgeState,
  ledger: RunSurfaceLedger,
  secrets: () => readonly NamedSecret[],
): SavedResults {
  const { frontierStore } = st.seam
  if (frontierStore.kind === 'unbound') return { kind: 'unbound' }
  try {
    const surface = ledger.snapshot()
    writeSurfaceCheckpoint(frontierStore.options, surface)
    st.bump('surface.checkpoint_saved')
    return { kind: 'saved', untestedCount: untestedIn(surface).length }
  } catch (err) {
    // Surfaced, never silent: the report then summarizes the run without this session's ledger.
    st.bump('surface.checkpoint_failed')
    const text = err instanceof Error ? err.message : String(err)
    const why = clipHidden(hideSecrets(text, secrets()), TURN_ERROR_REASON_MAX_CHARS)
    st.seam.storage.event(
      st.runId,
      'v9.option7.surface_checkpoint_failed',
      hiddenText`Surface ledger could not be persisted: ${why}`,
      { errorName: err instanceof Error ? err.name : typeof err },
    )
    return { kind: 'failed', error: err }
  }
}

/** The bridge state as the kernel port reads it: a bound fork universe credits its checkout waits to `waits`. */
function withForkWaits(st: SeamBridgeState, waits: ForkWaitStalls): SeamBridgeState {
  const universe = st.seam.v9ForkUniverse
  if (universe?.kind !== 'bound') return st // `?.`: an untyped (cast) seam may omit it
  // Delegates to the live seam, so its getters (a moving deadline) stay live.
  const seam: V9Option7ExecutionSeam = Object.create(st.seam, {
    v9ForkUniverse: { value: waits.metered(universe), enumerable: true },
  })
  return { ...st, seam }
}

/** Build the production `KovoScanRuntime` (+ engine config) for one run over its live execution seam. */
export function buildCodingSwarmRuntimeFromSeam(
  seam: V9Option7ExecutionSeam,
  run: V9Option7RunRef,
): SeamRuntimeBridge {
  assertSeamCapabilities(seam, run.id)
  const allowedOrigins = resolveAllowedOrigins(seam, run.id)
  const contract = resolveCodingSwarmSeamContract(seam, allowedOrigins[0]!)
  const config = resolveEngineConfig(seam, run.id, contract.liveBaseUrl, contract.horizon)
  const counters = new Map<string, number>()
  const refusals = new Map<string, number>()
  const checkpoint = createCountersCheckpoint({
    runtime: seam.hostRuntime,
    intervalMs: COUNTERS_CHECKPOINT_INTERVAL_MS,
    counters,
    refusals,
    emit: (msg, detail) =>
      seam.storage.event(run.id, COUNTERS_CHECKPOINT_EVENT, msg, { ...detail }),
  })
  const st: SeamBridgeState = {
    runId: run.id,
    seam,
    counters,
    refusals,
    visited: new Set(),
    bump: (name, delta = 1) => {
      counters.set(name, (counters.get(name) ?? 0) + delta)
      checkpoint.observe(name)
      // A registered seam edge (EP-PROBE-ISO E5-E11 from the prove host) also reaches the run's `RunGraph.trace`
      // through the seam event sink (`live-adapters.ts` counts every `isSeamCounter` event kind once).
      if (isSeamCounter(name)) seam.onEvent?.(name, 'Seam edge counted.', { delta })
    },
  }
  for (const name of seamContractCounters(contract)) st.bump(name)
  // The live seam's ONE stall-credited horizon reaches the engine config (stop gate, Root runway, pool) as a live read.
  st.bump(`coding_swarm.horizon.${seam.horizon ? 'stall_credit_bound' : 'stall_credit_unbound'}`)
  const personas = resolvePersonas(seam)
  const writer = openSeamTranscriptWriter(seam, run.id) // throws without a transcript binding
  const transcriptFile = seam.transcript!.sessionId
  const loopTimeline = openLoopTimeline(seam.storage, run.id, transcriptFile, seam.hostRuntime)
  const transcript = createSeamTranscript(st, writer, loopTimeline)
  const surfaceLedger = openSurfaceLedger(st)
  const personaIds = new Set(personas.prove.map(p => p.id))
  const hopTap = createRouteHopTap(st.bump)
  const { send, proveSend, servedIdParamsOf, newCredentialLinks } = createSeamSend(
    st,
    personaIds,
    (hop, sent) => hopTap.record(hop, sent),
    seam.v9Transport!,
  )
  // Read per write: a mount is often sighted only after the run's first requests.
  const mountsOn = (origin: string) => signInMountsOf(surfaceLedger.observedMounts())(origin)
  const unlink = hopTap.subscribe(() => {
    for (const link of newCredentialLinks(mountsOn)) {
      surfaceLedger.recordCredentialLink(link)
      st.bump('surface.credential_links')
    }
  })
  const runScratchDir = seam.swarmRuntime?.runScratchDir ?? null
  const { repoRoot } = contract.repo
  const vault = createSeamVaultPort(st, allowedOrigins)
  const hostFacts = seamHostFactsOf(seam, contract.liveBaseUrl)
  const timeline = openTurn0Timeline(
    seam.storage,
    run.id,
    runScratchDir,
    text => hideSecrets(text, hostFacts.vaultSecrets()),
    seam.hostRuntime,
  )
  const surface = createSeamSurface({
    timeline,
    repoRoot,
    origins: [allowedOrigins[0]!, ...allowedOrigins.slice(1)],
    listTemplates: vault.listTemplates,
    rolePairs: () => seam.swarmRuntime?.liveRoleDenialLedger?.pairs() ?? [],
    bump: st.bump,
    externalReport: seam.swarmRuntime?.externalReport ?? null, // operator `--report` (never benchmark-eligible)
    seedManifest: seam.swarmRuntime?.seedManifest ?? null, // verified `--seed-manifest` -> seed-manifest.json
    runtimeSpecRows: seam.swarmRuntime?.runtimeSpecRows ?? [], // project spec ops -> openapi-routes.jsonl
  })
  let planeDir: string | null = null
  const workspace = bindSeamWorkspace(
    st,
    resolveRunWorkspacePort(seam.swarmRuntime),
    async (sharedDir, signal) => {
      planeDir = sharedDir
      // every run: the `kovo.personas` views (sanitized labels)
      timeline.workspace.trace({
        ...PLAIN_STEP,
        atom: { kind: 'persona_list_published' },
        run: () => publishPlanePersonas(sharedDir, personas.prove, hostFacts.exploreCustody),
        succeeded: () => ({
          kind: 'persona_list_published',
          files: timeline.files(sharedDir, [PLANE_PERSONAS_FILE]),
        }),
      })
      await surface.seedSharedPlane(sharedDir, signal) // resolves once code-graph.md is on the plane
    },
    timeline,
  )
  const factLog = seam.swarmRuntime!.factLog!
  st.bump(
    'surface.auth_custody_routes_seeded',
    seedAuthCustodyRoutes(
      surfaceLedger,
      factLog.authCustody(),
      vaultAuthRedirectTargets(seam.swarmRuntime?.personas ?? new Map()),
      allowedOrigins,
    ),
  )
  // A re-proof of an already-confirmed finding row carries the `duplicate_of_confirmed` host fact (never refused).
  const duplicates = createConfirmedDuplicateTracker(st.bump)
  // `--parent-receipt` preflight + raw post-confirm escalation facts on every confirmed proof (host reads only).
  const escalation = createConfirmedEscalation({
    bump: st.bump,
    roleDenials: () => surface.port.read()?.roleDenials ?? [],
    operations: () => surfaceLedger.snapshot().operations,
    runway: () => {
      const { deadlineMs } = config
      const money = runtime.telemetry.mainPartMoney()
      return {
        spendUsd: runtime.telemetry.spendUsd(),
        budgetUsd: Number.isFinite(config.budgetUsd) ? config.budgetUsd : null,
        leftUsd: money.kind === 'limited' ? money.leftUsd : null,
        elapsedSec: Math.round(runtime.telemetry.elapsedSec()),
        remainingSec:
          deadlineMs === undefined
            ? null
            : Math.max(0, Math.round((deadlineMs - seam.hostRuntime.wallNow()) / 1000)),
      }
    },
    responseBodyOf: id => factLog.getExchange(id)?.rawResponseBody ?? null,
  })
  const forkWaits = new ForkWaitStalls(st.bump)
  let relabel: RelabelVerdict = verdict => verdict
  const runtime: SeamCodingSwarmRuntime = {
    hostRuntime: seam.hostRuntime,
    runId: run.id,
    allowedOrigins,
    personas: personas.summaries,
    broker: { send, factLogCount: () => factLog.size },
    hopTap,
    forkWaits,
    relabelVerdicts: by => void (relabel = by),
    recordProofAttempt: end => seam.storage.recordProofAttempt(run.id, end),
    timeline,
    loopTimeline,
    kernel: forkWaits.observeKernel(
      escalation.observeKernel(
        duplicates.observeKernel(
          createSeamKernelPort(
            withForkWaits(st, forkWaits),
            proveSend,
            allowedOrigins,
            personas.prove,
            (outcome, probeExchangeId) =>
              recordProveVerdict(
                { ledger: surfaceLedger, factLog, servedIdParamsOf, bump: st.bump },
                outcome,
                probeExchangeId,
              ),
            createFindingPlaceReader({
              ledger: surfaceLedger,
              repoRoot,
              mountedRepos: seam.swarmRuntime?.mountedRepos ?? [],
              planeDir: () => planeDir,
              bump: st.bump,
            }),
            {
              kind: 'bound',
              held: () => seam.routes ?? [],
            },
            (request, formPairs) => surfaceLedger.identityOf(request, formPairs),
            verdict => relabel(verdict),
          ),
        ),
      ),
    ),
    surfaceLedger,
    vault,
    surface: surface.port,
    repo: createSeamRepoPort(repoRoot),
    ...seamWorkspaceFields(workspace),
    ...hostFacts,
    runScratchDir,
    llm: seam.v9Llm ? createSeamLlmPort(seam.v9Llm, st.bump) : null,
    transcript: transcript.port,
    telemetry: {
      recordCounter: (name, delta = 1) => st.bump(name, delta),
      recordEvent: (kind, message, detail) => {
        try {
          seam.storage.event(run.id, kind, message, { ...detail })
        } catch {
          st.bump('telemetry.event_write_failed') // surfaced on the run counters, never thrown into the engine
        }
      },
      spendUsd: () => Math.max(seam.getMetrics().costUsd, seam.storage.run(run.id).spentUsd ?? 0),
      mainPartMoney: () => {
        const { budgetUsd = 0, spentUsd = 0, reservedUsd = 0 } = seam.storage.run(run.id)
        return mainPartMoney(run.id, { budgetUsd, spentUsd, reservedUsd })
      },
      elapsedSec: () => seam.getMetrics().elapsedMs / 1000,
    },
  }
  const snapshot = (): SeamBridgeSnapshot => {
    const visited = [...st.visited].sort()
    const breaker = seam.swarmRuntime?.hostBreaker ?? null
    const surface = surfaceLedger.snapshot()
    const { operations } = surface
    const unsent = untestedIn(surface).length
    const transcriptDurability = transcript.durability()
    return {
      turnsExecuted: transcript.turnsExecuted(),
      durableTranscriptTurns: transcriptDurability.committed,
      transcriptDurability,
      originsVisited: visited,
      originsQuarantined: breaker ? allowedOrigins.filter(o => breaker.check(o).quarantined) : [],
      originsUncovered: allowedOrigins.filter(o => !st.visited.has(o)),
      brokerRefusals: Object.fromEntries(st.refusals),
      counters: Object.fromEntries([...counters].sort(([a], [b]) => a.localeCompare(b))),
      coverage: { operations: operations.length, unsent },
    }
  }
  let closing: Promise<SeamBridgeSnapshot> | null = null
  checkpoint.start()
  const close = (): Promise<SeamBridgeSnapshot> =>
    (closing ??= (async () => {
      // In-flight proofs settle (FindingSink confirm, verdict + ledger taps) BEFORE the final snapshot / report.
      // A failed drain (a proof capsule broke a contract) fails the close, but never costs the teardown behind it.
      const [drained] = await Promise.allSettled([runtime.kernel.drainProofs()])
      checkpoint.dispose() // the terminal event reports the final counters; no timer outlives the bridge
      // Transcript first: pending turns are committed before a slow container shutdown can hit the SIGTERM deadline.
      try {
        await transcript.close()
      } finally {
        // Durable run facts before any teardown join: a slow join (or a SIGTERM during it) never costs them.
        loopTimeline.end.results(() =>
          saveSurfaceCheckpoint(st, surfaceLedger, hostFacts.vaultSecrets),
        )
        flushLlmTelemetry(st)
        await surface.drainCodeGraph() // aborts, then joins: no code-graph build writes into a plane being cleaned
        await disposeSeamWorkspace(workspace)
      }
      const final = snapshot()
      unlink()
      surfaceLedger.dispose()
      duplicates.dispose()
      escalation.dispose()
      counters.clear()
      st.refusals.clear()
      st.visited.clear()
      if (drained.status === 'rejected') throw drained.reason
      return final
    })())
  return { runtime, config, snapshot, close }
}

/** Secret-free, bounded failure message for run events (registered `TURN_ERROR_REASON_MAX_CHARS`). */
export function seamFailureMessage(err: unknown): string {
  return (err instanceof Error ? err.message : String(err)).slice(0, TURN_ERROR_REASON_MAX_CHARS)
}
