/**
 * Production `V9Option7ExecutionSeam -> KovoScanRuntime` bridge (C38 W3): binds the six host-owned capability ports
 * a `KovoEngine` drives to the SAME live run-session primitives the default swarm uses — never a second copy:
 *
 *   - `broker.send`      -> `seam.v9Transport` (the run's request broker + `graph.originBudgetBreaker` + approval
 *                           grant). Broker refusals surface as a structured `{ ok: false, error }` refusal error
 *                           (`BROKER_DENIED` / `BROKER_CIRCUIT_OPEN` / ...); the bridge owns no breaker of its own.
 *                           Unconfigured personas fail closed (`UNKNOWN_PERSONA`) before any wire write; only the
 *                           shared unauthenticated aliases (`persona-aliases.ts`) canonicalise to `anonymous`.
 *   - `kernel.prove`     -> the seam kernel port (`seam-kernel-port.ts`): single-hop kernel settlement over the run
 *                           fact log, persisted ONCE through `swarmRuntime.persistHostConfirmedReceipt` (`FindingSink`).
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
 *                           `openWorkspace` runs each swarm worker over those leases and, once it needs private state, in ONE
 *                           dedicated container with its scratch at `/kovo-scratch` (`seam-workspace.ts`).
 *   - `repo`             -> jailed `readSlice` / `listFiles` (`seam-repo-port.ts`).
 *   - `surface`          -> `seam-surface.ts`: live wire templates + role denials, and (white-box) the `$0` repo topology
 *                           digest seeded into the read-only run-shared `/kovo-shared` plane (the app projector's
 *                           SAME walker + writer).
 *   - `coverage`         -> the ONE earned-completion binding
 *                           (`runtime-coverage-binding.ts`), fed passively by every broker hop, `kernel.prove` /
 *                           proof-script verdict, `repo.readSlice` and workspace shell read; resumed from the run's
 *                           open mirrored frontier rows and mirrored back onto it at `close()` (`seam-coverage-frontier.ts`).
 *
 * Every per-run map / set / timer is released by `close()` (idempotent); while the run is live its counters and
 * refusals are checkpointed to run events (`seam-counters-checkpoint.ts`) so a killed run keeps them.
 */
import type { CoverageSummary } from '../../core/coverage/coverage-summary.ts'
import { wireTemplateIdentity } from '../../core/coverage/obligation-priority.ts'
import { indexSourceModules } from '../../core/coverage/source-map-frontier.ts'
import type {
  KovoEngineConfig,
  KovoScanRuntime,
  RuntimeTranscriptPort,
  RuntimeTemplateProvenance,
  RuntimeWireTemplate,
  RuntimeCoverageSummary,
} from '../../core/ports/kovo-scan-runtime.ts'
import { type CapturedWireFrame, isSeamCounter } from '../../core/ports/run-graph.ts'
import type { RuntimeConcreteGet } from '../../core/ports/runtime-concrete-get.ts'
import { buildRepoSourceIndex } from '../../discovery/repo-walk.ts'
import { TURN_ERROR_REASON_MAX_CHARS } from '../../run-safety-budgets.ts'
import {
  lookupRunTokenTelemetry,
  runLlmTelemetryCounters,
} from '../../runtime/llm/token-telemetry.ts'
import type { V9Option7ExecutionSeam, V9Option7RunRef } from '../index.ts'
import type { TranscriptDurability } from '../live-transcript-writer.ts'
import {
  createRuntimeCoverageBinding,
  type CoverageProjectionSeed,
  type CoverageWireSeed,
  type HostedRuntimeCoveragePort,
  type RuntimeCoverageBinding,
} from '../runtime-coverage-binding.ts'
import {
  COUNTERS_CHECKPOINT_EVENT,
  COUNTERS_CHECKPOINT_INTERVAL_MS,
  createCountersCheckpoint,
} from './seam-counters-checkpoint.ts'
import { createRouteHopTap, type RouteHopTap } from './swarm-hop-tap.ts'
import { seamHostFactsOf, type SwarmHostFacts } from './swarm-host-facts.ts'
import { createSeamRepoPort } from './seam-repo-port.ts'
import { createSeamSurface, publishPlanePersonas } from './seam-surface.ts'
import { createSeamLlmPort } from './seam-llm-port.ts'
import type { SeamBrokerRefusalCode } from './broker-refusal.ts'
import { mirrorCoverageToFrontier, resumeCoverageFromFrontier } from './seam-coverage-frontier.ts'
import {
  horizonEngineBounds,
  resolveCodingSwarmSeamContract,
  resolveRunWorkspacePort,
  seamContractCounters,
  targetModeRepoRoot,
  type CodingSwarmSeamContract,
  type RunTimeHorizon,
} from './seam-contracts.ts'
import type { MinimalSwarmRuntime, SwarmLlmPort } from './worker-loop.ts'
import { createSeamKernelPort, type SeamKernelPort } from './seam-kernel-port.ts'
import type { PostWorkerAdjudicator } from '../../core/ports/post-worker-adjudicator.ts'
import { createPostWorkerAdjudicator } from './post-worker-adjudicator.ts'
import { createConfirmedDuplicateTracker } from './seam-confirmed-duplicates.ts'
import { createConfirmedEscalation } from './seam-confirmed-escalation.ts'
import {
  bindSeamWorkspace,
  createSeamSend,
  createSeamTranscript,
  disposeSeamWorkspace,
  openSeamTranscriptWriter,
  resolveAllowedOrigins,
  resolvePersonaAuthPaths,
  resolvePersonas,
  seamWorkspaceFields,
  type SeamBridgeState,
  type SeamSwarmPersona,
} from './seam-runtime-assembly.ts'

export type { SeamBrokerRefusalCode }

export interface SeamCodingSwarmRuntime extends KovoScanRuntime, SwarmHostFacts {
  readonly runId: string
  readonly allowedOrigins: readonly string[]
  readonly personas: readonly SeamSwarmPersona[]
  /** Non-secret pathnames of the personas' attested auth URLs (`resolvePersonaAuthPaths`). */
  readonly authPaths: readonly string[]
  /** Every agent / floor hop of the seam send, scrubbed, as it lands (`swarm-hop-tap.ts`). */
  readonly hopTap: RouteHopTap
  readonly transcript: RuntimeTranscriptPort
  /** The run's live turn driver as the swarm LLM port (`null`: the engine runs its deterministic floor only). */
  readonly llm: SwarmLlmPort | null
  readonly kernel: SeamKernelPort
  /** The run's earned-completion ledger + completion barrier (`runtime-coverage-binding.ts`). */
  readonly coverage: HostedRuntimeCoveragePort
  getCoverageSummary(): CoverageSummary
  /**
   * Seed the ledger from a host-projected `/surface/` (static layers + this runtime's live wire templates), the seam
   * counterpart of the hosted adapter's `projectSurface` seeding; returns the projection unchanged.
   */
  seedCoverageFromProjection<R extends CoverageProjectionSeed>(projection: R): R
  readonly repo:
    | (NonNullable<KovoScanRuntime['repo']> & {
        listFiles(prefix?: string): Promise<readonly string[]>
      })
    | null
  /** One workspace per swarm worker (absent iff the `RunWorkspacePort` is `unavailable`). */
  readonly openWorkspace?: MinimalSwarmRuntime['openWorkspace']
  /** The run's persistent scratch root (workspaces + host-only worker scratch land under it). */
  readonly runScratchDir: string | null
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
  /** Ledger outcome counts at snapshot time (the full summary rides the durable frontier into the run report). */
  readonly coverage: Pick<RuntimeCoverageSummary, 'obligations' | 'byOutcome' | 'yieldDecision'>
}

export interface SeamRuntimeBridge {
  readonly runtime: SeamCodingSwarmRuntime
  readonly config: KovoEngineConfig
  snapshot(): SeamBridgeSnapshot
  /** Commit pending turns, close the durable transcript, abort sandbox turns, release per-run state (idempotent). */
  close(): Promise<SeamBridgeSnapshot>
  /**
   * Open the run's read-only post-worker adjudicator over the same seam broker, personas and origins (its own state:
   * it outlives `close()`, so the Tier 2 attorney's `kovo-run` reaches the live target; the caller disposes it).
   */
  openPostWorkerAdjudicator(): PostWorkerAdjudicator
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

/**
 * Host-held operations with their serving origin and provenance (broker-captured catalog first, then `routes`),
 * de-duplicated per origin by `wireTemplateIdentity`: the coverage seed keys each one on the origin its attempts are
 * recorded under.
 */
function seamWireOperations(
  catalog: V9Option7ExecutionSeam['wireCatalog'],
  allowedOrigins: readonly string[],
  routes: NonNullable<V9Option7ExecutionSeam['routes']>,
): CoverageWireSeed[] {
  const captured = catalog ? catalog.topTemplates(catalog.size, allowedOrigins) : []
  const rows: CoverageWireSeed[] = [
    ...captured.map(t => ({
      origin: t.origin,
      method: t.method,
      pathTemplate: t.pathTemplate,
      ...(t.operationKey ? { opId: t.operationKey } : {}),
      provenance: 'captured' as const,
    })),
    ...routes.map(r => ({
      origin: r.origin,
      method: r.method,
      pathTemplate: r.pathTemplate,
      provenance: r.provenance,
    })),
  ]
  return strongestByKey(rows, t => `${t.origin} ${wireTemplateIdentity(t)}`)
}

/** Host-held templates (catalog first, then `routes`), de-duplicated by `wireTemplateIdentity`, strongest provenance. */
function seamTemplates(
  catalog: V9Option7ExecutionSeam['wireCatalog'],
  allowedOrigins: readonly string[],
  routes: NonNullable<V9Option7ExecutionSeam['routes']>,
): RuntimeWireTemplate[] {
  const templates = seamWireOperations(catalog, allowedOrigins, routes).map(
    (op): RuntimeWireTemplate => ({
      method: op.method,
      pathTemplate: op.pathTemplate,
      ...(op.opId !== undefined ? { opId: op.opId } : {}),
      provenance: op.provenance,
    }),
  )
  return strongestByKey(templates, wireTemplateIdentity)
}

/**
 * The wire operations owed coverage: the broker-captured catalog plus `captured` session routes. Declared spec /
 * catalog rows and host placeholders are owed nothing unless the catalog really captured them (`GridRoute.provenance`).
 */
export function owedTemplates(
  seam: Pick<V9Option7ExecutionSeam, 'wireCatalog' | 'routes'>,
  allowedOrigins: readonly string[],
): CoverageWireSeed[] {
  const routes = (seam.routes ?? []).filter(r => r.provenance === 'captured')
  return seamWireOperations(seam.wireCatalog, allowedOrigins, routes)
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
  const budgetUsd =
    positive(seam.budgetUsd) ?? positive(stored.budgetUsd) ?? Number.POSITIVE_INFINITY
  const topology = seam.concurrencyTopology
  // `--focus-report` rides the run's stamped `--report` intake (never benchmark-eligible): its plane doc reaches the engine.
  const report = seam.swarmRuntime?.externalReport ?? null
  // Dev-only `--focus-endpoint` rides its stamped intake (never benchmark-eligible) into the Root's Turn-0 brief.
  const focusEndpoints = seam.swarmRuntime?.focusEndpoints ?? []
  const config = {
    target,
    budgetUsd,
    ...(topology ? { concurrencyTopology: topology } : {}),
    ...(report?.focusReport ? { focusReport: { sharedDoc: report.sharedDoc } } : {}),
    ...(focusEndpoints.length > 0 ? { focusEndpoints } : {}),
  }
  // By descriptor: the horizon's `deadlineMs` stays a live (stall-credited) read the engine's stop gate re-reads.
  return Object.defineProperties(
    config,
    Object.getOwnPropertyDescriptors(horizonEngineBounds(horizon, seam)),
  )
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
 * The run's coverage binding (white-box when the seam resolved a repo). A resumed run (`--resume-run`, or a
 * `budget_paused` run re-opened) re-owes the OPEN obligations its durable frontier carries; a seam without a frontier
 * store tracks coverage in memory only and says so (`coverage.frontier_unbound`).
 */
function bindSeamCoverage(
  st: SeamBridgeState,
  contract: CodingSwarmSeamContract,
  personas: readonly SeamSwarmPersona[],
): RuntimeCoverageBinding {
  const { seam } = st
  const coverage = createRuntimeCoverageBinding({
    personas,
    whiteBox: targetModeRepoRoot(contract.targetMode) !== null,
    factLog: seam.swarmRuntime!.factLog!,
    bump: st.bump,
  })
  // White-box: the live scan's source-module frontier (Root `untouchedDirs`) from the SAME walker the `/surface/`
  // projector uses, seeded at bind time so Turn 0 sees it; a later projection seed is idempotent per module path.
  const repoRoot = targetModeRepoRoot(contract.targetMode)
  if (repoRoot !== null)
    coverage.seedSourceModules(indexSourceModules(repoRoot, buildRepoSourceIndex).modules)
  if (!seam.frontierStore) {
    st.bump('coverage.frontier_unbound')
    return coverage
  }
  const { resumed, settled, rejected } = resumeCoverageFromFrontier(
    seam.frontierStore,
    coverage.port,
  )
  if (resumed > 0) st.bump('coverage.frontier_resumed', resumed)
  if (settled > 0) st.bump('coverage.frontier_resumed_settled', settled)
  if (rejected > 0) st.bump('coverage.frontier_resume_rejected', rejected)
  return coverage
}

/** Close-time hand-off: every ledger obligation onto the run's durable frontier, BEFORE `closeRunSession` reads it. */
function mirrorSeamCoverage(st: SeamBridgeState, coverage: RuntimeCoverageBinding): void {
  if (!st.seam.frontierStore) return
  try {
    const obligations = coverage.port.exportSnapshot().obligations
    st.bump(
      'coverage.frontier_mirrored',
      mirrorCoverageToFrontier(st.seam.frontierStore, obligations),
    )
  } catch (err) {
    // Surfaced, never silent: the report then summarizes the frontier without this run's ledger rows.
    st.bump('coverage.frontier_mirror_failed')
    st.seam.storage.event(
      st.runId,
      'v9.option7.coverage_mirror_failed',
      `Coverage ledger could not be persisted: ${seamFailureMessage(err)}`,
      { errorName: err instanceof Error ? err.name : typeof err },
    )
  }
}

/** Build the production `KovoScanRuntime` (+ engine config) for one run over its live execution seam. */
export function buildCodingSwarmRuntimeFromSeam(
  seam: V9Option7ExecutionSeam,
  run: V9Option7RunRef,
): SeamRuntimeBridge {
  assertSeamCapabilities(seam, run.id)
  const allowedOrigins = resolveAllowedOrigins(seam, run.id)
  const contract = resolveCodingSwarmSeamContract(seam, allowedOrigins[0]!)
  const config = resolveEngineConfig(
    seam,
    run.id,
    contract.targetMode.liveBaseUrl,
    contract.horizon,
  )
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
  const transcript = createSeamTranscript(st, openSeamTranscriptWriter(seam, run.id))
  const coverage = bindSeamCoverage(st, contract, personas.summaries)
  const personaIds = new Set(personas.prove.map(p => p.id))
  const hopTap = createRouteHopTap(st.bump)
  const { send, proveSend } = createSeamSend(
    st,
    personaIds,
    (exchange, hop) => {
      coverage.observeExchange(exchange)
      if (hop !== null) hopTap.record(hop)
    },
    seam.v9Transport!,
  )
  const runScratchDir = seam.swarmRuntime?.runScratchDir ?? null
  const repoRoot = targetModeRepoRoot(contract.targetMode)
  const vault = createSeamVaultPort(st, allowedOrigins)
  const surface = createSeamSurface({
    runtime: seam.hostRuntime,
    repoRoot,
    listTemplates: vault.listTemplates,
    rolePairs: () => seam.swarmRuntime?.liveRoleDenialLedger?.pairs() ?? [],
    bump: st.bump,
    externalReport: seam.swarmRuntime?.externalReport ?? null, // operator `--report` (never benchmark-eligible)
    seedManifest: seam.swarmRuntime?.seedManifest ?? null, // verified `--seed-manifest` -> seed-manifest.json
    runtimeSpecRows: seam.swarmRuntime?.runtimeSpecRows ?? [], // project spec ops -> openapi-routes.jsonl
  })
  const workspace = bindSeamWorkspace(
    st,
    resolveRunWorkspacePort(seam.swarmRuntime),
    async (sharedDir, signal) => {
      publishPlanePersonas(sharedDir, personas.prove) // every run: the `kovo.personas` views (sanitized labels)
      await surface.seedSharedPlane(sharedDir, signal) // white-box: resolves once code-graph.md is on the plane
    },
  )
  const factLog = seam.swarmRuntime!.factLog!
  const startedAtMs = seam.hostRuntime.wallNow()
  // A re-proof of an already-confirmed finding row carries the `duplicate_of_confirmed` host fact (never refused).
  const duplicates = createConfirmedDuplicateTracker(st.bump)
  // `--parent-receipt` preflight + raw post-confirm escalation facts on every confirmed proof (host reads only).
  const escalation = createConfirmedEscalation({
    bump: st.bump,
    roleDenials: () => surface.port.read()?.roleDenials ?? [],
    obligations: () => coverage.port.exportSnapshot().obligations,
    runway: () => {
      const { deadlineMs } = config
      return {
        spendUsd: runtime.telemetry.spendUsd(),
        budgetUsd: Number.isFinite(config.budgetUsd) ? config.budgetUsd : null,
        elapsedSec: Math.round(runtime.telemetry.elapsedSec()),
        remainingSec:
          deadlineMs === undefined
            ? null
            : Math.max(0, Math.round((deadlineMs - seam.hostRuntime.wallNow()) / 1000)),
      }
    },
    responseBodyOf: id => factLog.getExchange(id)?.rawResponseBody ?? null,
  })
  const runtime: SeamCodingSwarmRuntime = {
    hostRuntime: seam.hostRuntime,
    runId: run.id,
    allowedOrigins,
    personas: personas.summaries,
    authPaths: resolvePersonaAuthPaths(seam, allowedOrigins),
    broker: { send, factLogCount: () => factLog.size },
    hopTap,
    kernel: escalation.observeKernel(
      duplicates.observeKernel(
        coverage.observeKernel(
          createSeamKernelPort(
            st,
            proveSend,
            allowedOrigins,
            personas.prove,
            coverage.observeProofScript,
          ),
        ),
      ),
    ),
    coverage: coverage.port,
    getCoverageSummary: () => coverage.port.getSummary(),
    seedCoverageFromProjection: projection =>
      coverage.seedFromProjection(projection, { templates: owedTemplates(seam, allowedOrigins) }),
    vault,
    surface: surface.port,
    repo: createSeamRepoPort(repoRoot, coverage.observeSourceRead),
    ...seamWorkspaceFields(workspace, coverage),
    ...seamHostFactsOf(seam, contract.targetMode.liveBaseUrl),
    runScratchDir,
    llm: seam.v9Llm ? createSeamLlmPort(seam.v9Llm, allowedOrigins, st.bump) : null,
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
      spendUsd: () =>
        Math.max(seam.getMetrics?.().costUsd ?? 0, seam.storage.run(run.id).spentUsd ?? 0),
      elapsedSec: () =>
        (seam.getMetrics?.().elapsedMs ?? seam.hostRuntime.wallNow() - startedAtMs) / 1000,
    },
  }
  const snapshot = (): SeamBridgeSnapshot => {
    const visited = [...st.visited].sort()
    const breaker = seam.swarmRuntime?.hostBreaker ?? null
    const { obligations, byOutcome, yieldDecision } = coverage.port.getSummary()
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
      coverage: { obligations, byOutcome, yieldDecision },
    }
  }
  let closing: Promise<SeamBridgeSnapshot> | null = null
  checkpoint.start()
  const close = (): Promise<SeamBridgeSnapshot> =>
    (closing ??= (async () => {
      // In-flight proofs settle (FindingSink confirm, verdict + coverage taps) BEFORE the final snapshot / report.
      await runtime.kernel.drainProofs()
      checkpoint.dispose() // the terminal event reports the final counters; no timer outlives the bridge
      // Transcript first: pending turns are committed before a slow container shutdown can hit the SIGTERM deadline.
      try {
        await transcript.close()
      } finally {
        // Durable run facts before any teardown join: a slow join (or a SIGTERM during it) never costs them.
        mirrorSeamCoverage(st, coverage)
        flushLlmTelemetry(st)
        await surface.drainCodeGraph() // aborts, then joins: no code-graph build writes into a plane being cleaned
        await disposeSeamWorkspace(workspace)
      }
      const final = snapshot()
      coverage.dispose()
      duplicates.dispose()
      escalation.dispose()
      counters.clear()
      st.refusals.clear()
      st.visited.clear()
      return final
    })())
  const openPostWorkerAdjudicator = (): PostWorkerAdjudicator =>
    createPostWorkerAdjudicator({ seam, runId: run.id, allowedOrigins, personas: personas.prove })
  return { runtime, config, snapshot, close, openPostWorkerAdjudicator }
}

/** Secret-free, bounded failure message for run events (registered `TURN_ERROR_REASON_MAX_CHARS`). */
export function seamFailureMessage(err: unknown): string {
  return (err instanceof Error ? err.message : String(err)).slice(0, TURN_ERROR_REASON_MAX_CHARS)
}
