/**
 * Production `V9Option7ExecutionSeam -> KovoScanRuntime` bridge (C38 W3): binds the six host-owned capability ports
 * a `KovoEngine` drives to the SAME live run-session primitives the default swarm uses — never a second copy:
 *
 *   - `broker.send`      -> `seam.v9Transport` (the run's request broker + `graph.originBudgetBreaker` + approval
 *                           grant). Broker refusals surface as a structured `{ ok: false, error }` refusal error
 *                           (`BROKER_DENIED` / `BROKER_CIRCUIT_OPEN` / ...); the bridge owns no breaker of its own.
 *                           Unconfigured personas fail closed (`UNKNOWN_PERSONA`) before any wire write; only the
 *                           shared unauthenticated aliases (`persona-aliases.ts`) canonicalise to `anonymous`.
 *   - `kernel.prove`     -> `seam.swarmRuntime.verifyFinding` (live kernel settlement + run `FindingSink`); prove-route
 *                           names (`ORACLE_ROUTES` canonicals / aliases) resolve to their `verify_finding` oracle id.
 *   - `kernel.runProofScript` -> `CodingProveHost` whose HTTP rides the same broker transport SINGLE-HOP
 *                           (`followRedirects: false`, so a recorded exchange never pairs hop-1's request with a
 *                           followed hop's response) and whose exchanges land in the run fact log; a 2-round
 *                           confirmation only counts once `verifyFinding` re-settles its receipt exchanges into the
 *                           `FindingSink` (fail closed otherwise). Fallback receipt ids are canonical (sorted refs).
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
 *                           `openWorkspace` gives each swarm worker ONE dedicated container with its private scratch
 *                           mounted read/write at `/kovo-scratch` (`seam-workspace.ts`).
 *   - `browser`          -> the run's real broker-proxied `ScopedBrowser` (`seam.browser`, `bindScopedBrowserGrant`):
 *                           rendered `navigate` / `visitPage` / `runSession` under the same persona gate as `broker.send`.
 *   - `repo`             -> jailed `readSlice` / `listFiles` + host-side `search` (`seam-repo-port.ts`).
 *   - `surface`          -> `seam-surface.ts`: live wire templates + role denials, and (white-box) the `$0` repo topology
 *                           digest seeded into the read-only run-shared `/kovo-shared` plane (the app projector's
 *                           SAME walker + writer).
 *   - `coverage`         -> the SAME earned-completion binding `createKovoScanRuntime` uses
 *                           (`runtime-coverage-binding.ts`), fed passively by every broker hop, `kernel.prove` /
 *                           proof-script verdict, `repo.readSlice` and workspace shell read; resumed from the run's
 *                           open mirrored frontier rows and mirrored back onto it at `close()` (`seam-coverage-frontier.ts`).
 *
 * Every per-run map / set / timer is released by `close()` (idempotent).
 */
import type { CoverageSummary } from '../../core/coverage/coverage-summary.ts'
import { wireTemplateIdentity } from '../../core/coverage/obligation-priority.ts'
import type {
  KovoEngineConfig,
  KovoScanRuntime,
  RuntimeTranscriptPort,
  RuntimeWireTemplate,
  RuntimeCoverageSummary,
} from '../../core/ports/kovo-scan-runtime.ts'
import { resolveMaxSubWorkers } from '../../core/budgets/run-safety-budgets-workload.ts'
import {
  RUN_WORKER_CONCURRENCY_DEFAULTS,
  RUN_WORKER_CONCURRENCY_HARD_CEILINGS,
  TURN_ERROR_REASON_MAX_CHARS,
} from '../../run-safety-budgets.ts'
import type { V9Option7ExecutionSeam, V9Option7RunRef } from '../index.ts'
import type { TranscriptDurability } from '../live-transcript-writer.ts'
import {
  createRuntimeCoverageBinding,
  type HostedRuntimeCoveragePort,
  type RuntimeCoverageBinding,
} from '../runtime-coverage-binding.ts'
import { createSeamRepoPort } from './seam-repo-port.ts'
import { createSeamSurface } from './seam-surface.ts'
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
import {
  bindSeamWorkspace,
  createSeamBrowserPort,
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

export interface SeamCodingSwarmRuntime extends KovoScanRuntime {
  readonly runId: string
  readonly allowedOrigins: readonly string[]
  readonly personas: readonly SeamSwarmPersona[]
  readonly transcript: RuntimeTranscriptPort
  /** The run's live turn driver as the swarm LLM port (`null`: the engine runs its deterministic floor only). */
  readonly llm: SwarmLlmPort | null
  readonly kernel: SeamKernelPort
  /** The run's earned-completion ledger + completion barrier (parity with `createKovoScanRuntime`). */
  readonly coverage: HostedRuntimeCoveragePort
  getCoverageSummary(): CoverageSummary
  readonly repo:
    | (NonNullable<KovoScanRuntime['repo']> & {
        listFiles(prefix?: string): Promise<readonly string[]>
        /** Remove the run's staged filtered repo mount (bridge `close()`). */
        dispose(): Promise<void>
      })
    | null
  /** One dedicated workspace container per swarm worker (absent iff the `RunWorkspacePort` is `unavailable`). */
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
}

const positive = (v: number | undefined): number | undefined =>
  typeof v === 'number' && Number.isFinite(v) && v > 0 ? v : undefined

/** Broker-observed wire templates (catalog first, then stored routes), de-duplicated by `wireTemplateIdentity`. */
function createSeamVaultPort(
  st: SeamBridgeState,
  allowedOrigins: readonly string[],
): KovoScanRuntime['vault'] {
  return {
    listTemplates(limit) {
      const catalog = st.seam.wireCatalog
      const fromCatalog = catalog ? catalog.topTemplates(catalog.size, allowedOrigins) : []
      const seen = new Set<string>()
      const out: RuntimeWireTemplate[] = []
      const add = (t: RuntimeWireTemplate): void => {
        const key = wireTemplateIdentity(t)
        if (!seen.has(key)) out.push(t)
        seen.add(key)
      }
      for (const t of fromCatalog) {
        add({
          method: t.method,
          pathTemplate: t.pathTemplate,
          ...(t.operationKey ? { opId: t.operationKey } : {}),
        })
      }
      for (const r of st.seam.routes ?? []) add({ method: r.method, pathTemplate: r.pathTemplate })
      return limit !== undefined && limit >= 0 ? out.slice(0, limit) : out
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
  return {
    target,
    budgetUsd,
    ...horizonEngineBounds(horizon, seam),
    ...(topology ? { concurrencyTopology: topology } : {}),
  }
}

/**
 * SE-01: the engine config's Root Agent topology, resolved once at bind through the shared `resolveMaxSubWorkers`
 * primitive (a malformed operator override fails the bind fast) and counted (`coding_swarm.concurrency_topology_*`).
 */
function recordConcurrencyTopology(st: SeamBridgeState, config: KovoEngineConfig): void {
  const remainingSec =
    config.deadlineMs === undefined
      ? undefined
      : Math.max(0, (config.deadlineMs - Date.now()) / 1000)
  const tables = { RUN_WORKER_CONCURRENCY_DEFAULTS, RUN_WORKER_CONCURRENCY_HARD_CEILINGS }
  const resolved = resolveMaxSubWorkers(
    config.concurrencyTopology,
    config.budgetUsd,
    remainingSec,
    tables,
  )
  st.bump('coding_swarm.concurrency_topology_resolved')
  st.bump(`coding_swarm.concurrency_topology.${resolved.source}`)
  if (resolved.clamped) st.bump('coding_swarm.concurrency_topology.clamped')
}

/** Fail fast on a seam that cannot back the production ports (no silent `deterministic-no-llm`-style fallback). */
function assertSeamCapabilities(seam: V9Option7ExecutionSeam, runId: string): void {
  const missing = [
    seam.v9Transport ? null : 'v9Transport',
    seam.swarmRuntime?.verifyFinding ? null : 'swarmRuntime.verifyFinding',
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
    origin: contract.targetMode.liveBaseUrl,
    personas,
    whiteBox: targetModeRepoRoot(contract.targetMode) !== null,
    factLog: seam.swarmRuntime!.factLog!,
    bump: st.bump,
  })
  if (!seam.frontierStore) {
    st.bump('coverage.frontier_unbound')
    return coverage
  }
  const { resumed, rejected } = resumeCoverageFromFrontier(seam.frontierStore, coverage.port)
  if (resumed > 0) st.bump('coverage.frontier_resumed', resumed)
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
  const st: SeamBridgeState = {
    runId: run.id,
    seam,
    counters,
    refusals: new Map(),
    visited: new Set(),
    bump: (name, delta = 1) => void counters.set(name, (counters.get(name) ?? 0) + delta),
  }
  for (const name of seamContractCounters(contract)) st.bump(name)
  recordConcurrencyTopology(st, config)
  const personas = resolvePersonas(seam)
  const transcript = createSeamTranscript(st, openSeamTranscriptWriter(seam, run.id))
  const coverage = bindSeamCoverage(st, contract, personas.summaries)
  const personaIds = new Set(personas.prove.map(p => p.id))
  const { send, proveSend } = createSeamSend(st, personaIds, coverage.observeExchange)
  const runScratchDir = seam.swarmRuntime?.runScratchDir ?? null
  const repoRoot = targetModeRepoRoot(contract.targetMode)
  const vault = createSeamVaultPort(st, allowedOrigins)
  const surface = createSeamSurface({
    repoRoot,
    listTemplates: vault.listTemplates,
    rolePairs: () => seam.swarmRuntime?.liveRoleDenialLedger?.pairs() ?? [],
    bump: st.bump,
  })
  const workspace = bindSeamWorkspace(
    st,
    resolveRunWorkspacePort(seam.swarmRuntime),
    surface.seedSharedPlane,
  )
  const factLog = seam.swarmRuntime!.factLog!
  const startedAtMs = Date.now()
  const runtime: SeamCodingSwarmRuntime = {
    runId: run.id,
    allowedOrigins,
    personas: personas.summaries,
    broker: { send, factLogCount: () => factLog.size },
    kernel: coverage.observeKernel(
      createSeamKernelPort(
        st,
        proveSend,
        allowedOrigins,
        personas.prove,
        coverage.observeProofScript,
      ),
    ),
    coverage: coverage.port,
    getCoverageSummary: () => coverage.port.getSummary(),
    vault,
    browser: createSeamBrowserPort(st, personaIds, contract.browser),
    surface: surface.port,
    repo: createSeamRepoPort(repoRoot, coverage.observeSourceRead, st.bump),
    ...seamWorkspaceFields(workspace, coverage),
    runScratchDir,
    llm: seam.v9Llm ? createSeamLlmPort(seam.v9Llm, allowedOrigins, st.bump) : null,
    transcript: transcript.port,
    telemetry: {
      recordCounter: (name, delta = 1) => st.bump(name, delta),
      spendUsd: () =>
        Math.max(seam.getMetrics?.().costUsd ?? 0, seam.storage.run(run.id).spentUsd ?? 0),
      elapsedSec: () => (seam.getMetrics?.().elapsedMs ?? Date.now() - startedAtMs) / 1000,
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
  const close = (): Promise<SeamBridgeSnapshot> =>
    (closing ??= (async () => {
      // Transcript first: pending turns are committed before a slow container shutdown can hit the SIGTERM deadline.
      try {
        await transcript.close()
      } finally {
        await Promise.all([disposeSeamWorkspace(workspace), runtime.repo?.dispose()])
      }
      mirrorSeamCoverage(st, coverage)
      const final = snapshot()
      coverage.dispose()
      counters.clear()
      st.refusals.clear()
      st.visited.clear()
      return final
    })())
  return { runtime, config, snapshot, close }
}

/** Secret-free, bounded failure message for run events (registered `TURN_ERROR_REASON_MAX_CHARS`). */
export function seamFailureMessage(err: unknown): string {
  return (err instanceof Error ? err.message : String(err)).slice(0, TURN_ERROR_REASON_MAX_CHARS)
}
