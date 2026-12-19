/**
 * arena-race in-process cell over the production Execution spine (RETIRE-ARENA-FAKE-HOST Stage 2b).
 *
 * Every live experiment cell runs through `runCell` (`src/server/app/run-cell.ts`): the cell owns a Store data dir
 * (`--transcript-dir/<cell>` when persisted, so the seam's durable `agent-sessions/` land there), the seam binds the
 * broker / kernel / vault / browser / repo mount / workspace ports, and the race only observes through `runCell`'s
 * runner hooks:
 *   - `observe`: the race stop (`--timeout-sec` / SIGTERM partial result), the `[cell-tick]` / `[LIVE_CONFIRMED]`
 *     heartbeat, ECONNREFUSED counting, and the role-cost / LLM-latency meters wrap the ONE seam runtime;
 *   - `onLiveCountersReady`: the bridge's live counters back the tick, the stop and the per-cell counter report;
 *   - `surfaceOutDir` / `seedTemplates` / `fsSentinel`: the `/surface/` projection seeds the coverage ledger.
 *
 * Declared personas (`loadArenaPersonaConfigs`) come from the SAME resolution as `loadArenaPersonas`
 * (`resolveArenaPersonaEntries`), keeping each warm-farm entry's auth kind, secret custody and attested privilege tier
 * instead of the framed wire map. Errors name personas only — never a secret value.
 */
import { mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { personaPrivileges, type PersonaPrivilege } from '../../src/domain.ts'
import { getAppRuntime } from '../../src/server/app-runtime.ts'
import type { InProcessPersonaConfig } from '../../src/server/app/in-process-execution-seam.ts'
import {
  runCell,
  type CellRuntime,
  type LiveCellCounters,
  type RunCellResult,
  type RunLlmBinding,
} from '../../src/server/app/run-cell.ts'
import { normalizePersonaExtraHeaders } from '../../src/server/boundary/custody/persona-extra-headers.ts'
import type {
  KovoEngine,
  KovoEngineConfig,
  KovoEngineResult,
  RuntimeWireTemplate,
} from '../../src/server/core/ports/kovo-scan-runtime.ts'
import type { SeamCodingSwarmRuntime } from '../../src/server/engine/coding-swarm/seam-runtime-bridge.ts'
import { computeV9RunHardStop } from '../../src/server/engine/live-adapters.ts'
import {
  createSwarmRoleMeter,
  type SwarmRoleCost,
} from '../../src/server/engine/coding-swarm/types.ts'
import { createBroker } from '../../src/server/execution.ts'
import { classifyPersonaMetadata } from '../../src/server/persona-privilege.ts'
import type { NamedSecret } from '../../src/server/redact.ts'
import { resolveRunWallClockBudget } from '../../src/server/run-safety-budgets.ts'
import { saveModelProfile } from '../../src/server/runtime/llm/model-settings.ts'
import {
  resolveLabFsSentinelForOrigins,
  type LabFsSentinelMap,
} from '../../src/server/runtime/lab/lab-fs-sentinel-handoff.ts'
import { Store } from '../../src/server/store.ts'
import { labFsSentinelPortOf } from '../../src/server/verify/coding-prove/prove-host-ports.ts'
import { acquireCredentialsDirEnv, prepareIsolatedDataDir } from '../benchmark-realistic.ts'
import { NO_MODEL_PROFILE, removeSurfaceDir, smokeCellTelemetry } from '../experiment-smoke.ts'
import { openArenaCellCassette, type ArenaCassetteSelection } from './arena-cassette.mts'
import { createArenaCellTick } from './arena-cell-tick.ts'
import {
  ArenaUsageError,
  resolveArenaPersonaEntries,
  type ArenaCellTelemetry,
  type ArenaPersonaSources,
} from './arena-cell-runtime.ts'
import {
  countConnRefused,
  formatPrematureStop,
  isPrematureNonBudgetStop,
  UNREPORTED_STOP_REASON,
} from './arena-fairness.ts'
import {
  cellEngineDeadlineMs,
  persistedCellConfirmations,
  runCellTeardown,
  settleOrStrand,
  type ArenaCellStop,
  type ArenaRaceStop,
} from './arena-graceful-stop.ts'
import type { CellHostStop } from './arena-host-coverage.ts'
import * as llmLatency from './arena-llm-latency.ts'
import type { ArenaOobBroker } from './arena-oob-broker.ts'
import type { ArenaCellOutcome, PersistedCellConfirmations } from './arena-scoring.ts'

const isRecord = (v: unknown): v is Record<string, unknown> =>
  Boolean(v) && typeof v === 'object' && !Array.isArray(v)

const optString = (v: unknown): string | undefined =>
  typeof v === 'string' && v.trim() ? v.trim() : undefined

function stringRecord(raw: unknown): Record<string, string> {
  const out: Record<string, string> = {}
  if (isRecord(raw)) for (const [k, v] of Object.entries(raw)) if (typeof v === 'string') out[k] = v
  return out
}

const AUTH_KINDS: ReadonlySet<string> = new Set<InProcessPersonaConfig['authKind']>([
  'cookie',
  'bearer',
  'header',
  'basic',
])
const isAuthKind = (k: string): k is InProcessPersonaConfig['authKind'] => AUTH_KINDS.has(k)

/** Typed warm-farm `privilege` (one of the domain `personaPrivileges`); a malformed attestation fails closed. */
function typedPrivilege(id: string, raw: unknown): PersonaPrivilege | null {
  const v = optString(raw)
  if (v === undefined) return null
  const hit = personaPrivileges.find(p => p === v)
  if (hit === undefined)
    throw new ArenaUsageError(
      `persona '${id}' has unknown privilege '${v}' (expected ${personaPrivileges.join(', ')})`,
    )
  return hit
}

/**
 * Principal tier of one declared persona, through the hosted run's classifier (`projectV9Principals` parity): typed
 * `privilege` / `tenantRef` drive it; an untyped persona stays `low` (never one side of an elevation premise).
 */
function declaredTier(
  id: string,
  rec: Record<string, unknown>,
  privilege: PersonaPrivilege | null,
): Pick<InProcessPersonaConfig, 'privilegeTier' | 'multiTenant'> {
  const cls = classifyPersonaMetadata({
    handle: id,
    roleLabel: optString(rec.roleLabel) ?? null,
    privilege,
    tenantRef: optString(rec.tenantRef) ?? null,
  })
  const elevated = privilege === 'admin' || privilege === 'owner' || cls.elevated
  const privilegeTier = cls.multiTenant && !cls.elevated ? 'low' : elevated ? 'high' : 'low'
  return { privilegeTier, ...(cls.multiTenant ? { multiTenant: true } : {}) }
}

/** One warm-farm `{ authKind, secret, headerName, headers, tenantRef, privilege, roleLabel }` entry, custody intact. */
function warmFarmPersonaConfig(id: string, rec: Record<string, unknown>): InProcessPersonaConfig {
  const kind = String(rec.authKind)
  if (!isAuthKind(kind))
    throw new ArenaUsageError(
      `persona '${id}' has unsupported authKind '${kind}' (arena supports cookie, bearer, header, basic)`,
    )
  const raw = typeof rec.secret === 'string' ? rec.secret.trim() : ''
  if (!raw) throw new ArenaUsageError(`persona '${id}' (authKind=${kind}) has no secret`)
  const headerName = optString(rec.headerName)
  const extraCookie = optString(rec.cookie)
  if (extraCookie !== undefined && kind !== 'cookie')
    throw new ArenaUsageError(`persona '${id}': a 'cookie' field needs authKind=cookie`)
  // The vault frames `bearer` itself (`Bearer <secret>`) and encodes `basic` `user:pass`.
  const secret =
    kind === 'bearer'
      ? raw.replace(/^bearer\s+/i, '')
      : extraCookie !== undefined
        ? `${raw}; ${extraCookie}`
        : raw
  const primary =
    kind === 'basic'
      ? { authKind: 'header' as const, headerName: 'Authorization' }
      : { authKind: kind, headerName: headerName ?? null }
  let extraHeaders: Record<string, string>
  try {
    extraHeaders = normalizePersonaExtraHeaders(rec.headers, primary)
  } catch (err) {
    throw new ArenaUsageError(`persona '${id}': ${(err as Error).message}`)
  }
  const privilege = typedPrivilege(id, rec.privilege)
  return {
    id,
    tenantId: optString(rec.tenantRef) ?? optString(rec.tenant) ?? `tenant-${id}`,
    role: privilege ?? optString(rec.role) ?? optString(rec.roleLabel) ?? 'member',
    ...declaredTier(id, rec, privilege),
    authKind: kind,
    ...(headerName !== undefined && kind !== 'basic' ? { headerName } : {}),
    secret,
    extraHeaders,
  }
}

/**
 * One legacy wire entry (`headers` / `authorization` / `cookies` / `cookie`): cookies are the primary `cookie`
 * credential, else `Authorization` (or the first header by name) the primary `header` credential. A wire entry carries
 * no privilege attestation (`low`); a credential-less entry is the seam's built-in anonymous principal (not declared).
 */
function legacyPersonaConfig(
  id: string,
  rec: Record<string, unknown>,
): InProcessPersonaConfig | null {
  const headers = stringRecord(rec.headers)
  if (typeof rec.authorization === 'string' && !headers.authorization)
    headers.authorization = rec.authorization
  const cookies = Object.entries(stringRecord(rec.cookies)).map(([k, v]) => `${k}=${v}`)
  if (optString(rec.cookie) !== undefined) cookies.push(optString(rec.cookie)!)
  const meta = {
    id,
    tenantId: optString(rec.tenant) ?? `tenant-${id}`,
    role: optString(rec.role) ?? 'member',
    privilegeTier: 'low' as const,
  }
  if (cookies.length > 0)
    return { ...meta, authKind: 'cookie', secret: cookies.join('; '), extraHeaders: headers }
  const names = Object.keys(headers).sort()
  const primary = names.find(n => n.toLowerCase() === 'authorization') ?? names[0]
  if (primary === undefined) return null
  const secret = headers[primary]!
  delete headers[primary]
  return { ...meta, authKind: 'header', headerName: primary, secret, extraHeaders: headers }
}

/** Declared `runCell` personas for one arena target (same precedence + twin isolation as `loadArenaPersonas`). */
export function loadArenaPersonaConfigs(
  target: string,
  src: ArenaPersonaSources,
): InProcessPersonaConfig[] {
  const resolved = resolveArenaPersonaEntries(target, src)
  if (resolved === null) return []
  const out: InProcessPersonaConfig[] = []
  for (const [id, entry] of Object.entries(resolved.entries)) {
    if (!isRecord(entry)) continue
    const config =
      typeof entry.authKind === 'string'
        ? warmFarmPersonaConfig(id, entry)
        : legacyPersonaConfig(id, entry)
    if (config !== null) out.push(config)
  }
  return out
}

/** One in-process experiment cell's result plus its secret-free transcript / token telemetry. */
export type ArenaCellResult = ArenaCellOutcome & {
  readonly telemetry: ArenaCellTelemetry
  /** Teardown failures (dispose / transcript close / surface removal) recorded without discarding the result. */
  readonly teardownErrors: readonly string[]
  /** Measured per-role LLM cost (all-zero when the cell bound no LLM port). */
  readonly roleCost: SwarmRoleCost
  /** Raw per-call LLM latency + provider back-pressure counters (pure numbers, never prompts or bodies). */
  readonly llmLatency: llmLatency.ArenaLlmLatency
}

/** A failed in-process cell, carrying its own teardown failures so the race records both. */
export class ArenaCellFailure extends Error {
  readonly teardownErrors: readonly string[]
  /** Spend the runtime metered before the failure (never zeroed: a crash is not a free cell). */
  readonly spendUsd: number
  /** Confirmed findings the run persisted before the failure (`null` = host metrics never measured). */
  readonly persisted: PersistedCellConfirmations | null
  constructor(
    cause: unknown,
    teardownErrors: readonly string[],
    spendUsd: number,
    persisted: PersistedCellConfirmations | null,
  ) {
    super(cause instanceof Error ? cause.message : String(cause), { cause })
    this.teardownErrors = teardownErrors
    this.spendUsd = spendUsd
    this.persisted = persisted
  }
}

/**
 * Confirmed findings a failed cell's run already persisted (`root_failed`, a thrown engine): scored through the same
 * `persistedCellConfirmations` basis as a stopped cell, from the terminal (else live) host metrics. `null` when the
 * host never measured them (the cell then fails closed with no credit).
 */
export function failedCellPersisted(
  metrics: LiveCellCounters['metrics'] | null,
  step: { readonly engineId: string; readonly target: string },
): PersistedCellConfirmations | null {
  if (metrics === null || metrics.kind !== 'measured') return null
  return persistedCellConfirmations(metrics, { ...step, phase: 'stopped' })
}

/**
 * The engine result an arena cell scores. A stopped cell (`partialResult`) already scored its stop-time persisted
 * findings; a completed cell scores the host's terminal `confirmedPersisted` through the same
 * `persistedCellConfirmations` basis, keeping the engine's self-reported count only as the unscored
 * `engineReportedConfirmed` diagnostic (board dedup by agent-chosen operation key can confirm one finding twice).
 * Throws (cell fails closed, no credit) when the host terminal metrics are unavailable.
 */
export function scoredCellResult(
  result: KovoEngineResult,
  terminalMetrics: RunCellResult['terminalMetrics'],
  step: { readonly engineId: string; readonly target: string },
): KovoEngineResult &
  Partial<Pick<ArenaCellOutcome, 'confirmationBasis' | 'engineReportedConfirmed'>> {
  if ((result as { readonly partialResult?: true }).partialResult === true) return result
  return {
    ...result,
    ...persistedCellConfirmations(terminalMetrics, { ...step, phase: 'completed' }),
    engineReportedConfirmed: result.confirmedCount,
  }
}

export interface ArenaRunCellInput {
  readonly step: {
    readonly engineId: string
    readonly target: string
    readonly role: 'app' | 'twin'
    readonly budgetUsd: number
  }
  readonly url: string
  readonly engine: KovoEngine
  readonly personas: readonly InProcessPersonaConfig[]
  /** Every framed persona credential value (cassette replay-wire leak detection). */
  readonly secrets: readonly NamedSecret[]
  readonly seedTemplates: readonly RuntimeWireTemplate[]
  readonly repoDir: string | null
  /** The cell's `ghsa-variant-leads.json` (`--variant-leads`); null = unassisted (any ambient path is cleared). */
  readonly variantLeadsPath: string | null
  /** The cell's Store data dir (holds `agent-sessions/`); removed after the cell unless persisted. */
  readonly cellDir: { readonly dir: string; readonly persisted: boolean }
  /** Live / record cells copy this data dir's enabled model profiles; `null` binds no live LLM. */
  readonly sourceDataDir: string | null
  readonly profileFilter: string
  readonly noLlm: boolean
  readonly cassette: ArenaCassetteSelection
  readonly llmPool: Parameters<typeof openArenaCellCassette>[0]['llmPool']
  readonly raceStop: ArenaRaceStop
  /** The race's multi-origin FS sentinel map, loaded ONCE at startup (`loadLabFsSentinelMap`; env consumed). */
  readonly fsSentinels: LabFsSentinelMap
  /** The race's one canary listener (null: OOB rounds fail closed). */
  readonly oob: Pick<ArenaOobBroker, 'canaryBroker'> | null
}

/** Scope `vars` on `process.env` for the cell (`undefined` clears a key); the returned step restores prior values. */
function scopedEnv(vars: Readonly<Record<string, string | undefined>>): () => void {
  const prev = Object.keys(vars).map(k => [k, process.env[k]] as const)
  for (const [k, v] of Object.entries(vars))
    if (v === undefined) delete process.env[k]
    else process.env[k] = v
  return () => {
    for (const [k, v] of prev)
      if (v === undefined) delete process.env[k]
      else process.env[k] = v
  }
}

/**
 * The cell's REAL wall-clock horizon (ms) through the one registered resolver: the operator's `--timeout-sec` when
 * armed (explicit), else `KOVO_MAX_DURATION_MS` / the workload-scaled run budget, always clamped to the hard ceiling.
 * The seam's stall-credited `RunTimeHorizon` and the race stop then read one clock instead of a fake 4h one.
 */
export function arenaCellHorizonMs(
  raceStop: Pick<ArenaRaceStop, 'cellTimeoutMs'>,
  cell: { readonly budgetUsd: number; readonly repoDir: string | null },
): number {
  const timeoutMs = raceStop.cellTimeoutMs()
  return resolveRunWallClockBudget({
    budgetUsd: cell.budgetUsd,
    approvedHosts: 1,
    mountedRepos: cell.repoDir === null ? 0 : 1,
    ...(timeoutMs === null ? {} : { explicitMs: timeoutMs }),
  }).ms
}

/**
 * The engine config of an armed cell. Never a spread: the seam's `cfg.deadlineMs` is the stall-credited horizon's LIVE
 * read, so every member is copied by property descriptor and the deadline stays a getter, clamped inside the cell's
 * wall-clock stop minus the run's wrap reserve (`cellEngineDeadlineMs`) — one clock for the engine and the cell stop.
 */
export function armedCellConfig(
  cfg: KovoEngineConfig,
  stop: Pick<ArenaCellStop, 'engineStop'>,
  horizonMs: number,
): KovoEngineConfig {
  const { deadlineMs: hardStopMs, signal } = stop.engineStop
  const merged = cfg.signal ? AbortSignal.any([cfg.signal, signal]) : signal
  const cellHardStop =
    hardStopMs === undefined ? null : computeV9RunHardStop(hardStopMs - horizonMs, horizonMs)
  return Object.defineProperties({} as KovoEngineConfig, {
    ...Object.getOwnPropertyDescriptors(cfg),
    signal: { value: merged, enumerable: true, configurable: true, writable: true },
    ...(cellHardStop === null
      ? {}
      : {
          deadlineMs: {
            enumerable: true,
            configurable: true,
            get: () => cellEngineDeadlineMs(cellHardStop, cfg.deadlineMs),
          },
        }),
  })
}

/** The cell's mounted-lab sentinel port for its primary origin, from the startup-loaded multi-origin map. */
export function arenaCellFsSentinel(map: LabFsSentinelMap, url: string) {
  const resolved = resolveLabFsSentinelForOrigins(map, [url])
  switch (resolved.kind) {
    case 'mounted':
      return labFsSentinelPortOf(resolved.mount, 'arena_target_no_lab_fs_sentinel_descriptor')
    case 'unavailable':
      return labFsSentinelPortOf(undefined, `arena_target_lab_fs_sentinel_${resolved.reason}`)
    default: {
      const unhandled: never = resolved
      throw new Error(`unhandled LabFsSentinelResolution: ${JSON.stringify(unhandled)}`)
    }
  }
}

const hostStopOf = (stop: CellHostStop, fallback: RunCellResult['stopReason']): CellHostStop =>
  stop.stopReason === UNREPORTED_STOP_REASON ? { ...stop, stopReason: fallback } : stop

/** Live experiment cell: run the resolved engine over `runCell` (the cell's resources are always torn down). */
export async function runArenaCell(input: ArenaRunCellInput): Promise<ArenaCellResult> {
  const { step, url } = input
  const cellId = `${step.engineId}@${step.target}`
  // Opened before any binding: a missing playback cassette / record cell without a live profile fails fast.
  const cassette = await openArenaCellCassette({
    ...input.cassette,
    ...step,
    llmPool: input.llmPool,
    origins: [url],
    secrets: input.secrets,
  })
  const teardown: [string, () => unknown][] = [['cassette close', () => cassette.close()]]
  const roleMeter = createSwarmRoleMeter() // per-cell coordinator vs worker LLM cost (observing decorator)
  const latency = llmLatency.createArenaLlmLatencyMeter() // per-cell call latency (observing decorator)
  let cellStop: ArenaCellStop | null = null
  let readLive: (() => LiveCellCounters) | null = null
  let ran: {
    result: KovoEngineResult
    counters: Record<string, number>
    stop: CellHostStop
  } | null = null
  let refused: ReturnType<typeof countConnRefused> | null = null
  const liveCounters = (): Record<string, number> => {
    const live = readLive?.()
    if (!live) return {}
    return { ...live.host, ...(live.engine.kind === 'live' ? live.engine.counters : {}) }
  }
  let stopTick: () => void = () => {}
  let cellHorizonSec: number | null = null
  let llmModel = 'none'
  let runResult: RunCellResult | null = null
  let failure: { readonly error: unknown } | null = null
  try {
    const tick = createArenaCellTick(step) // live `[cell-tick]` heartbeat; env validated before any binding
    stopTick = () => tick.stop()
    const replayDir = cassette.runtimeOptions.dataDir ?? null
    const llmSource = replayDir ?? (input.noLlm ? null : input.sourceDataDir)
    if (!input.cellDir.persisted)
      teardown.push(['cell dir removal', () => removeSurfaceDir(input.cellDir.dir, 'cell')])
    if (llmSource !== null) {
      const iso = prepareIsolatedDataDir({ sourceDataDir: llmSource, targetDir: input.cellDir.dir })
      teardown.unshift(['credentials env', acquireCredentialsDirEnv(iso.credentialsDir)])
    }
    // Arena targets are warm-farm labs (`--target-urls`): the cell's broker admits them as `local-lab`. The cell's
    // `/surface/` projection reads its own leads file; an unassisted cell clears any ambient leads path.
    teardown.unshift([
      'cell env',
      scopedEnv({
        KOVO_ALLOW_LOCAL_LAB: '1',
        KOVO_VARIANT_LEADS_PATH: input.variantLeadsPath ?? undefined,
      }),
    ])
    const storage = new Store(input.cellDir.dir)
    teardown.unshift(['store close', () => storage.close()])
    if (llmSource === null)
      await saveModelProfile(NO_MODEL_PROFILE, storage, { skipConnectionCheck: true })
    const runtime = getAppRuntime({ dataDir: input.cellDir.dir, store: storage })
    teardown.unshift(['app runtime dispose', () => runtime.dispose()])
    const composed = runtime.composeExecutionServices(storage, {}, createBroker)
    teardown.unshift([
      'browser close',
      async () => (composed.ownsBrowser ? composed.browser.close() : undefined),
    ])
    const services = input.oob ? { ...composed, canaryBroker: input.oob.canaryBroker } : composed
    const llm: RunLlmBinding =
      input.cassette.mode !== 'none'
        ? { kind: 'cassette', mode: input.cassette.mode, wrap: cassette.wrap }
        : llmSource === null
          ? { kind: 'disabled_no_llm' }
          : { kind: 'live' }
    const profileFilter = cassette.runtimeOptions.profileFilter ?? input.profileFilter
    // Projected in a per-cell temp dir (never inside `--repo-dir`), removed once the cell is disposed.
    const surfaceDir = mkdtempSync(join(tmpdir(), 'kovo-arena-surface-'))
    teardown.push(['surface removal', () => removeSurfaceDir(surfaceDir)])
    const ctl = new AbortController()
    const horizonMs = arenaCellHorizonMs(input.raceStop, { ...step, repoDir: input.repoDir })
    cellHorizonSec = horizonMs / 1000
    const observe = (rt: CellRuntime): CellRuntime => {
      // `runCell` hands `observe` the seam bridge runtime only (`seamRuntimeOf` fails closed otherwise).
      const seamRt = rt as CellRuntime &
        Pick<SeamCodingSwarmRuntime, 'allowedOrigins' | 'getCoverageSummary'>
      // `--timeout-sec` / SIGTERM: host-attested partial result from the live bridge counters.
      const runMetrics = (): LiveCellCounters['metrics'] =>
        readLive?.().metrics ?? { kind: 'unavailable', reason: 'run_cell_live_counters_unbound' }
      cellStop = input.raceStop.cell({ ...seamRt, counters: liveCounters, runMetrics }, step)
      cellStop.engineStop.signal.addEventListener('abort', () => ctl.abort('cell_stop'), {
        once: true,
      })
      llmModel = rt.llm?.model ?? 'none'
      refused = countConnRefused(rt.broker)
      const metered = rt.llm ? latency.wrap(roleMeter.wrap(rt.llm)) : rt.llm
      return tick.start({ ...rt, broker: refused.broker, llm: metered, counters: liveCounters })
    }
    const engine: KovoEngine = {
      ...input.engine,
      run: async (rt, cfg) => {
        const stop = cellStop
        if (stop === null) throw new Error(`${cellId}: runCell did not apply the observe hook`)
        const work = stop.run(input.engine.run(rt, armedCellConfig(cfg, stop, horizonMs)))
        const result = await settleOrStrand(work, `${cellId} engine run`)
        const counters = liveCounters()
        ran = { result, counters, stop: stop.hostStop(counters, step.budgetUsd) }
        return result
      },
    }
    runResult = await settleOrStrand(
      runCell({
        storage,
        repo:
          input.repoDir !== null
            ? { kind: 'whitebox', repoDir: input.repoDir }
            : { kind: 'blackbox' },
        llm,
        services,
        engine,
        target: url,
        environment: 'local-lab',
        capabilityTier: 3,
        goal: `arena-race cell ${cellId}`,
        personas: input.personas,
        ...(profileFilter !== '' && llm.kind !== 'disabled_no_llm' ? { profileFilter } : {}),
        budgetUsd: step.budgetUsd,
        // The cell's real horizon: the seam's stall-credited RunTimeHorizon and the race stop share one clock.
        maxDurationMs: horizonMs,
        signal: ctl.signal,
        observe,
        onLiveCountersReady: read => (readLive = read),
        surfaceOutDir: surfaceDir,
        seedTemplates: input.seedTemplates,
        // An external (containerized) target reaches only its lab's mounted sentinel (origin-bound descriptor).
        fsSentinel: { kind: 'mounted_lab', port: arenaCellFsSentinel(input.fsSentinels, url) },
      }),
      `${cellId} run cell`,
    )
    const surface =
      runResult.surface.kind === 'projected'
        ? {
            templates: runResult.surface.projection.templatesProjected,
            roleDenialPairs: runResult.surface.projection.roleDenialPairs,
            variantLeads: runResult.surface.projection.variantLeads, // null = unassisted cell
          }
        : null
    const head = `${cellId}: llm=${llmModel} personas=${input.personas.length}`
    const counters = JSON.stringify({ ...runResult.hostCounters, ...runResult.engineCounters })
    console.error(`${head} surface=${JSON.stringify(surface)} runtime=${counters}`)
  } catch (error) {
    failure = { error }
  }
  // The heartbeat and the race stop read the live runtime: they stop before any cell resource is released.
  const stopNow = cellStop as ArenaCellStop | null
  if (stopNow !== null) teardown.unshift(['cell stop', () => stopNow.dispose()])
  teardown.unshift(['cell tick', stopTick])
  const teardownErrors = await runCellTeardown(cellId, teardown)
  const cellRun = runResult as RunCellResult | null
  const spendUsd = cellRun?.spendUsd ?? 0
  const live = (readLive as (() => LiveCellCounters) | null)?.() ?? null
  const persisted = failedCellPersisted(cellRun?.terminalMetrics ?? live?.metrics ?? null, step)
  const done = ran as {
    result: KovoEngineResult
    counters: Record<string, number>
    stop: CellHostStop
  } | null
  if (failure !== null || cellRun === null || cellRun.error !== null || done === null) {
    const error = failure?.error ?? new Error(cellRun?.error ?? `${cellId}: engine did not run`)
    if (error instanceof ArenaUsageError) throw error
    throw new ArenaCellFailure(error, teardownErrors, spendUsd, persisted)
  }
  const cassetteSummary = (() => {
    try {
      return cassette.finalSummary() // fails closed on a replay-wire secret leak
    } catch (err) {
      throw new ArenaCellFailure(err, teardownErrors, spendUsd, persisted)
    }
  })()
  const { counters, stop } = done
  const result = (() => {
    try {
      return scoredCellResult(done.result, cellRun.terminalMetrics, step)
    } catch (err) {
      throw new ArenaCellFailure(err, teardownErrors, spendUsd, persisted)
    }
  })()
  const telemetry = smokeCellTelemetry(
    cellRun,
    result.turnsUsed,
    input.cellDir.persisted ? input.cellDir.dir : null,
  )
  console.error(`${cellId}: cell telemetry=${JSON.stringify(telemetry)}`)
  const connRefused = (refused as ReturnType<typeof countConnRefused> | null)?.count() ?? 0
  const cell = {
    ...result,
    ...hostStopOf(stop, cellRun.stopReason),
    ...(cellHorizonSec === null ? {} : { cellHorizonSec }),
    connRefused,
    roleCost: roleMeter.snapshot(),
    llmLatency: latency.snapshot(counters),
    ...cassetteSummary,
    engineId: step.engineId,
    target: step.target,
    role: step.role,
  }
  if (isPrematureNonBudgetStop(cell)) console.error(`[arena-race] ${formatPrematureStop(cell)}`)
  return { ...cell, telemetry, teardownErrors }
}
