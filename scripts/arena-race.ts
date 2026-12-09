#!/usr/bin/env node
/**
 * arena-race: head-to-head engine arena over the warm-farm cluster (EXPERIMENT-HARNESS-ARCH b).
 *
 *   node scripts/arena-race.ts --engines <e1,e2,...> --apps <a1,a2,...> [--twins <t1,t2,...>]
 *        [--budget 4] [--target-urls <app=url,...>] [--repo <dir> | --repo-dir <dir>]
 *        [--personas-json <path>] [--personas-dir <warm-farm state>] [--transcript-dir <dir>]
 *        [--templates-json <path>] [--data-dir <dir>] [--profile-filter <substr>] [--no-llm] [--skip-smoke]
 *        [--dry-run] [--local] [--out <json>] [--health-path <path>] [--restart-hook <shell cmd>]
 *        [--timeout-sec <n> | --cell-timeout-sec <n>] [--record-cassettes <dir> | --playback-cassettes <dir>]
 *
 * Engines: `default` (the production engine via `kovo-bench`; `--no-llm` races `--mode no-llm`, `--budget-usd` always
 * forwarded) plus quarantined experiments, each resolved by one slug (or a short swarm alias, incl. the single-lane
 * `solo` baseline: `lib/arena-engine-arms.ts`) through `src/server/experiments/registry.ts` (never composed).
 * Every experiment dir is validated by `scripts/check-experiments.ts` first and its inventory (count/ageDays/loc) is printed.
 * Placement: every app / twin runs on its topology home node (`scripts/lib/warm-farm-topology.mjs`); `--local`
 * runs on this host instead. `--budget` is the USD cap per (engine, target) cell.
 * Live experiment cells run in-process: `createKovoScanRuntime` (`src/server/app/kovo-scan-runtime-adapter.ts`) binds the
 * host runtime ports (broker, kernel, vault, browser, repo, personas, priority-pool LLM) against the target's
 * `--target-urls` base URL, then `engine.run(rt, cfg)` executes. Per-target errors are caught and reported without
 * aborting the remaining cells in the race.
 *
 * Scorecard: `ENGINE | CONFIRMED | NON_AUTHZ | TWIN_FP | … | TIER0% | CONVERGED | GT_C` with a strict clean-twin
 * veto — any engine with >= 1 confirmed finding on a clean twin is disqualified, whatever its recall. `--dry-run`
 * prints the full JSON race plan (placement matrix, resolved engines, budget, smoke preflight) and runs nothing.
 * First-Contact Liveness preflight (FIX-SPIKE-QUALITY a): before a live race burns the matrix, every experiment
 * engine runs the 60s `scripts/experiment-smoke.ts` micro-run (`runLiveSmoke` + `evaluateSmokeLiveness`) on the
 * first app. A failing engine stops with `SMOKE_PREFLIGHT_FAIL` and none of its cells run; other engines proceed.
 * `--skip-smoke` disables the preflight for debugging only.
 * Settlement: every cell / preflight await runs under `settleOrStrand` — if the event loop drains while it is still
 * pending (a stranded engine promise: dropped callback, unref'd timer), it fails with `ArenaCellStrandedError` instead
 * of Node's `exit=13` (unsettled top-level await). Teardown always runs, and `--out` is checkpointed after every cell.
 * Graceful stop (`lib/arena-graceful-stop.ts`): `--timeout-sec` (per cell) / SIGTERM / SIGINT stop the running cell
 * with a host-attested partial result (`stopReason: wall_clock | signal`); `--out` is written before the first cell.
 * Fairness gate (ARENA-FAIRNESS-GATE a): every cell records `stopReason` + `budgetUsd` (in-process cells also the host
 * `rt.getCoverageSummary()`, read before dispose: C39-E7); the target is probed before and after every cell
 * (`--health-path`, 2xx/3xx = alive) and a target that dies is `target_died` (retried once after `--restart-hook`
 * when configured, never scored as 0). `PREMATURE_NON_BUDGET_STOP`, `TARGET_LIVENESS_LOST`, `COHORT_ASYMMETRY`, or
 * `TWIN_CELL_FAILED` turn the `WINNER:` line into `INCONCLUSIVE (FAIRNESS_VIOLATION: ...)`. `PERSONA_AUTH_DEAD`
 * (`lib/arena-persona-liveness.ts`, `--auth-check-path`, `--persona-refresh-hook`) fails a cell before any LLM call.
 * LLM cassettes (`lib/arena-cassette.mts`): every cell records to / replays `$0` (Synth-LLM SSE replay lane) from
 * `<dir>/<engine>__<target>.jsonl`; cells carry `cassetteMode` + `cassettePath` (+ playback `cassetteTelemetry`).
 * Role cost: in-process cells carry `roleCost` (coordinator vs worker USD + cached-input shares), printed per engine.
 */
import { spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { homedir, tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import type {
  ExperimentManifest,
  KovoEngine,
  KovoEngineResult,
  RuntimeWireTemplate,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { createKovoScanRuntime } from '../src/server/app/kovo-scan-runtime-adapter.ts'
import {
  createSwarmRoleMeter,
  type SwarmRoleCost,
} from '../src/server/engine/coding-swarm/types.ts'
import * as arms from './lib/arena-engine-arms.ts'
import { createArenaCellTick } from './lib/arena-cell-tick.ts'
import { openArenaCellCassette, resolveArenaCassetteMode } from './lib/arena-cassette.mts'
import type { CellHostStop } from './lib/arena-host-coverage.ts'
import { createHostedRepoShell } from './lib/hosted-repo-shell.ts'
import * as arenaStop from './lib/arena-graceful-stop.ts'
import * as personaAuth from './lib/arena-persona-liveness.ts'
import type { ArenaCellError, SmokePreflightRecord } from './lib/arena-graceful-stop.ts'
import { atomicWriteJsonSync } from './lib/atomic-json.mts'
import {
  arenaExitCode,
  failedCellResult,
  formatArenaScorecard,
  markTargetDied,
  type ArenaCellOutcome,
} from './lib/arena-scoring.ts'
import {
  countConnRefused,
  formatPrematureStop,
  isPrematureNonBudgetStop,
  runLivenessGuarded,
  settleGuardedCell,
  UNREPORTED_STOP_REASON,
} from './lib/arena-fairness.ts'
import {
  ArenaUsageError,
  buildArenaCellTelemetry,
  createArenaTranscriptSink,
  loadArenaPersonas,
  personaSecrets,
  type ArenaCellTelemetry,
} from './lib/arena-cell-runtime.ts'
import type { RuntimePersonaWire } from '../src/server/app/kovo-scan-runtime-adapter.ts'
import '../src/server/experiments/coding-swarm-coord-v2/index.ts'
import {
  listExperimentEngines,
  registerExperimentEngine,
  resolveExperimentEngine,
} from '../src/server/experiments/registry.ts'
import { formatExperimentsReport, validateExperimentsDir } from './check-experiments.ts'
import {
  evaluateSmokeLiveness,
  parseSmokeArgs,
  removeSurfaceDir,
  runLiveSmoke,
} from './experiment-smoke.ts'

/** Typed view of the zero-dependency `scripts/lib/warm-farm-topology.mjs` exports this runner uses. */
interface WarmFarmTopologyLib {
  loadWarmFarmTopology(): { source: 'file' | 'fallback' }
  homeNodeFor(topology: unknown, target: string): string | null
}

export { buildScoreRows, formatArenaScorecard, type ArenaScoreRow } from './lib/arena-scoring.ts'
export { ArenaCellStrandedError, settleOrStrand } from './lib/arena-graceful-stop.ts'
export type { ArenaCellError, SmokePreflightRecord } from './lib/arena-graceful-stop.ts'
const { runCellTeardown, settleOrStrand } = arenaStop

export const DEFAULT_ENGINE_ID = 'default'

// The graduated production coding swarm keeps its arena slug (and the `solo` single-lane baseline races beside it).
arms.registerArenaSwarmArms()
const DEFAULT_BUDGET_USD = 4
const ROOT = resolve(fileURLToPath(import.meta.url), '../..')

export interface ArenaOptions {
  engines: string[]
  apps: string[]
  twins: string[]
  budgetUsd: number
  /** Base URL per arena target for in-process experiment cells (`app=url`). */
  targetUrls: Record<string, string>
  repoDir: string | null
  personasJson: string | null
  /** Warm-farm state root: every target (and clean twin) loads `<dir>/<target>/personas.json`. */
  personasDir: string | null
  /** Durable per-cell transcript root (default `<out>.transcripts`, else an ephemeral per-cell dir). */
  transcriptDir: string | null
  templatesJson: string | null
  dataDir: string | null
  /** Optional profile name/model/endpoint substring; `''` = full enabled priority pool (highest priority first). */
  profileFilter: string
  noLlm: boolean
  /** Debug-only: skip the First-Contact Liveness preflight before live experiment cells. */
  skipSmoke: boolean
  dryRun: boolean
  local: boolean
  out: string | null
  /** Liveness probe path on every target (default: the target base URL itself). */
  healthPath: string | null
  /** Shell command restarting a dead target (`KOVO_ARENA_TARGET` / `KOVO_ARENA_TARGET_URL` set); one retry per cell. */
  restartHook: string | null
  /** LLM cassette mode for every cell (`record` / `playback` read / write `<dir>/<engine>__<target>.jsonl`). */
  cassette: { mode: 'record' | 'playback' | 'none'; dir: string | null }
  personaAuth: personaAuth.PersonaAuthGateConfig // pre-cell persona auth liveness gate
}

export interface ArenaStep {
  engineId: string
  target: string
  role: 'app' | 'twin'
  node: string | null
  budgetUsd: number
  benchCmd: string[] | null
}

/** Dry-run view of the preflight: which experiment engines it gates and on which first target. */
export interface SmokePreflightPlan {
  readonly enabled: boolean
  readonly firstTarget: string | null
  readonly engines: readonly string[]
}

const csv = (v: string | undefined): string[] =>
  (v ?? '')
    .split(',')
    .map(s => s.trim())
    .filter(Boolean)

export function parseArenaArgs(argv: readonly string[]): ArenaOptions {
  const opts: ArenaOptions = {
    engines: [],
    apps: [],
    twins: [],
    budgetUsd: DEFAULT_BUDGET_USD,
    targetUrls: {},
    repoDir: null,
    personasJson: null,
    personasDir: null,
    transcriptDir: null,
    templatesJson: null,
    dataDir: null,
    profileFilter: '',
    noLlm: false,
    skipSmoke: false,
    dryRun: false,
    local: false,
    out: null,
    healthPath: null,
    restartHook: null,
    cassette: { mode: 'none', dir: null },
    personaAuth: { checkPath: null, refreshHook: null },
  }
  let recordDir: string | null = null
  let playbackDir: string | null = null
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!
    const val = (): string => {
      const v = argv[++i]
      if (v === undefined || v.startsWith('--')) throw new ArenaUsageError(`${a} needs a value`)
      return v
    }
    if (a === '--engines') opts.engines = csv(val()).map(arms.resolveArenaEngineSelector)
    else if (a === '--apps') opts.apps = csv(val())
    else if (a === '--twins') opts.twins = csv(val())
    else if (a === '--budget') opts.budgetUsd = Number(val())
    else if (a === '--out') opts.out = val()
    else if (a === '--repo-dir' || a === '--repo') opts.repoDir = val()
    else if (a === '--personas-json') opts.personasJson = val()
    else if (a === '--personas-dir') opts.personasDir = val()
    else if (a === '--transcript-dir') opts.transcriptDir = val()
    else if (a === '--templates-json') opts.templatesJson = val()
    else if (a === '--data-dir') opts.dataDir = val()
    else if (a === '--profile-filter') opts.profileFilter = val()
    else if (a === '--no-llm') opts.noLlm = true
    else if (a === '--skip-smoke') opts.skipSmoke = true
    else if (a === '--health-path') opts.healthPath = val()
    else if (a === '--restart-hook') opts.restartHook = val()
    else if (a === '--auth-check-path') opts.personaAuth.checkPath = val()
    else if (a === '--persona-refresh-hook') opts.personaAuth.refreshHook = val()
    else if (a === '--record-cassettes') recordDir = val()
    else if (a === '--playback-cassettes') playbackDir = val()
    else if (a === '--target-urls') {
      for (const pair of csv(val())) {
        const eq = pair.indexOf('=')
        if (eq <= 0) throw new ArenaUsageError(`--target-urls entry '${pair}' must be <app>=<url>`)
        opts.targetUrls[pair.slice(0, eq)] = pair.slice(eq + 1)
      }
    } else if (a === '--dry-run') opts.dryRun = true
    else if (a === '--local') opts.local = true
    else throw new ArenaUsageError(`unknown argument ${a}`)
  }
  if (opts.engines.length === 0) throw new ArenaUsageError('--engines is required')
  if (opts.apps.length === 0) throw new ArenaUsageError('--apps is required')
  if (!Number.isFinite(opts.budgetUsd) || opts.budgetUsd <= 0)
    throw new ArenaUsageError('--budget must be a positive USD amount')
  if (new Set(opts.engines).size !== opts.engines.length)
    throw new ArenaUsageError('duplicate --engines entry')
  try {
    opts.cassette = resolveArenaCassetteMode({ recordDir, playbackDir })
  } catch (err) {
    throw new ArenaUsageError((err as Error).message)
  }
  if (opts.cassette.mode !== 'none' && opts.noLlm)
    throw new ArenaUsageError(`--${opts.cassette.mode}-cassettes needs an LLM cell (drop --no-llm)`)
  return opts
}

/** Load persona wire map for `target`: its own warm-farm `personas.json` first; clean twins never share a flat map. */
export function loadPersonasForTarget(
  opts: ArenaOptions,
  target: string,
): Record<string, RuntimePersonaWire> {
  return loadArenaPersonas(target, {
    personasJson: opts.personasJson,
    personasDir: opts.personasDir ?? process.env.KOVO_WARM_FARM_STATE_DIR?.trim() ?? null,
    isTwin: opts.twins.includes(target),
    targetUrl: opts.targetUrls[target] ?? (/^https?:\/\//.test(target) ? target : null),
  })
}

function normalizeTemplates(raw: unknown): RuntimeWireTemplate[] {
  if (!Array.isArray(raw)) return []
  const out: RuntimeWireTemplate[] = []
  for (const item of raw) {
    if (!item || typeof item !== 'object') continue
    const rec = item as Record<string, unknown>
    const method = typeof rec.method === 'string' ? rec.method.toUpperCase() : 'GET'
    const rawPath = typeof rec.pathTemplate === 'string' ? rec.pathTemplate : rec.path
    const pathTemplate = typeof rawPath === 'string' ? rawPath : null
    if (!pathTemplate) continue
    out.push({
      method,
      pathTemplate,
      ...(typeof rec.opId === 'string' ? { opId: rec.opId } : {}),
    })
  }
  return out
}

/** Load optional wire template seeds for `target` from `--templates-json`. */
export function loadTemplatesForTarget(opts: ArenaOptions, target: string): RuntimeWireTemplate[] {
  if (!opts.templatesJson) return []
  const filePath = resolve(opts.templatesJson)
  if (!existsSync(filePath))
    throw new ArenaUsageError(`--templates-json not found: ${opts.templatesJson}`)
  const parsed: unknown = JSON.parse(readFileSync(filePath, 'utf8'))
  if (Array.isArray(parsed)) return normalizeTemplates(parsed)
  if (parsed && typeof parsed === 'object') {
    const rec = parsed as Record<string, unknown>
    if (Array.isArray(rec[target])) return normalizeTemplates(rec[target])
    if (Array.isArray(rec.templates)) return normalizeTemplates(rec.templates)
  }
  return []
}

function resolveDataDirForRun(opts: ArenaOptions): string | null {
  if (opts.noLlm) return null
  if (opts.dataDir) return resolve(opts.dataDir)
  // Keep `node --test` hermetic unless `--data-dir` is explicitly passed.
  if (process.env.NODE_TEST_CONTEXT) return null
  const envDir = process.env.KOVO_DATA_DIR?.trim()
  if (envDir) return resolve(envDir)
  const defaultDir = join(homedir(), 'guardian-data')
  return existsSync(join(defaultDir, 'kovo.sqlite')) ? defaultDir : null
}

/** Validate the quarantine, print its inventory, and register every experiment that ships an `engine.ts`. */
export async function loadExperimentEngines(root: string = ROOT): Promise<void> {
  const srcDir = join(root, 'src', 'server')
  const experimentsDir = join(srcDir, 'experiments')
  const report = validateExperimentsDir({ experimentsDir, srcDir, nowMs: Date.now() })
  console.error(formatExperimentsReport(report))
  if (!report.ok)
    throw new ArenaUsageError('experiment quarantine has structural violations (see above)')
  for (const row of report.inventory) {
    const entry = join(experimentsDir, row.id, 'engine.ts')
    if (!existsSync(entry)) continue
    const manifest = JSON.parse(
      readFileSync(join(experimentsDir, row.id, 'EXPERIMENT.json'), 'utf8'),
    ) as ExperimentManifest
    const mod = (await import(pathToFileURL(entry).href)) as {
      engine?: KovoEngine
      default?: KovoEngine
    }
    const engine = mod.engine ?? mod.default
    if (!engine)
      throw new ArenaUsageError(
        `${row.id}/engine.ts must export \`engine\` (or default) KovoEngine`,
      )
    registerExperimentEngine(manifest, engine)
  }
}

/** Engine-major race plan: every engine runs every app and twin on that target's home node. */
export function buildArenaPlan(
  opts: ArenaOptions,
  topo: WarmFarmTopologyLib,
  topology: unknown,
): ArenaStep[] {
  const experimental = new Set(
    opts.engines
      .filter(e => e !== DEFAULT_ENGINE_ID)
      .map(e => resolveExperimentEngine(e).manifest.id),
  )
  const targets = [
    ...opts.apps.map(t => ({ t, role: 'app' as const })),
    ...opts.twins.map(t => ({ t, role: 'twin' as const })),
  ]
  return opts.engines.flatMap(engineId =>
    targets.map(({ t, role }) => ({
      engineId,
      target: t,
      role,
      node: opts.local ? null : topo.homeNodeFor(topology, t),
      budgetUsd: opts.budgetUsd,
      benchCmd: experimental.has(engineId)
        ? null
        : arms.defaultBenchCommand({ ...opts, target: t }),
    })),
  )
}

const RESULT_FIELDS = [
  'confirmedCount',
  'nonAuthzConfirmedCount',
  'distinct2xxOps',
  'twoXxRate',
  'turnsUsed',
  'spendUsd',
  'elapsedSec',
] as const

/** Parse one bench `--out` JSON into a KovoEngineResult; any missing metric fails closed (no silent zeros). */
export function resultFromBenchJson(step: ArenaStep, json: unknown): KovoEngineResult {
  const j = (json ?? {}) as Record<string, unknown>
  const src = { ...(j.summary as object), ...(j.scorecard as object), ...j } as Record<
    string,
    unknown
  >
  const missing = RESULT_FIELDS.filter(k => typeof src[k] !== 'number' || !Number.isFinite(src[k]))
  if (missing.length > 0)
    throw new Error(
      `${step.engineId}@${step.target}: bench result lacks numeric ${missing.join(', ')}`,
    )
  const n = (k: (typeof RESULT_FIELDS)[number]): number => src[k] as number
  const byOracle = (src.confirmedByOracle ?? {}) as Record<string, number>
  return {
    engineId: step.engineId,
    target: step.target,
    confirmedCount: n('confirmedCount'),
    nonAuthzConfirmedCount: n('nonAuthzConfirmedCount'),
    confirmedByOracle: byOracle,
    distinct2xxOps: n('distinct2xxOps'),
    twoXxRate: n('twoXxRate'),
    turnsUsed: n('turnsUsed'),
    spendUsd: n('spendUsd'),
    elapsedSec: n('elapsedSec'),
  }
}

/** Base URL of `target` when known (`--target-urls`, else the target itself if a URL); null = not probe-able. */
export function targetBaseUrl(opts: ArenaOptions, target: string): string | null {
  return opts.targetUrls[target] ?? (/^https?:\/\//.test(target) ? target : null)
}

/** Base URL of an in-process experiment cell: an explicit `--target-urls` mapping, else the target itself if a URL. */
export function experimentTargetUrl(opts: ArenaOptions, target: string): string {
  const url = targetBaseUrl(opts, target)
  if (url === null)
    throw new ArenaUsageError(
      `experiment cell '${target}' needs --target-urls ${target}=<base url>`,
    )
  return url
}

/** One in-process experiment cell's result plus its secret-free transcript / token telemetry. */
export type ArenaCellResult = ArenaCellOutcome & {
  readonly telemetry: ArenaCellTelemetry
  /** Teardown failures (dispose / transcript close / surface removal) recorded without discarding the result. */
  readonly teardownErrors: readonly string[]
  /** Measured per-role LLM cost (all-zero when the cell bound no LLM port). */
  readonly roleCost: SwarmRoleCost
}

/** A failed in-process cell, carrying its own teardown failures so the race records both. */
export class ArenaCellFailure extends Error {
  readonly teardownErrors: readonly string[]
  /** Spend the runtime metered before the failure (never zeroed: a crash is not a free cell). */
  readonly spendUsd: number
  constructor(cause: unknown, teardownErrors: readonly string[], spendUsd = 0) {
    super(cause instanceof Error ? cause.message : String(cause), { cause })
    this.teardownErrors = teardownErrors
    this.spendUsd = spendUsd
  }
}

/** Durable transcript root for one cell: `--transcript-dir`, else `<out>.transcripts`, else ephemeral. */
function cellTranscriptDir(
  opts: ArenaOptions,
  cellId: string,
): { dir: string; persisted: boolean } {
  const root = opts.transcriptDir ?? (opts.out ? `${opts.out}.transcripts` : null)
  if (root === null)
    return { dir: mkdtempSync(join(tmpdir(), 'kovo-arena-transcript-')), persisted: false }
  return { dir: join(resolve(root), cellId.replace(/[^A-Za-z0-9._-]/g, '_')), persisted: true }
}

/** Live experiment cell: bind the host runtime and run the resolved engine in-process (always disposed). */
export async function runExperimentStep(
  step: ArenaStep,
  opts: ArenaOptions,
  raceStop = arenaStop.unarmedArenaRaceStop(),
): Promise<ArenaCellResult> {
  const url = experimentTargetUrl(opts, step.target)
  const { engine } = resolveExperimentEngine(step.engineId)
  const personas = loadPersonasForTarget(opts, step.target)
  const seedTemplates = loadTemplatesForTarget(opts, step.target)
  const dataDir = resolveDataDirForRun(opts)
  const cellId = `${step.engineId}@${step.target}`
  const secrets = personaSecrets(personas)
  // Opened before any binding: a missing playback cassette / record cell without a live profile fails fast.
  const cassette = await openArenaCellCassette({
    ...opts.cassette,
    ...step,
    dataDir,
    profileFilter: opts.profileFilter,
    origins: [url],
    secrets,
  })
  const roleMeter = createSwarmRoleMeter() // per-cell coordinator vs worker LLM cost (observing decorator)
  // Any binding failure before the cell's teardown list owns it still stops the cassette's replay listener.
  const bound = await (async () => {
    try {
      const tick = createArenaCellTick(step) // live `[cell-tick]` heartbeat; env validated before any binding
      const transcriptRoot = cellTranscriptDir(opts, cellId)
      // White-box cells: `sandbox.execBash` runs only in a Docker worker session over the staged repo.
      const repoShell = createHostedRepoShell({ repoDir: opts.repoDir, runId: cellId })
      const transcript = createArenaTranscriptSink({
        directory: transcriptRoot.dir,
        cellId,
        secrets,
      })
      const rt = createKovoScanRuntime({
        target: url,
        repoDir: opts.repoDir,
        ...(repoShell.shellSession ? { shellSession: repoShell.shellSession } : {}),
        ...(repoShell.workspaceSessions ? { workspaceSessions: repoShell.workspaceSessions } : {}),
        personas,
        seedTemplates,
        budgetUsd: step.budgetUsd,
        dataDir,
        profileFilter: opts.profileFilter,
        transcript,
        ...cassette.runtimeOptions,
      })
      // Scored cells read the same `/surface/` projection the smoke gate projects (`rt.surface` feeds engine seeding).
      // The projection lives in a per-cell temp dir (never inside `--repo-dir`) removed once the runtime is disposed.
      const surfaceDir = mkdtempSync(join(tmpdir(), 'kovo-arena-surface-'))
      const refused = countConnRefused(rt.broker)
      const llm = cassette.wrap(rt.llm)
      const cellRt = tick.start({ ...rt, broker: refused.broker, llm: llm && roleMeter.wrap(llm) })
      return { tick, transcriptRoot, repoShell, transcript, rt, surfaceDir, refused, cellRt }
    } catch (err) {
      await cassette.close()
      throw err
    }
  })()
  const { tick, transcriptRoot, repoShell, transcript, rt, surfaceDir, refused, cellRt } = bound
  const cellStop = raceStop.cell(rt, step) // `--timeout-sec` / SIGTERM: host-attested partial result
  type CellRun = { result: KovoEngineResult; counters: Record<string, number>; stop: CellHostStop }
  type CellOutcome = Readonly<CellRun> | { readonly error: unknown }
  let outcome: CellOutcome
  try {
    const projection = await settleOrStrand(
      rt.projectSurface({
        outDir: surfaceDir,
        mode: opts.repoDir !== null ? 'accelerated' : 'minimal',
      }),
      `${cellId} surface projection`,
    )
    const cfg = { target: url, budgetUsd: step.budgetUsd, ...cellStop.engineStop }
    const result = await settleOrStrand(
      cellStop.run(engine.run(cellRt, cfg)),
      `${cellId} engine run`,
    )
    const counters = rt.counters()
    // Secret-free projection telemetry.
    const surface = {
      templates: projection.templatesProjected,
      roleDenialPairs: projection.roleDenialPairs,
    }
    const head = `${cellId}: llm=${rt.llm?.model ?? 'none'} personas=${rt.personas.length}`
    console.error(`${head} surface=${JSON.stringify(surface)} runtime=${JSON.stringify(counters)}`)
    outcome = { result, counters, stop: cellStop.hostStop(counters, step.budgetUsd) }
  } catch (error) {
    outcome = { error }
  }
  const spentBeforeTeardown = rt.telemetry.spendUsd()
  const teardownErrors = await runCellTeardown(cellId, [
    ['cell tick', () => tick.stop()],
    ['cell stop', () => cellStop.dispose()],
    // Dispose the exact runtime handed to the engine (closure-bound; only its broker is wrapped).
    ['dispose', () => cellRt.dispose()],
    ['repo shell close', () => repoShell.close()],
    ['transcript close', () => transcript.close()],
    ['surface removal', () => removeSurfaceDir(surfaceDir)],
    ['cassette close', () => cassette.close()],
  ])
  if ('error' in outcome) {
    if (outcome.error instanceof ArenaUsageError) throw outcome.error
    throw new ArenaCellFailure(outcome.error, teardownErrors, spentBeforeTeardown)
  }
  const cassetteSummary = (() => {
    try {
      return cassette.finalSummary() // fails closed on a replay-wire secret leak
    } catch (err) {
      throw new ArenaCellFailure(err, teardownErrors, spentBeforeTeardown)
    }
  })()
  const { result, counters, stop } = outcome
  const telemetry = buildArenaCellTelemetry({
    counters,
    turnsUsed: result.turnsUsed,
    sink: transcript,
    persisted: transcriptRoot.persisted,
  })
  if (!transcriptRoot.persisted) rmSync(transcriptRoot.dir, { recursive: true, force: true })
  console.error(`${cellId}: cell telemetry=${JSON.stringify(telemetry)}`)
  const cell = {
    ...result,
    ...stop,
    connRefused: refused.count(),
    roleCost: roleMeter.snapshot(),
    ...cassetteSummary,
    engineId: step.engineId,
    target: step.target,
  }
  if (isPrematureNonBudgetStop(cell)) console.error(`[arena-race] ${formatPrematureStop(cell)}`)
  return { ...cell, telemetry, teardownErrors }
}

/** Preflight plan: experiment engines only (the `default` engine is smoked via kovo-bench + --telemetry-json). */
export function buildSmokePreflightPlan(
  opts: ArenaOptions,
  plan: readonly ArenaStep[],
): SmokePreflightPlan {
  const engines = [...new Set(plan.filter(s => s.benchCmd === null).map(s => s.engineId))]
  return { enabled: !opts.skipSmoke, firstTarget: opts.apps[0] ?? null, engines }
}

/**
 * First-Contact Liveness preflight for one experiment engine on the first app: the experiment-smoke micro-run
 * inside its 60s window, evaluated by `evaluateSmokeLiveness`. The arena persona map for that target is handed
 * to the smoke runner as a normalized temp file (owner-only, always removed).
 */
export async function runSmokePreflight(
  engineId: string,
  opts: ArenaOptions,
): Promise<SmokePreflightRecord> {
  const target = opts.apps[0]!
  const url = experimentTargetUrl(opts, target)
  const dir = mkdtempSync(join(tmpdir(), 'kovo-arena-smoke-'))
  try {
    const personasPath = join(dir, 'personas.json')
    writeFileSync(personasPath, JSON.stringify(loadPersonasForTarget(opts, target)), {
      mode: 0o600,
    })
    // The smoke micro-run binds no LLM port (its runtime has no data dir), so the multi-turn LLM check can only be
    // evaluated vacuously here; the remaining five plumbing invariants are enforced.
    const smokeOpts = parseSmokeArgs([
      '--engine',
      engineId,
      '--target',
      url,
      '--personas-json',
      personasPath,
      '--no-llm',
    ])
    const { telemetry, errors } = await runLiveSmoke(smokeOpts)
    const report = evaluateSmokeLiveness(telemetry, { requiresLlm: smokeOpts.requiresLlm })
    return { engineId, target, ok: report.ok, failedChecks: report.failedChecks, errors }
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

/** Preflight under `settleOrStrand`: a thrown or stranded smoke run fails this engine's gate, never the race. */
async function guardedSmokePreflight(
  engineId: string,
  opts: ArenaOptions,
): Promise<SmokePreflightRecord> {
  try {
    return await settleOrStrand(runSmokePreflight(engineId, opts), `${engineId} smoke preflight`)
  } catch (err) {
    if (err instanceof ArenaUsageError) throw err
    const msg = err instanceof Error ? err.message : String(err)
    const target = opts.apps[0] ?? ''
    return { engineId, target, ok: false, failedChecks: ['preflight_error'], errors: [msg] }
  }
}

function runStep(step: ArenaStep): ArenaCellOutcome {
  const outPath = `/tmp/kovo-arena-${process.pid}-${step.engineId}-${step.target}.json`
  const cmd = [...step.benchCmd!, '--out', outPath]
  const via = (argv: string[]): string[] => (step.node ? ['ssh', step.node, '--', ...argv] : argv)
  const [bin, ...args] = via(cmd)
  const run = spawnSync(bin!, args, { stdio: ['ignore', 'inherit', 'inherit'] })
  if (run.status !== 0)
    throw new Error(`${step.engineId}@${step.target}: bench exited ${run.status ?? run.signal}`)
  const [catBin, ...catArgs] = via(['cat', outPath])
  const read = spawnSync(catBin!, catArgs, { encoding: 'utf8' })
  if (read.status !== 0)
    throw new Error(`${step.engineId}@${step.target}: cannot read bench result`)
  const json = JSON.parse(read.stdout) as {
    stopReason?: unknown
    summary?: { stopReason?: unknown }
  }
  const reported = json.stopReason ?? json.summary?.stopReason
  const stopReason =
    typeof reported === 'string' && reported !== '' ? reported : UNREPORTED_STOP_REASON
  return { ...resultFromBenchJson(step, json), stopReason, budgetUsd: step.budgetUsd }
}

export async function main(argv: readonly string[] = process.argv.slice(2)): Promise<number> {
  const raceStop = arenaStop.createArenaRaceStop()
  try {
    const opts = parseArenaArgs(raceStop.parseArgs(argv))
    await loadExperimentEngines()
    const topo = (await import(
      pathToFileURL(join(ROOT, 'scripts/lib/warm-farm-topology.mjs')).href
    )) as WarmFarmTopologyLib
    const topology = topo.loadWarmFarmTopology()
    const plan = buildArenaPlan(opts, topo, topology)
    const experiments = listExperimentEngines().map(e => ({
      id: e.manifest.id,
      status: e.manifest.status ?? 'active',
    }))
    if (opts.dryRun) {
      const doc = {
        schema: 'kovo-arena-plan/v1',
        engines: opts.engines,
        experiments,
        budgetUsdPerCell: opts.budgetUsd,
        topology: topology.source,
        smokePreflight: buildSmokePreflightPlan(opts, plan),
        steps: plan,
      }
      console.log(JSON.stringify(doc, null, 2))
      if (opts.out) atomicWriteJsonSync(opts.out, doc)
      return 0
    }
    for (const s of plan) if (s.benchCmd === null) experimentTargetUrl(opts, s.target)
    const results: ArenaCellOutcome[] = []
    const errors: ArenaCellError[] = []
    const preflight = new Map<string, SmokePreflightRecord>()
    const checkpoint = (complete: boolean) =>
      arenaStop.checkpointArenaRace(opts.out, opts.twins, {
        complete,
        results,
        errors,
        smokePreflight: [...preflight.values()],
      })
    if (opts.out) checkpoint(false)
    for (const s of plan) {
      if (raceStop.interrupted()) break
      const started = Date.now()
      if (s.benchCmd === null && !opts.skipSmoke) {
        let gate = preflight.get(s.engineId)
        if (!gate) {
          gate = await guardedSmokePreflight(s.engineId, opts)
          preflight.set(s.engineId, gate)
          if (!gate.ok)
            console.error(
              `[arena-race] SMOKE_PREFLIGHT_FAIL engine=${s.engineId} target=${gate.target} ` +
                `failedChecks=${gate.failedChecks.join(',')}${gate.errors.length > 0 ? ` errors=${gate.errors.join('; ')}` : ''}`,
            )
        }
        if (!gate.ok) {
          const msg = `SMOKE_PREFLIGHT_FAIL failedChecks=${gate.failedChecks.join(',')}`
          errors.push({ engineId: s.engineId, target: s.target, error: msg })
          results.push(failedCellResult(s, 0))
          if (opts.out) checkpoint(false)
          continue
        }
      }
      const note = (error: string) => errors.push({ engineId: s.engineId, target: s.target, error })
      const authDead = await personaAuth.gatePersonaAuthCell({
        step: s,
        baseUrl: s.benchCmd === null ? experimentTargetUrl(opts, s.target) : null,
        config: opts.personaAuth,
        loadPersonas: () => loadPersonasForTarget(opts, s.target),
        startedMs: started,
        note,
      })
      if (authDead !== null) {
        results.push(authDead)
        if (opts.out) checkpoint(false)
        continue
      }
      const cleanTwin = opts.twins.includes(s.target)
      const guarded = await runLivenessGuarded<
        ArenaCellOutcome & { teardownErrors?: readonly string[] }
      >({
        target: s.target,
        url: targetBaseUrl(opts, s.target),
        healthPath: opts.healthPath,
        restartHook: opts.restartHook,
        run: async () => (s.benchCmd !== null ? runStep(s) : runExperimentStep(s, opts, raceStop)),
        connRefusedOf: cell => cell.connRefused ?? 0,
        keepAttempt: o =>
          'value' in o &&
          (o.value.stopReason === 'signal' || (cleanTwin && o.value.confirmedCount > 0)),
      })
      for (const n of guarded.notes) {
        console.error(`[arena-race] ${s.engineId}@${s.target}: ${n}`)
        note(n)
      }
      const toCell = (outcome: (typeof guarded)['outcome']): ArenaCellOutcome => {
        if ('value' in outcome) {
          for (const error of outcome.value.teardownErrors ?? []) note(`teardown ${error}`)
          return outcome.value
        }
        const err = outcome.error
        if (err instanceof ArenaUsageError) throw err
        const msg = err instanceof Error ? err.message : String(err)
        console.error(`${s.engineId}@${s.target}: cell failed cleanly (${msg}); continuing race`)
        note(msg)
        const failure = err instanceof ArenaCellFailure ? err : null
        for (const error of failure?.teardownErrors ?? []) note(`teardown ${error}`)
        return failedCellResult(s, (Date.now() - started) / 1000, failure?.spendUsd ?? 0)
      }
      results.push(settleGuardedCell({ guarded, cleanTwin, toCell, markDied: markTargetDied }))
      if (opts.out) checkpoint(false)
    }
    const interrupted = raceStop.interrupted()
    const { rows, fairness } = checkpoint(!interrupted)
    console.log(formatArenaScorecard(rows, fairness, interrupted))
    console.log(arms.formatRoleCostLines(arms.buildRoleCostRows(results)).join('\n'))
    return interrupted ? 1 : arenaExitCode(rows, fairness)
  } catch (err) {
    console.error(`arena-race: ${(err as Error).message}`)
    return err instanceof ArenaUsageError ? 2 : 1
  } finally {
    raceStop.dispose()
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href)
  arenaStop.exitAfterArenaStop(await main())
