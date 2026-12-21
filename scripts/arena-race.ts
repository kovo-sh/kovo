#!/usr/bin/env node
/**
 * arena-race: head-to-head engine arena over the warm-farm cluster (EXPERIMENT-HARNESS-ARCH b).
 *
 *   node scripts/arena-race.ts --engines <e1,e2,...> --apps <a1,a2,...> [--twins <t1,t2,...>] [--run-dir <dir>]
 *        [--budget 4] [--target-urls <app=url,...>] [--repo-dirs <target=dir,...>]
 *        [--variant-leads <target=ghsa-variant-leads.json,...>]
 *        [--personas-json <path>] [--personas-dir <warm-farm state>] [--transcript-dir <dir>]
 *        [--templates-json <path>] [--data-dir <dir>] [--profile-filter <substr>] [--no-llm] [--skip-smoke]
 *        [--dry-run] [--local] [--out <json>] [--timeout-sec <n>]
 *        [--record-cassettes <dir> | --playback-cassettes <dir>]
 *   node scripts/arena-race.ts merge --out <merged.json> <race.json>...   (cells carry `role`: self-scoring docs)
 * Targets / run dir (`lib/arena-targets.ts`, `lib/arena-run-dir.ts`): `--repo-dirs` maps every target or none (a twin
 * never shares an app's realpath); `--variant-leads` scopes `KOVO_VARIANT_LEADS_PATH` per in-process cell (an unmapped
 * cell clears it: never inherits an ambient leads file; a twin is mapped iff its paired app is); the LLM pool loads ONCE from a lock-free data-dir snapshot (no per-cell Store).
 *
 * Engines: `default` (the production engine via `kovo-bench`; `--no-llm` races `--mode no-llm`, `--budget-usd` always
 * forwarded) plus quarantined experiments, each resolved by one slug (or a short swarm alias, incl. the single-lane
 * `solo` baseline: `lib/arena-engine-arms.ts`) through `src/server/experiments/registry.ts` (never composed).
 * Every experiment dir is validated by `scripts/check-experiments.ts` first and its inventory (count/ageDays/loc) is printed.
 * Placement (`lib/arena-placement.ts`): a bench cell runs on its pinned topology home node, else on the node a
 * run-time anyNode peak-RSS lease admits (none admitted = cell fails closed); `--local` runs on this host instead. `--budget` is the USD cap per (engine, target) cell.
 * Live experiment cells run in-process over the production Execution spine: `runCell` (`src/server/app/run-cell.ts`,
 * via `lib/arena-race-cell.ts`) composes the seam (broker, kernel, vault, browser, repo mount, declared personas with
 * their auth kind / secret custody / privilege tier, the cell Store's LLM profiles) against the target's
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
 * (any non-5xx answer = alive) and a target that dies is `target_died` (excluded from scoring, never scored as 0). `PREMATURE_NON_BUDGET_STOP`, `TARGET_LIVENESS_LOST`, `COHORT_ASYMMETRY`, or
 * `TWIN_CELL_FAILED` turn the `WINNER:` line into `INCONCLUSIVE (FAIRNESS_VIOLATION: ...)`. `PERSONA_AUTH_DEAD`
 * (`lib/arena-persona-liveness.ts`, `--auth-check-path`) fails a cell before any LLM call.
 * LLM cassettes (`lib/arena-cassette.mts`): every cell records to / replays `$0` (Synth-LLM SSE replay lane) from
 * `<dir>/<engine>__<target>.jsonl`; cells carry `cassetteMode` + `cassettePath` (+ playback `cassetteTelemetry`).
 * OOB custody (`lib/arena-oob-broker.ts`): one real canary listener per race backs every cell's `oob_custody` rounds.
 * Role cost: in-process cells carry `roleCost` (coordinator vs worker USD + cached-input shares), printed per engine.
 */
import { spawn } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import type { InProcessPersonaConfig } from '../src/server/app/in-process-execution-seam.ts'
import {
  loadLabFsSentinelMap,
  type LabFsSentinelMap,
} from '../src/server/runtime/lab/lab-fs-sentinel-handoff.ts'
import type {
  ExperimentManifest,
  KovoEngine,
  KovoEngineResult,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { SWARM_DRAIN_FLUSH_GRACE_MS } from '../src/server/core/budgets/run-safety-budgets-swarm.ts'
import * as arms from './lib/arena-engine-arms.ts'
import { resolveArenaCassetteMode } from './lib/arena-cassette.mts'
import { createArenaOobBroker, type ArenaOobBroker } from './lib/arena-oob-broker.ts'
import {
  ArenaCellFailure,
  loadArenaPersonaConfigs,
  runArenaCell,
  type ArenaCellResult,
} from './lib/arena-race-cell.ts'
import { loadTemplatesForTarget } from './lib/arena-templates.ts'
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
  runLivenessGuarded,
  settleGuardedCell,
  UNREPORTED_STOP_REASON,
} from './lib/arena-fairness.ts'
import {
  ArenaUsageError,
  loadArenaPersonas,
  personaSecrets,
  type ArenaPersonaSources,
} from './lib/arena-cell-runtime.ts'
import * as arenaTargets from './lib/arena-targets.ts'
import {
  planArenaPlacement,
  withArenaPlacement,
  type ArenaPlacement,
} from './lib/arena-placement.ts'
import * as arenaRunDir from './lib/arena-run-dir.ts'
import { sshArgv } from './lib/arena-remote-argv.ts'
import {
  listExperimentEngines,
  registerExperimentEngine,
} from '../src/server/experiments/registry.ts'
import { formatExperimentsReport, validateExperimentsQuarantine } from './check-experiments.ts'
import { evaluateSmokeLiveness, parseSmokeArgs, runLiveSmoke } from './experiment-smoke.ts'

/** Typed view of the zero-dependency `scripts/lib/warm-farm-topology.mjs` exports this runner uses. */
interface WarmFarmTopologyLib {
  loadWarmFarmTopology(): { source: 'file' | 'fallback' }
  homeNodeFor(topology: unknown, target: string): string | null
}

export { buildScoreRows, formatArenaScorecard, type ArenaScoreRow } from './lib/arena-scoring.ts'
export { ArenaCellStrandedError, settleOrStrand } from './lib/arena-graceful-stop.ts'
export type { ArenaCellError, SmokePreflightRecord } from './lib/arena-graceful-stop.ts'
const { settleOrStrand } = arenaStop
export { ArenaCellFailure, type ArenaCellResult } from './lib/arena-race-cell.ts'

export const DEFAULT_ENGINE_ID = 'default'

// The graduated production coding swarm keeps its arena slug (and the `solo` single-lane baseline races beside it).
arms.registerArenaSwarmArms()
const DEFAULT_BUDGET_USD = 4
const ROOT = resolve(fileURLToPath(import.meta.url), '../..')
/** One path segment: the cassette / transcript safe-segment rule, so a URL target never puts `/` in a temp path. */
const safeSegment = (s: string): string => s.replace(/[^A-Za-z0-9._-]/g, '_')

export interface ArenaOptions {
  engines: string[]
  apps: string[]
  twins: string[]
  budgetUsd: number
  /** Base URL per arena target for in-process experiment cells (`app=url`). */
  targetUrls: Record<string, string>
  /** White-box repo per target (`--repo-dirs`): complete or empty (`lib/arena-targets.ts`). */
  repoDirs: Record<string, string>
  /** `ghsa-variant-leads.json` per target (`--variant-leads`); unmapped = unassisted cell (`lib/arena-targets.ts`). */
  variantLeads: Record<string, string>
  /** Race run dir (`--run-dir`, default `~/.cache/kovo/arena/<runId>`). */
  runDir: string | null
  /** Profile pool loaded once from the startup data-dir snapshot (never argv; empty = no LLM port). */
  llmPool: arenaRunDir.ArenaRunDir['llmPool']
  /** Multi-origin FS sentinel map loaded ONCE at startup (`KOVO_LAB_FS_SENTINEL_MAP`, consumed before any cell). */
  fsSentinels: LabFsSentinelMap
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
  /** LLM cassette mode for every cell (`record` / `playback` read / write `<dir>/<engine>__<target>.jsonl`). */
  cassette: { mode: 'record' | 'playback' | 'none'; dir: string | null }
  personaAuth: personaAuth.PersonaAuthGateConfig // pre-cell persona auth liveness gate
}

export interface ArenaStep {
  /** The `--engines` selector verbatim (`solo`, `coordinator`, a full id): the `--out` join key callers look up. */
  engineId: string
  target: string
  role: 'app' | 'twin'
  placement: ArenaPlacement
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
    repoDirs: {},
    variantLeads: {},
    runDir: null,
    llmPool: [],
    fsSentinels: new Map(),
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
    cassette: { mode: 'none', dir: null },
    personaAuth: { checkPath: null },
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
    if (a === '--engines') opts.engines = csv(val()) // kept verbatim: each cell reports the selector it ran
    else if (a === '--apps') opts.apps = csv(val())
    else if (a === '--twins') opts.twins = csv(val())
    else if (a === '--budget') opts.budgetUsd = Number(val())
    else if (a === '--out') opts.out = val()
    else if (a === '--repo-dirs') opts.repoDirs = arenaTargets.parseRepoDirs(val())
    else if (a === '--variant-leads') opts.variantLeads = arenaTargets.parseVariantLeads(val())
    else if (a === '--repo-dir' || a === '--repo')
      throw new ArenaUsageError(
        `${a} was replaced by --repo-dirs <target>=<dir>,... (one repo per target)`,
      )
    else if (a === '--run-dir') opts.runDir = val()
    else if (a === '--personas-json') opts.personasJson = val()
    else if (a === '--personas-dir') opts.personasDir = val()
    else if (a === '--transcript-dir') opts.transcriptDir = val()
    else if (a === '--templates-json') opts.templatesJson = val()
    else if (a === '--data-dir') opts.dataDir = val()
    else if (a === '--profile-filter') opts.profileFilter = val()
    else if (a === '--no-llm') opts.noLlm = true
    else if (a === '--skip-smoke') opts.skipSmoke = true
    else if (a === '--auth-check-path') opts.personaAuth.checkPath = val()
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
  arenaTargets.validateArenaTargets(opts)
  // Only in-process cells project `/surface/`; `kovo-bench` would silently race the default arm unassisted.
  if (Object.keys(opts.variantLeads).length > 0 && opts.engines.includes(DEFAULT_ENGINE_ID))
    throw new ArenaUsageError(
      `--variant-leads applies to in-process experiment cells only (drop '${DEFAULT_ENGINE_ID}' from --engines)`,
    )
  if (!Number.isFinite(opts.budgetUsd) || opts.budgetUsd <= 0)
    throw new ArenaUsageError('--budget must be a positive USD amount')
  if (new Set(opts.engines.map(arms.resolveArenaEngineSelector)).size !== opts.engines.length)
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
): ReturnType<typeof loadArenaPersonas> {
  return loadArenaPersonas(target, personaSources(opts, target))
}

/** The ONE persona source resolution for `target` (wire map and declared `runCell` personas alike). */
function personaSources(opts: ArenaOptions, target: string): ArenaPersonaSources {
  return {
    personasJson: opts.personasJson,
    personasDir: opts.personasDir ?? process.env.KOVO_WARM_FARM_STATE_DIR?.trim() ?? null,
    isTwin: opts.twins.includes(target),
    targetUrl: opts.targetUrls[target] ?? (/^https?:\/\//.test(target) ? target : null),
  }
}

/**
 * Validate the experiments quarantine (the code about to load; the repo-wide main-path fence stays a merge-gate
 * check), print its inventory, and register every experiment that ships an `engine.ts`.
 */
export async function loadExperimentEngines(): Promise<void> {
  const srcDir = join(ROOT, 'src', 'server')
  const experimentsDir = join(srcDir, 'experiments')
  const report = validateExperimentsQuarantine({ experimentsDir, srcDir, nowMs: Date.now() })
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

/** Engine-major race plan: every engine runs every app and twin at its `ArenaPlacement`. */
export function buildArenaPlan(
  opts: ArenaOptions,
  topo: WarmFarmTopologyLib,
  topology: unknown,
): ArenaStep[] {
  const experimental = new Set(opts.engines.filter(e => e !== DEFAULT_ENGINE_ID))
  for (const e of experimental) arms.resolveArenaEngine(e) // unknown selectors fail before any cell
  const targets = [
    ...opts.apps.map(t => ({ t, role: 'app' as const })),
    ...opts.twins.map(t => ({ t, role: 'twin' as const })),
  ]
  return opts.engines.flatMap(engineId =>
    targets.map(({ t, role }) => ({
      engineId,
      target: t,
      role,
      placement: planArenaPlacement({
        local: opts.local,
        inProcess: experimental.has(engineId),
        homeNodeOf: () => topo.homeNodeFor(topology, t),
      }),
      budgetUsd: opts.budgetUsd,
      benchCmd: experimental.has(engineId)
        ? null
        : arenaTargets.withBenchRepo(
            arms.defaultBenchCommand({ ...opts, target: t }),
            arenaTargets.targetRepoDir(opts, t),
          ),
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

/** Durable cell data dir (Store + `agent-sessions/`): `--transcript-dir`, else `<out>.transcripts`, else ephemeral. */
function cellTranscriptDir(
  opts: ArenaOptions,
  cellId: string,
): { dir: string; persisted: boolean } {
  const root = opts.transcriptDir ?? (opts.out ? `${opts.out}.transcripts` : null)
  if (root === null)
    return { dir: mkdtempSync(join(tmpdir(), 'kovo-arena-transcript-')), persisted: false }
  return { dir: join(resolve(root), safeSegment(cellId)), persisted: true }
}

/** Declared `runCell` personas for `target` (auth kind, secret custody and privilege tier intact). */
export function loadPersonaConfigsForTarget(
  opts: ArenaOptions,
  target: string,
): InProcessPersonaConfig[] {
  return loadArenaPersonaConfigs(target, personaSources(opts, target))
}

/** Live experiment cell: the resolved engine over the production spine (`runCell`; always torn down). */
export async function runExperimentStep(
  step: ArenaStep,
  opts: ArenaOptions,
  raceStop = arenaStop.unarmedArenaRaceStop(),
  oob: Pick<ArenaOobBroker, 'canaryBroker'> | null = null, // null: OOB rounds fail closed
): Promise<ArenaCellResult> {
  const url = experimentTargetUrl(opts, step.target)
  return runArenaCell({
    step,
    url,
    engine: arms.resolveArenaEngine(step.engineId).engine,
    personas: loadPersonaConfigsForTarget(opts, step.target),
    secrets: personaSecrets(loadPersonasForTarget(opts, step.target)),
    seedTemplates: loadTemplatesForTarget(opts, step.target),
    repoDir: arenaTargets.targetRepoDir(opts, step.target),
    variantLeadsPath: arenaTargets.targetVariantLeads(opts, step.target),
    cellDir: cellTranscriptDir(opts, `${step.engineId}@${step.target}`),
    sourceDataDir: arenaRunDir.resolveArenaSourceDataDir(opts, process.env),
    profileFilter: opts.profileFilter,
    noLlm: opts.noLlm,
    cassette: opts.cassette,
    llmPool: opts.llmPool,
    raceStop,
    fsSentinels: opts.fsSentinels,
    oob,
  })
}

/** The preflight's target: the first app, else (a twin-only race) the first twin. */
const smokeTarget = (opts: ArenaOptions): string | null => opts.apps[0] ?? opts.twins[0] ?? null

/** Preflight plan: experiment engines only (the `default` engine is smoked via kovo-bench + --telemetry-json). */
export function buildSmokePreflightPlan(
  opts: ArenaOptions,
  plan: readonly ArenaStep[],
): SmokePreflightPlan {
  const engines = [...new Set(plan.filter(s => s.benchCmd === null).map(s => s.engineId))]
  return { enabled: !opts.skipSmoke, firstTarget: smokeTarget(opts), engines }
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
  const target = smokeTarget(opts)!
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
      arms.resolveArenaEngine(engineId).manifest.id,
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
    const target = smokeTarget(opts) ?? ''
    return { engineId, target, ok: false, failedChecks: ['preflight_error'], errors: [msg] }
  }
}

/** How often a running `default`-engine bench child re-checks the race stop (`raceStop.interrupted()`) and deadline. */
const BENCH_STOP_POLL_MS = 200

type ArenaChildEnd =
  | { readonly stop: arenaStop.ArenaStopReason }
  | {
      readonly code: number | null
      readonly signal: NodeJS.Signals | null
      readonly stdout: string
    }

/**
 * Run `argv` without blocking the event loop (SIGTERM / SIGINT handlers stay live). Once the race is interrupted or
 * `deadlineMs` passes, the child gets SIGTERM (SIGKILL after the registered flush grace) and the run resolves with
 * the stop reason instead of its exit status.
 */
function runArenaChild(
  argv: readonly string[],
  o: {
    readonly captureStdout: boolean
    readonly deadlineMs: number | null
    readonly interrupted: () => boolean
  },
): Promise<ArenaChildEnd> {
  const [bin, ...args] = argv
  const child = spawn(bin!, args, {
    stdio: ['ignore', o.captureStdout ? 'pipe' : 'inherit', 'inherit'],
  })
  let stdout = ''
  child.stdout?.setEncoding('utf8').on('data', (chunk: string) => (stdout += chunk))
  return new Promise((resolvePromise, reject) => {
    let stop: arenaStop.ArenaStopReason | null = null
    let killTimer: NodeJS.Timeout | null = null
    const check = (): void => {
      if (stop !== null) return
      if (o.interrupted()) stop = 'signal'
      else if (o.deadlineMs !== null && Date.now() >= o.deadlineMs) stop = 'wall_clock'
      else return
      child.kill('SIGTERM')
      killTimer = setTimeout(() => child.kill('SIGKILL'), SWARM_DRAIN_FLUSH_GRACE_MS)
    }
    const poll = setInterval(check, BENCH_STOP_POLL_MS)
    const settle = (end: () => void): void => {
      clearInterval(poll)
      if (killTimer !== null) clearTimeout(killTimer)
      end()
    }
    child.once('error', err => settle(() => reject(err)))
    child.once('close', (code, signal) =>
      settle(() => resolvePromise(stop !== null ? { stop } : { code, signal, stdout })),
    )
  })
}

/**
 * `default`-engine cell: `kovo-bench` (over `ssh` on the cell's placed node unless `--local`) as an async child under
 * the per-cell `--timeout-sec` deadline and the race's SIGTERM / SIGINT stop. A stopped cell has no bench result: it
 * is recorded failed with the attested `stopReason: wall_clock | signal`. The `--out` temp file is always removed
 * (remote: a stopped bench is also signalled by its unique out path).
 */
async function runStep(
  step: ArenaStep,
  node: string | null,
  raceStop: arenaStop.ArenaRaceStop,
): Promise<ArenaCellOutcome> {
  const label = `${step.engineId}@${step.target}`
  const started = Date.now()
  const timeoutMs = raceStop.cellTimeoutMs()
  const live = {
    deadlineMs: timeoutMs === null ? null : started + timeoutMs,
    interrupted: () => raceStop.interrupted(),
  }
  const outPath = `/tmp/kovo-arena-${process.pid}-${safeSegment(step.engineId)}-${safeSegment(step.target)}.json`
  const via = (argv: readonly string[]): string[] =>
    node === null ? [...argv] : sshArgv(node, argv)
  let stopped = false
  try {
    const run = await runArenaChild(via([...step.benchCmd!, '--out', outPath]), {
      ...live,
      captureStdout: false,
    })
    if (!('stop' in run) && run.code !== 0)
      throw new Error(`${label}: bench exited ${run.code ?? run.signal}`)
    const read =
      'stop' in run || node === null
        ? run
        : await runArenaChild(via(['cat', '--', outPath]), { ...live, captureStdout: true })
    if ('stop' in read) {
      stopped = true
      console.error(`[arena-race] ${label}: bench cell stopped (stopReason=${read.stop})`)
      return { ...failedCellResult(step, (Date.now() - started) / 1000), stopReason: read.stop }
    }
    if (read.code !== 0) throw new Error(`${label}: cannot read bench result`)
    const raw = node === null ? readFileSync(outPath, 'utf8') : read.stdout
    const json = JSON.parse(raw) as {
      stopReason?: unknown
      summary?: { stopReason?: unknown }
    }
    const reported = json.stopReason ?? json.summary?.stopReason
    const stopReason =
      typeof reported === 'string' && reported !== '' ? reported : UNREPORTED_STOP_REASON
    return {
      ...resultFromBenchJson(step, json),
      role: step.role,
      stopReason,
      budgetUsd: step.budgetUsd,
    }
  } finally {
    await removeBenchOut(node, outPath, stopped)
  }
}

/** Remove a bench `--out` temp file; a remote stop first signals the bench still holding that unique path. */
async function removeBenchOut(
  node: string | null,
  outPath: string,
  stopped: boolean,
): Promise<void> {
  if (node === null) return rmSync(outPath, { force: true })
  // `[/]` keeps the pkill pattern from matching the remote shell's own command line (it carries the literal).
  const kill = stopped ? `pkill -TERM -f -- '[/]${outPath.slice(1)}'; ` : ''
  const end = await runArenaChild(['ssh', node, '--', `${kill}rm -f -- '${outPath}'`], {
    captureStdout: false,
    deadlineMs: Date.now() + SWARM_DRAIN_FLUSH_GRACE_MS,
    interrupted: () => false,
  })
  if ('stop' in end || end.code !== 0)
    console.error(`[arena-race] WARN remote bench out cleanup failed on ${node}: ${outPath}`)
}

export async function main(argv: readonly string[] = process.argv.slice(2)): Promise<number> {
  const raceStop = arenaStop.createArenaRaceStop()
  let oob: ArenaOobBroker | null = null // one canary listener per race, shared by every in-process cell
  try {
    if (argv[0] === 'merge') return arenaStop.runArenaMerge(argv.slice(1))
    const opts = parseArenaArgs(raceStop.parseArgs(argv))
    // Once, before any preflight / cell / worker: the map env is consumed so no sandbox or grandchild inherits it.
    opts.fsSentinels = loadLabFsSentinelMap(process.env)
    console.error(`[arena-race] fs-sentinel-origins=${opts.fsSentinels.size}`)
    await loadExperimentEngines()
    const topo = (await import(
      pathToFileURL(join(ROOT, 'scripts/lib/warm-farm-topology.mjs')).href
    )) as WarmFarmTopologyLib
    const topology = topo.loadWarmFarmTopology()
    const plan = buildArenaPlan(opts, topo, topology)
    const waitMs = raceStop.cellTimeoutMs() ?? 0
    const placeCtx = { topology, env: process.env, waitMs, lease: {} }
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
        variantLeads: opts.variantLeads,
        steps: plan,
      }
      console.log(JSON.stringify(doc, null, 2))
      if (opts.out) atomicWriteJsonSync(opts.out, doc)
      return 0
    }
    for (const s of plan) if (s.benchCmd === null) experimentTargetUrl(opts, s.target)
    const sourceDataDir = arenaRunDir.resolveArenaSourceDataDir(opts, process.env)
    const run = arenaRunDir.prepareArenaRunDir({ ...opts, sourceDataDir, env: process.env })
    opts.llmPool = run.llmPool // one snapshot, one pool: no cell opens a Store on the source data dir
    console.error(`[arena-race] run-dir=${run.runDir} llm-pool=${run.llmPool.length}`)
    if (plan.some(s => s.benchCmd === null)) oob = await createArenaOobBroker({ local: opts.local })
    const results: ArenaCellOutcome[] = []
    const errors: ArenaCellError[] = []
    const preflight = new Map<string, SmokePreflightRecord>()
    const checkpoint = (complete: boolean) =>
      arenaStop.checkpointArenaRace(opts.out, {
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
      const guarded = await runLivenessGuarded<
        ArenaCellOutcome & { teardownErrors?: readonly string[] }
      >({
        url: targetBaseUrl(opts, s.target),
        run: async () =>
          s.benchCmd === null
            ? runExperimentStep(s, opts, raceStop, oob)
            : withArenaPlacement(s.placement, { ...placeCtx, target: s.target }, node =>
                runStep(s, node, raceStop),
              ),
        connRefusedOf: cell => cell.connRefused ?? 0,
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
        const elapsedSec = (Date.now() - started) / 1000
        return failedCellResult(s, elapsedSec, failure?.spendUsd ?? 0, failure?.persisted ?? null)
      }
      results.push(settleGuardedCell({ guarded, toCell, markDied: markTargetDied }))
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
    await oob?.close()
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href)
  arenaStop.exitAfterArenaStop(await main())
