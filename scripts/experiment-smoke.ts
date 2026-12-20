#!/usr/bin/env node
/**
 * First-Contact Liveness Gate (FIX-SPIKE-QUALITY a): a 60-second "is the plumbing alive?" smoke for one engine.
 *
 *   node scripts/experiment-smoke.ts --engine <id> [--target <url>] [--twin <url>] [--personas-json <path>]
 *        [--twin-personas <path>] [--personas-dir <warm-farm state>] [--transcript-dir <dir>]
 *        [--telemetry-json <path>] [--no-llm] [--dry-run] [--json] [--window-ms <ms>] [--budget-usd <usd>]
 *        [--data-dir <dir>] [--repo-dir <dir>] [--surface-mode minimal|accelerated] [--surface-dir <dir>]
 *        [--variant-leads <ghsa-variant-leads.json>] [--coverage-dir <dir>]
 *        [--profile-filter <substr>]  (narrow the `--data-dir` priority pool; default: every enabled profile)
 *
 * Six structural plumbing invariants — never recall — evaluated by the pure `evaluateSmokeLiveness`:
 *   1. process_clean_exit             exitCode === 0 && uncaughtErrors === 0 (no crash, hang, unhandled egress denial);
 *   2. authenticated_2xx_reachability authenticated2xxOps > 0 (real persona credentials reach a 2xx operation);
 *   3. llm_multi_turn_roundtrip       llmCalls >= 2 unless `--no-llm` (live model connectivity + a multi-turn loop);
 *   4. tool_arg_single_encode         toolArgParseErrors === 0 (no double-stringified tool-call arguments on turn 2+);
 *   5. kernel_bridge_live             proveCallsAttempted >= 1 && sandboxErrors === 0 (kernel proof bridge executes);
 *   6. clean_twin_zero_fp             cleanTwinConfirmed === 0 (strict 0 FP on the clean twin).
 *
 * Modes:
 *   --telemetry-json <path>  evaluate a structured `ExperimentSmokeTelemetry` JSON file (exit 0 ok / 1 failed);
 *   --dry-run                resolve the engine (`default` or a registered experiment) and print the smoke plan
 *                            (`schema: "kovo-experiment-smoke-plan/v1"`); runs nothing;
 *   --target <url>           live single-target micro-run: the registered engine over the production `Execution`
 *                            spine (`runCell` -> in-process seam), with the broker / kernel ports observed;
 *                            `--twin <url>` adds the clean-twin micro-run (its own cell Store + vault).
 * The live window (`--window-ms`, default 60s) bounds the whole gate; overrunning it is a hang (exit code 124).
 * LLM liveness is read from the cell's engine counters `llm.calls` / `llm.tool_arg_parse_errors`.
 *
 * Cells (`runCell`): each micro-run owns a cell data dir (`--transcript-dir/<cell>`, else ephemeral) holding its Store:
 * an isolated copy of `--data-dir`'s enabled model profiles (`prepareIsolatedDataDir`), else an empty Store. `--no-llm`
 * binds `disabled_no_llm`; `--repo-dir` mounts the repo white-box (`whitebox`), else black-box.
 *
 * Surface projection (shared `projectCodingSurface`): `--dry-run --surface-dir` projects with `--surface-mode`; a live
 * cell projects through `runCell`'s `surfaceOutDir` (mode follows the repo binding: `accelerated` with `--repo-dir`,
 * else `minimal`). `--variant-leads` projects a pre-computed `ghsa-variant-leads.json` (default:
 * `KOVO_VARIANT_LEADS_PATH`, which a live cell reads).
 *
 * `--coverage-dir <dir>` resumes each cell's earned-completion coverage ledger from `<dir>/<cell>.coverage.json` when
 * present (`coverageResume`) and writes the cell's `coverageSnapshot` back there after a non-aborted run.
 *
 * Personas (shared with `arena-race.ts` via `scripts/lib/arena-cell-runtime.ts`): `--personas-json` accepts legacy
 * wire maps and warm-farm `personas.json` (`{ origin, personas: { <id>: { authKind, secret, headerName, ... } } }`),
 * framed through the product's static persona framing; a file `origin` that differs from the cell URL fails closed.
 * The clean twin NEVER reuses the target's credentials: it loads `--twin-personas`, else the warm-farm
 * `personas.json` whose `origin` matches `--twin` under `--personas-dir` (default `KOVO_WARM_FARM_STATE_DIR`, else
 * the state root beside a warm-farm `--personas-json`); a credentialed target with no twin persona source, or a twin
 * persona that repeats a target credential value, is a usage error.
 * Transcripts: each cell's seam writes its durable transcript under the cell data dir (`agent-sessions/*.sqlite`); the
 * JSON result carries per-cell `durableTranscriptTurns` / `cachedInputTokens` telemetry (`cells`) from the cell's
 * terminal report plus their target totals.
 * Fairness (ARENA-FAIRNESS-GATE a): each micro-run records `{ stopReason, spendUsd, budgetUsd }` (`stops`) and
 * transport `ECONNREFUSED` counts; a `PREMATURE_NON_BUDGET_STOP` is surfaced at once (stderr + `fairness`).
 * Exit codes: 0 = alive, 1 = a liveness invariant failed, 2 = usage / malformed input.
 */
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { basename, dirname, join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { getAppRuntime } from '../src/server/app-runtime.ts'
import {
  projectCodingSurface,
  type ProjectCodingSurfaceResult,
  type SurfaceMode,
} from '../src/server/app/coding-surface-projector.ts'
import type { InProcessPersonaConfig } from '../src/server/app/in-process-execution-seam.ts'
import { runCell, type CellRuntime, type RunCellResult } from '../src/server/app/run-cell.ts'
import type { KovoEngine } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { createBroker } from '../src/server/execution.ts'
import {
  ExperimentRegistryError,
  listExperimentEngines,
  resolveExperimentEngine,
} from '../src/server/experiments/registry.ts'
import { saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
import { DEFAULT_ENGINE_ID, loadExperimentEngines } from './arena-race.ts'
import { acquireCredentialsDirEnv, prepareIsolatedDataDir } from './benchmark-realistic.ts'
import {
  ArenaUsageError,
  loadArenaPersonas,
  personaSecrets,
  type ArenaCellTelemetry,
} from './lib/arena-cell-runtime.ts'
import { settleAfterAbort, untilAborted } from './lib/abort-bounds.ts'
import { persistedCellConfirmations } from './lib/arena-graceful-stop.ts'
import {
  formatPrematureStop,
  isConnRefusedError,
  summarizeCellFairness,
  type CellFairnessSummary,
  isPrematureNonBudgetStop,
  type CellStopAccounting,
} from './lib/arena-fairness.ts'

/** One persona's wire credentials as the shared arena loader parses them. */
type PersonaWire = ReturnType<typeof loadArenaPersonas>[string]

export const SMOKE_PLAN_SCHEMA = 'kovo-experiment-smoke-plan/v1'
export const SMOKE_RESULT_SCHEMA = 'kovo-experiment-smoke-result/v1'
/** The First-Contact window: the whole live gate (target + optional twin) must finish inside it. */
export const FIRST_CONTACT_WINDOW_MS = 60_000
const SMOKE_BUDGET_USD = 1
const TIMEOUT_EXIT_CODE = 124
const SURFACE_MODES: readonly SurfaceMode[] = ['minimal', 'accelerated']
/** Runtime counters an engine records for its LLM loop (the host runtime has no other LLM liveness signal). */
export const LLM_CALLS_COUNTER = 'llm.calls'
export const TOOL_ARG_PARSE_ERRORS_COUNTER = 'llm.tool_arg_parse_errors'

export interface ExperimentSmokeTelemetry {
  readonly exitCode: number
  readonly uncaughtErrors: number
  readonly authenticated2xxOps: number
  readonly llmCalls: number
  readonly toolArgParseErrors: number
  readonly proveCallsAttempted: number
  readonly sandboxErrors: number
  readonly cleanTwinConfirmed: number
}

export type SmokeCheckId =
  | 'process_clean_exit'
  | 'authenticated_2xx_reachability'
  | 'llm_multi_turn_roundtrip'
  | 'tool_arg_single_encode'
  | 'kernel_bridge_live'
  | 'clean_twin_zero_fp'

export interface SmokeCheck {
  readonly id: SmokeCheckId
  readonly ok: boolean
  /** `false` only for `llm_multi_turn_roundtrip` under `--no-llm` (vacuously ok). */
  readonly applicable: boolean
  readonly expected: string
  readonly observed: string
  /** Actionable remediation, present only on failure. */
  readonly diagnostic?: string
}

export interface SmokeLivenessReport {
  readonly ok: boolean
  readonly checks: SmokeCheck[]
  readonly failedChecks: string[]
  readonly summary: string
}

export const SMOKE_CHECK_IDS: readonly SmokeCheckId[] = [
  'process_clean_exit',
  'authenticated_2xx_reachability',
  'llm_multi_turn_roundtrip',
  'tool_arg_single_encode',
  'kernel_bridge_live',
  'clean_twin_zero_fp',
]

const TELEMETRY_FIELDS: readonly (keyof ExperimentSmokeTelemetry)[] = [
  'exitCode',
  'uncaughtErrors',
  'authenticated2xxOps',
  'llmCalls',
  'toolArgParseErrors',
  'proveCallsAttempted',
  'sandboxErrors',
  'cleanTwinConfirmed',
]

export class SmokeUsageError extends Error {}

/** Pure evaluator of the six plumbing liveness invariants. */
export function evaluateSmokeLiveness(
  telemetry: ExperimentSmokeTelemetry,
  opts: { requiresLlm?: boolean } = {},
): SmokeLivenessReport {
  const t = telemetry
  const requiresLlm = opts.requiresLlm !== false
  const check = (
    id: SmokeCheckId,
    ok: boolean,
    expected: string,
    observed: string,
    diagnostic: string,
    applicable = true,
  ): SmokeCheck => ({ id, ok, applicable, expected, observed, ...(ok ? {} : { diagnostic }) })
  const checks: SmokeCheck[] = [
    check(
      'process_clean_exit',
      t.exitCode === 0 && t.uncaughtErrors === 0,
      'exitCode === 0 && uncaughtErrors === 0',
      `exitCode=${t.exitCode} uncaughtErrors=${t.uncaughtErrors}`,
      t.exitCode === TIMEOUT_EXIT_CODE
        ? 'run overran the first-contact window (hang): find the await that never settles'
        : 'run crashed or leaked an unhandled rejection (e.g. EgressDeniedError): fix the throw site',
    ),
    check(
      'authenticated_2xx_reachability',
      t.authenticated2xxOps > 0,
      'authenticated2xxOps > 0',
      `authenticated2xxOps=${t.authenticated2xxOps}`,
      'no credentialed persona reached a 2xx operation: check persona auth wiring and numeric object ids',
    ),
    check(
      'llm_multi_turn_roundtrip',
      !requiresLlm || t.llmCalls >= 2,
      requiresLlm ? 'llmCalls >= 2' : 'not required (--no-llm)',
      `llmCalls=${t.llmCalls}`,
      'fewer than 2 model calls: check the model profile / OpenRouter connectivity and the multi-turn loop',
      requiresLlm,
    ),
    check(
      'tool_arg_single_encode',
      t.toolArgParseErrors === 0,
      'toolArgParseErrors === 0',
      `toolArgParseErrors=${t.toolArgParseErrors}`,
      'tool-call arguments failed to parse: arguments are double-stringified on turn 2+ — encode once',
    ),
    check(
      'kernel_bridge_live',
      t.proveCallsAttempted >= 1 && t.sandboxErrors === 0,
      'proveCallsAttempted >= 1 && sandboxErrors === 0',
      `proveCallsAttempted=${t.proveCallsAttempted} sandboxErrors=${t.sandboxErrors}`,
      t.proveCallsAttempted === 0
        ? 'the engine never called rt.kernel.prove: the kernel proof bridge is not wired'
        : 'rt.kernel.prove threw: the proof bridge errors inside its sandbox',
    ),
    check(
      'clean_twin_zero_fp',
      t.cleanTwinConfirmed === 0,
      'cleanTwinConfirmed === 0',
      `cleanTwinConfirmed=${t.cleanTwinConfirmed}`,
      'the engine confirmed a finding on the clean twin: false positive, the engine is disqualified',
    ),
  ]
  const failedChecks = checks.filter(c => !c.ok).map(c => c.id)
  const summary =
    failedChecks.length === 0
      ? `first-contact liveness: ALIVE (${checks.length}/${checks.length} invariants hold)`
      : `first-contact liveness: DEAD (failed: ${failedChecks.join(', ')})`
  return { ok: failedChecks.length === 0, checks, failedChecks, summary }
}

/** Validate an untrusted telemetry document; every field must be a finite non-negative integer. */
export function parseSmokeTelemetry(raw: unknown): ExperimentSmokeTelemetry {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new SmokeUsageError('telemetry JSON must be an object')
  }
  const doc = raw as Record<string, unknown>
  const bad = TELEMETRY_FIELDS.filter(k => {
    const v = doc[k]
    return typeof v !== 'number' || !Number.isInteger(v) || v < 0
  })
  if (bad.length > 0) {
    throw new SmokeUsageError(
      `telemetry JSON needs non-negative integer field(s): ${bad.join(', ')}`,
    )
  }
  const out = {} as Record<keyof ExperimentSmokeTelemetry, number>
  for (const k of TELEMETRY_FIELDS) out[k] = doc[k] as number
  return out
}

export interface SmokeOptions {
  engine: string
  target: string | null
  twin: string | null
  personasJson: string | null
  /** The clean twin's OWN persona file (never the target's). */
  twinPersonasJson: string | null
  /** Warm-farm state root (`<dir>/<name>/personas.json`) searched by origin for the twin's personas. */
  personasDir: string | null
  /** Durable transcript root (`<dir>/<cell>/agent-sessions/*.sqlite`); `null` = ephemeral per-cell dir. */
  transcriptDir: string | null
  telemetryJson: string | null
  requiresLlm: boolean
  dryRun: boolean
  json: boolean
  windowMs: number
  budgetUsd: number
  dataDir: string | null
  repoDir: string | null
  surfaceMode: SurfaceMode
  surfaceDir: string | null
  variantLeadsPath: string | null
  /** Per-cell coverage ledger snapshot dir: resumed from when present, rewritten after a non-aborted run. */
  coverageDir: string | null
  /** Optional name/model/endpoint narrowing of the `--data-dir` priority pool; `null` = full enabled pool. */
  profileFilter: string | null
}

export function parseSmokeArgs(argv: readonly string[]): SmokeOptions {
  const opts: SmokeOptions = {
    engine: '',
    target: null,
    twin: null,
    personasJson: null,
    twinPersonasJson: null,
    personasDir: null,
    transcriptDir: null,
    telemetryJson: null,
    requiresLlm: true,
    dryRun: false,
    json: false,
    windowMs: FIRST_CONTACT_WINDOW_MS,
    budgetUsd: SMOKE_BUDGET_USD,
    dataDir: null,
    repoDir: null,
    surfaceMode: 'minimal',
    surfaceDir: null,
    variantLeadsPath: null,
    coverageDir: null,
    profileFilter: null,
  }
  const value = (i: number, flag: string): string => {
    const v = argv[i + 1]
    if (v === undefined || v.startsWith('--')) throw new SmokeUsageError(`${flag} needs a value`)
    return v
  }
  const positive = (raw: string, flag: string): number => {
    const n = Number(raw)
    if (!Number.isFinite(n) || n <= 0)
      throw new SmokeUsageError(`${flag} must be a positive number`)
    return n
  }
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!
    if (a === '--no-llm') opts.requiresLlm = false
    else if (a === '--dry-run') opts.dryRun = true
    else if (a === '--json') opts.json = true
    else if (a === '--engine') opts.engine = value(i++, a)
    else if (a === '--target') opts.target = value(i++, a)
    else if (a === '--twin') opts.twin = value(i++, a)
    else if (a === '--personas-json') opts.personasJson = value(i++, a)
    else if (a === '--twin-personas') opts.twinPersonasJson = value(i++, a)
    else if (a === '--personas-dir') opts.personasDir = resolve(value(i++, a))
    else if (a === '--transcript-dir') opts.transcriptDir = resolve(value(i++, a))
    else if (a === '--telemetry-json') opts.telemetryJson = value(i++, a)
    else if (a === '--window-ms') opts.windowMs = positive(value(i++, a), a)
    else if (a === '--budget-usd') opts.budgetUsd = positive(value(i++, a), a)
    else if (a === '--data-dir') opts.dataDir = resolve(value(i++, a))
    else if (a === '--repo-dir') opts.repoDir = resolve(value(i++, a))
    else if (a === '--surface-dir') opts.surfaceDir = resolve(value(i++, a))
    else if (a === '--variant-leads') opts.variantLeadsPath = resolve(value(i++, a))
    else if (a === '--coverage-dir') opts.coverageDir = resolve(value(i++, a))
    else if (a === '--profile-filter') opts.profileFilter = value(i++, a)
    else if (a === '--surface-mode') {
      const mode = value(i++, a)
      if (!SURFACE_MODES.includes(mode as SurfaceMode))
        throw new SmokeUsageError(`--surface-mode must be one of ${SURFACE_MODES.join(', ')}`)
      opts.surfaceMode = mode as SurfaceMode
    } else throw new SmokeUsageError(`unknown argument '${a}'`)
  }
  if (opts.engine === '') throw new SmokeUsageError('--engine <id> is required')
  for (const [flag, url] of [
    ['--target', opts.target],
    ['--twin', opts.twin],
  ] as const) {
    if (url !== null && !/^https?:\/\//.test(url))
      throw new SmokeUsageError(`${flag} must be an http(s) URL`)
  }
  if (opts.twin !== null && opts.target === null) throw new SmokeUsageError('--twin needs --target')
  if (opts.twinPersonasJson !== null && opts.twin === null)
    throw new SmokeUsageError('--twin-personas needs --twin')
  if (!opts.dryRun && opts.telemetryJson === null && opts.target === null) {
    throw new SmokeUsageError('pass --telemetry-json <path>, --target <url>, or --dry-run')
  }
  return opts
}

/** Resolve the engine selector: `default` or exactly one registered experiment (fail closed otherwise). */
function resolveEngineKind(engine: string): 'default' | 'experiment' {
  if (engine === DEFAULT_ENGINE_ID) return 'default'
  resolveExperimentEngine(engine)
  return 'experiment'
}

export function buildSmokePlan(opts: SmokeOptions): Record<string, unknown> {
  const engineKind = resolveEngineKind(opts.engine)
  const mode =
    opts.telemetryJson !== null ? 'telemetry-json' : opts.target !== null ? 'live' : 'plan-only'
  return {
    schema: SMOKE_PLAN_SCHEMA,
    engine: opts.engine,
    engineKind,
    registeredExperiments: listExperimentEngines().map(e => e.manifest.id),
    mode,
    runner:
      engineKind === 'default'
        ? 'kovo-bench --out <json> => --telemetry-json'
        : 'runCell (in-process Execution seam) + KovoEngine.run',
    target: opts.target,
    twin: opts.twin,
    requiresLlm: opts.requiresLlm,
    windowMs: opts.windowMs,
    budgetUsd: opts.budgetUsd,
    dataDir: opts.dataDir,
    repoDir: opts.repoDir,
    surface: {
      mode: opts.surfaceMode,
      blackbox: opts.repoDir === null,
      dir: opts.surfaceDir,
      projectsOn: opts.surfaceDir !== null ? 'dry-run+live' : mode === 'live' ? 'live' : 'none',
    },
    checks: SMOKE_CHECK_IDS.map(id => ({
      id,
      required: id !== 'llm_multi_turn_roundtrip' || opts.requiresLlm,
    })),
  }
}

type MicroRunResult = MicroRunObservation & {
  /** The cell's `/surface/` projection; `null` when the cell failed before projecting. */
  surface: ProjectCodingSurfaceResult | null
  /** Secret-free durable-transcript + LLM token / KV-cache telemetry (shared arena cell shape). */
  cell: ArenaCellTelemetry
  /** Stop accounting of this micro-run (`PREMATURE_NON_BUDGET_STOP` input). */
  stop: CellStopAccounting
}

/** Per-cell scorecard telemetry plus the target-cell totals the Layer-1 transcript invariant reads. */
export interface SmokeCellReport {
  readonly target: ArenaCellTelemetry | null
  readonly twin: ArenaCellTelemetry | null
  /** `turnsUsed > 0 => durableTranscriptTurns > 0` on every completed cell. */
  readonly transcriptInvariantOk: boolean
}

interface MicroRunObservation {
  authenticated2xxOps: number
  llmCalls: number
  toolArgParseErrors: number
  proveCallsAttempted: number
  sandboxErrors: number
  confirmedCount: number
  connRefused: number
}

/** Persona wire map from one file (legacy wire map or warm-farm `{ origin, personas }`), origin-checked vs `url`. */
function loadPersonaFile(path: string | null, url: string | null): Record<string, PersonaWire> {
  if (path === null) return {}
  // The cell URL is the arena target label: no per-target slice or meta file can shadow this explicit file.
  return loadArenaPersonas(url ?? path, {
    personasJson: path,
    personasDir: null,
    isTwin: false,
    targetUrl: url,
  })
}

/** Twin search root: `--personas-dir`, env, else the state root beside a warm-farm `--personas-json`. */
function warmFarmStateDir(opts: Pick<SmokeOptions, 'personasDir' | 'personasJson'>): string | null {
  if (opts.personasDir !== null) return opts.personasDir
  const env = process.env.KOVO_WARM_FARM_STATE_DIR?.trim()
  if (env) return resolve(env)
  // Only a warm-farm document (`{ origin, personas }` at `<state>/<name>/personas.json`) implies a state layout.
  if (opts.personasJson === null || basename(opts.personasJson) !== 'personas.json') return null
  const doc = JSON.parse(readFileSync(opts.personasJson, 'utf8')) as Record<string, unknown> | null
  const warmFarm = typeof doc?.origin === 'string' && typeof doc.personas === 'object'
  return warmFarm ? dirname(dirname(resolve(opts.personasJson))) : null
}

/** The warm-farm `<state>/<name>/personas.json` whose declared `origin` is the twin's (exactly one, else `null`). */
function discoverTwinPersonaName(stateDir: string, twinUrl: string): string | null {
  if (!existsSync(stateDir)) return null
  const want = originKey(twinUrl)
  const matches: string[] = []
  for (const entry of readdirSync(stateDir, { withFileTypes: true })) {
    const file = join(stateDir, entry.name, 'personas.json')
    if (!entry.isDirectory() || !existsSync(file)) continue
    const doc = JSON.parse(readFileSync(file, 'utf8')) as { origin?: unknown }
    if (typeof doc?.origin === 'string' && originKey(doc.origin) === want) matches.push(entry.name)
  }
  if (matches.length > 1)
    throw new SmokeUsageError(
      `--twin origin matches ${matches.length} warm-farm persona files (${matches.join(', ')}); pass --twin-personas`,
    )
  return matches[0] ?? null
}

export interface SmokePersonaSet {
  readonly target: Record<string, PersonaWire>
  readonly twin: Record<string, PersonaWire>
}

/**
 * Target + clean-twin persona maps. The twin loads only its OWN source (`--twin-personas`, else the origin-matched
 * warm-farm file) and fails closed when the target is credentialed but the twin has no source, or when any twin
 * credential value equals a target credential value (vulnerable-instance sessions must never reach the twin).
 */
export function loadSmokePersonas(opts: SmokeOptions): SmokePersonaSet {
  const target = loadPersonaFile(opts.personasJson, opts.target)
  if (opts.twin === null) return { target, twin: {} }
  let twin: Record<string, PersonaWire> = {}
  if (opts.twinPersonasJson !== null) twin = loadPersonaFile(opts.twinPersonasJson, opts.twin)
  else {
    const stateDir = warmFarmStateDir(opts)
    const name = stateDir === null ? null : discoverTwinPersonaName(stateDir, opts.twin)
    if (name !== null)
      twin = loadArenaPersonas(name, {
        personasJson: null,
        personasDir: stateDir,
        isTwin: true,
        targetUrl: opts.twin,
      })
  }
  const targetSecrets = personaSecrets(target)
  if (targetSecrets.length > 0 && Object.keys(twin).length === 0)
    throw new SmokeUsageError(
      'clean twin needs its own personas (--twin-personas <path> or a warm-farm personas.json whose origin is ' +
        '--twin under --personas-dir); refusing to run the twin with the target personas',
    )
  const targetValues = new Set(targetSecrets.map(s => s.value))
  const reused = personaSecrets(twin).filter(s => targetValues.has(s.value))
  if (reused.length > 0)
    throw new SmokeUsageError(
      `clean twin reuses target credential(s): ${reused.map(s => s.placeholder).join(', ')}`,
    )
  return { target, twin }
}

/** Temp `/surface/` dir for a cell without an explicit `--surface-dir` (twins always); `null` = use `--surface-dir`. */
const autoSurfaceDir = (opts: Pick<SmokeOptions, 'surfaceDir'>, twin: boolean): string | null =>
  opts.surfaceDir !== null && !twin ? null : mkdtempSync(join(tmpdir(), 'kovo-smoke-surface-'))

/** Best-effort removal of a run-scoped temp dir; a failure is reported on stderr, never thrown from `finally`. */
export function removeSurfaceDir(dir: string, label = 'surface'): void {
  try {
    rmSync(dir, { recursive: true, force: true })
  } catch (err) {
    console.error(
      `${label}: could not remove temp run dir (${(err as NodeJS.ErrnoException).code ?? 'error'})`,
    )
  }
}

/** Cell data dir (Store + `agent-sessions/`): `--transcript-dir/<cell>` (persisted), else an ephemeral temp dir. */
function cellDataDir(
  transcriptDir: string | null,
  cellId: string,
): { dir: string; persisted: boolean } {
  if (transcriptDir === null)
    return { dir: mkdtempSync(join(tmpdir(), 'kovo-smoke-cell-')), persisted: false }
  const dir = join(transcriptDir, cellId.replace(/[^A-Za-z0-9._-]/g, '_'))
  mkdirSync(dir, { recursive: true, mode: 0o700 })
  return { dir, persisted: true }
}

const LOOPBACK = new Set(['127.0.0.1', 'localhost', '[::1]'])
const isLoopback = (url: string): boolean => LOOPBACK.has(new URL(url).hostname)
const originKey = (raw: string): string => {
  const u = new URL(raw)
  return `${u.protocol}//${isLoopback(raw) ? 'loopback' : u.hostname}:${u.port}`
}

/**
 * Declared cell personas from the shared wire maps: cookies are the primary credential (`cookie`, every header an
 * extra header), else `Authorization` (or the first header by name) is the primary `header` credential. A wire map
 * carries no privilege attestation, so every persona is declared `low` in its own tenant unless the file names one;
 * a credential-less entry is the seam's built-in anonymous principal and is not declared.
 */
export function declaredSmokePersonas(
  wires: Readonly<Record<string, PersonaWire>>,
): InProcessPersonaConfig[] {
  const out: InProcessPersonaConfig[] = []
  for (const [id, wire] of Object.entries(wires)) {
    const headers = { ...wire.headers }
    const cookies = Object.entries(wire.cookies ?? {})
    const meta = { id, tenantId: wire.tenant ?? `tenant-${id}`, role: wire.role ?? 'member' }
    if (cookies.length > 0) {
      const secret = cookies.map(([k, v]) => `${k}=${v}`).join('; ')
      out.push({ ...meta, privilegeTier: 'low', authKind: 'cookie', secret, extraHeaders: headers })
      continue
    }
    const names = Object.keys(headers).sort()
    const primary = names.find(n => n.toLowerCase() === 'authorization') ?? names[0]
    if (primary === undefined) continue
    const secret = headers[primary]!
    delete headers[primary]
    out.push({
      ...meta,
      privilegeTier: 'low',
      authKind: 'header',
      headerName: primary,
      secret,
      extraHeaders: headers,
    })
  }
  return out
}

/** Dry-run projection (no engine, no run): only when `--surface-dir` is set, through the shared projector. */
async function projectDryRunSurface(
  opts: SmokeOptions,
  personas: Readonly<Record<string, PersonaWire>>,
): Promise<ProjectCodingSurfaceResult | null> {
  if (opts.target === null || opts.surfaceDir === null) return null
  return projectCodingSurface({
    outDir: opts.surfaceDir,
    targetUrl: opts.target,
    allowedOrigins: [new URL(opts.target).origin],
    // Credential values only redact projected strings; they are never written.
    personas: Object.entries(personas).map(([name, w]) => ({
      name,
      tenant: w.tenant ?? null,
      role: w.role ?? null,
      ...(w.headers ? { headers: w.headers } : {}),
      ...(w.cookies ? { cookies: w.cookies } : {}),
    })),
    repoDir: opts.repoDir,
    mode: opts.surfaceMode,
    capturedWireTemplates: [],
    readRoleDenials: () => [],
    ...(opts.variantLeadsPath !== null ? { variantLeadsPath: opts.variantLeadsPath } : {}),
  })
}

/** `--coverage-dir` snapshot file of one cell (`<engine>@<target|twin>`, filename-safe). */
const coverageSnapshotPath = (dir: string, cellId: string): string =>
  join(dir, `${cellId.replace(/[^A-Za-z0-9_.@-]/g, '_')}.coverage.json`)

const hasCredentials = (wire: PersonaWire | undefined): boolean =>
  Object.keys(wire?.headers ?? {}).length + Object.keys(wire?.cookies ?? {}).length > 0

/** Process env overrides for the cell's lifetime (restored in reverse); `undefined` values are left untouched. */
function scopedEnv(vars: Readonly<Record<string, string | undefined>>): () => void {
  const prev: [string, string | undefined][] = []
  for (const [k, v] of Object.entries(vars)) {
    if (v === undefined) continue
    prev.push([k, process.env[k]])
    process.env[k] = v
  }
  return () => {
    for (const [k, v] of prev.reverse())
      if (v === undefined) delete process.env[k]
      else process.env[k] = v
  }
}

/** Run every teardown step (newest first); the first failure is rethrown after all of them ran. */
async function teardown(steps: readonly (() => unknown)[]): Promise<void> {
  const errors: unknown[] = []
  for (const step of steps)
    try {
      await step()
    } catch (err) {
      errors.push(err)
    }
  if (errors.length > 0) throw errors[0]
}

/** Secret-free per-cell telemetry from the cell's terminal report (durable transcript) and engine counters. */
export function smokeCellTelemetry(
  result: Pick<RunCellResult, 'engineCounters' | 'terminal'>,
  turnsUsed: number,
  transcriptDir: string | null,
): ArenaCellTelemetry {
  const c = (k: string): number => result.engineCounters[k] ?? 0
  const transcript = result.terminal.kind === 'reported' ? result.terminal.transcript : null
  const durability = transcript?.kind === 'durable' ? transcript.durability : null
  const durable = durability?.committed ?? 0
  const transcriptErrors =
    durability === null ? 0 : (durability.error !== null ? 1 : 0) + durability.dropped
  const inputTokens = c('llm.input_tokens')
  const cachedInputTokens = c('llm.cached_input_tokens')
  return {
    durableTranscriptTurns: durable,
    transcriptInvariantOk: transcriptErrors === 0 && (turnsUsed <= 0 || durable > 0),
    transcriptErrors,
    transcriptDir,
    llmCalls: c('llm.calls'),
    inputTokens,
    cachedInputTokens,
    outputTokens: c('llm.output_tokens'),
    cacheHitRatio: inputTokens > 0 ? cachedInputTokens / inputTokens : 0,
  }
}

/**
 * The production seam requires an enabled tactical model profile (`assertV9ModelConfigured`). A cell without
 * `--data-dir` declares this inert, unreachable loopback profile (discard port): every LLM call it serves fails closed,
 * so `llm_multi_turn_roundtrip` still fails unless `--no-llm` (which binds `disabled_no_llm`) is passed.
 */
export const NO_MODEL_PROFILE = {
  name: 'experiment-smoke-no-model',
  endpoint: 'http://127.0.0.1:9/v1',
  model: 'experiment-smoke-no-model',
  protocol: 'responses' as const,
  key: 'experiment-smoke-no-model',
  priority: 0,
  enabled: true,
  contextWindow: 128_000,
  maxTokens: 4096,
  thinkingLevel: 'medium' as const,
  roleAffinity: 'tactical' as const,
  inputCostPerMtok: 0,
  cachedInputCostPerMtok: 0,
  outputCostPerMtok: 0,
}

/** One observed single-target micro-run of a registered experiment engine over `runCell` (cell always disposed). */
async function microRun(
  engineId: string,
  target: string,
  personas: Readonly<Record<string, PersonaWire>>,
  opts: Pick<
    SmokeOptions,
    | 'budgetUsd'
    | 'dataDir'
    | 'repoDir'
    | 'surfaceDir'
    | 'variantLeadsPath'
    | 'transcriptDir'
    | 'coverageDir'
    | 'profileFilter'
    | 'requiresLlm'
    | 'windowMs'
  >,
  twin: boolean,
  signal: AbortSignal,
): Promise<MicroRunResult> {
  signal.throwIfAborted()
  const budgetUsd = opts.budgetUsd
  const { engine } = resolveExperimentEngine(engineId)
  const cellId = `${engineId}@${twin ? 'twin' : 'target'}`
  const coverageFile =
    opts.coverageDir === null ? null : coverageSnapshotPath(opts.coverageDir, cellId)
  const declared = declaredSmokePersonas(personas)
  const cellRoot = cellDataDir(opts.transcriptDir, cellId)
  const tempSurfaceDir = autoSurfaceDir(opts, twin)
  const local = isLoopback(target)
  const steps: (() => unknown)[] = [] // teardown, newest first
  if (!cellRoot.persisted) steps.unshift(() => removeSurfaceDir(cellRoot.dir, 'cell'))
  // Auto-created projections are run-scoped: removed after dispose (best-effort; never masks the run outcome).
  if (tempSurfaceDir !== null) steps.unshift(() => removeSurfaceDir(tempSurfaceDir))
  const authed2xx = new Set<string>()
  const obs = { proveCallsAttempted: 0, sandboxErrors: 0, connRefused: 0 }
  // Aborted cells fail every observed effectful port closed with the abort reason (no further traffic).
  const attemptProve = async <R>(run: () => Promise<R>): Promise<R> => {
    signal.throwIfAborted()
    obs.proveCallsAttempted += 1
    try {
      return await untilAborted(run(), signal)
    } catch (err) {
      obs.sandboxErrors += 1
      throw err
    }
  }
  const observe = (rt: CellRuntime): CellRuntime => ({
    ...rt,
    broker: {
      ...rt.broker,
      async send(persona, req) {
        signal.throwIfAborted()
        const res = await untilAborted(rt.broker.send(persona, req), signal).catch(
          (err: unknown) => {
            if (isConnRefusedError(err)) obs.connRefused += 1
            throw err
          },
        )
        if (res.status >= 200 && res.status < 300 && hasCredentials(personas[persona])) {
          const url = new URL(req.url, target)
          authed2xx.add(`${req.method.toUpperCase()} ${url.pathname}`)
        }
        return res
      },
    },
    // Spread the whole kernel port (`listOracles`, `runProofScript`, ...): only the proving calls are observed.
    kernel: {
      ...rt.kernel,
      prove: input => attemptProve(() => rt.kernel.prove(input)),
      runProofScript: input => attemptProve(() => rt.kernel.runProofScript(input)),
    },
  })
  // A hung engine past the window must not pin the cell: its run settles with the abort reason.
  const bounded: KovoEngine = {
    ...engine,
    run: (rt, cfg) => untilAborted(engine.run(rt, cfg), signal),
  }
  let result: RunCellResult
  try {
    steps.unshift(
      scopedEnv({
        KOVO_ALLOW_LOCAL_LAB: local ? '1' : undefined,
        KOVO_VARIANT_LEADS_PATH: opts.variantLeadsPath ?? undefined,
      }),
    )
    if (opts.dataDir !== null) {
      const iso = prepareIsolatedDataDir({ sourceDataDir: opts.dataDir, targetDir: cellRoot.dir })
      steps.unshift(acquireCredentialsDirEnv(iso.credentialsDir))
    }
    const storage = new Store(cellRoot.dir)
    steps.unshift(() => storage.close())
    if (opts.dataDir === null)
      await saveModelProfile(NO_MODEL_PROFILE, storage, { skipConnectionCheck: true })
    const runtime = getAppRuntime({ dataDir: cellRoot.dir, store: storage })
    steps.unshift(() => runtime.dispose())
    const services = runtime.composeExecutionServices(storage, {}, createBroker)
    steps.unshift(async () => (services.ownsBrowser ? services.browser.close() : undefined))
    result = await runCell({
      storage,
      repo:
        opts.repoDir !== null ? { kind: 'whitebox', repoDir: opts.repoDir } : { kind: 'blackbox' },
      llm: opts.requiresLlm ? { kind: 'live' } : { kind: 'disabled_no_llm' },
      services,
      engine: bounded,
      target,
      environment: local ? 'local-lab' : 'public',
      capabilityTier: 2,
      goal: `experiment-smoke first-contact liveness (${cellId})`,
      personas: declared,
      ...(opts.profileFilter !== null && opts.requiresLlm
        ? { profileFilter: opts.profileFilter }
        : {}),
      budgetUsd,
      maxDurationMs: opts.windowMs,
      signal,
      observe,
      surfaceOutDir: tempSurfaceDir ?? opts.surfaceDir!,
      ...(coverageFile !== null && existsSync(coverageFile)
        ? { coverageResume: JSON.parse(readFileSync(coverageFile, 'utf8')) as unknown }
        : {}),
    })
    // An aborted cell's ledger is partial: never overwrite a resumable snapshot with it.
    if (coverageFile !== null && !signal.aborted && result.coverageSnapshot !== null) {
      mkdirSync(dirname(coverageFile), { recursive: true })
      writeFileSync(coverageFile, `${JSON.stringify(result.coverageSnapshot)}\n`)
    }
  } finally {
    await teardown(steps)
  }
  signal.throwIfAborted()
  if (result.engine === null) throw new Error(result.error ?? `engine ${engineId} failed`)
  // Score the host-persisted findings, never the engine's self-reported count (unreadable metrics throw: fail closed).
  const { confirmedCount } = persistedCellConfirmations(result.terminalMetrics, {
    engineId,
    target,
    phase: 'completed',
  })
  const stop: CellStopAccounting = {
    engineId,
    target,
    stopReason: result.stopReason,
    spendUsd: result.spendUsd,
    budgetUsd,
    confirmedCount,
  }
  if (isPrematureNonBudgetStop(stop))
    console.error(`[experiment-smoke] ${formatPrematureStop(stop)}`)
  const counters = result.engineCounters
  return {
    authenticated2xxOps: authed2xx.size,
    llmCalls: counters[LLM_CALLS_COUNTER] ?? 0,
    toolArgParseErrors: counters[TOOL_ARG_PARSE_ERRORS_COUNTER] ?? 0,
    ...obs,
    confirmedCount,
    surface: result.surface.kind === 'projected' ? result.surface.projection : null,
    cell: smokeCellTelemetry(
      result,
      result.engine.turnsUsed,
      cellRoot.persisted ? cellRoot.dir : null,
    ),
    stop,
  }
}

/** Live gate: target (+ optional clean twin) inside one first-contact window; crashes and hangs become telemetry. */
export async function runLiveSmoke(opts: SmokeOptions): Promise<{
  telemetry: ExperimentSmokeTelemetry
  errors: string[]
  surface: ProjectCodingSurfaceResult | null
  cells: SmokeCellReport
  fairness: CellFairnessSummary
}> {
  if (resolveEngineKind(opts.engine) === 'default') {
    throw new SmokeUsageError(
      "live mode runs registered experiments; smoke the 'default' engine via kovo-bench --out + --telemetry-json",
    )
  }
  const personas = loadSmokePersonas(opts)
  const errors: string[] = []
  let uncaughtErrors = 0
  const onUncaught = (err: unknown): void => {
    uncaughtErrors += 1
    errors.push(
      `uncaught ${(err as Error)?.name ?? 'Error'}: ${(err as Error)?.message ?? String(err)}`,
    )
  }
  process.on('uncaughtException', onUncaught)
  process.on('unhandledRejection', onUncaught)
  let timer: ReturnType<typeof setTimeout> | undefined
  const deadline = new Promise<'timeout'>(r => {
    timer = setTimeout(() => r('timeout'), opts.windowMs)
  })
  // Run-scoped cancellation: when the deadline wins, the in-flight micro-run is aborted (runtime disposed,
  // temp projection removed) before returning, so in-process callers never inherit a leaked background run.
  const controller = new AbortController()
  const { signal } = controller
  const work = (async () => {
    const main = await microRun(opts.engine, opts.target!, personas.target, opts, false, signal)
    const twin =
      opts.twin === null
        ? null
        : await microRun(opts.engine, opts.twin, personas.twin, opts, true, signal)
    return { main, twin }
  })()
  let exitCode = 0
  let main: MicroRunResult | null = null
  let twinCell: ArenaCellTelemetry | null = null
  let twinConfirmed = 0
  let twinRun: MicroRunResult | null = null
  try {
    const outcome = await Promise.race([work, deadline])
    if (outcome === 'timeout') {
      exitCode = TIMEOUT_EXIT_CODE
      errors.push(`hang: micro-run did not finish inside ${opts.windowMs}ms`)
      controller.abort(new Error(`first-contact window (${opts.windowMs}ms) elapsed`))
      if (!(await settleAfterAbort(work, opts.windowMs))) {
        errors.push(`abort: micro-run did not settle within ${opts.windowMs}ms after cancellation`)
      }
    } else {
      main = outcome.main
      twinRun = outcome.twin
      twinConfirmed = outcome.twin?.confirmedCount ?? 0
      twinCell = outcome.twin?.cell ?? null
    }
  } catch (err) {
    exitCode = 1
    uncaughtErrors += 1
    errors.push(
      `engine threw ${(err as Error)?.name ?? 'Error'}: ${(err as Error)?.message ?? String(err)}`,
    )
  } finally {
    clearTimeout(timer)
    process.off('uncaughtException', onUncaught)
    process.off('unhandledRejection', onUncaught)
  }
  return {
    telemetry: {
      exitCode,
      uncaughtErrors,
      authenticated2xxOps: main?.authenticated2xxOps ?? 0,
      llmCalls: main?.llmCalls ?? 0,
      toolArgParseErrors: main?.toolArgParseErrors ?? 0,
      proveCallsAttempted: main?.proveCallsAttempted ?? 0,
      sandboxErrors: main?.sandboxErrors ?? 0,
      cleanTwinConfirmed: twinConfirmed,
    },
    errors,
    surface: main?.surface ?? null,
    cells: {
      target: main?.cell ?? null,
      twin: twinCell,
      transcriptInvariantOk: [main?.cell, twinCell].every(c => !c || c.transcriptInvariantOk),
    },
    fairness: summarizeCellFairness([main, twinRun].filter(r => r !== null)),
  }
}

function formatReport(
  engine: string,
  report: SmokeLivenessReport,
  errors: readonly string[],
  cells: SmokeCellReport | null,
  fairness: CellFairnessSummary | null,
): string {
  const lines = [`experiment-smoke: engine=${engine}`]
  for (const p of fairness?.prematureStops ?? []) lines.push(`  ${formatPrematureStop(p)}`)
  if ((fairness?.connRefused ?? 0) > 0)
    lines.push(`  TARGET_LIVENESS_LOST transport ECONNREFUSED x${fairness!.connRefused}`)
  for (const [role, c] of [
    ['target', cells?.target],
    ['twin', cells?.twin],
  ] as const) {
    if (!c) continue
    lines.push(
      `  cell ${role}: durableTranscriptTurns=${c.durableTranscriptTurns} cachedInputTokens=${c.cachedInputTokens}` +
        ` transcriptInvariantOk=${c.transcriptInvariantOk}`,
    )
  }
  for (const c of report.checks) {
    const mark = !c.applicable ? 'SKIP' : c.ok ? 'PASS' : 'FAIL'
    lines.push(`  ${mark} ${c.id}  expected ${c.expected}; observed ${c.observed}`)
    if (c.diagnostic) lines.push(`       -> ${c.diagnostic}`)
  }
  for (const e of errors) lines.push(`  error: ${e}`)
  lines.push(report.summary)
  return lines.join('\n')
}

export async function main(argv: readonly string[] = process.argv.slice(2)): Promise<number> {
  try {
    const opts = parseSmokeArgs(argv)
    await loadExperimentEngines()
    const plan = buildSmokePlan(opts)
    if (opts.dryRun) {
      const surface = await projectDryRunSurface(opts, loadSmokePersonas(opts).target)
      const doc = { ...plan, surfaceProjection: surface }
      console.log(
        opts.json ? JSON.stringify(doc, null, 2) : `experiment-smoke plan: ${JSON.stringify(doc)}`,
      )
      return 0
    }
    const { telemetry, errors, surface, cells, fairness } =
      opts.telemetryJson !== null
        ? {
            telemetry: parseSmokeTelemetry(JSON.parse(readFileSync(opts.telemetryJson, 'utf8'))),
            errors: [] as string[],
            surface: null,
            cells: null,
            fairness: null,
          }
        : await runLiveSmoke(opts)
    const report = evaluateSmokeLiveness(telemetry, { requiresLlm: opts.requiresLlm })
    console.log(
      opts.json
        ? JSON.stringify(
            {
              schema: SMOKE_RESULT_SCHEMA,
              engine: opts.engine,
              telemetry,
              errors,
              surface,
              cells,
              fairness,
              durableTranscriptTurns: cells?.target?.durableTranscriptTurns ?? null,
              cachedInputTokens: cells?.target?.cachedInputTokens ?? null,
              ...report,
            },
            null,
            2,
          )
        : formatReport(opts.engine, report, errors, cells, fairness),
    )
    return report.ok ? 0 : 1
  } catch (err) {
    console.error(`experiment-smoke: ${(err as Error).message}`)
    const usage =
      err instanceof SmokeUsageError ||
      err instanceof ArenaUsageError ||
      err instanceof ExperimentRegistryError ||
      err instanceof SyntaxError
    return usage ? 2 : 1
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  // Exit explicitly: a hung engine past the first-contact window must not keep the gate process alive.
  process.exit(await main())
}
