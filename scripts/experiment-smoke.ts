#!/usr/bin/env node
/**
 * First-Contact Liveness Gate (FIX-SPIKE-QUALITY a): a 60-second "is the plumbing alive?" smoke for one engine.
 *
 *   node scripts/experiment-smoke.ts --engine <id> [--target <url>] [--twin <url>] [--personas-json <path>]
 *        [--twin-personas <path>] [--personas-dir <warm-farm state>] [--transcript-dir <dir>]
 *        [--telemetry-json <path>] [--no-llm] [--dry-run] [--json] [--window-ms <ms>] [--budget-usd <usd>]
 *        [--data-dir <dir>] [--repo-dir <dir>] [--surface-mode minimal|accelerated] [--surface-dir <dir>]
 *        [--since-ref <git-ref>] [--variant-leads <ghsa-variant-leads.json>] [--coverage-dir <dir>]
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
 *   --target <url>           live single-target micro-run: `createKovoScanRuntime` + the registered engine, with the
 *                            broker / kernel ports instrumented; `--twin <url>` adds the clean-twin micro-run.
 * The live window (`--window-ms`, default 60s) bounds the whole gate; overrunning it is a hang (exit code 124).
 * LLM liveness is read from the runtime counters `llm.calls` / `llm.tool_arg_parse_errors` the engine records.
 *
 * Surface projection (`rt.projectSurface`): `--surface-dir` (any mode) or a live run writes the secret-free
 * `/surface/` directory through the runtime host. `--surface-mode accelerated` with `--repo-dir` mines repo integration
 * tests and, on live runs, safely replays them through the runtime broker across the `--personas-json` personas;
 * without `--repo-dir` the projection is black-box. The engine reads the projection back through `rt.surface`. Live
 * runs pass `--data-dir` (model profile + credentials) and `--repo-dir` to `createKovoScanRuntime`. `--since-ref`
 * sets the release-diff base of `git-priority-hints.json` (default: the previous tag); `--variant-leads` projects a
 * pre-computed `ghsa-variant-leads.json` (default: `KOVO_VARIANT_LEADS_PATH`).
 *
 * `--coverage-dir <dir>` resumes each cell's earned-completion coverage ledger from `<dir>/<cell>.coverage.json` when
 * present and writes the cell's `rt.coverage.exportSnapshot()` back there after a non-aborted run (`--resume-run`).
 *
 * Personas (shared with `arena-race.ts` via `scripts/lib/arena-cell-runtime.ts`): `--personas-json` accepts legacy
 * wire maps and warm-farm `personas.json` (`{ origin, personas: { <id>: { authKind, secret, headerName, ... } } }`),
 * framed through the product's static persona framing; a file `origin` that differs from the cell URL fails closed.
 * The clean twin NEVER reuses the target's credentials: it loads `--twin-personas`, else the warm-farm
 * `personas.json` whose `origin` matches `--twin` under `--personas-dir` (default `KOVO_WARM_FARM_STATE_DIR`, else
 * the state root beside a warm-farm `--personas-json`); a credentialed target with no twin persona source, or a twin
 * persona that repeats a target credential value, is a usage error.
 * Transcripts: each micro-run binds a durable `RuntimeTranscriptPort` (`agent-sessions/<session>.sqlite`, persisted
 * under `--transcript-dir`, else ephemeral) closed in `finally`; the JSON result carries per-cell
 * `durableTranscriptTurns` / `cachedInputTokens` telemetry (`cells`) plus their target totals.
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
import type { KovoScanRuntime } from '../src/server/core/ports/kovo-scan-runtime.ts'
import type { RuntimePersonaWire } from '../src/server/app/kovo-scan-runtime-adapter.ts'
import { createKovoScanRuntime } from '../src/server/app/kovo-scan-runtime-adapter.ts'
import type {
  ProjectCodingSurfaceResult,
  SurfaceMode,
} from '../src/server/app/coding-surface-projector.ts'
import {
  ExperimentRegistryError,
  listExperimentEngines,
  resolveExperimentEngine,
} from '../src/server/experiments/registry.ts'
import { DEFAULT_ENGINE_ID, loadExperimentEngines } from './arena-race.ts'
import {
  ArenaUsageError,
  buildArenaCellTelemetry,
  createArenaTranscriptSink,
  loadArenaPersonas,
  personaSecrets,
  type ArenaCellTelemetry,
} from './lib/arena-cell-runtime.ts'
import { settleAfterAbort, untilAborted } from './lib/abort-bounds.ts'
import { createHostedRepoShell } from './lib/hosted-repo-shell.ts'
import {
  formatPrematureStop,
  isConnRefusedError,
  summarizeCellFairness,
  type CellFairnessSummary,
  isPrematureNonBudgetStop,
  stopReasonFromCounters,
  type CellStopAccounting,
} from './lib/arena-fairness.ts'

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
  sinceRef: string | null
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
    sinceRef: null,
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
    else if (a === '--since-ref') opts.sinceRef = value(i++, a)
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
        : 'createKovoScanRuntime + KovoEngine.run',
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
      replay: opts.surfaceMode === 'accelerated' && opts.repoDir !== null && mode === 'live',
    },
    checks: SMOKE_CHECK_IDS.map(id => ({
      id,
      required: id !== 'llm_multi_turn_roundtrip' || opts.requiresLlm,
    })),
  }
}

type MicroRunResult = MicroRunObservation & {
  surface: ProjectCodingSurfaceResult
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
function loadPersonaFile(
  path: string | null,
  url: string | null,
): Record<string, RuntimePersonaWire> {
  if (path === null) return {}
  // The cell URL is the arena target label: no per-target slice or meta file can shadow this explicit file.
  return loadArenaPersonas(url ?? path, {
    personasJson: path,
    personasDir: null,
    isTwin: false,
    targetUrl: url,
  })
}

const LOOPBACK = new Set(['127.0.0.1', 'localhost', '[::1]'])
const originKey = (raw: string): string => {
  const u = new URL(raw)
  return `${u.protocol}//${LOOPBACK.has(u.hostname) ? 'loopback' : u.hostname}:${u.port}`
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
  readonly target: Record<string, RuntimePersonaWire>
  readonly twin: Record<string, RuntimePersonaWire>
}

/**
 * Target + clean-twin persona maps. The twin loads only its OWN source (`--twin-personas`, else the origin-matched
 * warm-farm file) and fails closed when the target is credentialed but the twin has no source, or when any twin
 * credential value equals a target credential value (vulnerable-instance sessions must never reach the twin).
 */
export function loadSmokePersonas(opts: SmokeOptions): SmokePersonaSet {
  const target = loadPersonaFile(opts.personasJson, opts.target)
  if (opts.twin === null) return { target, twin: {} }
  let twin: Record<string, RuntimePersonaWire> = {}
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

/** Temp `/surface/` dir for a runtime without an explicit `--surface-dir` (twins always); `null` = use `--surface-dir`. */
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

/** Durable transcript root for one micro-run: `--transcript-dir/<cell>` (persisted), else an ephemeral temp dir. */
function cellTranscriptDir(
  transcriptDir: string | null,
  cellId: string,
): { dir: string; persisted: boolean } {
  if (transcriptDir === null)
    return { dir: mkdtempSync(join(tmpdir(), 'kovo-smoke-transcript-')), persisted: false }
  return { dir: join(transcriptDir, cellId.replace(/[^A-Za-z0-9._-]/g, '_')), persisted: true }
}

/** Priority-hint inputs of `rt.projectSurface` (`--since-ref`, `--variant-leads`); unset flags keep the defaults. */
function priorityHintSpec(opts: Pick<SmokeOptions, 'sinceRef' | 'variantLeadsPath'>): {
  sinceRef?: string
  variantLeadsPath?: string
} {
  return {
    ...(opts.sinceRef !== null ? { sinceRef: opts.sinceRef } : {}),
    ...(opts.variantLeadsPath !== null ? { variantLeadsPath: opts.variantLeadsPath } : {}),
  }
}

/** Dry-run projection (no replay, no engine): only when `--surface-dir` is set. */
async function projectDryRunSurface(
  opts: SmokeOptions,
  personas: Readonly<Record<string, RuntimePersonaWire>>,
): Promise<ProjectCodingSurfaceResult | null> {
  if (opts.target === null || opts.surfaceDir === null) return null
  const rt = createKovoScanRuntime({ target: opts.target, personas, repoDir: opts.repoDir })
  try {
    return await rt.projectSurface({
      outDir: opts.surfaceDir,
      mode: opts.surfaceMode,
      replay: false,
      ...priorityHintSpec(opts),
    })
  } finally {
    rt.dispose()
  }
}

/** `--coverage-dir` snapshot file of one cell (`<engine>@<target|twin>`, filename-safe). */
const coverageSnapshotPath = (dir: string, cellId: string): string =>
  join(dir, `${cellId.replace(/[^A-Za-z0-9_.@-]/g, '_')}.coverage.json`)

const hasCredentials = (wire: RuntimePersonaWire | undefined): boolean =>
  Object.keys(wire?.headers ?? {}).length + Object.keys(wire?.cookies ?? {}).length > 0

/** One instrumented single-target micro-run of a registered experiment engine (runtime always disposed). */
async function microRun(
  engineId: string,
  target: string,
  personas: Readonly<Record<string, RuntimePersonaWire>>,
  opts: Pick<
    SmokeOptions,
    | 'budgetUsd'
    | 'dataDir'
    | 'repoDir'
    | 'surfaceDir'
    | 'surfaceMode'
    | 'sinceRef'
    | 'variantLeadsPath'
    | 'transcriptDir'
    | 'coverageDir'
    | 'profileFilter'
  >,
  twin: boolean,
  signal: AbortSignal,
): Promise<MicroRunResult> {
  signal.throwIfAborted()
  const budgetUsd = opts.budgetUsd
  const { engine } = resolveExperimentEngine(engineId)
  const cellId = `${engineId}@${twin ? 'twin' : 'target'}`
  const transcriptRoot = cellTranscriptDir(opts.transcriptDir, cellId)
  const coverageFile =
    opts.coverageDir === null ? null : coverageSnapshotPath(opts.coverageDir, cellId)
  // White-box cells: `sandbox.execBash` runs only in a Docker worker session over the staged repo.
  const repoShell = createHostedRepoShell({ repoDir: opts.repoDir, runId: cellId, signal })
  const transcript = createArenaTranscriptSink({
    directory: transcriptRoot.dir,
    cellId,
    secrets: personaSecrets(personas),
  })
  const rt = createKovoScanRuntime({
    target,
    personas,
    budgetUsd,
    dataDir: opts.dataDir,
    repoDir: opts.repoDir,
    ...(repoShell.shellSession ? { shellSession: repoShell.shellSession } : {}),
    ...(repoShell.workspaceSessions ? { workspaceSessions: repoShell.workspaceSessions } : {}),
    ...(opts.profileFilter !== null ? { profileFilter: opts.profileFilter } : {}),
    transcript,
    ...(coverageFile !== null && existsSync(coverageFile)
      ? { coverageResume: JSON.parse(readFileSync(coverageFile, 'utf8')) as unknown }
      : {}),
  })
  const tempSurfaceDir = autoSurfaceDir(opts, twin)
  const authed2xx = new Set<string>()
  const obs = { proveCallsAttempted: 0, sandboxErrors: 0, connRefused: 0 }
  // An aborted run disposes its runtime at once (stops new broker traffic) and every effectful port fails closed.
  const onAbort = (): void => rt.dispose()
  signal.addEventListener('abort', onAbort, { once: true })
  const gate =
    <A extends unknown[], R>(fn: (...args: A) => Promise<R>) =>
    async (...args: A): Promise<R> => {
      signal.throwIfAborted()
      return untilAborted(fn(...args), signal)
    }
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
  const instrumented: KovoScanRuntime = {
    ...rt,
    browser: { navigate: gate(rt.browser.navigate.bind(rt.browser)) },
    ...(rt.sandbox ? { sandbox: { execBash: gate(rt.sandbox.execBash.bind(rt.sandbox)) } } : {}),
    ...(rt.llm ? { llm: { ...rt.llm, complete: gate(rt.llm.complete.bind(rt.llm)) } } : {}),
    broker: {
      factLogCount: rt.broker.factLogCount,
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
    // Spread the whole kernel port (`listOracles`, `runProofScript`, ...): only the proving calls are instrumented.
    kernel: {
      ...rt.kernel,
      prove: input => attemptProve(() => rt.kernel.prove(input)),
      runProofScript: input => attemptProve(() => rt.kernel.runProofScript(input)),
    },
  }
  let observed: MicroRunObservation & { surface: ProjectCodingSurfaceResult }
  let turnsUsed: number
  let counters: Readonly<Record<string, number>>
  let stop: CellStopAccounting
  try {
    const surface = await untilAborted(
      rt.projectSurface({
        outDir: tempSurfaceDir ?? opts.surfaceDir!,
        mode: opts.surfaceMode,
        replay: true,
        ...priorityHintSpec(opts),
      }),
      signal,
    )
    const result = await untilAborted(engine.run(instrumented, { target, budgetUsd }), signal)
    counters = rt.counters()
    turnsUsed = result.turnsUsed
    const stopReason = stopReasonFromCounters(counters)
    const spendUsd = rt.telemetry.spendUsd()
    stop = {
      engineId,
      target,
      stopReason,
      spendUsd,
      budgetUsd,
      confirmedCount: result.confirmedCount,
    }
    if (isPrematureNonBudgetStop(stop))
      console.error(`[experiment-smoke] ${formatPrematureStop(stop)}`)
    observed = {
      authenticated2xxOps: authed2xx.size,
      llmCalls: counters[LLM_CALLS_COUNTER] ?? 0,
      toolArgParseErrors: counters[TOOL_ARG_PARSE_ERRORS_COUNTER] ?? 0,
      ...obs,
      confirmedCount: result.confirmedCount,
      surface,
    }
  } finally {
    signal.removeEventListener('abort', onAbort)
    // An aborted run already disposed (emptied) its ledger: never overwrite a resumable snapshot with it.
    if (coverageFile !== null && !signal.aborted) {
      mkdirSync(dirname(coverageFile), { recursive: true })
      writeFileSync(coverageFile, `${JSON.stringify(rt.coverage.exportSnapshot())}\n`)
    }
    rt.dispose()
    await repoShell.close()
    // Auto-created projections are run-scoped: removed after dispose (best-effort; never masks the run outcome).
    if (tempSurfaceDir !== null) removeSurfaceDir(tempSurfaceDir)
    // Durable transcript sessions are flushed + closed on every path; an ephemeral root is removed afterwards.
    await transcript.close()
    if (!transcriptRoot.persisted) removeSurfaceDir(transcriptRoot.dir, 'transcript')
  }
  const cell = buildArenaCellTelemetry({
    counters,
    turnsUsed,
    sink: transcript,
    persisted: transcriptRoot.persisted,
  })
  return { ...observed, cell, stop }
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
