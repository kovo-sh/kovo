/**
 * Pure option / telemetry / liveness surface of the First-Contact Liveness Gate (`scripts/experiment-smoke.ts`):
 * CLI argument parsing, the untrusted telemetry validator, the seven-invariant evaluator, and the dry-run plan.
 */
import { resolve } from 'node:path'
import type { SurfaceMode } from '../src/server/app/coding-surface-projector.ts'
import {
  listExperimentEngines,
  resolveExperimentEngine,
} from '../src/server/experiments/registry.ts'
import { DEFAULT_ENGINE_ID } from './arena-race.ts'

export const SMOKE_PLAN_SCHEMA = 'kovo-experiment-smoke-plan/v1'
export const SMOKE_RESULT_SCHEMA = 'kovo-experiment-smoke-result/v1'
/** The First-Contact window: the whole live gate (target + optional twin) must finish inside it. */
export const FIRST_CONTACT_WINDOW_MS = 60_000
const SMOKE_BUDGET_USD = 1
export const TIMEOUT_EXIT_CODE = 124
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
  /** Cells (target + twin) whose durable transcript lost turns (`transcriptInvariantOk === false`). */
  readonly transcriptInvariantViolations: number
}

export type SmokeCheckId =
  | 'process_clean_exit'
  | 'authenticated_2xx_reachability'
  | 'llm_multi_turn_roundtrip'
  | 'tool_arg_single_encode'
  | 'kernel_bridge_live'
  | 'clean_twin_zero_fp'
  | 'durable_transcript_intact'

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
  'durable_transcript_intact',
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
  'transcriptInvariantViolations',
]

export class SmokeUsageError extends Error {}

/** Pure evaluator of the seven plumbing liveness invariants. */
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
        ? 'the engine never called rt.kernel.runProofScript: the kernel proof bridge is not wired'
        : 'rt.kernel.runProofScript threw: the proof bridge errors inside its sandbox',
    ),
    check(
      'clean_twin_zero_fp',
      t.cleanTwinConfirmed === 0,
      'cleanTwinConfirmed === 0',
      `cleanTwinConfirmed=${t.cleanTwinConfirmed}`,
      'the engine confirmed a finding on the clean twin: false positive, the engine is disqualified',
    ),
    check(
      'durable_transcript_intact',
      t.transcriptInvariantViolations === 0,
      'transcriptInvariantViolations === 0',
      `transcriptInvariantViolations=${t.transcriptInvariantViolations}`,
      'a cell used turns without committing durable transcript turns (or a transcript write failed): ' +
        'fix the agent-session transcript persistence',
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
  /** Source checkout of the target; every `--target` run needs it (`null` only without a target). */
  repoDir: string | null
  surfaceMode: SurfaceMode
  surfaceDir: string | null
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
  if (opts.target !== null && opts.repoDir === null)
    throw new SmokeUsageError('--target needs --repo-dir <source checkout>')
  if (opts.twinPersonasJson !== null && opts.twin === null)
    throw new SmokeUsageError('--twin-personas needs --twin')
  if (!opts.dryRun && opts.telemetryJson === null && opts.target === null) {
    throw new SmokeUsageError('pass --telemetry-json <path>, --target <url>, or --dry-run')
  }
  return opts
}

/** Resolve the engine selector: `default` or exactly one registered experiment (fail closed otherwise). */
export function resolveEngineKind(engine: string): 'default' | 'experiment' {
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
      dir: opts.surfaceDir,
      projectsOn: opts.surfaceDir !== null ? 'dry-run+live' : mode === 'live' ? 'live' : 'none',
    },
    checks: SMOKE_CHECK_IDS.map(id => ({
      id,
      required: id !== 'llm_multi_turn_roundtrip' || opts.requiresLlm,
    })),
  }
}
