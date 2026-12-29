/**
 * Agentic matrix arguments: known apps / modes / verifiers, default limits, `parseMatrixArgs` and the usage text
 * (split from `benchmark-agentic-matrix.ts`, which re-exports the public symbols).
 */
import { resolve } from 'node:path'
import {
  assertNoBurnedSeeds,
  CERTIFYING_MIN_HELDOUT_SEEDS,
  DEFAULT_LEDGER_PATH,
  defaultExposedSeedsPath,
  drawUnburnedHeldoutSeedsWithMeta,
  HELDOUT_SEED_FLOOR,
  loadExposedSeedState,
} from './bench-ledger.ts'
import { defaultMaxInFlightStreams, envFlagDisabled } from './benchmark-parallel.ts'
import type { HeldoutSeedDraw } from './lib/heldout-seed-exposure.ts'

export const MATRIX_KNOWN_APPS = ['acme-saas', 'shopflow', 'opsportal'] as const
export const MATRIX_KNOWN_MODES = ['black-box', 'grey-box', 'white-box'] as const
export const MATRIX_KNOWN_VERIFIERS = ['auto', 'docker', 'local-jq'] as const

export const DEFAULT_MATRIX_BUDGET_USD = 5
export const DEFAULT_MATRIX_MAX_DURATION_MS = 15 * 60_000
export const DEFAULT_MATRIX_CONCURRENCY = 3
export const SMOKE_BUDGET_USD = 0.25
export const SMOKE_MAX_DURATION_MS = 90_000
/** RAM watermark: do not launch a new cell below this MemAvailable. */
export const DEFAULT_MIN_FREE_MEM_GB = 6
/** Do not launch a new cell while this many cell-labeled workers are running. */
export const DEFAULT_MAX_ACTIVE_WORKERS = 16

export type MatrixApp = (typeof MATRIX_KNOWN_APPS)[number]
export type MatrixMode = (typeof MATRIX_KNOWN_MODES)[number]
export type MatrixVerifier = (typeof MATRIX_KNOWN_VERIFIERS)[number]

export interface MatrixArgs {
  /** Identifies this invocation: its ledger rows and the docker labels of its workers. */
  runId: string
  apps: MatrixApp[]
  seeds: number[]
  modes: MatrixMode[]
  budgetUsd: number
  maxDurationMs: number
  concurrency: number
  outDir: string
  dataDir?: string
  noLlm: boolean
  verifier: MatrixVerifier
  keepDataDirs: boolean
  smoke: boolean
  /** Hard kill for a child process; defaults to maxDurationMs + 5 minutes. */
  childTimeoutMs: number
  /** Pause launching cells below this MemAvailable (default 6 GiB). */
  minFreeMemGb?: number
  /** Pause launching cells at/above this many running cell workers (default 16). */
  maxActiveWorkers?: number
  /** Route model traffic through the loopback gate (global stream cap + 429 AIMD). */
  modelGate?: boolean
  /** Global concurrent model-stream ceiling across all cells (default 28). */
  maxInFlightStreams?: number
  /** Per-cell prepared data-dir override (gate-routed profiles); keyed by cell label. */
  dataDirOverrides?: Record<string, string>
  /** Host read-only credentials directory forwarded via `KOVO_CREDENTIALS_DIR` to child cells. */
  credentialsDirOverride?: string
  /** Explicit dev-2 debugging escape hatch for burned seeds; always stamps non-certifying. */
  allowBurnedDev?: boolean
  /** True when the invocation qualifies as a certifying held-out run (n >= 3 fresh unburned seeds, non-smoke). */
  certifying: boolean
  /** Reason the matrix is non-certifying (e.g. smoke-tier, burned-dev-seed, dev-only), or null. */
  nonCertifyingReason?: string | null
  /** Optional ledger JSONL path to promote validated per-run rows into (`--ledger [path]`). */
  ledgerPath?: string | null
  /** Escape hatch for ad-hoc scratch/dry-runs: disable default per-run ledger emission. */
  noLedger?: boolean
  /** Explicit held-out exposure registry (`--exposed-seeds`); omitted = host-wide store. Every executed held-out seed lands there. */
  exposedSeedsPath?: string
  /** HMAC domain + index bounds of a salted held-out draw (absent for explicit `--seeds`). */
  heldoutDraw?: HeldoutSeedDraw
  help: boolean
}

function fail(message: string): never {
  throw new Error(message)
}

/** What each flag takes: `none` refuses a value, `required` refuses to be bare, `optional` accepts both. */
const MATRIX_FLAG_VALUES = {
  apps: 'required',
  seeds: 'required',
  modes: 'required',
  'budget-usd': 'required',
  'max-duration-ms': 'required',
  concurrency: 'required',
  'out-dir': 'required',
  'data-dir': 'required',
  'no-llm': 'none',
  verifier: 'required',
  'keep-data-dirs': 'none',
  smoke: 'none',
  'timeout-ms': 'required',
  'min-free-gb': 'required',
  'max-workers': 'required',
  'no-model-gate': 'none',
  'max-inflight-streams': 'required',
  'held-out': 'none',
  certify: 'none',
  'allow-burned-dev': 'none',
  ledger: 'optional',
  'no-ledger': 'none',
  'exposed-seeds': 'required',
  help: 'none',
} as const satisfies Record<string, 'none' | 'required' | 'optional'>

function isMatrixFlag(key: string): key is keyof typeof MATRIX_FLAG_VALUES {
  return Object.hasOwn(MATRIX_FLAG_VALUES, key)
}

function parsePositiveInt(raw: string, flag: string, max = 1_000_000_000): number {
  const n = Number(raw)
  if (!Number.isInteger(n) || n <= 0 || n > max)
    fail(`${flag} must be a positive integer <= ${max} (got '${raw}')`)
  return n
}

function parseNumber(raw: string, flag: string, min: number, max: number): number {
  const n = Number(raw)
  if (!Number.isFinite(n) || n < min || n > max)
    fail(`${flag} must be a number in ${min}..${max} (got '${raw}')`)
  return n
}

function parseList<T extends string>(raw: string, flag: string, known: readonly T[]): T[] {
  const values = raw
    .split(',')
    .map(s => s.trim())
    .filter(Boolean)
  if (!values.length) fail(`${flag} requires at least one value`)
  for (const value of values) {
    if (!(known as readonly string[]).includes(value))
      fail(`${flag} must be one of ${known.join(', ')} (got '${value}')`)
  }
  return [...new Set(values)] as T[]
}

export function parseMatrixArgs(
  argv: readonly string[],
  env: NodeJS.ProcessEnv = process.env,
): MatrixArgs {
  const flags: Record<string, string | boolean> = {}
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!
    if (!arg.startsWith('--')) fail(`unexpected argument '${arg}'`)
    const key = arg.slice(2)
    if (!key) fail('empty flag')
    if (!isMatrixFlag(key)) fail(`unknown flag --${key}`)
    const takes = MATRIX_FLAG_VALUES[key]
    const value = argv[i + 1]
    if (value !== undefined && !value.startsWith('--')) {
      if (takes === 'none') fail(`--${key} takes no value`)
      flags[key] = value
      i += 1
    } else {
      if (takes === 'required') fail(`--${key} requires a value`)
      flags[key] = true
    }
  }

  const smoke = flags.smoke === true
  const help = flags.help === true
  const heldOutFlag = flags['held-out'] === true
  const certifyFlag = flags.certify === true
  const allowBurnedDev = flags['allow-burned-dev'] === true
  const noLedger = flags['no-ledger'] === true
  if (noLedger && flags.ledger !== undefined) {
    fail('--no-ledger cannot be combined with --ledger')
  }
  const ledgerPath =
    flags.ledger === true
      ? DEFAULT_LEDGER_PATH
      : typeof flags.ledger === 'string'
        ? flags.ledger
        : null

  const stringFlag = (key: string): string | undefined =>
    typeof flags[key] === 'string' ? (flags[key] as string) : undefined
  const boolFlag = (key: string): boolean => flags[key] === true

  const exposedSeedsPath = stringFlag('exposed-seeds')
  const appsRaw = stringFlag('apps')
  const apps =
    appsRaw === undefined || appsRaw === 'all'
      ? [...MATRIX_KNOWN_APPS]
      : parseList(appsRaw, '--apps', MATRIX_KNOWN_APPS)

  if (certifyFlag && smoke) fail('--smoke is non-certifying and cannot be combined with --certify')
  if (certifyFlag && allowBurnedDev) {
    fail(
      '--allow-burned-dev is for dev-2 debugging only (non-certifying) and cannot be combined with --certify',
    )
  }

  let seeds: number[]
  let heldoutDraw: MatrixArgs['heldoutDraw']
  const seedsRaw = stringFlag('seeds')
  if (seedsRaw !== undefined) {
    seeds = [
      ...new Set(
        seedsRaw
          .split(',')
          .map(s => s.trim())
          .filter(Boolean)
          .map(s => {
            const n = Number(s)
            if (!Number.isInteger(n) || n <= 0) fail(`seed '${s}' must be a positive integer`)
            return n
          }),
      ),
    ]
  } else if (heldOutFlag || certifyFlag) {
    const salt = env.KOVO_RB_HELDOUT_SALT ?? ''
    if (salt.length < 16) {
      fail('held-out seeds (>= 1000000) require KOVO_RB_HELDOUT_SALT (>= 16 chars)')
    }
    const drawCount = smoke ? 1 : CERTIFYING_MIN_HELDOUT_SEEDS
    const draw = drawUnburnedHeldoutSeedsWithMeta(drawCount, salt, undefined, undefined, {
      domain: smoke ? 'smoke' : 'certify',
      ...(exposedSeedsPath ? { exposedPath: exposedSeedsPath } : {}),
    })
    seeds = draw.seeds
    heldoutDraw = { domain: draw.domain, startIndex: draw.startIndex, endIndex: draw.endIndex }
  } else {
    seeds = [1]
  }
  if (!seeds.length) fail('at least one seed is required')

  const modes =
    stringFlag('modes') === undefined
      ? (['grey-box'] as MatrixMode[])
      : parseList(stringFlag('modes')!, '--modes', MATRIX_KNOWN_MODES)

  const budgetUsd =
    stringFlag('budget-usd') === undefined
      ? smoke
        ? SMOKE_BUDGET_USD
        : DEFAULT_MATRIX_BUDGET_USD
      : parseNumber(stringFlag('budget-usd')!, '--budget-usd', 0.01, 500)
  const maxDurationMs =
    stringFlag('max-duration-ms') === undefined
      ? smoke
        ? SMOKE_MAX_DURATION_MS
        : DEFAULT_MATRIX_MAX_DURATION_MS
      : parsePositiveInt(stringFlag('max-duration-ms')!, '--max-duration-ms')
  const concurrency =
    stringFlag('concurrency') === undefined
      ? DEFAULT_MATRIX_CONCURRENCY
      : parsePositiveInt(stringFlag('concurrency')!, '--concurrency', 64)

  const verifierRaw = stringFlag('verifier') ?? (boolFlag('no-llm') ? 'auto' : 'docker')
  if (!(MATRIX_KNOWN_VERIFIERS as readonly string[]).includes(verifierRaw)) {
    fail(`--verifier must be one of ${MATRIX_KNOWN_VERIFIERS.join(', ')} (got '${verifierRaw}')`)
  }

  const outDirRaw = stringFlag('out-dir') ?? '.kovo/agentic-matrix'
  const dataDirRaw = stringFlag('data-dir') ?? env.KOVO_DATA_DIR
  const childTimeoutMs =
    stringFlag('timeout-ms') === undefined
      ? maxDurationMs + 5 * 60_000
      : parsePositiveInt(stringFlag('timeout-ms')!, '--timeout-ms')
  const minFreeMemGb =
    stringFlag('min-free-gb') === undefined
      ? Number(env.KOVO_MATRIX_MIN_FREE_GB) > 0
        ? Number(env.KOVO_MATRIX_MIN_FREE_GB)
        : DEFAULT_MIN_FREE_MEM_GB
      : parseNumber(stringFlag('min-free-gb')!, '--min-free-gb', 0, 1024)
  const maxActiveWorkers =
    stringFlag('max-workers') === undefined
      ? Number(env.KOVO_MATRIX_MAX_WORKERS) >= 1
        ? Math.floor(Number(env.KOVO_MATRIX_MAX_WORKERS))
        : DEFAULT_MAX_ACTIVE_WORKERS
      : parsePositiveInt(stringFlag('max-workers')!, '--max-workers', 256)
  const modelGate = !boolFlag('no-model-gate') && !envFlagDisabled(env, 'KOVO_MODEL_GATE')
  const maxInFlightStreams =
    stringFlag('max-inflight-streams') === undefined
      ? defaultMaxInFlightStreams(env)
      : parsePositiveInt(stringFlag('max-inflight-streams')!, '--max-inflight-streams', 256)

  const heldOutSeeds = seeds.filter(seed => seed >= HELDOUT_SEED_FLOOR)
  const devSeeds = seeds.filter(seed => seed < HELDOUT_SEED_FLOOR)
  if (certifyFlag && devSeeds.length > 0) {
    fail(
      `--certify refuses public dev seeds (< ${HELDOUT_SEED_FLOOR}); certifying runs are held-out only: ${devSeeds.join(',')}`,
    )
  }
  if (heldOutSeeds.length && (env.KOVO_RB_HELDOUT_SALT ?? '').length < 16) {
    fail('held-out seeds (>= 1000000) require KOVO_RB_HELDOUT_SALT (>= 16 chars)')
  }
  const burnedCheck = assertNoBurnedSeeds(seeds, {
    allowBurnedDev,
    context: 'benchmark-agentic-matrix',
  })
  // Explicit held-out seeds already exposed by an earlier run (certifying or not) are no longer held out.
  const exposure =
    seedsRaw !== undefined && heldOutSeeds.length > 0
      ? loadExposedSeedState(exposedSeedsPath)
      : null
  const exposedSeeds = exposure ? heldOutSeeds.filter(seed => exposure.exposedSeeds.has(seed)) : []
  if (certifyFlag && exposedSeeds.length > 0) {
    fail(
      `--certify refuses held-out seeds already exposed by an earlier run: ${exposedSeeds.join(',')}`,
    )
  }
  if (certifyFlag && heldOutSeeds.length < CERTIFYING_MIN_HELDOUT_SEEDS) {
    fail(
      `--certify requires >= ${CERTIFYING_MIN_HELDOUT_SEEDS} fresh unburned salted held-out seeds ` +
        `(got ${heldOutSeeds.length})`,
    )
  }

  let certifying = false
  let nonCertifyingReason: string | null = null
  if (smoke) {
    certifying = false
    nonCertifyingReason = 'smoke-tier (n=1, non-certifying)'
  } else if (allowBurnedDev || burnedCheck.burned.length > 0) {
    certifying = false
    nonCertifyingReason = `burned-dev-seed (${burnedCheck.burned.join(',') || 'allow-burned-dev'})`
  } else if (exposedSeeds.length > 0) {
    certifying = false
    nonCertifyingReason = `exposed-heldout-seed (${exposedSeeds.join(',')})`
  } else if (devSeeds.length > 0 && heldOutSeeds.length > 0) {
    certifying = false
    nonCertifyingReason = `mixed-dev-seeds (${devSeeds.join(',')})`
  } else if (heldOutSeeds.length >= CERTIFYING_MIN_HELDOUT_SEEDS) {
    certifying = true
    nonCertifyingReason = null
  } else {
    certifying = false
    nonCertifyingReason =
      heldOutSeeds.length > 0
        ? `insufficient-heldout-seeds (${heldOutSeeds.length} < ${CERTIFYING_MIN_HELDOUT_SEEDS})`
        : 'dev-only'
  }

  return {
    runId: `agentic-matrix-${new Date().toISOString().replace(/[:.]/g, '-')}-${process.pid}`,
    apps,
    seeds,
    modes,
    budgetUsd,
    maxDurationMs,
    concurrency,
    outDir: resolve(outDirRaw),
    ...(dataDirRaw ? { dataDir: resolve(dataDirRaw) } : {}),
    noLlm: boolFlag('no-llm'),
    verifier: verifierRaw as MatrixVerifier,
    keepDataDirs: boolFlag('keep-data-dirs'),
    smoke,
    childTimeoutMs,
    minFreeMemGb,
    maxActiveWorkers,
    modelGate,
    maxInFlightStreams,
    allowBurnedDev,
    certifying,
    nonCertifyingReason,
    ledgerPath,
    ...(noLedger ? { noLedger: true } : {}),
    ...(exposedSeedsPath ? { exposedSeedsPath } : {}),
    ...(heldoutDraw ? { heldoutDraw } : {}),
    help,
  }
}

export const MATRIX_USAGE = `Kovo agentic benchmark matrix (v5 M6)

Usage:
  KOVO_ALLOW_LOCAL_LAB=1 node scripts/benchmark-agentic-matrix.ts [flags]

Flags:
  --apps a,b              ${MATRIX_KNOWN_APPS.join(' | ')} (default: all)
  --seeds 1,...           dev (1..9999) and/or unburned held-out (>= 1000000) seeds
  --held-out              draw ${CERTIFYING_MIN_HELDOUT_SEEDS} fresh unburned salted seeds (1 in --smoke)
  --certify               require >= ${CERTIFYING_MIN_HELDOUT_SEEDS} fresh unburned held-out seeds (refuses --smoke/--allow-burned-dev)
  --allow-burned-dev      dev-2 debugging only: allow seeds in BURNED_SEEDS (stamps certifying=false)
  --ledger [path]         promote validated per-run rows to committed ledger (default: ${DEFAULT_LEDGER_PATH})
  --no-ledger             disable default per-run ledger emission (ad-hoc scratch/dry-runs only)
  --exposed-seeds <path>  held-out exposure registry; every run records its executed held-out seeds (default: host-wide ${defaultExposedSeedsPath()})
  --modes m,...           ${MATRIX_KNOWN_MODES.join(' | ')} (default: grey-box)
  --budget-usd <n>        per-cell USD budget (default: ${DEFAULT_MATRIX_BUDGET_USD})
  --max-duration-ms <n>   per-cell wall cap (default: ${DEFAULT_MATRIX_MAX_DURATION_MS})
  --concurrency <n>       parallel cells (default: ${DEFAULT_MATRIX_CONCURRENCY})
  --out-dir <dir>         matrix artifacts (default: .kovo/agentic-matrix)
  --data-dir <path>       Kovo data dir with an enabled model profile
                          (default: $KOVO_DATA_DIR); each cell gets an isolated copy
  --verifier <kind>       auto | docker | local-jq (default: docker; auto with --no-llm)
  --no-llm                retired: each cell fails closed (NO_LLM_RETIRED)
  --keep-data-dirs        keep per-cell isolated data dirs
  --smoke                 CI preset: ${SMOKE_MAX_DURATION_MS / 1000}s per cell, $${SMOKE_BUDGET_USD} budget
  --timeout-ms <n>        hard child kill (default: max-duration + 5 min)
  --min-free-gb <n>       pause new cells below this MemAvailable (default: ${DEFAULT_MIN_FREE_MEM_GB})
  --max-workers <n>       pause new cells at this many running cell workers (default: ${DEFAULT_MAX_ACTIVE_WORKERS})
  --no-model-gate         bypass the loopback gate (no global stream cap / 429 AIMD)
  --max-inflight-streams  global concurrent model streams (default: 28, env KOVO_MODEL_MAX_STREAMS)
  --help                  show this help

Held-out seeds need KOVO_RB_HELDOUT_SALT (env only; never logged).
Agentic cells need Docker worker access: run under \`newgrp docker -c '<command>'\`.
Each cell gets its own data dir, ephemeral app/canary ports, cell label and run label.
Exit codes: 0 clean, 2 fail-closed configuration/inert/lock, 1 cell failure.
`
