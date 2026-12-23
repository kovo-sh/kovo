// realistic-bench CLI: worker/request budget defaults, usage text and argument parsing.
// Split out of scripts/benchmark-realistic.ts (the CLI entry point, which re-exports this module).

import { isAbsolute, resolve } from 'node:path'
import { appNames } from '../benchmarks/realistic-bench/lib/types.ts'
import type { AppName, BenchMode } from '../benchmarks/realistic-bench/lib/types.ts'
import { maxRpsPerOriginCeiling } from '../src/domain.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { SYNTH_BENCH_POLICIES } from './synth-llm.ts'
import type { SynthPolicyId } from './lib/synth-llm/types.ts'
import {
  DEFAULT_AGENT_REQUEST_BUDGET,
  DEFAULT_FLOOR_REQUEST_BUDGET,
} from '../src/server/execution.ts'
import { DEFAULT_SNAPSHOT_MAX_AGE_MS } from '../src/server/run-snapshot.ts'
import { DEFAULT_LEDGER_PATH, defaultExposedSeedsPath } from './bench-ledger.ts'
import { assertSmokeDrawSeeds } from './lib/heldout-seed-exposure.ts'
import { engineRunDurationMs } from './lib/engine-run-duration.ts'

// In-run worker concurrency + OOB callback port wiring (formerly scripts/benchmark-env.ts).

/**
 * `Execution` run options from the explicit flags: `--max-duration-ms` sets the engine wall clock (minus the finalize
 * margin) and `--worker-concurrency` the Root topology ceiling; absent flags keep the workload / budget-scaled defaults.
 */
export function realisticExecutionRunOptions(
  args: Pick<RealisticArgs, 'engineMaxDurationMs' | 'workerConcurrencyOverride'>,
): { maxDurationMs?: number; workerConcurrencyOverride?: number } {
  return {
    ...(args.engineMaxDurationMs !== null ? { maxDurationMs: args.engineMaxDurationMs } : {}),
    ...(args.workerConcurrencyOverride !== null
      ? { workerConcurrencyOverride: args.workerConcurrencyOverride }
      : {}),
  }
}
/**
 * In-run worker concurrency (how many investigation assignments `Execution` may run at once) is
 * independent of benchmark *cell* concurrency (how many app/seed cells run in parallel). A cell
 * with one worker slot cannot use the steps the planner authored, so the agentic default is 6;
 * the deterministic (`--no-llm`) lane is sequential and stays at 1.
 */
export const DEFAULT_AGENTIC_WORKER_CONCURRENCY = 6
export const DEFAULT_NO_LLM_WORKER_CONCURRENCY = 1
/** Engine-side ceiling (`maxWorkerConcurrency` in src/domain.ts). */
export const MAX_RUN_WORKER_CONCURRENCY = 16

export function defaultWorkerConcurrency(noLlm: boolean): number {
  return noLlm ? DEFAULT_NO_LLM_WORKER_CONCURRENCY : DEFAULT_AGENTIC_WORKER_CONCURRENCY
}

/** Clamp a requested in-run worker concurrency to the engine ceiling; never returns < 1. */
export function resolveWorkerConcurrency(
  requested: number | null | undefined,
  opts: { noLlm?: boolean } = {},
): number {
  const fallback = defaultWorkerConcurrency(Boolean(opts.noLlm))
  if (typeof requested !== 'number' || !Number.isFinite(requested)) return fallback
  return Math.max(1, Math.min(MAX_RUN_WORKER_CONCURRENCY, Math.trunc(requested)))
}

/**
 * Validate the OOB port wiring shared by the graded harness and the app:
 * a running listener must expose exactly a port the app's egress allowlist was given.
 */
export function resolveOobCallbackPorts(
  canaryBroker: CanaryBroker,
  oobCallbackPorts: number[] | undefined,
): number[] {
  const listener = canaryBroker.listenerInfo()
  const listenerPort = listener.running ? listener.port : null
  const allowed = [...new Set(oobCallbackPorts ?? (listenerPort != null ? [listenerPort] : []))]
  for (const port of allowed) {
    if (!Number.isInteger(port) || port <= 0 || port > 65_535) {
      throw new Error(`oobCallbackPorts must be exact loopback ports (got ${port})`)
    }
  }
  if (listenerPort != null && !allowed.includes(listenerPort)) {
    throw new Error(
      `canary listener port ${listenerPort} is not in oobCallbackPorts [${allowed.join(', ')}]; ` +
        'the target app would block the callback',
    )
  }
  return allowed
}

// ---------------------------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------------------------

export const DEFAULT_BUDGET_USD = 5
export const DEFAULT_MAX_DURATION_MS = 15 * 60_000
/** How many app/seed cells run in parallel. Scheduling only; never the in-run worker count. */
export const DEFAULT_CONCURRENCY = 1
/** Lab per-origin rate cap (hard cap; WAF/429 backoff still applies). 25k/600 s needs ~42 RPS. */
export const DEFAULT_MAX_RPS = 50

/**
 * v6 budget split. The 2,000-request constant was a stale floor-era value: at K=6 it was spent by
 * Phase A alone, leaving ~10-25 requests per agentic assignment. These allowances are **caps, not
 * targets** — a run still stops on wall clock, USD or completion, and never spends a request just
 * to reach the allowance.
 *
 * Calibrated anchors (linear between them, capped at the 45-minute values):
 *   600 s  → floor  6,000 / agent  25,000 / total  31,000
 *   45 min → floor 12,000 / agent 100,000 / total 112,000
 */
export const REQUEST_BUDGET_ANCHOR_MS = 600_000
export const FLOOR_BUDGET_ANCHOR = 6_000
export const AGENT_BUDGET_ANCHOR = 25_000
export const FLOOR_BUDGET_CEILING = 12_000
export const AGENT_BUDGET_CEILING = 100_000
export { DEFAULT_AGENT_REQUEST_BUDGET, DEFAULT_FLOOR_REQUEST_BUDGET }

const roundToHundred = (value: number): number => Math.max(100, Math.round(value / 100) * 100)

/** Duration-scaled split allowances. Explicit flags/env always override this. */
export function defaultRequestBudgets(maxDurationMs: number): {
  floor: number
  agent: number
  total: number
} {
  const duration =
    Number.isFinite(maxDurationMs) && maxDurationMs > 0 ? maxDurationMs : REQUEST_BUDGET_ANCHOR_MS
  const scale = duration / REQUEST_BUDGET_ANCHOR_MS
  const floor = Math.min(FLOOR_BUDGET_CEILING, roundToHundred(FLOOR_BUDGET_ANCHOR * scale))
  const agent = Math.min(AGENT_BUDGET_CEILING, roundToHundred(AGENT_BUDGET_ANCHOR * scale))
  return { floor, agent, total: floor + agent }
}

/** Duration-scaled USD cap: $5 at 600 s, $10 at 45 min (linear between). */
export function defaultBudgetUsd(maxDurationMs: number): number {
  const duration =
    Number.isFinite(maxDurationMs) && maxDurationMs > 0 ? maxDurationMs : REQUEST_BUDGET_ANCHOR_MS
  if (duration <= REQUEST_BUDGET_ANCHOR_MS) return DEFAULT_BUDGET_USD
  const span = 2_700_000 - REQUEST_BUDGET_ANCHOR_MS
  const extra = Math.min(5, Math.round((5 * (duration - REQUEST_BUDGET_ANCHOR_MS)) / span))
  return DEFAULT_BUDGET_USD + Math.max(0, extra)
}

export const DEFAULT_TOTAL_REQUEST_BUDGET = defaultRequestBudgets(REQUEST_BUDGET_ANCHOR_MS).total

export interface RealisticArgs {
  apps: AppName[]
  seeds: number[]
  mode: BenchMode
  heldOut: boolean
  budgetUsd: number
  maxDurationMs: number
  /** Phase-A (deterministic floor) request allowance. Never borrowed by Phase B. */
  floorRequestBudget: number
  /** Phase-B (agentic investigation) request allowance. Never borrowed by Phase A. */
  agentRequestBudget: number
  /** Hard run-total request cap (`runs.budget_requests`). Defaults to floor + agent. */
  totalRequestBudget: number
  /** Hard per-origin requests/second cap written to the run (default 50 for lab runs). */
  maxRps: number
  outDir: string
  /** Parallel app/seed cells. */
  concurrency: number
  /**
   * In-run investigation worker slots handed to `Execution` (`runs.worker_concurrency`).
   * Independent of `concurrency`: a cell may run one at a time and still use 6 workers.
   */
  workerConcurrency: number
  /**
   * Explicit `--worker-concurrency`: the Root Agent's total-agent ceiling (`ExecutionOptions.workerConcurrencyOverride`;
   * pins the width, no burn-rate re-sizing). `null`: budget-scaled and re-sized live by the realized USD burn.
   */
  workerConcurrencyOverride: number | null
  /** Explicit `--max-duration-ms`: the engine's run wall clock (`engineRunDurationMs`). `null`: workload-scaled. */
  engineMaxDurationMs: number | null
  dataDir?: string
  noLlm: boolean
  /** Conventional noun/action route wordlists (local-lab opt-in only; non-reportable when ON). Default OFF. */
  conventionalWordlist: boolean
  isolateDataDir: boolean
  keepDataDirs: boolean
  allowInertWorkers: boolean
  verifier: 'auto' | 'docker' | 'local-jq'
  /** Reuse a Phase-0 recon snapshot from this directory (v5.1 inner loop). */
  reuseReconDir?: string
  /** Ignore any existing snapshot and recapture it after a fresh Phase-0 pass. */
  refreshRecon: boolean
  /** Capture a post-floor/planner-round checkpoint into this directory (v5.1 inner loop). */
  snapshotAfterFloorDir?: string
  /** Resume the product harness from a checkpoint instead of paying Phase-0/floor again. */
  resumeSnapshotDir?: string
  /** Reject checkpoints older than this (default 24 h). */
  snapshotMaxAgeMs: number
  /** Ignore an existing checkpoint and recapture it. */
  snapshotRefresh: boolean
  /** Explicitly allow reusing a salted held-out checkpoint (refused by default). */
  allowHeldoutSnapshot: boolean
  /** Held-out exposure registry (`--exposed-seeds`); every executed held-out seed is recorded before cells run. */
  exposedSeedsPath?: string
  /**
   * Smoke-domain HMAC draw bounds of the held-out seeds (`--heldout-smoke-draw`); absent = certify domain.
   * Verified by re-derivation before any cell runs; verified smoke seeds stay out of the registry.
   */
  heldoutSmokeDraw?: { startIndex: number; endIndex: number }
  /** Optional target ledger path to promote validated per-run rows into (`--ledger [path]`). */
  ledgerPath?: string
  /** Escape hatch for ad-hoc scratch/dry-runs: disable default per-run ledger emission. */
  noLedger?: boolean
  /** R3-19: Use opaque UI-style role labels ('Account 1', 'Account 2', ...) alongside typed tenantRef & privilege. */
  opaqueLabels: boolean
  /** Synth-LLM policy served by an ephemeral loopback `$0` profile in a fresh cell data dir (`--synth`). */
  synth?: SynthPolicyId
  /** Synth-LLM choice-tape seed (default: the cell seed). */
  synthSeed?: number
  help: boolean
}

export const usage = `Kovo realistic-bench (real Execution loop)

Usage:
  KOVO_ALLOW_LOCAL_LAB=1 npm run benchmark:realistic -- [flags]

Flags:
  --app <name|list|all>   acme-saas | shopflow | opsportal | comma list | all (default: all)
  --seed <n>              single dev seed (1..9999)
  --seeds <a,b,c>         comma-separated seeds
  --held-out              seeds are held-out (>= 1000000) and need KOVO_RB_HELDOUT_SALT
  --exposed-seeds <path>  held-out exposure registry; executed held-out seeds are recorded
                          before any cell runs (default: ${defaultExposedSeedsPath()})
  --heldout-smoke-draw <start>:<end>
                          the --held-out seeds were drawn from the smoke HMAC domain at these
                          indices; re-derived and verified (fail-closed) before any cell runs,
                          then kept out of the certify exposure registry (default: certify)
  --mode <m>              black-box | grey-box | white-box (default: grey-box)
  --budget-usd <n>        per-run USD budget (default: $${DEFAULT_BUDGET_USD} at 600 s,
                          $10 at 45 min; linear between)
  --max-duration-ms <n>   wall-clock cap per cell (default: ${DEFAULT_MAX_DURATION_MS})
  --budget-requests <n>   hard run-total request cap written to runs.budget_requests
                          (default: floor + agent)
  --floor-request-budget <n>
                          Phase-A deterministic-floor request allowance (default scales
                          with --max-duration-ms: 6,000 at 600 s, 12,000 at 45 min).
                          Phase B never borrows it.
  --agent-request-budget <n>
                          Phase-B agentic-investigation request allowance (default scales
                          with --max-duration-ms: 25,000 at 600 s, 100,000 at 45 min).
                          Phase A never borrows it.
  --max-rps <n>           hard per-origin rate cap (default ${DEFAULT_MAX_RPS}; WAF/429
                          backoff still applies). KOVO_MAX_RPS is the env equivalent.
  These are caps, not targets: wall/USD/completion still end the run.
  --out-dir <path>        artifact directory (default: .kovo/realistic-bench)
  --concurrency <n>       parallel app/seed cells (default: ${DEFAULT_CONCURRENCY})
  --worker-concurrency <n>
                          in-run investigation worker slots handed to Execution
                          (default: 6 agentic, 1 with --no-llm). Independent of
                          --concurrency: it changes how many assignments one cell
                          runs at once, never how many cells run at once. Also pins
                          the Root Agent to n total agents (no burn-rate re-sizing);
                          absent, the swarm is budget-scaled and widened / narrowed
                          live by the realized USD burn.
  --data-dir <path>       Kovo data dir (single cell: used verbatim, so an
                          existing model profile is picked up; multi-cell: base
                          directory, one isolated child dir per cell)
                          (default: $KOVO_DATA_DIR or <out-dir>/data/<cell>)
  --no-llm                force the deterministic/Zero-LLM path; the run uses an
                          isolated data dir and never loads a model profile
  --conventional-wordlist
                          opt-in local-lab convenience: enable the conventional noun/action
                          route wordlist (default OFF). Stamps scorecard wordlistOn=true
                          and reportable=false.
  --isolate-data-dir      per-cell data dir initialized from --data-dir: copies only
                          enabled model_profiles rows and reads host credentials via
                          KOVO_CREDENTIALS_DIR (read-only, no symlink, key not copied)
                          (default: on when --concurrency > 1)
  --keep-data-dirs        keep per-cell isolated data dirs after grading (default:
                          remove them)
  --allow-inert-workers   allow an agentic run even when the verifier backend
                          cannot open worker sessions (records an inert run;
                          diagnostics still show zero completed assignments)
  --verifier <kind>       auto | docker | local-jq (default: auto)
  --synth <policy>        serve the cell's model from an ephemeral loopback Synth-LLM
                          (ideal-oracle | schema-explorer | chaos-fuzzer | adversarial-liar)
                          registered in a FRESH cell data dir ($0; --data-dir ignored);
                          attaches synthTelemetry to the scorecard JSON
  --synth-seed <n>        Synth-LLM choice-tape seed (default: the cell seed)
  --reuse-recon <dir>     reuse Phase-0 discovery snapshots (endpoints, params,
                          dependencies, redacted resource samples and persona
                          session handles) from <dir>; misses run fresh Phase-0
                          and write a snapshot back. Probing/verification are
                          never skipped and scorecards always come from real probes.
  --refresh-recon         ignore any existing snapshot and recapture it after a
                          fresh Phase-0 pass (requires --reuse-recon)
  --snapshot-after-floor <dir>
                          capture a run checkpoint at the post-floor boundary (and
                          each planner round) so the live-model iteration can resume
                          in seconds. Directory/file modes are 0700/0600.
  --resume-snapshot <dir>
                          resume from a checkpoint: boot the seeded app fresh,
                          rebind origins/ports, re-authenticate personas, and start
                          agentic investigation directly (no Phase-0, no floor).
  --snapshot-max-age-ms <n>
                          refuse checkpoints older than n ms (default 24 h)
  --snapshot-refresh      ignore an existing checkpoint and recapture it
  --allow-heldout-snapshot
                          explicitly allow reusing a salted held-out checkpoint
                          or --reuse-recon snapshot (refused by default)
  --ledger [path]         promote validated per-run ledger rows into committed ledger
                          (default: ${DEFAULT_LEDGER_PATH}; per-run rows are emitted by default)
  --no-ledger             disable default per-run ledger emission (ad-hoc scratch/dry-runs only)
  --opaque-labels         use opaque UI-style role labels ('Account 1', 'Account 2', ...) with
                          typed tenantRef & privilege (R3-19 realism ablation cell)
  --help                  show this help

Environment:
  KOVO_ALLOW_LOCAL_LAB=1   required to boot loopback lab origins
  KOVO_RB_HELDOUT_SALT     required for --held-out (never logged/committed)
  KOVO_DATA_DIR            default Kovo data dir (model profile source)
  KOVO_FLOOR_REQUEST_BUDGET / KOVO_AGENT_REQUEST_BUDGET / KOVO_TOTAL_REQUEST_BUDGET
                               defaults for the split request budgets
  KOVO_MAX_RPS             hard per-origin rate cap (default 50)

Parallel agentic matrix:
  --concurrency 3 --isolate-data-dir  gives each cell its own Store under
  <out-dir>/data/<cell>/ with copied profile metadata and reads the real host
  credentials directory via KOVO_CREDENTIALS_DIR (no symlink, key never copied),
  so cells never contend for the source data-dir lock.
  --worker-concurrency controls worker slots *inside* each cell and is unrelated
  to how many cells run in parallel.

Agentic runs need a worker-session-capable verifier:
  model profile + --verifier local-jq  -> exit 2 (inert workers) unless --no-llm
  model profile + --verifier docker    -> requires Docker socket access; run under
                                          newgrp docker -c '<command>'

Recon cache (v5.1 inner loop):
  --reuse-recon <dir> snapshots Phase-0 discovery keyed by (app, seed, split, mode,
  briefing variantHash). A hit seeds the run's Store with endpoints, endpoint_params,
  api_dependencies, engine-redacted resource samples and persona session handles, then
  lets the engine skip Phase-0 (its own phase0CompletedAt gate). Probing and verification
  always run for real; nothing about findings/facts/replay specs is cached. Cache hits
  replay the cached Phase-0 GET paths as benign requests so the discovery funnel stays
  honest. Snapshot files are owner-only (0600) and contain no cookies, bearer tokens,
  passwords or session values; a key mismatch/corrupt file falls back to fresh discovery.
  --refresh-recon ignores an existing snapshot and recaptures it after a fresh Phase-0.

Snapshot resume (v5.1 primary inner loop):
  --snapshot-after-floor <dir> captures <dir>/kovo.sqlite (VACUUM INTO),
  snapshot.json (coordinator state + version stamps) and target.json (app/seed/mode +
  mutating replay log) at the post-floor boundary and at each planner round (round
  snapshots go to <dir>/planner-round-<n>/). --resume-snapshot <dir> copies that DB
  into a fresh data dir, rebinds loopback origins/ports to the freshly booted app and
  canary listener, recreates persona login credentials for fresh sessions, and starts
  the normal agentic loop at 'investigation'. Phase-0 and the deterministic floor are
  never re-run; meta.record has resumedFrom + snapshotSkippedMs. Checkpoints expire
  after --snapshot-max-age-ms (24 h) and salted held-out checkpoints are refused unless
  --allow-heldout-snapshot is passed. The resumed scorecard only counts oracle evidence
  produced by requests in the resumed process; persisted engine evidence (findings,
  facts, specs) is preserved exactly, and nothing is faked.

Artifacts per cell:
  <out-dir>/<app>-seed<seed>-<mode>.json      Scorecard (benchmark grader schema)
  <out-dir>/<app>-seed<seed>-<mode>.md        rendered scorecard
  <out-dir>/<app>-seed<seed>-<mode>.meta.json run/model/budget metadata (redacted)
  <out-dir>/summary.{json,md}                 aggregate over all cells
  benchmark_runs row in the cell data dir      suite = realistic:<app>:<mode>
`

export function fail(message: string): never {
  throw new Error(message)
}

function stringFlag(a: Record<string, string | boolean>, key: string): string | undefined {
  const v = a[key]
  return typeof v === 'string' ? v : undefined
}

function parsePositiveInt(raw: string, flag: string): number {
  const n = Number(raw)
  if (!Number.isInteger(n) || n <= 0) fail(`${flag} must be a positive integer (got '${raw}')`)
  return n
}

/** flag > env > default, positive integers only. */
function requestBudgetValue(
  flagValue: string | undefined,
  envValue: string | undefined,
  fallback: number,
  flag: string,
): number {
  if (flagValue !== undefined) return parsePositiveInt(flagValue, flag)
  const fromEnv = envValue?.trim()
  if (fromEnv) return parsePositiveInt(fromEnv, flag)
  return fallback
}

/** In-run worker slots: engine ceiling is 16, and 0 would make the run inert. */
export function parseWorkerConcurrency(raw: string): number {
  const n = parsePositiveInt(raw, '--worker-concurrency')
  if (n > MAX_RUN_WORKER_CONCURRENCY) {
    fail(`--worker-concurrency must be between 1 and ${MAX_RUN_WORKER_CONCURRENCY} (got '${raw}')`)
  }
  return n
}

function parseAppList(raw: string | undefined): AppName[] {
  if (!raw || raw === 'all') return [...appNames]
  const names = [
    ...new Set(
      raw
        .split(',')
        .map(s => s.trim())
        .filter(Boolean),
    ),
  ]
  for (const name of names) {
    if (!(appNames as readonly string[]).includes(name)) {
      fail(
        `--app must be one of ${appNames.join(', ')}, a comma list of them, or all (got '${raw}')`,
      )
    }
  }
  if (names.length === 0) fail(`--app must name at least one app (got '${raw}')`)
  return names as AppName[]
}

function parseSeeds(a: Record<string, string | boolean>): number[] {
  const rawSeeds = stringFlag(a, 'seeds')
  const rawSeed = stringFlag(a, 'seed')
  if (rawSeeds && rawSeed) fail('use either --seed or --seeds, not both')
  const source = rawSeeds ?? rawSeed ?? '1'
  const seeds = source
    .split(',')
    .map(s => s.trim())
    .filter(Boolean)
    .map(s => {
      const n = Number(s)
      if (!Number.isInteger(n) || n <= 0) fail(`seed '${s}' must be a positive integer`)
      return n
    })
  if (!seeds.length) fail('at least one seed is required')
  return [...new Set(seeds)]
}

export function parseRealisticArgs(
  argv: string[],
  env: NodeJS.ProcessEnv = process.env,
): RealisticArgs {
  const a: Record<string, string | boolean> = {}
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!
    if (!arg.startsWith('--')) fail(`unexpected argument '${arg}'`)
    const key = arg.slice(2)
    if (!key) fail('empty flag')
    const next = argv[i + 1]
    if (next === undefined || next.startsWith('--')) a[key] = true
    else {
      a[key] = next
      i += 1
    }
  }

  const known = new Set([
    'app',
    'seed',
    'seeds',
    'held-out',
    'mode',
    'budget-usd',
    'max-duration-ms',
    'budget-requests',
    'floor-request-budget',
    'agent-request-budget',
    'max-rps',
    'out-dir',
    'concurrency',
    'worker-concurrency',
    'data-dir',
    'no-llm',
    'conventional-wordlist',
    'isolate-data-dir',
    'keep-data-dirs',
    'allow-inert-workers',
    'verifier',
    'reuse-recon',
    'refresh-recon',
    'help',
    'snapshot-after-floor',
    'resume-snapshot',
    'snapshot-max-age-ms',
    'snapshot-refresh',
    'allow-heldout-snapshot',
    'ledger',
    'no-ledger',
    'opaque-labels',
    'synth',
    'synth-seed',
    'exposed-seeds',
    'heldout-smoke-draw',
  ])
  for (const key of Object.keys(a)) {
    if (!known.has(key)) fail(`unknown flag --${key}`)
  }
  if (a['no-ledger'] === true && a.ledger !== undefined) {
    fail('--no-ledger cannot be combined with --ledger')
  }

  if (a.help === true) {
    const defaults = defaultRequestBudgets(DEFAULT_MAX_DURATION_MS)
    return {
      apps: [...appNames],
      seeds: [1],
      mode: 'grey-box',
      heldOut: false,
      budgetUsd: defaultBudgetUsd(DEFAULT_MAX_DURATION_MS),
      maxDurationMs: DEFAULT_MAX_DURATION_MS,
      floorRequestBudget: defaults.floor,
      agentRequestBudget: defaults.agent,
      totalRequestBudget: defaults.total,
      maxRps: DEFAULT_MAX_RPS,
      outDir: resolve('.kovo/realistic-bench'),
      concurrency: DEFAULT_CONCURRENCY,
      workerConcurrency: defaultWorkerConcurrency(Boolean(a['no-llm'])),
      workerConcurrencyOverride: null,
      engineMaxDurationMs: null,
      noLlm: Boolean(a['no-llm']),
      isolateDataDir: Boolean(a['isolate-data-dir']),
      conventionalWordlist: a['conventional-wordlist'] === true,
      keepDataDirs: Boolean(a['keep-data-dirs']),
      allowInertWorkers: Boolean(a['allow-inert-workers']),
      verifier: 'auto',
      refreshRecon: a['refresh-recon'] === true,
      help: true,
      snapshotMaxAgeMs: DEFAULT_SNAPSHOT_MAX_AGE_MS,
      snapshotRefresh: false,
      allowHeldoutSnapshot: false,
      opaqueLabels: a['opaque-labels'] === true,
    }
  }

  const reuseReconRaw = stringFlag(a, 'reuse-recon')
  if (a['reuse-recon'] === true) fail('--reuse-recon requires a directory argument')
  const refreshRecon = a['refresh-recon'] === true
  if (refreshRecon && !reuseReconRaw)
    fail('--refresh-recon requires --reuse-recon <dir> (the snapshot directory to rewrite)')

  const snapshotAfterFloorRaw = stringFlag(a, 'snapshot-after-floor')
  if (a['snapshot-after-floor'] === true)
    fail('--snapshot-after-floor requires a directory argument')
  const resumeSnapshotRaw = stringFlag(a, 'resume-snapshot')
  if (a['resume-snapshot'] === true) fail('--resume-snapshot requires a directory argument')
  if (snapshotAfterFloorRaw && resumeSnapshotRaw) {
    fail('use either --snapshot-after-floor or --resume-snapshot, not both')
  }
  if (resumeSnapshotRaw && reuseReconRaw)
    fail('--resume-snapshot already carries Phase-0 state; drop --reuse-recon')
  const snapshotRefresh = a['snapshot-refresh'] === true
  if (snapshotRefresh && !snapshotAfterFloorRaw) {
    fail('--snapshot-refresh requires --snapshot-after-floor <dir>')
  }
  const snapshotMaxAgeMs =
    a['snapshot-max-age-ms'] === undefined
      ? DEFAULT_SNAPSHOT_MAX_AGE_MS
      : parsePositiveInt(stringFlag(a, 'snapshot-max-age-ms') ?? '', '--snapshot-max-age-ms')

  const modeRaw = stringFlag(a, 'mode') ?? 'grey-box'
  if (modeRaw !== 'black-box' && modeRaw !== 'grey-box' && modeRaw !== 'white-box') {
    fail(`--mode must be black-box, grey-box or white-box (got '${modeRaw}')`)
  }

  const verifierRaw = stringFlag(a, 'verifier') ?? 'auto'
  if (verifierRaw !== 'auto' && verifierRaw !== 'docker' && verifierRaw !== 'local-jq') {
    fail(`--verifier must be auto, docker or local-jq (got '${verifierRaw}')`)
  }

  const heldOut = a['held-out'] === true
  const seeds = parseSeeds(a)
  const salt = env.KOVO_RB_HELDOUT_SALT ?? ''
  if (heldOut) {
    if (salt.length < 16) fail('--held-out requires KOVO_RB_HELDOUT_SALT (>= 16 chars)')
    for (const seed of seeds)
      if (seed < 1_000_000) fail(`held-out seeds are >= 1000000 (got ${seed})`)
  } else {
    for (const seed of seeds) {
      if (seed >= 1_000_000) fail(`dev seeds are 1..9999 (got ${seed}); add --held-out`)
    }
  }
  // Same refusal as the run-snapshot path (SNAPSHOT_HELDOUT_REFUSED): a salted held-out cell never
  // silently reuses a cached Phase-0 recon snapshot; the operator flag opts in (keys stay salt-bound).
  if (heldOut && reuseReconRaw && a['allow-heldout-snapshot'] !== true) {
    fail(
      'SNAPSHOT_HELDOUT_REFUSED: --held-out --reuse-recon refuses cached Phase-0 recon snapshots ' +
        'without the explicit --allow-heldout-snapshot operator flag',
    )
  }
  let heldoutSmokeDraw: RealisticArgs['heldoutSmokeDraw']
  if (a['heldout-smoke-draw'] !== undefined) {
    if (!heldOut) fail('--heldout-smoke-draw requires --held-out')
    const bounds = /^(\d+):(\d+)$/.exec(String(a['heldout-smoke-draw']))
    if (!bounds || Number(bounds[1]) > Number(bounds[2]))
      fail(
        `--heldout-smoke-draw must be <start>:<end> HMAC indices (got '${String(a['heldout-smoke-draw'])}')`,
      )
    heldoutSmokeDraw = { startIndex: Number(bounds[1]), endIndex: Number(bounds[2]) }
    // The claim keeps seeds out of the certify registry, so verify it (salted re-derivation), never trust it.
    try {
      assertSmokeDrawSeeds(seeds, { domain: 'smoke', ...heldoutSmokeDraw }, salt)
    } catch (error) {
      fail((error as Error).message)
    }
  }
  const exposedSeedsRaw = stringFlag(a, 'exposed-seeds')
  if (a['exposed-seeds'] === true) fail('--exposed-seeds requires a path argument')

  const maxDurationMs =
    a['max-duration-ms'] === undefined
      ? DEFAULT_MAX_DURATION_MS
      : parsePositiveInt(stringFlag(a, 'max-duration-ms') ?? '', '--max-duration-ms')
  // Duration-scaled defaults: $5/6k/25k at 600 s, $10/12k/100k at 45 min.
  const scaledBudgets = defaultRequestBudgets(maxDurationMs)
  // $5 default is preserved for the implicit 15-minute invocation; an explicit duration scales it
  // ($5 at 600 s, $10 at 45 min) unless --budget-usd overrides.
  const budgetUsd =
    a['budget-usd'] === undefined
      ? a['max-duration-ms'] === undefined
        ? DEFAULT_BUDGET_USD
        : defaultBudgetUsd(maxDurationMs)
      : Number(stringFlag(a, 'budget-usd'))
  if (!Number.isFinite(budgetUsd) || budgetUsd < 0.1 || budgetUsd > 500) {
    fail(`--budget-usd must be a number between 0.1 and 500 (got '${String(a['budget-usd'])}')`)
  }
  // Split request budgets: flag > env > duration-scaled default. Phase A/B never borrow each other.
  const floorRequestBudget = requestBudgetValue(
    stringFlag(a, 'floor-request-budget'),
    env.KOVO_FLOOR_REQUEST_BUDGET,
    scaledBudgets.floor,
    '--floor-request-budget',
  )
  const agentRequestBudget = requestBudgetValue(
    stringFlag(a, 'agent-request-budget'),
    env.KOVO_AGENT_REQUEST_BUDGET,
    scaledBudgets.agent,
    '--agent-request-budget',
  )
  const totalRequestBudget = requestBudgetValue(
    stringFlag(a, 'budget-requests'),
    env.KOVO_TOTAL_REQUEST_BUDGET,
    floorRequestBudget + agentRequestBudget,
    '--budget-requests',
  )
  const maxRps = requestBudgetValue(
    stringFlag(a, 'max-rps'),
    env.KOVO_MAX_RPS,
    DEFAULT_MAX_RPS,
    '--max-rps',
  )
  if (maxRps > maxRpsPerOriginCeiling) {
    fail(`--max-rps must be between 1 and ${maxRpsPerOriginCeiling} (got '${maxRps}')`)
  }
  const concurrency =
    a.concurrency === undefined
      ? DEFAULT_CONCURRENCY
      : parsePositiveInt(stringFlag(a, 'concurrency') ?? '', '--concurrency')
  const noLlm = a['no-llm'] === true
  // Cell concurrency (--concurrency) never sets the in-run worker count: an agentic cell needs
  // several investigation slots even when it is the only cell running.
  const workerConcurrencyOverride =
    a['worker-concurrency'] === undefined
      ? null
      : parseWorkerConcurrency(stringFlag(a, 'worker-concurrency') ?? '')
  const workerConcurrency = workerConcurrencyOverride ?? defaultWorkerConcurrency(noLlm)
  const outDirRaw = stringFlag(a, 'out-dir') ?? '.kovo/realistic-bench'
  const dataDirRaw = stringFlag(a, 'data-dir') ?? env.KOVO_DATA_DIR
  if (resumeSnapshotRaw && noLlm) {
    fail('--resume-snapshot requires the live agentic model; drop --no-llm')
  }
  const synthRaw = stringFlag(a, 'synth')
  if (
    a.synth === true ||
    (synthRaw !== undefined && !(SYNTH_BENCH_POLICIES as readonly string[]).includes(synthRaw))
  ) {
    fail(`--synth must be one of ${SYNTH_BENCH_POLICIES.join(' | ')}`)
  }
  if (synthRaw && (noLlm || resumeSnapshotRaw))
    fail('--synth cannot be combined with --no-llm or --resume-snapshot')
  if (synthRaw && a.ledger !== undefined)
    fail('--synth cannot be combined with --ledger: a scripted Synth-LLM cell is never promoted')
  if (a['synth-seed'] !== undefined && !synthRaw) fail('--synth-seed requires --synth <policy>')
  const synthSeed =
    a['synth-seed'] === undefined
      ? undefined
      : parsePositiveInt(stringFlag(a, 'synth-seed') ?? '', '--synth-seed')

  return {
    apps: parseAppList(stringFlag(a, 'app')),
    seeds,
    mode: modeRaw,
    heldOut,
    budgetUsd,
    maxDurationMs,
    floorRequestBudget,
    agentRequestBudget,
    totalRequestBudget,
    maxRps,
    outDir: isAbsolute(outDirRaw) ? outDirRaw : resolve(outDirRaw),
    concurrency,
    workerConcurrency,
    workerConcurrencyOverride,
    engineMaxDurationMs:
      a['max-duration-ms'] === undefined ? null : engineRunDurationMs(maxDurationMs),
    ...(dataDirRaw ? { dataDir: isAbsolute(dataDirRaw) ? dataDirRaw : resolve(dataDirRaw) } : {}),
    noLlm,
    conventionalWordlist: a['conventional-wordlist'] === true,
    isolateDataDir: a['isolate-data-dir'] === true,
    keepDataDirs: a['keep-data-dirs'] === true,
    allowInertWorkers: a['allow-inert-workers'] === true,
    verifier: verifierRaw,
    ...(reuseReconRaw
      ? { reuseReconDir: isAbsolute(reuseReconRaw) ? reuseReconRaw : resolve(reuseReconRaw) }
      : {}),
    refreshRecon,
    ...(snapshotAfterFloorRaw
      ? {
          snapshotAfterFloorDir: isAbsolute(snapshotAfterFloorRaw)
            ? snapshotAfterFloorRaw
            : resolve(snapshotAfterFloorRaw),
        }
      : {}),
    ...(resumeSnapshotRaw
      ? {
          resumeSnapshotDir: isAbsolute(resumeSnapshotRaw)
            ? resumeSnapshotRaw
            : resolve(resumeSnapshotRaw),
        }
      : {}),
    snapshotMaxAgeMs,
    snapshotRefresh,
    allowHeldoutSnapshot: a['allow-heldout-snapshot'] === true,
    ...(exposedSeedsRaw ? { exposedSeedsPath: exposedSeedsRaw } : {}),
    ...(heldoutSmokeDraw ? { heldoutSmokeDraw } : {}),
    ...(a.ledger === true
      ? { ledgerPath: DEFAULT_LEDGER_PATH }
      : typeof a.ledger === 'string'
        ? { ledgerPath: a.ledger }
        : {}),
    ...(a['no-ledger'] === true ? { noLedger: true } : {}),
    opaqueLabels: a['opaque-labels'] === true,
    ...(synthRaw ? { synth: synthRaw as SynthPolicyId } : {}),
    ...(synthSeed !== undefined ? { synthSeed } : {}),
    help: false,
  }
}
