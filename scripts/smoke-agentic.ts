#!/usr/bin/env node
// Kovo v7 — three-tier smoke battery.
//
// Tier 0 (<90 s, $0): worker gate + deterministic replay of past false-positive
// archetypes through the shared Oracle invariants.
// Tier 1 (~6 min, ~$1, three parallel cells): paired agentic lift, a rotating second
// app, and a zero-vuln precision trap.
// Tier 2: the full 3-app + held-out + endurance command, documented only.
//
// Defensive QA framing: this battery measures whether a defensive scanner over-claims
// on synthetic, authorized loopback targets. It never probes third-party systems.

import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { isAbsolute, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

import {
  INFRA_FAULT_EXIT,
  childVerdict,
  gateVerdict,
  WORKER_GATE_EXITS,
} from './lib/merge-infra-verdict.mts'
import { resolveLiftBaseline } from './lib/smoke-agentic-accounting.ts'
import {
  emptyCell,
  planTierOne,
  runLiftCellTwice,
  runRealisticCell,
  runTrapCell,
} from './lib/smoke-agentic-cells.ts'
import { deterministicRotationIndex, runCorpus, type ArchetypeResult } from './lib/smoke-agentic-corpus.ts'
import { evaluateGates, pct, type CellMetrics, type GateResult } from './lib/smoke-agentic-gates.ts'
import { spawnLogged } from './lib/smoke-agentic-process.ts'
import {
  CORPUS_PATH,
  DEFAULT_DATA_DIR,
  DEFAULT_OUT,
  ROOT,
  ROTATION_APPS,
  SMOKE_VERSION,
  fail,
  gitSha,
  type SmokeArgs,
  type Tier,
} from './lib/smoke-agentic-shared.ts'

export {
  assignmentP50Ms,
  confirmedVulnerabilityCounts,
  latestRunState,
  runtimeConfirmedFindingIds,
  spentUsd,
} from './lib/smoke-agentic-sqlite.ts'
export {
  bestSnapshotDir,
  computeCellAccounting,
  confirmedSiteIds,
  conversionOf,
  countCrashes,
  hasSnapshot,
  preservedSiteIds,
  readJson,
  resolveLiftBaseline,
} from './lib/smoke-agentic-accounting.ts'
export type { CellAccounting, CellAccountingInput, ResolvedLiftBaseline } from './lib/smoke-agentic-accounting.ts'
export {
  isTrapBudgetStop,
  planTierOne,
  realisticCellError,
  runLiftCellTwice,
  trapCellError,
} from './lib/smoke-agentic-cells.ts'
export type { LiftRunOutcome, TrapCellOutcome } from './lib/smoke-agentic-cells.ts'
export {
  deterministicRotationIndex,
  evaluateArchetype,
  loadCorpus,
  materializeArchetypeInput,
  rotateSecondApp,
  runCorpus,
} from './lib/smoke-agentic-corpus.ts'
export type { Archetype, ArchetypeResult, RawArchetypeStep } from './lib/smoke-agentic-corpus.ts'
export { evaluateGates, selectWorseLiftRun } from './lib/smoke-agentic-gates.ts'
export type { CellMetrics, GateInput, GateResult } from './lib/smoke-agentic-gates.ts'
export { LIFT_APPS, ROTATION_APPS, SMOKE_VERSION } from './lib/smoke-agentic-shared.ts'
export type { AssessorKind, SmokeArgs, Tier } from './lib/smoke-agentic-shared.ts'

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

const usage = `Kovo smoke battery (three tiers, defensive QA)

Usage:
  npm run smoke:agentic -- [flags]
  node scripts/smoke-agentic.ts [flags]

Tier 0 (<90 s, $0):
  scripts/worker-gate.sh (typecheck + contract invariants) and a deterministic
  transcript corpus. The corpus replays six past over-claim archetypes through the
  shared Oracle invariants: 2FA without enrollment, amount:-1 echo, BFLA 2xx-only,
  mass-assignment echo, Bearer CSRF, and a public-route tenant canary. Every
  archetype must be dismissed; if any confirms, Tier 0 exits non-zero.

Tier 1 (~6 min, ~$1, three parallel cells):
  1. paired lift       acme-saas post-floor snapshot, 300 s agentic; reports net-new
                       vs the floor and floor preservation.
  2. rotating app      shopflow or opsportal post-floor snapshot, 300 s; rotates by
                       --cell-index or deterministically from seed/SHA. Missing snapshot
                       falls back to a cold run and captures a snapshot for next time.
  3. precision trap    hardened zero-vuln target with writable-looking decoys, 240 s;
                       any confirmed vulnerability finding fails the cell.

Tier 2 (documented, not run by default):
  Full 3-app agentic matrix + salted held-out + endurance. Print with --tier 2.

Flags:
  --tier <0|1|2>            default 1 (runs Tier 0 then Tier 1); 2 prints docs only
  --dry-run                 plan cells and evaluate the corpus; no model/worker calls
  --cell-index <n>          rotation index (default: deterministic from seed/SHA)
  --seed <n>                dev seed for lift/rotation/trap (default 1)
  --duration-sec <n>        lift/rotation budget (default 300)
  --trap-duration-sec <n>   trap budget (default 240)
  --out-dir <path>          artifacts (default .kovo/smoke-battery)
  --data-dir <path>         Kovo data dir (default $KOVO_DATA_DIR or
                            $HOME/guardian-data)
  --snapshot-root <path>    post-floor checkpoints (default <out-dir>/snapshots)
  --floor-scorecard <path>  pinned baseline floor scorecard used for net-new/preservation
                            (required with or instead of --lift-baseline; otherwise UNMEASURED)
  --lift-baseline <n>       explicit prior agentic net-new baseline (no default; UNMEASURED if omitted without pinned --floor-scorecard)
  --corpus <path>           archetype corpus JSON
                            (default tests/fixtures/fp-traps/fp-archetypes.json)
  --budget-usd-per-cell <n> USD cap per cell (default 0.80)
  --rerun-on-minus-one      allow net-new = baseline - 1 only if conversion improved;
                            the lift cell is re-run once before the gate is evaluated
  --skip-worker-gate        skip scripts/worker-gate.sh in Tier 0 (not for handoff)
  --json                    emit the full report as JSON on stdout
  --calibrate --variants <json>
                            run Tier 1 against N worktrees/commits and emit CSV for
                            the Spearman study. Variants: [{"label":"a","dir":"..."}]
                            or [{"label":"b","commit":"<sha>"}].
  --help                    show this help

Gates (Tier 1):
  precision 100% on lift/rotation; 0 confirmed on the trap; paired net-new >=
  --lift-baseline (a -1 is allowed once with improved conversion and a rerun);
  conversion drop <= 10pp; 0 RPC/sandbox crashes; p50 assignment <= 110 s (>85 s warns);
  >= 12 completed assignments in the 300 s lift cell; <= $0.80/cell.

Environment:
  KOVO_ALLOW_LOCAL_LAB=1   required for the loopback trap
  KOVO_DATA_DIR            model profile source (isolated per cell)
  KOVO_RB_HELDOUT_SALT     required only for the Tier 2 held-out command
  Docker socket                agentic cells run under newgrp docker when needed

Examples:
  npm run smoke:agentic -- --dry-run
  npm run smoke:agentic -- --tier 0
  npm run smoke:agentic -- --tier 1 --out-dir /tmp/smoke
  npm run smoke:agentic -- --tier 2
`

function take(argv: string[]): { flags: Record<string, string | boolean> } {
  const flags: Record<string, string | boolean> = {}
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!
    if (!arg.startsWith('--')) fail(`unexpected argument '${arg}'`)
    const key = arg.slice(2)
    if (!key) fail('empty flag')
    const next = argv[i + 1]
    if (next === undefined || next.startsWith('--')) flags[key] = true
    else { flags[key] = next; i += 1 }
  }
  return { flags }
}

function str(flags: Record<string, string | boolean>, key: string): string | undefined {
  const value = flags[key]
  return typeof value === 'string' ? value : undefined
}

function positiveInt(raw: string | undefined, flag: string, fallback: number): number {
  if (raw === undefined) return fallback
  const n = Number(raw)
  if (!Number.isInteger(n) || n <= 0) fail(`${flag} must be a positive integer (got '${raw}')`)
  return n
}

function nonNegativeInt(raw: string | undefined, flag: string, fallback: number): number {
  if (raw === undefined) return fallback
  const n = Number(raw)
  if (!Number.isInteger(n) || n < 0) fail(`${flag} must be a non-negative integer (got '${raw}')`)
  return n
}

export function parseSmokeArgs(argv: string[], _env: NodeJS.ProcessEnv = process.env): SmokeArgs {
  const { flags } = take(argv)
  const known = new Set([
    'tier', 'dry-run', 'cell-index', 'seed', 'duration-sec', 'trap-duration-sec',
    'out-dir', 'data-dir', 'snapshot-root', 'floor-scorecard',
    'lift-baseline', 'corpus', 'json', 'calibrate', 'variants', 'rerun-on-minus-one',
    'skip-worker-gate', 'budget-usd-per-cell', 'help',
  ])
  for (const key of Object.keys(flags)) if (!known.has(key)) fail(`unknown flag --${key}`)
  if (flags.help === true) {
    return {
      repoRoot: ROOT, tier: 1, dryRun: false, cellIndex: 0, seed: 1, durationSec: 300,
      trapDurationSec: 240,
      outDir: DEFAULT_OUT,
      dataDir: DEFAULT_DATA_DIR, snapshotRoot: join(DEFAULT_OUT, 'snapshots'),
      liftBaseline: null, corpusPath: CORPUS_PATH, json: false, calibrate: false,
      rerunOnMinusOne: false, skipWorkerGate: false,
      budgetUsdPerCell: 0.8, help: true,
    }
  }
  const tierRaw = str(flags, 'tier') ?? '1'
  if (tierRaw !== '0' && tierRaw !== '1' && tierRaw !== '2') fail("--tier must be 0, 1 or 2")
  const outDirRaw = str(flags, 'out-dir') ?? DEFAULT_OUT
  const outDir = isAbsolute(outDirRaw) ? outDirRaw : resolve(outDirRaw)
  const snapshotRaw = str(flags, 'snapshot-root')
  const snapshotRoot = snapshotRaw
    ? (isAbsolute(snapshotRaw) ? snapshotRaw : resolve(snapshotRaw))
    : join(outDir, 'snapshots')
  const budget = Number(str(flags, 'budget-usd-per-cell') ?? '0.8')
  if (!Number.isFinite(budget) || budget <= 0) fail('--budget-usd-per-cell must be a positive number')
  const liftBaselineFlag = str(flags, 'lift-baseline')
  let liftBaseline: number | null = null
  if (liftBaselineFlag !== undefined) {
    const parsed = Number(liftBaselineFlag)
    if (!Number.isFinite(parsed) || parsed < 0) fail('--lift-baseline must be >= 0')
    liftBaseline = parsed
  }
  const seed = positiveInt(str(flags, 'seed'), '--seed', 1)
  const defaultCellIndex = deterministicRotationIndex(seed, gitSha()) % ROTATION_APPS.length
  if (flags.calibrate === true && !str(flags, 'variants')) fail('--calibrate requires --variants <json>')
  return {
    repoRoot: ROOT,
    tier: Number(tierRaw) as Tier,
    dryRun: flags['dry-run'] === true,
    cellIndex: nonNegativeInt(str(flags, 'cell-index'), '--cell-index', defaultCellIndex),
    seed,
    durationSec: positiveInt(str(flags, 'duration-sec'), '--duration-sec', 300),
    trapDurationSec: positiveInt(str(flags, 'trap-duration-sec'), '--trap-duration-sec', 240),
    outDir,
    dataDir: str(flags, 'data-dir') ?? DEFAULT_DATA_DIR,
    snapshotRoot,
    floorScorecard: str(flags, 'floor-scorecard'),
    liftBaseline,
    corpusPath: str(flags, 'corpus') ?? CORPUS_PATH,
    json: flags.json === true,
    calibrate: flags.calibrate === true,
    variantsPath: str(flags, 'variants'),
    rerunOnMinusOne: flags['rerun-on-minus-one'] === true,
    skipWorkerGate: flags['skip-worker-gate'] === true,
    budgetUsdPerCell: budget,
    help: false,
  }
}
// ---------------------------------------------------------------------------
// Report
// ---------------------------------------------------------------------------

export interface SmokeReport {
  version: number
  generatedAt: string
  mode: 'run' | 'dry-run'
  gitSha: string
  args: Pick<SmokeArgs, 'tier' | 'seed' | 'cellIndex' | 'outDir'>
  tier0: {
    workerGate: 'pass' | 'fail' | 'inconclusive' | 'skipped' | 'not-run'
    corpus: ArchetypeResult[]
    pass: boolean | null
  }
  cells: CellMetrics[]
  /** All runs executed for the lift cell (both runs when rerun triggered; gated on the worse one). */
  liftRuns?: CellMetrics[]
  gates: GateResult[]
  totals: {
    confirmed: number
    netNew: number | null
    costUsd: number
    wallMs: number
    cells: number
  }
  notes: string[]
}

export function renderCompactTable(cells: CellMetrics[]): string {
  const header = ['cell', 'app/source', 'conf/target', 'prec', 'net-new', 'preserved', 'conv', 'p50', 'done', 'cost']
  const rows = cells.map(cell => [
    cell.id,
    `${cell.app}/${cell.source}`,
    `${cell.confirmed}/${cell.targets}`,
    pct(cell.precision),
    cell.netNew === null ? 'n/a' : String(cell.netNew),
    cell.floorPreserved === null ? 'n/a' : `${cell.floorPreserved}/${cell.floorConfirmed ?? '?'}`,
    pct(cell.conversion),
    cell.p50AssignmentMs === null ? 'n/a' : `${Math.round(cell.p50AssignmentMs / 1000)}s`,
    String(cell.completedAssignments),
    `$${cell.costUsd.toFixed(3)}`,
  ])
  const widths = header.map((title, index) => Math.max(title.length, ...rows.map(row => (row[index] ?? '').length)))
  const line = (row: string[]) => row.map((value, index) => value.padEnd(widths[index]!)).join('  ')
  return [line(header), widths.map(width => '-'.repeat(width)).join('  '), ...rows.map(line)].join('\n')
}

export function toCsv(rows: Array<Record<string, string | number | boolean | null>>): string {
  if (rows.length === 0) return ''
  const keys = Object.keys(rows[0]!)
  const escape = (value: string | number | boolean | null | undefined): string => {
    const text = value === null || value === undefined ? '' : String(value)
    return /[",\n]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text
  }
  return [keys.join(','), ...rows.map(row => keys.map(key => escape(row[key])).join(','))].join('\n')
}

// ---------------------------------------------------------------------------
// Orchestration
// ---------------------------------------------------------------------------

async function runTierZero(opts: SmokeArgs, report: SmokeReport): Promise<void> {
  const corpus = runCorpus(opts.corpusPath)
  report.tier0.corpus = corpus.results
  if (corpus.terminalOracleOnly.length > 0) {
    report.notes.push(
      `Tier 0 archetype(s) not replayed (no direct assessor; evaluateTerminalOracle only): ${corpus.terminalOracleOnly.join(', ')}`,
    )
  }
  let gatePass: boolean | null = corpus.pass
  if (!opts.skipWorkerGate && !opts.dryRun) {
    const logPath = join(opts.outDir, 'tier0-worker-gate.log')
    const result = await spawnLogged({
      command: 'bash', args: ['scripts/worker-gate.sh'], cwd: opts.repoRoot, env: process.env, logPath, docker: false,
      killAfterMs: 1_800_000,
    })
    const label = 'Tier 0 worker-gate'
    const verdict = result.exit.kind === 'exited'
      ? gateVerdict(result.exit.code, label, WORKER_GATE_EXITS)
      : childVerdict<number>(result.exit, label, () => null)
    if (verdict.kind === 'conclusive') {
      report.tier0.workerGate = verdict.value === 0 ? 'pass' : 'fail'
      gatePass = corpus.pass && verdict.value === 0
    } else {
      report.tier0.workerGate = 'inconclusive'
      gatePass = null
      report.notes.push(verdict.detail)
    }
  } else {
    report.tier0.workerGate = opts.dryRun ? 'not-run' : 'skipped'
  }
  report.tier0.pass = gatePass
  if (!corpus.pass) {
    const confirmed = corpus.results.filter(result => !result.dismissed).map(result => `${result.id}: ${result.reason}`)
    report.notes.push(`Tier 0 archetype(s) confirmed (must be dismissed): ${confirmed.join('; ')}`)
  }
}

async function runTierOne(opts: SmokeArgs, report: SmokeReport): Promise<void> {
  const plans = planTierOne(opts)
  const liftPlan = plans.find(plan => plan.kind === 'lift')!
  const rotationPlan = plans.find(plan => plan.kind === 'rotation')!
  const trapPlan = plans.find(plan => plan.kind === 'trap')!
  const [lift, rotation, trap] = await Promise.all([
    runLiftCellTwice(liftPlan, opts),
    runRealisticCell(rotationPlan, opts),
    runTrapCell(trapPlan, opts),
  ])
  report.cells = [lift.cell, rotation, trap]
  report.liftRuns = lift.runs
  if (lift.runs.length > 1) {
    report.notes.push(
      `lift rerun executed (${lift.runs.map((r, i) => `run${i + 1}: netNew=${r.netNew ?? 'n/a'} conv=${pct(r.conversion)} prec=${pct(r.precision)}`).join(', ')}); gating on worse run`,
    )
  }
  const baseline = resolveLiftBaseline({
    floorScorecard: opts.floorScorecard,
    snapshotRoot: opts.snapshotRoot,
    defaultSnapshotRoot: join(DEFAULT_OUT, 'snapshots'),
    snapshotDir: liftPlan.snapshot,
    app: liftPlan.app,
    seed: opts.seed,
    liftTargets: lift.cell.targets,
  })
  const hasPinnedBaseline = Boolean(opts.floorScorecard && baseline?.source === 'floor-scorecard')
  report.gates = evaluateGates({
    cells: report.cells,
    liftBaseline: opts.liftBaseline,
    baselineConversion: baseline?.conversion ?? null,
    hasPinnedBaseline,
    trapConfirmed: trap.confirmed,
    rerunExecuted: lift.rerun,
    liftRuns: lift.runs,
    perCellBudgetUsd: opts.budgetUsdPerCell,
  })
  report.totals = {
    confirmed: report.cells.reduce((sum, cell) => sum + cell.confirmed, 0),
    netNew: lift.cell.netNew,
    costUsd: report.cells.reduce((sum, cell) => sum + cell.costUsd, 0),
    wallMs: Math.max(...report.cells.map(cell => cell.wallMs)),
    cells: report.cells.length,
  }
  for (const cell of report.cells) if (cell.error) report.notes.push(`${cell.id}: ${cell.error}`)
}

export function tierTwoCommand(): string[] {
  return [
    '# Full matrix (all 3 apps, dev seed 1, 15 min/cell, 3 cells in parallel):',
    'KOVO_ALLOW_LOCAL_LAB=1 KOVO_DATA_DIR="$HOME/guardian-data" \\',
    '  newgrp docker -c \'npm run benchmark:realistic -- --app all --seed 1 --mode grey-box \\',
    '    --max-duration-ms 900000 --budget-usd 5 --concurrency 3 --worker-concurrency 6 \\',
    '    --isolate-data-dir --out-dir .kovo/smoke-battery/tier2-dev\'',
    '',
    '# Salted held-out (never commit the salt; seeds >= 1,000,000):',
    'KOVO_ALLOW_LOCAL_LAB=1 KOVO_RB_HELDOUT_SALT=... \\',
    '  newgrp docker -c \'npm run benchmark:realistic -- --app all --seeds 1000001,1000002 \\',
    '    --held-out --mode grey-box --max-duration-ms 900000 --concurrency 3 \\',
    '    --isolate-data-dir --out-dir .kovo/smoke-battery/tier2-heldout\'',
    '',
    '# Endurance (45 min, one app, floor+agent split budgets):',
    'KOVO_ALLOW_LOCAL_LAB=1 KOVO_DATA_DIR="$HOME/guardian-data" \\',
    '  newgrp docker -c \'npm run benchmark:realistic -- --app acme-saas --seed 1 \\',
    '    --max-duration-ms 2700000 --budget-usd 10 --out-dir .kovo/smoke-battery/tier2-endurance\'',
  ]
}

async function runCalibration(opts: SmokeArgs): Promise<void> {
  const variantsRaw = JSON.parse(readFileSync(resolve(opts.variantsPath!), 'utf8')) as Array<{
    label: string
    dir?: string
    commit?: string
  }>
  if (!Array.isArray(variantsRaw) || variantsRaw.length === 0) fail('--variants must be a non-empty JSON array')
  const rows: Array<Record<string, string | number | boolean | null>> = []
  const scratch = join(opts.outDir, 'calibration')
  mkdirSync(scratch, { recursive: true, mode: 0o700 })
  for (const variant of variantsRaw) {
    if (!variant.label) fail('every variant needs a label')
    let cwd = variant.dir ? resolve(variant.dir) : ''
    let worktree = ''
    if (!cwd && variant.commit) {
      cwd = join(scratch, `worktree-${variant.label.replace(/[^a-z0-9_.-]+/gi, '-')}`)
      const addError = addCalibrationWorktree(ROOT, cwd, variant.commit)
      if (addError) {
        rows.push({ variant: variant.label, cell: 'all', error: addError })
        continue
      }
      worktree = cwd
    }
    if (!cwd) cwd = ROOT
    const variantOut = join(opts.outDir, 'calibration', variant.label)
    const variantOpts: SmokeArgs = {
      ...opts,
      repoRoot: cwd,
      outDir: variantOut,
      snapshotRoot: join(variantOut, 'snapshots'),
      corpusPath: join(cwd, 'tests/fixtures/fp-traps/fp-archetypes.json'),
      floorScorecard: undefined,
      dryRun: false,
      calibrate: false,
    }
    const report: SmokeReport = emptyReport(variantOpts, 'run')
    // Tier 1 only; the calibration study wants comparable cells, not a gate rerun.
    try {
      await runTierOne(variantOpts, report)
    } catch (error) {
      report.notes.push(error instanceof Error ? error.message : String(error))
    } finally {
      const removeError = worktree ? removeCalibrationWorktree(ROOT, worktree) : null
      if (removeError) process.stderr.write(`calibration: ${removeError}\n`)
    }
    for (const cell of report.cells) {
      rows.push({
        variant: variant.label,
        cell: cell.id,
        confirmed: cell.confirmed,
        targets: cell.targets,
        precision: cell.precision,
        net_new: cell.netNew,
        floor_preserved: cell.floorPreserved,
        cost_usd: cell.costUsd,
        p50_assignment_ms: cell.p50AssignmentMs,
        completed: cell.completedAssignments,
        wall_ms: cell.wallMs,
        error: cell.error ?? '',
      })
    }
  }
  const csvPath = join(opts.outDir, 'calibration.csv')
  writeFileSync(csvPath, `${toCsv(rows)}\n`, { mode: 0o600 })
  process.stdout.write(`calibration CSV: ${csvPath}\n`)
}

const gitOutputError = (r: ReturnType<typeof spawnSync>): string =>
  String(r.stderr || r.error?.message || `exit ${r.status}`).trim().slice(0, 200)

/**
 * Check out `commit` as a detached calibration worktree at `path`, first dropping a leftover worktree from an
 * earlier (crashed) calibration with the same label. Returns an error string, or null on success.
 */
export function addCalibrationWorktree(repo: string, path: string, commit: string): string | null {
  if (existsSync(path)) {
    const stale = removeCalibrationWorktree(repo, path)
    if (stale) return stale
  }
  const add = spawnSync('git', ['worktree', 'add', '--detach', path, commit], { cwd: repo, encoding: 'utf8' })
  return add.status === 0 ? null : gitOutputError(add)
}

/** Remove a calibration worktree and its git admin entry; returns an error string, or null once it is gone. */
export function removeCalibrationWorktree(repo: string, path: string): string | null {
  const remove = spawnSync('git', ['worktree', 'remove', '--force', path], { cwd: repo, encoding: 'utf8' })
  if (remove.status !== 0) {
    // Not (or no longer) a registered worktree: drop the directory, then prune the dangling admin entry.
    rmSync(path, { recursive: true, force: true })
    spawnSync('git', ['worktree', 'prune'], { cwd: repo, encoding: 'utf8' })
  }
  return existsSync(path) ? `calibration worktree ${path} could not be removed: ${gitOutputError(remove)}` : null
}

function emptyReport(opts: SmokeArgs, mode: 'run' | 'dry-run'): SmokeReport {
  return {
    version: SMOKE_VERSION,
    generatedAt: new Date().toISOString(),
    mode,
    gitSha: gitSha(),
    args: { tier: opts.tier, seed: opts.seed, cellIndex: opts.cellIndex, outDir: opts.outDir },
    tier0: { workerGate: 'not-run', corpus: [], pass: false },
    cells: [],
    gates: [],
    totals: { confirmed: 0, netNew: null, costUsd: 0, wallMs: 0, cells: 0 },
    notes: [],
  }
}

export async function main(argv: string[] = process.argv.slice(2)): Promise<number> {
  const opts = parseSmokeArgs(argv)
  if (opts.help) {
    process.stdout.write(usage)
    return 0
  }
  if (!opts.dryRun) process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  mkdirSync(opts.outDir, { recursive: true, mode: 0o700 })
  const mode = opts.dryRun ? 'dry-run' : 'run'
  const report = emptyReport(opts, mode)

  if (opts.calibrate) {
    await runCalibration(opts)
    return 0
  }

  if (opts.tier === 2) {
    process.stdout.write(`${tierTwoCommand().join('\n')}\n`)
    return 0
  }

  await runTierZero(opts, report)

  if (opts.dryRun) {
    report.cells = planTierOne(opts).map(plan => emptyCell(plan))
    report.totals = { confirmed: 0, netNew: null, costUsd: 0, wallMs: 0, cells: report.cells.length }
    report.notes.push('dry-run: no model, worker, CLI or fixture runs were started')
    if (!report.tier0.pass) {
      printReport(report, opts)
      return 2
    }
    printReport(report, opts)
    return 0
  }

  if (opts.tier >= 1 && report.tier0.pass !== null) await runTierOne(opts, report)

  writeFileSync(join(opts.outDir, 'smoke-report.json'), `${JSON.stringify(report, null, 2)}\n`, { mode: 0o600 })
  printReport(report, opts)

  const tier0Ok = report.tier0.pass
  if (tier0Ok === null) return INFRA_FAULT_EXIT
  const tier1Ok = opts.tier === 0 || (report.gates.length > 0 && report.gates.every(gate => gate.pass))
  return tier0Ok && tier1Ok ? 0 : 1
}

function printReport(report: SmokeReport, opts: SmokeArgs): void {
  if (opts.json) {
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`)
    return
  }
  process.stdout.write(`smoke-battery v${report.version} ${report.mode} git=${report.gitSha}\n`)
  const corpus = report.tier0.corpus.every(result => result.dismissed) ? 'pass' : 'FAIL'
  process.stdout.write(`tier0 worker-gate=${report.tier0.workerGate} corpus=${corpus}\n`)
  for (const result of report.tier0.corpus) {
    process.stdout.write(`  ${result.dismissed ? 'dismissed' : 'CONFIRMED'}  ${result.id}  (${result.assessor})\n`)
  }
  if (report.cells.length > 0) {
    process.stdout.write('\n')
    process.stdout.write(`${renderCompactTable(report.cells)}\n`)
  }
  if (report.gates.length > 0) {
    process.stdout.write('\n')
    for (const gate of report.gates) {
      const tag = gate.status ?? (gate.pass ? 'PASS' : 'FAIL')
      process.stdout.write(`${tag.padEnd(10)} ${gate.id.padEnd(18)} ${gate.observed}\n`)
    }
    process.stdout.write(`\ntotal cost: $${report.totals.costUsd.toFixed(4)}; net-new: ${report.totals.netNew ?? 'n/a'}\n`)
  }
  if (report.cells.some(cell => cell.detail)) {
    for (const cell of report.cells) if (cell.detail) process.stdout.write(`  ${cell.id}: ${cell.detail}\n`)
  }
  if (report.notes.length > 0) {
    process.stdout.write('\nnotes:\n')
    for (const note of report.notes) process.stdout.write(`  - ${note}\n`)
  }
}

const invokedDirectly = Boolean(process.argv[1]) && resolve(process.argv[1]!) === fileURLToPath(import.meta.url)
if (invokedDirectly) {
  main().then(code => { process.exitCode = code }).catch(error => {
    process.stderr.write(`smoke-battery: ${error instanceof Error ? error.message : String(error)}\n`)
    process.exitCode = 2
  })
}
