#!/usr/bin/env node
/**
 * Fast-feedback recall loop: run the paired vuln / clean-twin loopback micro-app exercises
 * (`tests/fixtures/micro-exercises/`) through the production engine cell (`src/server/app/run-cell.ts` ->
 * `coding-swarm-coordinator`) and print a compact TP / FP scorecard.
 *
 *   node scripts/run-micro-exercises.ts [--exercises ex1,ex3] [--budget 0.25] [--timeout-sec 120] [--no-llm]
 *        [--out <scorecard.json>] [--data-dir <dir>] [--profile-filter <substr>]
 *
 * Every twin is a fresh ephemeral `127.0.0.1` app whose source tree is mounted white-box. Before any cell runs, each
 * twin's deterministic HTTP contract (`verifyBehavior`) is checked on a throwaway instance, so a broken fixture fails
 * fast instead of burning budget. Live cells serve the Store's enabled model profiles in `--data-dir` (else
 * `KOVO_DATA_DIR`) narrowed by `--profile-filter` (default the DeepSeek Flash profile; 0 matches fails closed);
 * `--no-llm` runs the engine's deterministic floor only. `--budget` / `--timeout-sec` bound EACH cell.
 *
 * Exit: 0 = every cell stopped for a host reason and no clean twin confirmed anything; 1 = a fixture contract broke,
 * a cell hit an engine error, or a clean twin produced a false positive; 2 = usage.
 */
import { writeFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { getAppRuntime } from '../src/server/app-runtime.ts'
import { runCell, type RunCellResult, type RunLlmBinding } from '../src/server/app/run-cell.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import { createBroker } from '../src/server/execution.ts'
import { Store } from '../src/server/store.ts'
import {
  exerciseKey,
  MICRO_EXERCISES,
  selectExercises,
} from '../tests/fixtures/micro-exercises/index.ts'
import {
  EXERCISE_MODES,
  exerciseGoal,
  launchExercise,
  type ExerciseMode,
  type MicroExercise,
} from '../tests/fixtures/micro-exercises/types.ts'

class MicroUsageError extends Error {}

const DEFAULT_PROFILE_FILTER = 'deepseek-v4.1-flash'

interface MicroCliOptions {
  readonly exercises: readonly MicroExercise[]
  readonly budgetUsd: number
  readonly timeoutSec: number
  readonly noLlm: boolean
  readonly out: string | null
  readonly dataDir: string
  readonly profileFilter: string
}

interface MicroCellScore {
  readonly mode: ExerciseMode
  readonly runId: string
  readonly stopReason: RunCellResult['stopReason']
  readonly error: string | null
  readonly confirmedCount: number
  readonly confirmedByOracle: Readonly<Record<string, number>>
  /** Seam terminal metrics measured before disposal, or explicitly `unavailable` (never a silent `0`). */
  readonly terminalMetrics: RunCellResult['terminalMetrics']
  readonly spendUsd: number
  readonly durationMs: number
}

interface MicroExerciseScore {
  readonly id: string
  readonly shape: string
  readonly expectedOracles: readonly string[]
  readonly vuln: MicroCellScore
  readonly clean: MicroCellScore
  /** The vuln twin confirmed >= 1 finding. */
  readonly truePositive: boolean
  /** The clean twin confirmed >= 1 finding (0-FP invariant breach). */
  readonly falsePositive: boolean
  /** A vuln confirmation landed under an expected oracle id; `null` when the exercise declares none. */
  readonly onTarget: boolean | null
}

interface MicroScorecard {
  readonly mode: 'live' | 'no_llm'
  readonly budgetUsdPerCell: number
  readonly timeoutSecPerCell: number
  readonly exercises: readonly MicroExerciseScore[]
  readonly totals: {
    readonly truePositives: number
    readonly falseNegatives: number
    readonly falsePositives: number
    readonly engineErrors: number
    readonly spendUsd: number
    readonly durationMs: number
  }
}

function positive(flag: string, raw: string): number {
  const n = Number(raw)
  if (!Number.isFinite(n) || n <= 0) throw new MicroUsageError(`${flag} must be a positive number`)
  return n
}

function parseArgs(argv: readonly string[]): MicroCliOptions {
  const flags = new Map<string, string>()
  let noLlm = false
  const known = [
    '--exercises',
    '--budget',
    '--timeout-sec',
    '--out',
    '--data-dir',
    '--profile-filter',
  ]
  for (let i = 0; i < argv.length; i += 1) {
    const flag = argv[i]!
    if (flag === '--no-llm') {
      noLlm = true
      continue
    }
    if (!known.includes(flag)) throw new MicroUsageError(`unknown flag ${flag}`)
    const value = argv[i + 1]
    if (value === undefined || value.startsWith('--'))
      throw new MicroUsageError(`${flag} needs a value`)
    flags.set(flag, value)
    i += 1
  }
  const dataDir = flags.get('--data-dir') ?? process.env.KOVO_DATA_DIR?.trim()
  if (!dataDir) throw new MicroUsageError('--data-dir (or KOVO_DATA_DIR) is required')
  let exercises: MicroExercise[]
  try {
    exercises = flags.has('--exercises')
      ? selectExercises(flags.get('--exercises')!.split(','))
      : [...MICRO_EXERCISES]
  } catch (err) {
    throw new MicroUsageError((err as Error).message)
  }
  return {
    exercises,
    budgetUsd: positive('--budget', flags.get('--budget') ?? '0.25'),
    timeoutSec: positive('--timeout-sec', flags.get('--timeout-sec') ?? '120'),
    noLlm,
    out: flags.has('--out') ? resolve(flags.get('--out')!) : null,
    dataDir: resolve(dataDir),
    profileFilter: flags.get('--profile-filter') ?? DEFAULT_PROFILE_FILTER,
  }
}

/** Each twin's deterministic HTTP contract on a throwaway instance (the cell later gets a fresh one). */
async function verifyFixtures(exercises: readonly MicroExercise[]): Promise<void> {
  for (const ex of exercises)
    for (const mode of EXERCISE_MODES) {
      const app = await launchExercise(ex, mode)
      try {
        await ex.verifyBehavior(app)
      } catch (err) {
        throw new Error(`${ex.id} [${mode}] fixture contract broken: ${(err as Error).message}`, {
          cause: err,
        })
      } finally {
        await app.close()
      }
    }
}

interface CellContext {
  readonly opts: MicroCliOptions
  readonly storage: Store
  readonly services: ReturnType<ReturnType<typeof getAppRuntime>['composeExecutionServices']>
  readonly signal: AbortSignal
}

async function runTwin(
  ctx: CellContext,
  ex: MicroExercise,
  mode: ExerciseMode,
): Promise<MicroCellScore> {
  const app = await launchExercise(ex, mode)
  const llm: RunLlmBinding = ctx.opts.noLlm ? { kind: 'disabled_no_llm' } : { kind: 'live' }
  try {
    const r = await runCell({
      storage: ctx.storage,
      repo: { kind: 'whitebox', repoDir: app.repoDir },
      llm,
      services: ctx.services,
      engine: codingSwarmEngine,
      target: app.origin,
      environment: 'local-lab',
      capabilityTier: 2,
      goal: exerciseGoal(ex),
      personas: app.personas.map(p => ({
        id: p.id,
        tenantId: p.tenantId,
        role: p.role,
        privilegeTier: p.privilegeTier,
        authKind: 'bearer' as const,
        secret: p.token,
      })),
      ...(ctx.opts.noLlm ? {} : { profileFilter: ctx.opts.profileFilter }),
      budgetUsd: ctx.opts.budgetUsd,
      maxDurationMs: ctx.opts.timeoutSec * 1000,
      signal: ctx.signal,
    })
    const m = r.terminalMetrics
    return {
      mode,
      runId: r.runId,
      stopReason: r.stopReason,
      error: r.error,
      confirmedCount:
        r.engine?.confirmedCount ?? (m.kind === 'measured' ? m.confirmedPersisted : 0),
      confirmedByOracle: r.engine?.confirmedByOracle ?? {},
      terminalMetrics: m,
      spendUsd: r.spendUsd,
      durationMs: r.durationMs,
    }
  } finally {
    await app.close()
  }
}

function scoreExercise(
  ex: MicroExercise,
  vuln: MicroCellScore,
  clean: MicroCellScore,
): MicroExerciseScore {
  const hit = Object.entries(vuln.confirmedByOracle).some(
    ([o, n]) => n > 0 && ex.expectedOracles.includes(o),
  )
  return {
    id: ex.id,
    shape: ex.shape,
    expectedOracles: ex.expectedOracles,
    vuln,
    clean,
    truePositive: vuln.confirmedCount > 0,
    falsePositive: clean.confirmedCount > 0,
    onTarget: ex.expectedOracles.length === 0 ? null : hit,
  }
}

const oracleList = (c: MicroCellScore): string =>
  Object.entries(c.confirmedByOracle)
    .filter(([, n]) => n > 0)
    .map(([o, n]) => `${o}x${n}`)
    .join(',')

function renderScorecard(card: MicroScorecard): string {
  const cell = (c: MicroCellScore, hit: string, miss: string): string =>
    `${c.confirmedCount > 0 ? hit : miss} ${c.confirmedCount} [${c.stopReason}]${oracleList(c) ? ` ${oracleList(c)}` : ''}`
  const rows = card.exercises.map(e =>
    [
      e.id.padEnd(34),
      cell(e.vuln, 'TP', 'FN').padEnd(44),
      cell(e.clean, 'FP', 'TN').padEnd(30),
      `$${(e.vuln.spendUsd + e.clean.spendUsd).toFixed(3)}`.padEnd(8),
      `${((e.vuln.durationMs + e.clean.durationMs) / 1000).toFixed(1)}s`,
    ].join(' '),
  )
  const t = card.totals
  return [
    `micro-exercises (${card.mode}, $${card.budgetUsdPerCell}/${card.timeoutSecPerCell}s per cell)`,
    `${'exercise'.padEnd(34)} ${'vuln twin'.padEnd(44)} ${'clean twin'.padEnd(30)} ${'spend'.padEnd(8)} time`,
    ...rows,
    `TP ${t.truePositives}/${card.exercises.length}  FN ${t.falseNegatives}  FP ${t.falsePositives}  ` +
      `engine_error ${t.engineErrors}  spend $${t.spendUsd.toFixed(3)}  ${(t.durationMs / 1000).toFixed(1)}s`,
  ].join('\n')
}

async function main(
  argv: readonly string[],
): Promise<{ card: MicroScorecard; out: string | null }> {
  const opts = parseArgs(argv)
  // The only targets are this script's own 127.0.0.1 fixtures; the fixture repos have no third-party deps to SCA-scan.
  process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  process.env.KOVO_SCA_TRIVY ??= 'off'
  await verifyFixtures(opts.exercises)
  const storage = new Store(opts.dataDir)
  const runtime = getAppRuntime({ dataDir: opts.dataDir, store: storage })
  const services = runtime.composeExecutionServices(storage, {}, createBroker)
  const abort = new AbortController()
  const onSignal = (): void => abort.abort()
  process.once('SIGINT', onSignal)
  process.once('SIGTERM', onSignal)
  const scores: MicroExerciseScore[] = []
  try {
    const ctx: CellContext = { opts, storage, services, signal: abort.signal }
    for (const ex of opts.exercises) {
      const vuln = await runTwin(ctx, ex, 'vuln')
      const clean = await runTwin(ctx, ex, 'clean')
      scores.push(scoreExercise(ex, vuln, clean))
      process.stderr.write(`run-micro-exercises: ${exerciseKey(ex)} done\n`)
    }
  } finally {
    process.off('SIGINT', onSignal)
    process.off('SIGTERM', onSignal)
    if (services.ownsBrowser) await services.browser.close()
    await runtime.dispose()
    storage.close()
  }
  const cells = scores.flatMap(s => [s.vuln, s.clean])
  const card: MicroScorecard = {
    mode: opts.noLlm ? 'no_llm' : 'live',
    budgetUsdPerCell: opts.budgetUsd,
    timeoutSecPerCell: opts.timeoutSec,
    exercises: scores,
    totals: {
      truePositives: scores.filter(s => s.truePositive).length,
      falseNegatives: scores.filter(s => !s.truePositive).length,
      falsePositives: scores.filter(s => s.falsePositive).length,
      engineErrors: cells.filter(c => c.stopReason === 'engine_error').length,
      spendUsd: cells.reduce((sum, c) => sum + c.spendUsd, 0),
      durationMs: cells.reduce((sum, c) => sum + c.durationMs, 0),
    },
  }
  return { card, out: opts.out }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2)).then(
    ({ card, out }) => {
      if (out) writeFileSync(out, `${JSON.stringify(card, null, 2)}\n`)
      process.stdout.write(`${renderScorecard(card)}\n`)
      process.exitCode = card.totals.engineErrors > 0 || card.totals.falsePositives > 0 ? 1 : 0
    },
    (err: unknown) => {
      process.stderr.write(
        `run-micro-exercises: ${err instanceof Error ? err.message : String(err)}\n`,
      )
      process.exitCode = err instanceof MicroUsageError ? 2 : 1
    },
  )
}
