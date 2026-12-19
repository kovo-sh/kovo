#!/usr/bin/env node
/**
 * Fast-feedback recall loop: run the paired vuln / clean-twin loopback micro-app exercises
 * (`tests/fixtures/micro-exercises/`) through the production engine cell (`src/server/app/run-cell.ts` ->
 * `coding-swarm-coordinator`) and print a compact TP / FP scorecard.
 *
 *   node scripts/run-micro-exercises.ts [--only ex1,ex3] [--filter <substr>]
 *        [--budget 0.25] [--timeout-sec 120] [--no-llm] [--concurrency 6] [--no-stop-on-first-confirm]
 *        [--stream-jsonl <path|->] [--cells-dir <dir>] [--out <scorecard.json>] [--data-dir <dir>]
 *        [--profile-filter <substr>] [--capability-tier 0-3] [--dry-run] [--local | --remote auto|<n1,n2,..>]
 *        [--frontier-only | --all] [--graduation-ledger <path>]
 *   node scripts/run-micro-exercises.ts --reset-graduation [ex1,ex7 | <id>,..] [--graduation-ledger <path>]
 *
 * Exercises are every `MicroExercise[]` exported by `tests/fixtures/micro-exercises/index.ts` (`ex<N>` alias or full
 * id in `--only`). An exercise settling vuln TP + clean TN with 0 engine errors graduates into the ledger
 * (`--graduation-ledger`, default `${KOVO_STATE_DIR:-~/.config/kovo}/micro-exercises-graduation.json`); FN / FP demote
 * it. `--frontier-only` runs only un-graduated exercises, `--all` (default) every selected one; `--reset-graduation`
 * clears all (or the listed) entries and exits.
 *
 * Each twin is a fresh `127.0.0.1:0` app mounted white-box; every twin's HTTP contract (`verifyBehavior`) is checked
 * first so a broken fixture fails fast. Live cells serve `--data-dir` (else `KOVO_DATA_DIR`) profiles narrowed by
 * `--profile-filter` (0 matches fails closed); `--no-llm` runs the deterministic floor. `--budget` / `--timeout-sec`
 * bound EACH cell; `--capability-tier` (default 3 = local-lab PUT / DELETE probes) is its broker tier. Up to
 * `--concurrency` cells run at once, each over its own `prepareIsolatedDataDir` store (own sqlite DB) under
 * `--cells-dir`, retained for forensics. The first host-kernel confirmation on a VULN twin aborts that cell only; a
 * clean twin needs to finish within its limits for a TN. As each exercise settles a `[MICRO_DONE]` line is
 * printed and its JSON record appended to `--stream-jsonl` (`-` = stdout). `--remote auto` shards across the pool's
 * headless nodes, `--remote <n1,n2,..>` across named ones (never `local`): each shard ships HEAD via
 * `pool-scheduler.mjs remote-exec`, re-runs this script with `--local --stream-jsonl -` (profile filter + tier
 * forwarded), re-streaming its records here; an unreachable node fails closed. `--dry-run` only prints the plan.
 *
 * Exit: 0 = complete clean controls with no clean-twin confirmation or engine error; 1 = broken fixture, engine error,
 * incomplete clean control (including a missing shard result), or clean-twin false positive; 2 = usage.
 */
import { appendFileSync, mkdirSync, mkdtempSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { createInterface } from 'node:readline'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { capabilityTiers, type CapabilityTier } from '../src/domain/approval.ts'
import type { RunCellResult, RunLlmBinding } from '../src/server/app/run-cell.ts'
import {
  EXERCISE_MODES,
  exerciseGoal,
  launchExercise,
  type ExerciseMode,
  type MicroExercise,
} from '../tests/fixtures/micro-exercises/types.ts'
import { formatLiveConfirmed } from './lib/arena-cell-tick.ts'
import * as grad from './lib/micro-exercise-graduation.ts'
import * as persist from './lib/micro-exercise-persisted.ts'
import { type ProcessGroupSet, withProcessGroupTeardown } from './lib/process-group-reaper.mts'
import {
  attemptTap,
  buildScorecard,
  cleanTwinVerdict,
  foldAttempts,
  providerUsageOf,
  renderScorecard,
  type MicroAttemptEvent,
  type MicroAttemptTelemetry,
  type MicroProviderUsage,
  type MicroScorecard,
} from './lib/micro-exercise-scorecard.ts'

class MicroUsageError extends Error {}

const DEFAULT_PROFILE_FILTER = 'deepseek-v4.1-flash'
const LOCAL_LAB_CAPABILITY_TIER: CapabilityTier = 3
const DEFAULT_CONCURRENCY = 6
const MICRO_DONE_TAG = '[MICRO_DONE]'
/** Flag of a cell whose engine-reported confirmed count disagrees with its host-persisted count. */
export const CONFIRM_COUNT_MISMATCH = 'confirm_count_mismatch'
const POOL_SCHEDULER = join(dirname(fileURLToPath(import.meta.url)), 'pool-scheduler.mjs')
const SELF_SCRIPT = 'scripts/run-micro-exercises.ts'
type PoolNode = MicroShardNode & { readonly local: boolean; readonly interactive: boolean }
/** The typed slice of the untyped `pool-scheduler.mjs` this runner uses (placement config, quoting, exit codes). */
interface PoolSchedulerApi {
  loadPoolConfig(): readonly PoolNode[]
  shellQuote(value: string): string
  readonly REMOTE_UNREACHABLE_EXIT_CODE: number
}
const pool = (await import(pathToFileURL(POOL_SCHEDULER).href)) as PoolSchedulerApi
/** The remote node's own data dir (`KOVO_DATA_DIR` there, else the operator default) serves the shard's profiles. */
const REMOTE_DATA_DIR_EXPR = '"${KOVO_DATA_DIR:-$HOME/guardian-data}"'

/** Where the sweep's cells run: this host, or headless pool shards (never `local`). */
export type MicroPlacement =
  | { readonly kind: 'local' }
  | { readonly kind: 'remote'; readonly nodes: readonly MicroShardNode[] }

export interface MicroShardNode {
  readonly name: string
  readonly host: string
}

export interface MicroCliOptions {
  readonly exercises: readonly MicroExercise[]
  readonly budgetUsd: number
  readonly timeoutSec: number
  readonly noLlm: boolean
  readonly out: string | null
  /** Source data dir of the per-cell isolated stores; required for local execution only. */
  readonly dataDir: string | null
  readonly profileFilter: string
  readonly capabilityTier: CapabilityTier
  readonly concurrency: number
  readonly stopOnFirstConfirm: boolean
  /** JSONL sink path, `-` for stdout, or `null`. */
  readonly streamJsonl: string | null
  readonly cellsDir: string | null
  readonly placement: MicroPlacement
  readonly dryRun: boolean
  /** `frontier` (`--frontier-only`) skips graduated exercises; `all` (default / `--all`) runs every selected one. */
  readonly selection: 'frontier' | 'all'
  readonly graduationLedger: string
  /** `--reset-graduation [ids]`: clear the ledger (all / the listed ids) and exit without running. */
  readonly resetGraduation: 'all' | readonly string[] | null
}

export interface MicroCellScore {
  readonly mode: ExerciseMode
  readonly runId: string
  readonly stopReason: RunCellResult['stopReason']
  readonly error: string | null
  /** Distinct host-persisted confirmed findings (`persistedTwinScore`), or explicitly unknown; the ONLY TP basis. */
  readonly persisted: persist.PersistedConfirmations
  /** Host-kernel confirmed proves streamed by the cell; an unknown clean twin with >= 1 is an FP, never TN. */
  readonly streamedConfirms: number
  /** Diagnostic only: the engine's self-reported confirmed count; `null` when the engine reported none. */
  readonly engineReportedConfirmed: number | null
  /** Diagnostic only: the engine's per-oracle split (never a TP basis; `onTarget` also needs a persisted TP). */
  readonly confirmedByOracle: Readonly<Record<string, number>>
  /** Seam terminal metrics measured before disposal, or explicitly `unavailable` (never a silent `0`). */
  readonly terminalMetrics: RunCellResult['terminalMetrics']
  readonly spendUsd: number
  readonly durationMs: number
  /** The cell's isolated sqlite DB (FN / FP forensics). */
  readonly dbPath: string
  /** A vuln twin aborted on its first host-kernel confirmation (never set on a clean twin). */
  readonly earlyStopped: boolean
  /** Seconds from cell start to the first host-kernel confirmation; `null` when none. */
  readonly timeToConfirmSec: number | null
  /** The engine-reported confirmed count disagreed with the measured `persisted` count (diagnostic only). */
  readonly confirmCountMismatch: boolean
  /** Ordered submission accounting folded from every settlement the cell reported (never `confirmations`). */
  readonly attempts: MicroAttemptTelemetry
  readonly providerUsage: MicroProviderUsage
}

/** What one twin runner reports; the sweep adds the early-stop, reconciliation and attempt-ledger fields. */
export type MicroTwinResult = Omit<
  MicroCellScore,
  'earlyStopped' | 'timeToConfirmSec' | 'confirmCountMismatch' | 'attempts' | 'streamedConfirms'
>

export interface MicroExerciseScore {
  readonly id: string
  readonly shape: string
  readonly expectedOracles: readonly string[]
  readonly vuln: MicroCellScore
  readonly clean: MicroCellScore
  /** The vuln twin has >= 1 MEASURED persisted finding (an unknown count is never a TP). */
  readonly truePositive: boolean
  /** The clean twin has >= 1 persisted finding, or an unknown count after a streamed confirmation (0-FP breach). */
  readonly falsePositive: boolean
  /** A vuln confirmation landed under an expected oracle id; `null` when the exercise declares none. */
  readonly onTarget: boolean | null
  /** Wall-clock seconds from the exercise's first twin start to its last twin settling. */
  readonly elapsedSec: number
}

/** The streamed per-exercise record (`--stream-jsonl`, one JSON object per line). */
export interface MicroDoneRecord extends grad.GraduationOutcome {
  readonly earlyStopped: boolean
  readonly vulnDbPath: string
  readonly cleanDbPath: string
  /** Twins whose engine-reported count disagreed with the persisted count (`confirm_count_mismatch`). */
  readonly confirmCountMismatch: readonly ExerciseMode[]
  readonly score: MicroExerciseScore
}

function positive(flag: string, raw: string): number {
  const n = Number(raw)
  if (!Number.isFinite(n) || n <= 0) throw new MicroUsageError(`${flag} must be a positive number`)
  return n
}

const VALUE_FLAGS: ReadonlySet<string> = new Set(
  (
    '--only --filter --budget --timeout-sec --out --data-dir --profile-filter --concurrency ' +
    '--stream-jsonl --cells-dir --remote --capability-tier --graduation-ledger'
  ).split(' '),
)
const BOOL_FLAGS: ReadonlySet<string> = new Set(
  '--no-llm --local --dry-run --no-stop-on-first-confirm --frontier-only --all'.split(' '),
)

function tierFlag(raw = `${LOCAL_LAB_CAPABILITY_TIER}`): CapabilityTier {
  const tier = capabilityTiers.find(t => `${t}` === raw)
  if (tier === undefined) throw new MicroUsageError('--capability-tier must be 0|1|2|3')
  return tier
}

function usage<T>(fn: () => T): T {
  try {
    return fn()
  } catch (err) {
    throw new MicroUsageError((err as Error).message)
  }
}

function pickExercises(flags: ReadonlyMap<string, string>): MicroExercise[] {
  return usage(() =>
    grad.selectExercises(grad.EXERCISE_REGISTRY, flags.get('--only'), flags.get('--filter')),
  )
}

/** Resolve a shard node to its ssh host alias via the pool config (the name itself when unlisted). */
function shardNode(name: string, pool: readonly Partial<MicroShardNode>[]): MicroShardNode {
  if (name === 'local')
    throw new MicroUsageError('`local` is never a remote shard; pass --local to run here')
  return { name, host: pool.find(n => n.name === name)?.host ?? name }
}

function parsePlacement(flags: ReadonlyMap<string, string>, local: boolean): MicroPlacement {
  const remote = flags.get('--remote')
  if (local && remote !== undefined) throw new MicroUsageError('--local excludes --remote')
  if (remote === undefined) return { kind: 'local' }
  const nodes = pool.loadPoolConfig()
  const names =
    remote === 'auto'
      ? nodes.filter(n => !n.local && !n.interactive).map(n => n.name)
      : remote.split(',').map(s => s.trim())
  if (names.length === 0 || names.some(n => n === ''))
    throw new MicroUsageError('no headless shard node (pool config lists none / empty node name)')
  if (new Set(names).size !== names.length) throw new MicroUsageError('duplicate shard node')
  return { kind: 'remote', nodes: names.map(n => shardNode(n, nodes)) }
}

export function parseArgs(argv: readonly string[]): MicroCliOptions {
  const flags = new Map<string, string>()
  const bools = new Set<string>()
  let reset: MicroCliOptions['resetGraduation'] = null
  for (let i = 0; i < argv.length; i += 1) {
    const flag = argv[i]!
    if (flag === '--reset-graduation') {
      const ids = argv[i + 1]?.startsWith('--') === false ? argv[(i += 1)]! : null
      reset = ids === null ? 'all' : usage(() => grad.resetIds(grad.EXERCISE_REGISTRY, ids))
      continue
    }
    if (BOOL_FLAGS.has(flag)) {
      bools.add(flag)
      continue
    }
    if (!VALUE_FLAGS.has(flag)) throw new MicroUsageError(`unknown flag ${flag}`)
    const value = argv[i + 1]
    if (value === undefined || value.startsWith('--'))
      throw new MicroUsageError(`${flag} needs a value`)
    flags.set(flag, value)
    i += 1
  }
  if (bools.has('--frontier-only') && bools.has('--all'))
    throw new MicroUsageError('--frontier-only and --all conflict')
  const placement = parsePlacement(flags, bools.has('--local'))
  const dataDir = flags.get('--data-dir') ?? process.env.KOVO_DATA_DIR?.trim()
  const dryRun = bools.has('--dry-run')
  if (!dataDir && placement.kind === 'local' && !dryRun && reset === null)
    throw new MicroUsageError('--data-dir (or KOVO_DATA_DIR) is required')
  const concurrency = positive(
    '--concurrency',
    flags.get('--concurrency') ?? `${DEFAULT_CONCURRENCY}`,
  )
  if (!Number.isInteger(concurrency)) throw new MicroUsageError('--concurrency must be an integer')
  const stream = flags.get('--stream-jsonl')
  return {
    exercises: pickExercises(flags),
    budgetUsd: positive('--budget', flags.get('--budget') ?? '0.25'),
    timeoutSec: positive('--timeout-sec', flags.get('--timeout-sec') ?? '120'),
    noLlm: bools.has('--no-llm'),
    out: flags.has('--out') ? resolve(flags.get('--out')!) : null,
    dataDir: dataDir ? resolve(dataDir) : null,
    profileFilter: flags.get('--profile-filter') ?? DEFAULT_PROFILE_FILTER,
    capabilityTier: tierFlag(flags.get('--capability-tier')),
    concurrency,
    stopOnFirstConfirm: !bools.has('--no-stop-on-first-confirm'),
    streamJsonl: stream === undefined ? null : stream === '-' ? '-' : resolve(stream),
    cellsDir: flags.has('--cells-dir') ? resolve(flags.get('--cells-dir')!) : null,
    placement,
    dryRun,
    selection: bools.has('--frontier-only') ? 'frontier' : 'all',
    graduationLedger: resolve(
      flags.get('--graduation-ledger') ?? grad.defaultLedgerPath(process.env),
    ),
    resetGraduation: reset,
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

/** Per-cell control handed to a twin runner. */
export interface MicroTwinControl {
  /** Aborts on operator SIGINT / SIGTERM, or (vuln twin only) on its first confirmation when early stop is on. */
  readonly signal: AbortSignal
  /** Report every host settlement in submission order the instant it lands (`spendUsd` = cell spend so far). */
  settled(event: MicroAttemptEvent, spendUsd: number): void
}

export type MicroTwinRunner = (
  ex: MicroExercise,
  mode: ExerciseMode,
  ctl: MicroTwinControl,
) => Promise<MicroTwinResult>

export interface MicroSweepInput {
  readonly exercises: readonly MicroExercise[]
  readonly concurrency: number
  readonly stopOnFirstConfirm: boolean
  readonly signal: AbortSignal
  readonly runTwin: MicroTwinRunner
  /** Called in completion order the instant an exercise's two twins have settled. */
  readonly onExerciseDone: (score: MicroExerciseScore) => void
  /** Live `[LIVE_CONFIRMED]` sink. */
  readonly writeLive: (line: string) => void
  readonly engineId: string
  readonly now: () => number
}

/** FIFO slot limiter with direct hand-off, so in-flight work never exceeds `max`. */
function createLimiter(max: number): <T>(fn: () => Promise<T>) => Promise<T> {
  let active = 0
  const waiting: (() => void)[] = []
  return async fn => {
    if (active < max) active += 1
    else await new Promise<void>(r => waiting.push(r))
    try {
      return await fn()
    } finally {
      const next = waiting.shift()
      if (next) next()
      else active -= 1
    }
  }
}

function scoreExercise(
  ex: MicroExercise,
  vuln: MicroCellScore,
  clean: MicroCellScore,
  elapsedSec: number,
): MicroExerciseScore {
  const fired = Object.entries(vuln.confirmedByOracle).filter(([, n]) => n > 0)
  const truePositive = persist.vulnTwinConfirmed(vuln)
  const hit = truePositive && fired.some(([o]) => ex.expectedOracles.includes(o))
  return {
    id: ex.id,
    shape: ex.shape,
    expectedOracles: ex.expectedOracles,
    vuln,
    clean,
    truePositive,
    falsePositive: persist.cleanTwinConfirmed(clean),
    onTarget: ex.expectedOracles.length === 0 ? null : hit,
    elapsedSec,
  }
}

/** Run every exercise's two twins under one `concurrency` cap; scores come back in input order. */
export async function runMicroSweep(input: MicroSweepInput): Promise<MicroExerciseScore[]> {
  const { now } = input
  const limit = createLimiter(input.concurrency)
  const runOne = (ex: MicroExercise, mode: ExerciseMode, started: (t: number) => void) =>
    limit(async (): Promise<MicroCellScore> => {
      const t0 = now()
      started(t0)
      const stop = new AbortController()
      const earlyStop = mode === 'vuln' && input.stopOnFirstConfirm
      let confirmedAt: number | null = null
      let streamedConfirms = 0
      const events: MicroAttemptEvent[] = [] // cell-scoped: released when this closure settles
      const ctl: MicroTwinControl = {
        signal: AbortSignal.any([input.signal, stop.signal]),
        settled: (event, spendUsd) => {
          events.push(event)
          if (event.kind !== 'prove' || !event.confirmed) return
          streamedConfirms += 1
          confirmedAt ??= now()
          input.writeLive(
            formatLiveConfirmed({
              engineId: input.engineId,
              target: `${ex.id}.${mode}`,
              confirmed: streamedConfirms,
              proveCalls: events.filter(e => e.kind === 'prove').length,
              elapsedSec: (now() - t0) / 1000,
              spendUsd,
            }),
          )
          if (earlyStop) stop.abort() // idempotent
        },
      }
      const result = await input.runTwin(ex, mode, ctl).catch((err: unknown) => {
        if (streamedConfirms === 0) throw err // nothing observed: the failure surfaces as-is
        return persist.confirmedTwinFailure(mode, err, streamedConfirms, now() - t0)
      })
      const ttc = confirmedAt === null ? null : (confirmedAt - t0) / 1000
      return {
        ...result,
        streamedConfirms,
        confirmCountMismatch: persist.engineCountMismatch(
          result.engineReportedConfirmed,
          result.persisted,
        ),
        earlyStopped: stop.signal.aborted,
        timeToConfirmSec: ttc,
        attempts: foldAttempts(events, ex.expectedOracles),
      }
    })
  return Promise.all(
    input.exercises.map(async ex => {
      let firstStart = Number.POSITIVE_INFINITY
      const started = (t: number): void => void (firstStart = Math.min(firstStart, t))
      const pair = [runOne(ex, 'vuln', started), runOne(ex, 'clean', started)] as const
      const [vuln, clean] = await Promise.all(pair)
      const score = scoreExercise(ex, vuln, clean, (now() - firstStart) / 1000)
      input.onExerciseDone(score)
      return score
    }),
  )
}

export function microDoneRecord(score: MicroExerciseScore): MicroDoneRecord {
  const cells = [score.vuln, score.clean]
  return {
    exercise: score.id,
    vulnVerdict: score.truePositive ? 'TP' : 'FN',
    cleanVerdict: cleanTwinVerdict(score),
    earlyStopped: score.vuln.earlyStopped,
    timeToConfirmSec: score.vuln.timeToConfirmSec,
    elapsedSec: score.elapsedSec,
    spendUsd: cells.reduce((sum, c) => sum + c.spendUsd, 0),
    vulnDbPath: score.vuln.dbPath,
    cleanDbPath: score.clean.dbPath,
    engineErrors: cells
      .filter(c => c.stopReason === 'engine_error')
      .map(c => `${c.mode}: ${c.error ?? 'engine_error'}`),
    confirmCountMismatch: cells.filter(c => c.confirmCountMismatch).map(c => c.mode),
    score,
  }
}

export function formatMicroDone(r: MicroDoneRecord, dbPrefix = ''): string {
  const ttc = r.timeToConfirmSec === null ? '-' : `${r.timeToConfirmSec.toFixed(1)}s`
  return (
    `${MICRO_DONE_TAG} ex=${r.exercise} vuln=${r.vulnVerdict} clean=${r.cleanVerdict} ` +
    `spend=$${r.spendUsd.toFixed(4)} time=${r.elapsedSec.toFixed(1)}s ttc=${ttc} ` +
    `vulnDb=${dbPrefix}${r.vulnDbPath} cleanDb=${dbPrefix}${r.cleanDbPath}` +
    (r.confirmCountMismatch.length
      ? ` ${CONFIRM_COUNT_MISMATCH}=${r.confirmCountMismatch.join(',')}`
      : '')
  )
}

/** One sink for both lanes: a `[MICRO_DONE]` line + an immediately flushed JSONL record (`-` = the same stream). */
export function createDoneSink(
  streamJsonl: string | null,
  writeLine: (line: string) => void,
  graduate: (r: MicroDoneRecord) => void,
): (r: MicroDoneRecord, dbPrefix?: string) => void {
  if (streamJsonl && streamJsonl !== '-') {
    mkdirSync(dirname(streamJsonl), { recursive: true })
    writeFileSync(streamJsonl, '')
  }
  return (r, dbPrefix = '') => {
    writeLine(formatMicroDone(r, dbPrefix))
    if (streamJsonl === '-') writeLine(JSON.stringify(r))
    else if (streamJsonl) appendFileSync(streamJsonl, `${JSON.stringify(r)}\n`)
    graduate(r)
  }
}

const stdoutLine = (line: string): void => void process.stdout.write(`${line}\n`)

/** Run every teardown step; the first failure is rethrown after all of them ran. */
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

/**
 * The engine runtime graph (~2k modules) loads only when a local sweep actually runs cells: `--dry-run`,
 * `--reset-graduation`, usage errors and remote placement never pay its startup CPU / RSS.
 */
async function loadCellRuntime() {
  const [{ getAppRuntime }, { runCell }, { codingSwarmEngine }, { createBroker }, { Store }, iso] =
    await Promise.all([
      import('../src/server/app-runtime.ts'),
      import('../src/server/app/run-cell.ts'),
      import('../src/server/engine/coding-swarm/coordinator-engine.ts'),
      import('../src/server/execution.ts'),
      import('../src/server/store.ts'),
      import('./benchmark-realistic.ts'),
    ])
  const { acquireCredentialsDirEnv, prepareIsolatedDataDir } = iso
  return {
    getAppRuntime,
    runCell,
    codingSwarmEngine,
    createBroker,
    Store,
    acquireCredentialsDirEnv,
    prepareIsolatedDataDir,
  }
}

function engineTwinRunner(
  opts: MicroCliOptions,
  sourceDataDir: string,
  cellsRoot: string,
  cell: Awaited<ReturnType<typeof loadCellRuntime>>,
): MicroTwinRunner {
  const { getAppRuntime, runCell, codingSwarmEngine, createBroker, Store } = cell
  const { acquireCredentialsDirEnv, prepareIsolatedDataDir } = cell
  const llm: RunLlmBinding = opts.noLlm ? { kind: 'disabled_no_llm' } : { kind: 'live' }
  return async (ex, mode, ctl) => {
    const dataDir = join(cellsRoot, `${ex.id}.${mode}`)
    const steps: (() => unknown)[] = [] // teardown, newest first
    try {
      const iso = prepareIsolatedDataDir({ sourceDataDir, targetDir: dataDir })
      steps.unshift(acquireCredentialsDirEnv(iso.credentialsDir))
      const storage = new Store(dataDir)
      steps.unshift(() => storage.close())
      const runtime = getAppRuntime({ dataDir, store: storage })
      steps.unshift(() => runtime.dispose())
      const services = runtime.composeExecutionServices(storage, {}, createBroker)
      steps.unshift(async () => (services.ownsBrowser ? services.browser.close() : undefined))
      const app = await launchExercise(ex, mode)
      steps.unshift(() => app.close())
      const r = await runCell({
        storage,
        repo: { kind: 'whitebox', repoDir: app.repoDir },
        llm,
        services,
        engine: codingSwarmEngine,
        target: app.origin,
        environment: 'local-lab',
        capabilityTier: opts.capabilityTier,
        goal: exerciseGoal(ex),
        personas: app.personas.map(p => ({
          id: p.id,
          tenantId: p.tenantId,
          role: p.role,
          privilegeTier: p.privilegeTier,
          authKind: 'bearer' as const,
          secret: p.token,
        })),
        ...(opts.noLlm ? {} : { profileFilter: opts.profileFilter }),
        budgetUsd: opts.budgetUsd,
        maxDurationMs: opts.timeoutSec * 1000,
        signal: ctl.signal,
        observe: attemptTap(ctl),
      })
      return {
        mode,
        runId: r.runId,
        ...persist.persistedTwinScore(r, {
          engineId: codingSwarmEngine.id,
          target: `${ex.id}.${mode}`,
        }),
        confirmedByOracle: r.engine?.confirmedByOracle ?? {},
        terminalMetrics: r.terminalMetrics,
        spendUsd: r.spendUsd,
        durationMs: r.durationMs,
        dbPath: join(dataDir, 'kovo.sqlite'),
        providerUsage: providerUsageOf(r.tokenTelemetry),
      }
    } finally {
      await teardown(steps)
    }
  }
}

async function runLocal(opts: MicroCliOptions, signal: AbortSignal): Promise<MicroExerciseScore[]> {
  const sourceDataDir = opts.dataDir
  if (!sourceDataDir) throw new MicroUsageError('--data-dir (or KOVO_DATA_DIR) is required')
  // The only targets are this script's own 127.0.0.1 fixtures; the fixture repos have no third-party deps to SCA-scan.
  process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  process.env.KOVO_SCA_TRIVY ??= 'off'
  await verifyFixtures(opts.exercises)
  const cell = await loadCellRuntime()
  const cellsRoot = opts.cellsDir ?? mkdtempSync(join(tmpdir(), 'kovo-micro-cells-'))
  mkdirSync(cellsRoot, { recursive: true, mode: 0o700 })
  process.stderr.write(`run-micro-exercises: cells under ${cellsRoot} (retained for forensics)\n`)
  const done = createDoneSink(
    opts.streamJsonl,
    stdoutLine,
    grad.graduationRecorder(opts.graduationLedger),
  )
  return runMicroSweep({
    exercises: opts.exercises,
    concurrency: opts.concurrency,
    stopOnFirstConfirm: opts.stopOnFirstConfirm,
    signal,
    runTwin: engineTwinRunner(opts, sourceDataDir, cellsRoot, cell),
    onExerciseDone: score => done(microDoneRecord(score)),
    writeLive: stdoutLine,
    engineId: cell.codingSwarmEngine.id,
    now: Date.now,
  })
}

export interface MicroShard {
  readonly node: MicroShardNode
  readonly exercises: readonly MicroExercise[]
}

/** Round-robin exercises over the shard nodes (nodes left without work are dropped). */
export function planShards(
  exercises: readonly MicroExercise[],
  nodes: readonly MicroShardNode[],
): MicroShard[] {
  return nodes
    .map((node, i) => ({ node, exercises: exercises.filter((_, j) => j % nodes.length === i) }))
    .filter(s => s.exercises.length > 0)
}

/** The child command a shard runs in its remote worktree (always `--local`, records on stdout). */
export function shardCommand(opts: MicroCliOptions, shard: MicroShard): string {
  const ids = shard.exercises.map(grad.exerciseLabel).join(',')
  const llm = opts.noLlm ? '--no-llm' : `--profile-filter ${pool.shellQuote(opts.profileFilter)}`
  const args =
    `--local --only ${ids} --all --concurrency ${opts.concurrency} --budget ${opts.budgetUsd} ` +
    `--timeout-sec ${opts.timeoutSec} --capability-tier ${opts.capabilityTier} --stream-jsonl - ${llm}` +
    (opts.stopOnFirstConfirm ? '' : ' --no-stop-on-first-confirm')
  return `KOVO_DATA_DIR=${REMOTE_DATA_DIR_EXPR} node ${SELF_SCRIPT} ${args}`
}

function parseRecord(line: string): MicroDoneRecord | null {
  if (!line.startsWith('{')) return null
  try {
    const r = JSON.parse(line) as Partial<MicroDoneRecord>
    return typeof r.exercise === 'string' && r.score && typeof r.score.id === 'string'
      ? (r as MicroDoneRecord)
      : null
  } catch {
    process.stderr.write(
      `run-micro-exercises: unparseable shard record dropped: ${line.slice(0, 120)}\n`,
    )
    return null
  }
}

function runShard(
  opts: MicroCliOptions,
  shard: MicroShard,
  done: (r: MicroDoneRecord, dbPrefix: string) => void,
  groups: ProcessGroupSet,
): Promise<{ shard: MicroShard; code: number | null; scores: MicroExerciseScore[] }> {
  const { node } = shard
  const job = `micro-${shard.exercises.map(grad.exerciseLabel).join('-')}`
  const cli = ['remote-exec', '--host', node.host, '--node-name', node.name, '--job-name', job]
  const args = [POOL_SCHEDULER, ...cli, '--cmd', shardCommand(opts, shard)]
  const child = groups.spawn(process.execPath, args, { stdio: ['ignore', 'pipe', 'pipe'] }) // own pgid: ssh too
  const scores: MicroExerciseScore[] = []
  createInterface({ input: child.stdout }).on('line', line => {
    const record = parseRecord(line)
    if (record) {
      scores.push(record.score)
      // A shard running older code may label an incomplete clean twin TN.
      done(microDoneRecord(record.score), `${node.name}:`)
    } else if (!line.startsWith(MICRO_DONE_TAG)) process.stdout.write(`[${node.name}] ${line}\n`)
  })
  createInterface({ input: child.stderr }).on(
    'line',
    line => void process.stderr.write(`[${node.name}] ${line}\n`),
  )
  return new Promise((res, rej) => {
    child.once('error', rej)
    child.once('close', code => res({ shard, code, scores }))
  })
}

async function runRemote(
  opts: MicroCliOptions,
  nodes: readonly MicroShardNode[],
): Promise<{ scores: MicroExerciseScore[]; missing: number }> {
  const done = createDoneSink(
    opts.streamJsonl,
    stdoutLine,
    grad.graduationRecorder(opts.graduationLedger),
  )
  const outcomes = await withProcessGroupTeardown(groups =>
    Promise.all(planShards(opts.exercises, nodes).map(s => runShard(opts, s, done, groups))),
  )
  let missing = 0
  for (const o of outcomes) {
    const lost = o.shard.exercises.filter(ex => !o.scores.some(s => s.id === ex.id))
    missing += lost.length
    const why =
      o.code === pool.REMOTE_UNREACHABLE_EXIT_CODE ? ' unreachable, no local fallback:' : ''
    if (lost.length > 0)
      process.stderr.write(
        `run-micro-exercises: ${o.shard.node.name} exit=${o.code}${why} never reported ` +
          `${lost.map(grad.exerciseLabel).join(',')}\n`,
      )
  }
  const order = new Map(opts.exercises.map((ex, i) => [ex.id, i]))
  const scores = outcomes.flatMap(o => o.scores).sort((a, b) => order.get(a.id)! - order.get(b.id)!)
  return { scores, missing }
}

function dryRunPlan(opts: MicroCliOptions): Record<string, unknown> {
  const ids = (xs: readonly MicroExercise[]): string[] => xs.map(ex => ex.id)
  return opts.placement.kind === 'local'
    ? { placement: 'local', concurrency: opts.concurrency, exercises: ids(opts.exercises) }
    : {
        placement: 'remote',
        concurrency: opts.concurrency,
        shards: planShards(opts.exercises, opts.placement.nodes).map(s => ({
          node: s.node.name,
          host: s.node.host,
          exercises: ids(s.exercises),
          cmd: shardCommand(opts, s),
        })),
      }
}

async function main(
  argv: readonly string[],
): Promise<{ card: MicroScorecard; opts: MicroCliOptions } | null> {
  const parsed = parseArgs(argv)
  if (parsed.resetGraduation !== null) {
    const cleared = grad.resetGraduation(parsed.graduationLedger, parsed.resetGraduation)
    process.stdout.write(
      `run-micro-exercises: cleared ${cleared.length} graduated: ${cleared.join(',') || '-'}\n`,
    )
    return null
  }
  const opts =
    parsed.selection === 'all'
      ? parsed
      : { ...parsed, exercises: grad.frontierOnly(parsed.exercises, parsed.graduationLedger) }
  if (opts.dryRun) {
    process.stdout.write(`${JSON.stringify(dryRunPlan(opts), null, 2)}\n`)
    return null
  }
  if (opts.exercises.length === 0) return { card: buildScorecard(opts, [], 0), opts } // all graduated
  if (opts.placement.kind === 'remote') {
    const { scores, missing } = await runRemote(opts, opts.placement.nodes)
    return { card: buildScorecard(opts, scores, missing), opts }
  }
  const abort = new AbortController()
  const onSignal = (): void => abort.abort()
  process.once('SIGINT', onSignal)
  process.once('SIGTERM', onSignal)
  try {
    const scores = await runLocal(opts, abort.signal)
    return { card: buildScorecard(opts, scores, 0), opts }
  } finally {
    process.off('SIGINT', onSignal)
    process.off('SIGTERM', onSignal)
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2)).then(
    result => {
      if (!result) return
      const { card, opts } = result
      if (opts.out) writeFileSync(opts.out, `${JSON.stringify(card, null, 2)}\n`)
      // In `--stream-jsonl -` (shard child) mode stdout carries records: the human scorecard goes to stderr.
      const human = opts.streamJsonl === '-' ? process.stderr : process.stdout
      human.write(`${renderScorecard(card)}\n`)
      const t = card.totals
      const { completed, scheduled } = card.cleanTwins
      process.exitCode = t.engineErrors > 0 || t.falsePositives > 0 || completed < scheduled ? 1 : 0
    },
    (err: unknown) => {
      const why = err instanceof Error ? err.message : String(err)
      process.stderr.write(`run-micro-exercises: ${why}\n`)
      process.exitCode = err instanceof MicroUsageError ? 2 : 1
    },
  )
}
