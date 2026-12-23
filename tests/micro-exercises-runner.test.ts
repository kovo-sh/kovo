/**
 * Rung-1 (<5s) contract of the concurrent micro-exercise runner (`scripts/run-micro-exercises.ts`): the `--concurrency`
 * cap, vuln-only early stop on the first host-kernel confirmation (the clean twin always runs to completion), the
 * per-exercise `[MICRO_DONE]` + JSONL stream flushed in completion order, the headless shard plan (never `local`),
 * the default capability tier 3 + profile-filter forwarding, and real-process runs of the script: a streamed
 * `--no-llm` local sweep (its cell runs persisted at tier 3) and a fail-closed unreachable remote shard; plus the
 * dynamic registry (every exported exercise array, `ex<N>` aliases) and the graduate-on-green ledger
 * (`--frontier-only` / `--all` / `--reset-graduation`).
 */
import assert from 'node:assert/strict'
import { spawn, type ChildProcess } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, it } from 'node:test'
import {
  createDoneSink,
  microDoneRecord,
  parseArgs,
  runMicroSweep,
  type MicroExerciseScore,
  type MicroTwinControl,
  type MicroTwinResult,
  type MicroTwinRunner,
} from '../scripts/run-micro-exercises.ts'
import * as grad from '../scripts/lib/micro-exercise-graduation.ts'
import { rescoredShardRecord } from '../scripts/lib/micro-exercise-persisted.ts'
import {
  attemptTap,
  buildScorecard,
  providerUsageOf,
  renderScorecard,
  type MicroAttemptEvent,
  type MicroScorecard,
} from '../scripts/lib/micro-exercise-scorecard.ts'
import type { CellRuntime } from '../src/server/app/run-cell.ts'
import type {
  RunTelemetryLookup,
  RunTokenTelemetrySummary,
} from '../src/server/runtime/llm/token-telemetry.ts'
import { saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
import { CATEGORY_EXERCISES, MICRO_EXERCISES } from './fixtures/micro-exercises/index.ts'
import type { ExerciseMode, MicroExercise } from './fixtures/micro-exercises/types.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

const dirs: string[] = []
after(async () => {
  await Promise.all([...liveChildren].map(teardownGroup))
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

/** Real-process spawns run in their own process group (`detached`) so teardown reaps grandchildren too. */
const liveChildren = new Set<ChildProcess>()
const SPAWN_BOUND_MS = 120_000
const KILL_GRACE_MS = 2_000

function signalGroup(child: ChildProcess, signal: NodeJS.Signals): void {
  if (child.pid === undefined) return
  try {
    process.kill(-child.pid, signal)
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code !== 'ESRCH') throw e
  }
}

/** SIGTERM the child's process group, then SIGKILL whatever survives the grace window. */
async function teardownGroup(child: ChildProcess): Promise<void> {
  if (child.exitCode === null && child.signalCode === null) {
    signalGroup(child, 'SIGTERM')
    let grace: NodeJS.Timeout | undefined
    await Promise.race([
      once(child, 'exit'),
      new Promise(r => {
        grace = setTimeout(r, KILL_GRACE_MS)
      }),
    ])
    clearTimeout(grace)
  }
  signalGroup(child, 'SIGKILL')
}

/** Track a child until it closes and bound it: past `SPAWN_BOUND_MS` its whole process group is torn down. */
function boundChild(child: ChildProcess, onTimeout: () => void): void {
  liveChildren.add(child)
  const bound = setTimeout(() => {
    onTimeout()
    void teardownGroup(child)
  }, SPAWN_BOUND_MS)
  child.on('close', () => {
    clearTimeout(bound)
    liveChildren.delete(child)
  })
}
const tempDir = (prefix: string): string => {
  const d = mkdtempSync(join(tmpdir(), prefix))
  dirs.push(d)
  return d
}

const sleep = (ms: number, signal?: AbortSignal): Promise<'slept' | 'aborted'> =>
  new Promise(res => {
    if (signal?.aborted) return res('aborted')
    const t = setTimeout(() => res('slept'), ms)
    signal?.addEventListener('abort', () => (clearTimeout(t), res('aborted')), { once: true })
  })

function stubResult(mode: ExerciseMode, confirmed: number, durationMs: number): MicroTwinResult {
  return {
    mode,
    runId: `run-${randomUUID()}`,
    stopReason: 'completed',
    error: null,
    persisted: { kind: 'measured', count: confirmed },
    engineReportedConfirmed: confirmed,
    confirmedByOracle: confirmed > 0 ? { file_boundary: confirmed } : {},
    terminalMetrics: { kind: 'unavailable', reason: 'stub twin' },
    spendUsd: 0.01,
    durationMs,
    dbPath: `/cells/${mode}/kovo.sqlite`,
    providerUsage: { kind: 'unreported', reason: 'stub twin' },
  }
}

const proveEvent = (confirmed: boolean, oracle = 'file_boundary'): MicroAttemptEvent => ({
  kind: 'prove',
  confirmed,
  oracle,
  reasonCode: confirmed ? null : 'kernel_rejected',
  preflightRejected: false,
})

function sweep(
  exercises: readonly MicroExercise[],
  runTwin: MicroTwinRunner,
  over: {
    concurrency?: number
    stopOnFirstConfirm?: boolean
    onDone?: (s: MicroExerciseScore) => void
  } = {},
) {
  const live: string[] = []
  const done: string[] = []
  const run = runMicroSweep({
    exercises,
    concurrency: over.concurrency ?? 6,
    stopOnFirstConfirm: over.stopOnFirstConfirm ?? true,
    signal: new AbortController().signal,
    runTwin,
    onExerciseDone: s => (done.push(s.id), over.onDone?.(s)),
    writeLive: l => void live.push(l),
    engineId: 'coding-swarm-coordinator',
    now: Date.now,
  })
  return { run, live, done }
}

const OPTS = { noLlm: true, budgetUsd: 0.25, timeoutSec: 1, concurrency: 6 } as const

describe('runMicroSweep concurrency', () => {
  it('runs cells concurrently but never more than --concurrency at once', async () => {
    let active = 0
    let peak = 0
    const runTwin: MicroTwinRunner = async (_ex, mode) => {
      active += 1
      peak = Math.max(peak, active)
      await sleep(25)
      active -= 1
      return stubResult(mode, 0, 25)
    }
    const exercises = MICRO_EXERCISES.slice(0, 4) // 8 cells
    const t0 = Date.now()
    const { run } = sweep(exercises, runTwin, { concurrency: 3 })
    const scores = await run
    assert.equal(peak, 3, 'cap reached and never exceeded')
    checkPerfBudget({
      file: import.meta.filename,
      name: 'sweep-overlap',
      ms: Date.now() - t0,
      budgetMs: 8 * 25,
    })
    assert.deepEqual(
      scores.map(s => s.id),
      exercises.map(e => e.id),
      'scores in input order',
    )
    peak = 0
    const one = sweep(
      exercises.slice(0, 2),
      async (_ex, mode) => {
        active += 1
        peak = Math.max(peak, active)
        await sleep(5)
        active -= 1
        return stubResult(mode, 0, 5)
      },
      { concurrency: 1 },
    )
    await one.run
    assert.equal(peak, 1, '--concurrency 1 serializes every cell')
  })
})

describe('runMicroSweep early stop', { concurrency: true }, () => {
  /** Both twins confirm 10ms in, then idle 400ms unless their cell signal aborts. */
  const confirmingTwin =
    (aborted: Partial<Record<ExerciseMode, boolean>>): MicroTwinRunner =>
    async (_ex, mode, ctl: MicroTwinControl) => {
      await sleep(10)
      ctl.settled(proveEvent(true), 0.02)
      const outcome = await sleep(400, ctl.signal)
      aborted[mode] = outcome === 'aborted'
      return stubResult(mode, 1, 0)
    }

  it('aborts ONLY the vuln twin on its first confirmation; the clean twin runs to completion', async () => {
    const aborted: Partial<Record<ExerciseMode, boolean>> = {}
    const { run, live } = sweep([MICRO_EXERCISES[4]!], confirmingTwin(aborted))
    const t0 = Date.now()
    const [score] = await run
    assert.equal(aborted.vuln, true, 'vuln cell signal aborted')
    assert.equal(aborted.clean, false, 'clean cell never aborted')
    assert.ok(Date.now() - t0 >= 400, 'the exercise waited for the clean twin')
    assert.equal(score!.vuln.earlyStopped, true)
    assert.equal(score!.clean.earlyStopped, false)
    assert.ok(score!.vuln.timeToConfirmSec! > 0 && score!.vuln.timeToConfirmSec! < 0.4)
    assert.equal(score!.truePositive, true)
    assert.equal(score!.falsePositive, true, 'a clean-twin confirmation is still scored as FP')
    assert.equal(live.length, 2)
    assert.ok(live.every(l => l.startsWith('[LIVE_CONFIRMED] ')))
  })

  it('a remote shard record is re-scored from its cell facts; forged TP / FP booleans are ignored', async () => {
    const ex = MICRO_EXERCISES[4]!
    const runTwin: MicroTwinRunner = async (_ex, mode) =>
      stubResult(mode, mode === 'clean' ? 1 : 0, 1)
    const [real] = await sweep([ex], runTwin).run
    const forged = { ...real!, truePositive: true, falsePositive: false, onTarget: true }
    const line = JSON.stringify(microDoneRecord(forged))
    const rescored = rescoredShardRecord(line, [ex])
    assert.equal(
      rescored?.truePositive,
      false,
      'no persisted vuln finding: FN despite the shard label',
    )
    assert.equal(rescored?.falsePositive, true, 'a persisted clean finding stays an FP')
    assert.equal(rescored?.onTarget, real!.onTarget)
    assert.equal(
      rescoredShardRecord(line, [MICRO_EXERCISES[0]!]),
      null,
      'an unplanned exercise is dropped',
    )
    const bogus = { ...real!, clean: { ...real!.clean, persisted: { kind: 'trust_me' } } }
    assert.equal(rescoredShardRecord(JSON.stringify({ score: bogus }), [ex]), null)
  })

  it('--no-stop-on-first-confirm lets the vuln twin run on (ttc still recorded)', async () => {
    const aborted: Partial<Record<ExerciseMode, boolean>> = {}
    const [score] = await sweep([MICRO_EXERCISES[4]!], confirmingTwin(aborted), {
      stopOnFirstConfirm: false,
    }).run
    assert.deepEqual(aborted, { vuln: false, clean: false })
    assert.equal(score!.vuln.earlyStopped, false)
    assert.ok(score!.vuln.timeToConfirmSec !== null)
  })
})

describe('honest attempt-order telemetry (Rung 1)', () => {
  const misuse = (kind: 'prove' | 'explore'): MicroAttemptEvent =>
    kind === 'explore'
      ? { kind, reasonCode: 'sandbox_api_misuse' }
      : {
          kind,
          confirmed: false,
          oracle: 'x',
          reasonCode: 'sandbox_api_misuse',
          preflightRejected: false,
        }
  /** Each twin replays its planned settlements in order, then settles with its streamed confirmation count. */
  const scripted =
    (
      plan: (ex: MicroExercise, mode: ExerciseMode) => readonly MicroAttemptEvent[],
    ): MicroTwinRunner =>
    async (ex, mode, ctl) => {
      const events = plan(ex, mode)
      for (const e of events) ctl.settled(e, 0.01)
      const confirmed = events.filter(e => e.kind === 'prove' && e.confirmed).length
      return stubResult(mode, confirmed, 1)
    }
  const expected = (ex: MicroExercise): string => ex.expectedOracles[0] ?? 'file_boundary'
  /** `firsts[i]` = the vuln twin of exercise i confirms on submission N (after N-1 rejections), `null` = never. */
  const sweepFirsts = (firsts: readonly (number | null)[]) =>
    sweep(
      MICRO_EXERCISES.slice(0, firsts.length),
      scripted((ex, mode) => {
        if (mode === 'clean') return []
        const n = firsts[MICRO_EXERCISES.indexOf(ex)] ?? null
        const rejected = Array.from({ length: (n ?? 4) - (n === null ? 0 : 1) }, () =>
          proveEvent(false),
        )
        return n === null ? rejected : [...rejected, proveEvent(true, expected(ex))]
      }),
    ).run

  it('5 rejected proves then 1 confirmation records 6 attempts, 5 rejected, first confirm at 6 (not 1)', async () => {
    const ex = MICRO_EXERCISES[4]!
    const { run, live } = sweep(
      [ex],
      scripted((_ex, mode) =>
        mode === 'vuln'
          ? [
              { ...proveEvent(false), preflightRejected: true, reasonCode: 'oracle_not_routable' },
              misuse('prove'),
              { kind: 'usage_render' },
              proveEvent(false),
              proveEvent(false),
              misuse('explore'),
              proveEvent(false),
              proveEvent(true, expected(ex)),
            ]
          : [],
      ),
    )
    const [score] = await run
    assert.deepEqual(score!.vuln.attempts, {
      totalProveAttempts: 6,
      rejectedProveAttempts: 5,
      provesToFirstExpectedConfirm: 6,
      sandboxApiMisuseCount: 2,
      preflightRejectCount: 1,
      helpCallsCount: 1,
    })
    assert.deepEqual(score!.vuln.persisted, { kind: 'measured', count: 1 })
    assert.equal(live.length, 1, 'only the confirmation streams a [LIVE_CONFIRMED] line')
    assert.equal(score!.clean.attempts.totalProveAttempts, 0)
    assert.equal(score!.clean.attempts.provesToFirstExpectedConfirm, null)
  })

  it('a confirmation on an off-target oracle never counts as the first expected confirmation', async () => {
    const ex = MICRO_EXERCISES.find(e => e.expectedOracles.length > 0)!
    const [score] = await sweep(
      [ex],
      scripted((_ex, mode) =>
        mode === 'vuln' ? [proveEvent(true, 'not_an_expected_oracle')] : [],
      ),
      { stopOnFirstConfirm: false },
    ).run
    assert.equal(score!.vuln.attempts.totalProveAttempts, 1)
    assert.equal(score!.vuln.attempts.provesToFirstExpectedConfirm, null)
  })

  it('medianProvesToConfirmAll orders unreached cells last; success-only diverges from it', async () => {
    const odd = buildScorecard(OPTS, await sweepFirsts([1, 3, null]), 0).attempts
    assert.equal(odd.medianProvesToConfirmAll, 3)
    assert.equal(odd.medianProvesToConfirmSuccessOnly, 2)
    assert.ok(Math.abs(odd.oneOrTwoShotConversionPct! - 100 / 3) < 1e-9)
    const even = buildScorecard(OPTS, await sweepFirsts([1, 3, null, null]), 0).attempts
    assert.equal(
      even.medianProvesToConfirmAll,
      'unreached',
      'the median lands on an unreached cell',
    )
    assert.equal(even.medianProvesToConfirmSuccessOnly, 2)
    assert.equal(even.oneOrTwoShotConversionPct, 25)
    assert.equal(even.totalProveAttempts, 1 + 3 + 4 + 4)
    assert.equal(even.rejectedProveAttempts, 0 + 2 + 4 + 4)
    const none = buildScorecard(OPTS, [], 0).attempts
    assert.equal(none.medianProvesToConfirmAll, null)
    assert.equal(none.oneOrTwoShotConversionPct, null)
  })

  it('sandboxApiMisuseCount sums raw occurrences across both twins and every attempt', async () => {
    const scores = await sweep(
      [MICRO_EXERCISES[0]!],
      scripted((_ex, mode) =>
        mode === 'vuln'
          ? [misuse('prove'), misuse('explore')]
          : [misuse('prove'), misuse('prove'), misuse('explore')],
      ),
    ).run
    assert.equal(scores[0]!.vuln.attempts.sandboxApiMisuseCount, 2)
    assert.equal(scores[0]!.clean.attempts.sandboxApiMisuseCount, 3)
    const card = buildScorecard(OPTS, scores, 0)
    assert.equal(card.attempts.totalSandboxApiMisuse, 5)
    assert.match(renderScorecard(card), /sandbox_api_misuse 5 /)
  })

  it('cachedInputShare covers only usage-reporting cells; clean twins report completed / scheduled', async () => {
    const usage: MicroTwinResult['providerUsage'][] = [
      { kind: 'reported', inputTokens: 1000, cachedInputTokens: 400 },
      { kind: 'reported', inputTokens: 1000, cachedInputTokens: 0 },
      { kind: 'unreported', reason: 'no provider calls' },
      { kind: 'unreported', reason: 'no provider calls' },
    ]
    let i = 0
    const scores = await sweep(
      MICRO_EXERCISES.slice(0, 2),
      async (_ex, mode) => {
        const r = { ...stubResult(mode, 0, 1), providerUsage: usage[i++]! }
        return mode === 'clean' && i === 4 ? { ...r, stopReason: 'aborted' as const } : r
      },
      { concurrency: 1 },
    ).run
    const card: MicroScorecard = buildScorecard(OPTS, scores, 1)
    assert.equal(card.attempts.cachedInputShare, 0.2)
    assert.equal(card.attempts.cacheCoverageCells, 2)
    assert.equal(card.attempts.cells, 4)
    assert.deepEqual(card.cleanTwins, { fp: 0, completed: 1, scheduled: 3 })
    const noUsage = buildScorecard(
      OPTS,
      scores.map(s => ({
        ...s,
        vuln: { ...s.vuln, providerUsage: usage[2]! },
        clean: { ...s.clean, providerUsage: usage[2]! },
      })),
      0,
    )
    assert.equal(noUsage.attempts.cachedInputShare, null, 'missing usage is never a 0% cache hit')
    assert.equal(noUsage.attempts.cacheCoverageCells, 0)
  })

  it('providerUsageOf reports usage only when a provider call returned input tokens', () => {
    const t = (providerCalls: number, inputTokens: number): RunTelemetryLookup => ({
      kind: 'measured',
      summary: { providerCalls, inputTokens, cachedInputTokens: 7 } as RunTokenTelemetrySummary,
    })
    assert.equal(
      providerUsageOf({ kind: 'unavailable', runId: 'r', reason: 'not_tracked' }).kind,
      'unreported',
    )
    assert.equal(providerUsageOf(t(0, 0)).kind, 'unreported')
    assert.equal(providerUsageOf(t(2, 0)).kind, 'unreported')
    assert.deepEqual(providerUsageOf(t(2, 90)), {
      kind: 'reported',
      inputTokens: 90,
      cachedInputTokens: 7,
    })
  })

  it('attemptTap reports every kernel settlement in order and kovo-run usage renders', async () => {
    const seen: MicroAttemptEvent[] = []
    const counters: string[] = []
    const rt = {
      kernel: {
        prove: async () => ({ confirmed: false, oracle: 'a', reasonCode: 'kernel_rejected' }),
        runProofScript: async (input: { oracle: string }) =>
          input.oracle === 'pre'
            ? { confirmed: false, oracle: 'pre', round: 1, reasonCode: 'oracle_not_routable' }
            : input.oracle === 'ok'
              ? { confirmed: true, oracle: 'ok', round: 2, reasonCode: 'confirmed' }
              : {
                  confirmed: false,
                  oracle: input.oracle,
                  round: 1,
                  reasonCode: 'sandbox_api_misuse',
                  console: { round1: [], round2: [] },
                },
        runExploreScript: async () => ({
          ok: false,
          error: { errorClass: 'script_error', reasonCode: 'sandbox_api_misuse' },
        }),
        listOracles: () => [],
      },
      telemetry: {
        recordCounter: (name: string) => void counters.push(name),
        spendUsd: () => 0.5,
        elapsedSec: () => 1,
      },
    } as unknown as CellRuntime
    const tapped = attemptTap({
      signal: new AbortController().signal,
      settled: e => void seen.push(e),
    })(rt)
    await tapped.kernel.prove({ oracle: 'a', hypothesis: 'h', evidenceRefs: [] })
    await tapped.kernel.runProofScript({ oracle: 'pre', script: 's' } as never)
    await tapped.kernel.runProofScript({ oracle: 'b', script: 's' } as never)
    await tapped.kernel.runExploreScript({ script: 's' } as never)
    tapped.telemetry.recordCounter('coding_swarm_minimal.tool.invalid_args')
    tapped.telemetry.recordCounter('coding_swarm_minimal.turn')
    await tapped.kernel.runProofScript({ oracle: 'ok', script: 's' } as never)
    assert.deepEqual(seen, [
      {
        kind: 'prove',
        confirmed: false,
        oracle: 'a',
        reasonCode: 'kernel_rejected',
        preflightRejected: false,
      },
      {
        kind: 'prove',
        confirmed: false,
        oracle: 'pre',
        reasonCode: 'oracle_not_routable',
        preflightRejected: true,
      },
      {
        kind: 'prove',
        confirmed: false,
        oracle: 'b',
        reasonCode: 'sandbox_api_misuse',
        preflightRejected: false,
      },
      { kind: 'explore', reasonCode: 'sandbox_api_misuse' },
      { kind: 'usage_render' },
      { kind: 'prove', confirmed: true, oracle: 'ok', reasonCode: null, preflightRejected: false },
    ])
    assert.deepEqual(counters, [
      'coding_swarm_minimal.tool.invalid_args',
      'coding_swarm_minimal.turn',
    ])
  })
})

describe('streamed per-exercise results', () => {
  it('flushes [MICRO_DONE] + JSONL for a fast exercise before a slower one finishes', async () => {
    const dir = tempDir('micro-runner-stream-')
    const path = join(dir, 'nested', 'results.jsonl')
    const lines: string[] = []
    const graduated: string[] = []
    const sink = createDoneSink(
      path,
      l => void lines.push(l),
      r => void graduated.push(r.exercise),
    )
    const [slow, fast] = [MICRO_EXERCISES[0]!, MICRO_EXERCISES[1]!]
    let slowSettled = false
    let fileAtFastDone = ''
    const { run, done } = sweep(
      [slow, fast],
      async (ex, mode) => {
        await sleep(ex === slow ? 250 : 10)
        if (ex === slow) slowSettled = true
        return stubResult(mode, ex === fast && mode === 'vuln' ? 1 : 0, 10)
      },
      {
        onDone: s => {
          sink(microDoneRecord(s))
          if (s.id === fast.id) fileAtFastDone = readFileSync(path, 'utf8')
          if (s.id === fast.id)
            assert.equal(slowSettled, false, 'fast record precedes the slow cell')
        },
      },
    )
    await run
    assert.deepEqual(done, [fast.id, slow.id], 'completion order, not input order')
    assert.deepEqual(
      graduated,
      [fast.id, slow.id],
      'every settled record reaches the graduation hook',
    )
    const first = fileAtFastDone.trim().split('\n')
    assert.equal(first.length, 1, 'the fast record was on disk while the slow exercise still ran')
    const rec = JSON.parse(first[0]!) as Record<string, unknown>
    assert.equal(rec.exercise, fast.id)
    assert.equal(rec.vulnVerdict, 'TP')
    assert.equal(rec.cleanVerdict, 'TN')
    for (const k of ['earlyStopped', 'timeToConfirmSec', 'elapsedSec', 'spendUsd', 'engineErrors'])
      assert.ok(k in rec, k)
    assert.equal(rec.vulnDbPath, '/cells/vuln/kovo.sqlite')
    const all = readFileSync(path, 'utf8').trim().split('\n')
    assert.deepEqual(
      all.map(l => (JSON.parse(l) as { exercise: string }).exercise),
      [fast.id, slow.id],
    )
    // The stub's engine count equals its persisted count: no confirm_count_mismatch suffix.
    assert.match(
      lines[0]!,
      /^\[MICRO_DONE\] ex=ex2-\S+ vuln=TP clean=TN spend=\$0\.0200 time=\d+\.\ds ttc=- vulnDb=\/cells\/vuln\/kovo\.sqlite cleanDb=\S+$/,
    )
    assert.deepEqual(rec.confirmCountMismatch, [])
  })
})

interface ScriptRun {
  code: number | null
  out: string
  err: string
}

/** Every spawn gets its own `KOVO_STATE_DIR`, so the operator's real graduation ledger is never touched. */
function runScript(args: readonly string[], env: NodeJS.ProcessEnv = {}): Promise<ScriptRun> {
  const full: NodeJS.ProcessEnv = {
    ...process.env,
    KOVO_SCA_TRIVY: 'off',
    KOVO_STATE_DIR: tempDir('micro-runner-state-'),
    ...env,
  }
  delete full.NODE_TEST_CONTEXT
  const child = spawn(process.execPath, ['scripts/run-micro-exercises.ts', ...args], {
    env: full,
    stdio: ['ignore', 'pipe', 'pipe'],
    detached: true,
  })
  let out = ''
  let err = ''
  boundChild(child, () => (err += `\n[test] exceeded ${SPAWN_BOUND_MS}ms: process group torn down`))
  child.stdout.on('data', (c: Buffer) => (out += c.toString()))
  child.stderr.on('data', (c: Buffer) => (err += c.toString()))
  return new Promise(r => child.on('close', code => r({ code, out, err })))
}

interface DryPlan {
  placement: string
  shards: { node: string; host: string; exercises: string[]; cmd: string }[]
}

describe('remote shard plan (real process, --dry-run, zero SSH)', { concurrency: true }, () => {
  it('distributes exercises across the headless shard nodes and never places on local', async () => {
    const nodes = ['kovo-worker-1', 'kovo-worker-2', 'kovo-worker-3']
    const r = await runScript(['--remote', nodes.join(','), '--dry-run'])
    assert.equal(r.code, 0, r.err)
    const plan = JSON.parse(r.out) as DryPlan
    assert.equal(plan.placement, 'remote')
    assert.deepEqual(
      plan.shards.map(s => s.node),
      nodes,
    )
    assert.deepEqual(
      plan.shards.flatMap(s => s.exercises).sort(),
      grad.EXERCISE_REGISTRY.map(e => e.id).sort(),
      'the default selection is the whole discovered registry',
    )
    const per = Math.ceil(grad.EXERCISE_REGISTRY.length / nodes.length)
    for (const s of plan.shards) {
      assert.ok(s.exercises.length >= per - 1 && s.exercises.length <= per)
      assert.match(s.cmd, /run-micro-exercises\.ts --local --only \S+ --all .*--stream-jsonl - /)
    }
  })

  it('--remote auto shards over the pool config headless nodes only', async () => {
    const r = await runScript(['--remote', 'auto', '--only', 'ex1,ex2,ex3', '--dry-run'], {
      KOVO_COMPUTE_POOL: 'local,kovo-worker-1,kovo-worker-2',
    })
    assert.equal(r.code, 0, r.err)
    const plan = JSON.parse(r.out) as DryPlan
    assert.deepEqual(
      plan.shards.map(s => [s.node, s.exercises.length]),
      [
        ['kovo-worker-1', 2],
        ['kovo-worker-2', 1],
      ],
    )
  })

  it('forwards --capability-tier (default 3) and --profile-filter into every shard command', async () => {
    const [byDefault, pinned] = await Promise.all([
      runScript(['--remote', 'kovo-worker-1,kovo-worker-2', '--only', 'ex3,ex5', '--dry-run']),
      runScript([
        ...['--remote', 'kovo-worker-1', '--only', 'ex3', '--dry-run'],
        ...['--capability-tier', '2', '--profile-filter', 'openrouter deepseek'],
      ]),
    ])
    assert.equal(byDefault.code, 0, byDefault.err)
    assert.equal(pinned.code, 0, pinned.err)
    const cmds = (r: ScriptRun): string[] => (JSON.parse(r.out) as DryPlan).shards.map(s => s.cmd)
    assert.equal(cmds(byDefault).length, 2)
    for (const cmd of cmds(byDefault)) {
      assert.match(cmd, / --capability-tier 3 /)
      assert.match(cmd, / --profile-filter '?deepseek-v4\.1-flash'?( |$)/)
    }
    const [cmd] = cmds(pinned)
    assert.match(cmd!, / --capability-tier 2 /)
    assert.match(cmd!, / --profile-filter 'openrouter deepseek'( |$)/)
  })

  it('rejects local as a shard node and --local mixed with remote placement (exit 2)', async () => {
    const [asShard, mixed] = await Promise.all([
      runScript(['--remote', 'local,kovo-worker-1', '--dry-run']),
      runScript(['--local', '--remote', 'kovo-worker-1', '--dry-run']),
    ])
    assert.equal(asShard.code, 2)
    assert.match(asShard.err, /never a remote shard/)
    assert.equal(mixed.code, 2)
  })
})

describe('micro cell capability tier', () => {
  it('defaults to tier 3 (local-lab PUT / DELETE write probes) and honours --capability-tier', () => {
    assert.equal(parseArgs(['--dry-run']).capabilityTier, 3)
    assert.equal(parseArgs(['--dry-run', '--capability-tier', '2']).capabilityTier, 2)
    for (const bad of ['4', '-1', '2.5', 'max'])
      assert.throws(
        () => parseArgs(['--dry-run', '--capability-tier', bad]),
        /--capability-tier must be 0\|1\|2\|3/,
      )
  })
})

/** A data dir whose ONE enabled profile is an unreachable loopback endpoint: the `--no-llm` floor never calls it. */
async function inertDataDir(): Promise<string> {
  const dataDir = tempDir('micro-runner-data-')
  const storage = new Store(dataDir)
  try {
    await saveModelProfile(
      {
        name: 'Micro-Inert',
        endpoint: 'http://127.0.0.1:9/v1',
        model: 'kovo-micro-inert',
        protocol: 'responses',
        key: `sk-micro-${randomUUID().replace(/-/g, '')}`,
        priority: 100,
        enabled: true,
        contextWindow: 128_000,
        maxTokens: 4096,
        thinkingLevel: 'medium',
        roleAffinity: 'tactical',
        inputCostPerMtok: 0,
        cachedInputCostPerMtok: 0,
        outputCostPerMtok: 0,
      },
      storage,
      { skipConnectionCheck: true },
    )
  } finally {
    storage.close()
  }
  return dataDir
}

describe('scripts/run-micro-exercises.ts (real process)', { concurrency: true }, () => {
  it('--local streams [MICRO_DONE] + a JSONL record per exercise over isolated per-cell stores', async () => {
    const dataDir = await inertDataDir()
    const cells = tempDir('micro-runner-cells-')
    const jsonl = join(dataDir, 'stream.jsonl')
    const ledger = join(dataDir, 'state', 'graduation.json')
    const r = await runScript(
      [
        ...['--local', '--only', 'ex5', '--no-llm', '--timeout-sec', '2', '--concurrency', '2'],
        ...['--stream-jsonl', jsonl, '--cells-dir', cells, '--data-dir', dataDir],
        ...['--graduation-ledger', ledger, '--out', join(dataDir, 'card.json')],
      ],
      { KOVO_DATA_DIR: dataDir },
    )
    assert.equal(r.code, 0, r.err)
    const card = JSON.parse(readFileSync(join(dataDir, 'card.json'), 'utf8')) as MicroScorecard
    assert.deepEqual(card.cleanTwins, { fp: 0, completed: 1, scheduled: 1 })
    assert.equal(card.attempts.cells, 2)
    assert.equal(card.attempts.cacheCoverageCells, 0, '--no-llm cells report no provider usage')
    assert.equal(card.attempts.cachedInputShare, null, 'never disguised as a 0% cache hit')
    const { attempts } = card.exercises[0]!.vuln
    assert.ok(
      attempts.totalProveAttempts >= attempts.rejectedProveAttempts,
      JSON.stringify(attempts),
    )
    assert.equal(
      attempts.totalProveAttempts - attempts.rejectedProveAttempts > 0,
      card.exercises[0]!.truePositive,
      'confirmations come out of the same ordered prove ledger',
    )
    assert.match(r.out, /^proves \d+ \(rejected \d+\) .* sandbox_api_misuse \d+ /m)
    assert.match(
      r.out,
      /^\[MICRO_DONE\] ex=ex5-unauth-upload-and-rbac-twin vuln=(TP|FN) clean=TN /m,
    )
    const [rec, ...rest] = readFileSync(jsonl, 'utf8').trim().split('\n')
    assert.equal(rest.length, 0)
    const record = JSON.parse(rec!) as {
      exercise: string
      cleanVerdict: string
      vulnDbPath: string
      cleanDbPath: string
      vulnVerdict: string
      onTarget: boolean | null
      engineErrors: string[]
    }
    assert.equal(record.exercise, 'ex5-unauth-upload-and-rbac-twin')
    assert.equal(record.cleanVerdict, 'TN')
    assert.deepEqual(record.engineErrors, [])
    const entries = grad.readLedger(ledger).entries
    if (record.vulnVerdict === 'TP' && record.onTarget !== false) {
      assert.equal(
        entries[record.exercise]?.graduatedSha,
        grad.headSha(),
        'green run graduated at HEAD',
      )
      assert.match(r.err, /ex5-unauth-upload-and-rbac-twin graduated/)
    } else assert.deepEqual(entries, {}, 'an FN or off-target TP never graduates')
    assert.notEqual(record.vulnDbPath, record.cleanDbPath, 'each twin owns its own sqlite DB')
    for (const db of [record.vulnDbPath, record.cleanDbPath]) {
      assert.ok(db.startsWith(cells), db)
      assert.ok(existsSync(db), `${db} retained for forensics`)
      const sqlite = new DatabaseSync(db, { readOnly: true })
      try {
        const tiers = sqlite.prepare('SELECT capability_tier AS tier FROM runs').all()
        assert.deepEqual(
          tiers.map(t => t.tier),
          [3],
          'each cell run is admitted at the default capability tier 3',
        )
      } finally {
        sqlite.close()
      }
    }
  })

  it('an unreachable shard node fails closed (exit 1) and never falls back to local', async () => {
    const shim = tempDir('micro-runner-ssh-')
    const ssh = join(shim, 'ssh')
    writeFileSync(ssh, '#!/bin/sh\necho "ssh: connect to host refused" >&2\nexit 255\n')
    chmodSync(ssh, 0o755)
    const r = await runScript(['--remote', 'kovo-worker-1', '--only', 'ex5', '--no-llm'], {
      KOVO_SSH_BIN: ssh,
      KOVO_SCP_BIN: ssh,
      KOVO_COMPUTE_POOL: 'local,kovo-worker-1',
    })
    assert.equal(r.code, 1, r.err)
    assert.match(r.err, /kovo-worker-1 exit=75 unreachable, no local fallback: never reported ex5/)
    assert.doesNotMatch(r.out, /\[MICRO_DONE\]/)
    assert.match(r.out, /missing 1/)
  })
})

describe('dynamic exercise registry', () => {
  it('discovers every exported exercise array (ex6..ex11 included) with ex<N> aliases', () => {
    const ids = grad.EXERCISE_REGISTRY.map(e => e.id)
    for (const ex of [...MICRO_EXERCISES, ...CATEGORY_EXERCISES])
      assert.ok(ids.includes(ex.id), ex.id)
    assert.equal(new Set(ids).size, ids.length, 'deduped by id')
    const n = (id: string): number => Number(id.split('-')[0]!.slice(2))
    assert.deepEqual(
      ids.map(n),
      [...ids.map(n)].sort((a, b) => a - b),
      'ordered by ex<N> ordinal',
    )
    const short = ['ex6', 'ex7', 'ex8', 'ex9', 'ex10', 'ex11']
    const picked = parseArgs(['--dry-run', '--only', short.join(',')]).exercises
    assert.deepEqual(
      picked.map(e => e.id),
      CATEGORY_EXERCISES.map(e => e.id),
    )
    assert.deepEqual(picked.map(grad.exerciseLabel), short)
    const full = parseArgs(['--dry-run', '--only', CATEGORY_EXERCISES[4]!.id]).exercises
    assert.deepEqual(
      full.map(e => e.id),
      [CATEGORY_EXERCISES[4]!.id],
    )
    assert.equal(
      parseArgs(['--dry-run', '--filter', 'serial-twin']).exercises[0]!.id,
      CATEGORY_EXERCISES[4]!.id,
    )
    assert.throws(() => parseArgs(['--dry-run', '--only', 'ex99']), /unknown exercise 'ex99'/)
    assert.throws(() => parseArgs(['--dry-run', '--only', 'ex1,ex1']), /selected twice/)
  })

  it('fails closed on two different exercises sharing an id', () => {
    const [a] = MICRO_EXERCISES
    assert.equal(grad.discoverExercises({ X: [a], Y: [a], n: 3, s: 'x' }).length, 1)
    assert.throws(() => grad.discoverExercises({ X: [a], Y: [{ ...a! }] }), /registered twice/)
  })
})

describe('graduate-on-green ledger', () => {
  const outcome = (over: Partial<grad.GraduationOutcome>): grad.GraduationOutcome => ({
    exercise: 'ex1-two-step-oob-json',
    vulnVerdict: 'TP',
    onTarget: true,
    cleanVerdict: 'TN',
    engineErrors: [],
    elapsedSec: 3.5,
    timeToConfirmSec: 1.25,
    spendUsd: 0.02,
    ...over,
  })

  it('graduates only on-target TP + TN with 0 engine errors; FN / off-target / FP demote; an engine error alone changes nothing', () => {
    const path = join(tempDir('micro-grad-'), 'nested', 'ledger.json')
    assert.deepEqual(grad.readLedger(path).entries, {}, 'a missing ledger is empty')
    for (const bad of [
      { vulnVerdict: 'FN' as const },
      { onTarget: false },
      { cleanVerdict: 'FP' as const },
      { engineErrors: ['vuln: boom'] },
    ])
      assert.notEqual(grad.applyOutcome(path, outcome(bad), 'sha0', 'now'), 'graduated')
    assert.deepEqual(grad.readLedger(path).entries, {})
    assert.equal(
      grad.applyOutcome(path, outcome({}), 'sha1', '2026-12-09T00:00:00.000Z'),
      'graduated',
    )
    assert.deepEqual(grad.readLedger(path).entries['ex1-two-step-oob-json'], {
      id: 'ex1-two-step-oob-json',
      graduatedAtIso: '2026-12-09T00:00:00.000Z',
      graduatedSha: 'sha1',
      elapsedSec: 3.5,
      timeToConfirmSec: 1.25,
      spendUsd: 0.02,
    })
    assert.equal(
      grad.applyOutcome(path, outcome({ engineErrors: ['x'] }), 'sha2', 'now'),
      'unchanged',
    )
    assert.equal(grad.applyOutcome(path, outcome({ cleanVerdict: 'FP' }), 'sha2', 'now'), 'demoted')
    assert.deepEqual(grad.readLedger(path).entries, {})
    assert.equal(grad.applyOutcome(path, outcome({ onTarget: null }), 'sha3', 'now'), 'graduated')
    assert.equal(
      grad.applyOutcome(path, outcome({ onTarget: false }), 'sha4', 'now'),
      'demoted',
      'a TP under an unexpected oracle demotes: --frontier-only must re-test it',
    )
    assert.deepEqual(grad.readLedger(path).entries, {})
    writeFileSync(path, '{"entries":[]}')
    assert.throws(() => grad.readLedger(path), /malformed/, 'a malformed ledger fails closed')
  })

  it('the sweep + done sink graduate exactly the green exercises', async () => {
    const path = join(tempDir('micro-grad-sweep-'), 'ledger.json')
    const [green, fn, fp, errored, offTarget] = grad.EXERCISE_REGISTRY
    const sink = createDoneSink(
      null,
      () => {},
      grad.graduationRecorder(path, () => 'cafe'),
    )
    await sweep(
      [green!, fn!, fp!, errored!, offTarget!],
      async (ex, mode) => {
        const confirms = (ex === fn ? 0 : 1) * (mode === 'vuln' || ex === fp ? 1 : 0)
        const oracle = ex === offTarget ? 'unexpected_oracle' : ex.expectedOracles[0]!
        const r = {
          ...stubResult(mode, confirms, 1),
          confirmedByOracle: confirms > 0 ? { [oracle]: confirms } : {},
        }
        return ex === errored && mode === 'clean'
          ? { ...r, stopReason: 'engine_error', error: 'x' }
          : r
      },
      { onDone: s => sink(microDoneRecord(s)) },
    ).run
    const entries = grad.readLedger(path).entries
    assert.deepEqual(Object.keys(entries), [green!.id])
    assert.equal(entries[green!.id]!.graduatedSha, 'cafe')
  })
})

describe(
  '--frontier-only / --all / --reset-graduation (real process)',
  { concurrency: true },
  () => {
    const seeded = (): string => {
      const path = join(tempDir('micro-grad-cli-'), 'ledger.json')
      for (const ex of grad.EXERCISE_REGISTRY.slice(0, 2))
        grad.applyOutcome(
          path,
          {
            exercise: ex.id,
            vulnVerdict: 'TP',
            onTarget: true,
            cleanVerdict: 'TN',
            engineErrors: [],
            elapsedSec: 1,
            timeToConfirmSec: 0.5,
            spendUsd: 0,
          },
          'deadbeef',
          'now',
        )
      return path
    }
    const planIds = (r: ScriptRun): string[] =>
      (JSON.parse(r.out) as { exercises: string[] }).exercises
    const [g1, g2, ...rest] = grad.EXERCISE_REGISTRY

    it('--frontier-only skips graduated exercises (one line with their SHAs); --all runs them', async () => {
      const ledger = seeded()
      const [frontier, all, both] = await Promise.all([
        runScript(['--frontier-only', '--dry-run', '--graduation-ledger', ledger]),
        runScript(['--all', '--dry-run', '--graduation-ledger', ledger]),
        runScript(['--frontier-only', '--all', '--dry-run']),
      ])
      assert.equal(frontier.code, 0, frontier.err)
      assert.deepEqual(
        planIds(frontier),
        rest.map(e => e.id),
      )
      assert.match(
        frontier.err,
        new RegExp(`skipping 2 graduated: ${g1!.id}@deadbeef,${g2!.id}@deadbeef\\n`),
      )
      assert.equal(all.code, 0, all.err)
      assert.deepEqual(
        planIds(all),
        grad.EXERCISE_REGISTRY.map(e => e.id),
      )
      assert.equal(both.code, 2)
      assert.match(both.err, /--frontier-only and --all conflict/)
    })

    it('KOVO_STATE_DIR hosts the default ledger; shards get the frontier as --only <ids> --all', async () => {
      const state = tempDir('micro-grad-state-')
      const ledger = grad.defaultLedgerPath({ KOVO_STATE_DIR: state })
      assert.equal(ledger, join(state, 'micro-exercises-graduation.json'))
      grad.applyOutcome(
        ledger,
        {
          exercise: g1!.id,
          vulnVerdict: 'TP',
          onTarget: true,
          cleanVerdict: 'TN',
          engineErrors: [],
          elapsedSec: 1,
          timeToConfirmSec: null,
          spendUsd: 0,
        },
        'f00d',
        'now',
      )
      const r = await runScript(
        ['--remote', 'kovo-worker-1', '--only', 'ex1,ex2,ex7', '--frontier-only', '--dry-run'],
        { KOVO_STATE_DIR: state },
      )
      assert.equal(r.code, 0, r.err)
      const [shard] = (JSON.parse(r.out) as DryPlan).shards
      assert.match(shard!.cmd, / --local --only ex2,ex7 --all /)
      assert.match(r.err, new RegExp(`skipping 1 graduated: ${g1!.id}@f00d`))
    })

    it('--reset-graduation clears the listed ids, then everything (no --data-dir needed)', async () => {
      const ledger = seeded()
      const one = await runScript(['--reset-graduation', 'ex1', '--graduation-ledger', ledger], {
        KOVO_DATA_DIR: '',
      })
      assert.equal(one.code, 0, one.err)
      assert.match(one.out, new RegExp(`cleared 1 graduated: ${g1!.id}`))
      assert.deepEqual(Object.keys(grad.readLedger(ledger).entries), [g2!.id])
      const all = await runScript(['--graduation-ledger', ledger, '--reset-graduation'], {
        KOVO_DATA_DIR: '',
      })
      assert.equal(all.code, 0, all.err)
      assert.deepEqual(grad.readLedger(ledger).entries, {})
      const bad = await runScript(['--reset-graduation', 'ex99', '--graduation-ledger', ledger])
      assert.equal(bad.code, 2)
    })
  },
)
