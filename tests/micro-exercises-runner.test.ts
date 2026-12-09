/**
 * Rung-1 (<5s) contract of the concurrent micro-exercise runner (`scripts/run-micro-exercises.ts`): the `--concurrency`
 * cap, vuln-only early stop on the first host-kernel confirmation (the clean twin always runs to completion), the
 * per-exercise `[MICRO_DONE]` + JSONL stream flushed in completion order, the headless shard plan (never `local`),
 * the default capability tier 3 + profile-filter forwarding, and real-process runs of the script: a streamed
 * `--no-llm` local sweep (its cell runs persisted at tier 3) and a fail-closed unreachable remote shard.
 */
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { randomUUID } from 'node:crypto'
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
import { saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
import { MICRO_EXERCISES } from './fixtures/micro-exercises/index.ts'
import type { ExerciseMode, MicroExercise } from './fixtures/micro-exercises/types.ts'

const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})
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
    confirmedCount: confirmed,
    confirmedByOracle: confirmed > 0 ? { file_boundary: confirmed } : {},
    terminalMetrics: { kind: 'unavailable', reason: 'stub twin' },
    spendUsd: 0.01,
    durationMs,
    dbPath: `/cells/${mode}/kovo.sqlite`,
  }
}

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
    assert.ok(Date.now() - t0 < 8 * 25, 'cells overlapped (faster than serial)')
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
      ctl.confirmed(0.02)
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

describe('streamed per-exercise results', () => {
  it('flushes [MICRO_DONE] + JSONL for a fast exercise before a slower one finishes', async () => {
    const dir = tempDir('micro-runner-stream-')
    const path = join(dir, 'nested', 'results.jsonl')
    const lines: string[] = []
    const sink = createDoneSink(path, l => void lines.push(l))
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
    assert.match(
      lines[0]!,
      /^\[MICRO_DONE\] ex=ex2-\S+ vuln=TP clean=TN spend=\$0\.0200 time=\d+\.\ds ttc=- vulnDb=\/cells\/vuln\/kovo\.sqlite cleanDb=\S+$/,
    )
  })
})

interface ScriptRun {
  code: number | null
  out: string
  err: string
}

function runScript(args: readonly string[], env: NodeJS.ProcessEnv = {}): Promise<ScriptRun> {
  const full: NodeJS.ProcessEnv = { ...process.env, KOVO_SCA_TRIVY: 'off', ...env }
  delete full.NODE_TEST_CONTEXT
  const child = spawn(process.execPath, ['scripts/run-micro-exercises.ts', ...args], {
    env: full,
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  let out = ''
  let err = ''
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
    const r = await runScript(['--shard-nodes', nodes.join(','), '--dry-run'])
    assert.equal(r.code, 0, r.err)
    const plan = JSON.parse(r.out) as DryPlan
    assert.equal(plan.placement, 'remote')
    assert.deepEqual(
      plan.shards.map(s => s.node),
      nodes,
    )
    assert.deepEqual(
      plan.shards.flatMap(s => s.exercises).sort(),
      MICRO_EXERCISES.map(e => e.id).sort(),
    )
    for (const s of plan.shards) {
      assert.ok(s.exercises.length >= 1 && s.exercises.length <= 2)
      assert.match(s.cmd, /run-micro-exercises\.ts --local --only \S+ .*--stream-jsonl - /)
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
      runScript(['--shard-nodes', 'kovo-worker-1,kovo-worker-2', '--only', 'ex3,ex5', '--dry-run']),
      runScript([
        ...['--shard-nodes', 'kovo-worker-1', '--only', 'ex3', '--dry-run'],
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
      runScript(['--shard-nodes', 'local,kovo-worker-1', '--dry-run']),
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
    const r = await runScript(
      [
        ...['--local', '--only', 'ex5', '--no-llm', '--timeout-sec', '2', '--concurrency', '2'],
        ...['--stream-jsonl', jsonl, '--cells-dir', cells, '--data-dir', dataDir],
      ],
      { KOVO_DATA_DIR: dataDir },
    )
    assert.equal(r.code, 0, r.err)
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
      engineErrors: string[]
    }
    assert.equal(record.exercise, 'ex5-unauth-upload-and-rbac-twin')
    assert.equal(record.cleanVerdict, 'TN')
    assert.deepEqual(record.engineErrors, [])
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
    const r = await runScript(['--shard-nodes', 'kovo-worker-1', '--only', 'ex5', '--no-llm'], {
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
