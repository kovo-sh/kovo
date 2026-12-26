/**
 * CLI suite for `scripts/c103-recall-killer-fuzzer.mts` (expanded seed pool + base/extended mutator registry, real seam
 * pool -> broker -> prove host -> untouched kernel). Cases call the exported `main(argv, io)` on two lanes that
 * overlap: in-process (this file's module load and warm JIT) and one warm worker thread with its own `process.env`.
 * The `--workers 2` run spawns the real script end to end, which itself spawns the real `--shard` child processes,
 * so the `import.meta.main` entry and the sharding wire stay covered:
 *
 * - single mutators across the whole registry (>= 26 ids) keep the clean twin rejected (exit 0, 0 FP);
 * - `--pairwise --sample --seed --workers 2` is deterministic and shard-merged identically to an unsharded run;
 * - discoveries are unique per `(mutation, rejectCode, hop)` and `--file-backlog` upserts dedup on rerun;
 * - a real per-cell timeout fails closed (exit 2) and usage errors exit 2.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, describe, test, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'

import { main as fuzzerMain } from '../scripts/c103-recall-killer-fuzzer.mts'
import { readBacklog } from '../scripts/lib/coord-backlog.mts'
import { spawnDisposable } from './helpers/disposable.ts'
import { ModuleWorkerPool } from './helpers/module-worker-pool.ts'
import type { FuzzerMainRequest, FuzzerMainResult } from './helpers/recall-fuzzer-main.ts'
import {
  type MutantCell,
  passingCandidates,
  RECALL_KILLER_MUTATORS,
  type RecallDiscovery,
} from './helpers/tp-scenarios/recall-killer-mutators.ts'
import { loadScenarioCatalog, recipeOf } from './helpers/tp-scenarios/record-cell.ts'

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CLI = join(REPO, 'scripts', 'c103-recall-killer-fuzzer.mts')
/** The env as this file started: `main` applies the matrix lab env to `process.env` in-process. */
const BASE_ENV = { ...process.env }
const scratch = mkdtempSync(join(tmpdir(), 'c103-recall-cli-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

const seeds = passingCandidates(loadScenarioCatalog())
const seedWhere = (f: (oracle: string, codec: string, idEcho: string | undefined) => boolean) => {
  const e = seeds.find(s => {
    const r = recipeOf(s)
    return r.kind === 'runnable' && f(r.recipe.oracle, r.recipe.bodyCodec, r.recipe.wire.idEcho)
  })
  if (e === undefined) throw new Error('no passing seed matches')
  return e.stem
}
const jsonRead = seedWhere((o, c) => o === 'cross_tenant_read' && c === 'json')
const jsonWrite = seedWhere((o, c) => o === 'cross_tenant_write' && c === 'json')

interface CliReport {
  readonly seeds: string[]
  readonly mutations: string[]
  readonly mutators: number
  readonly workers: number
  readonly cells: MutantCell[]
  readonly appliedCount: number
  readonly cleanTwinFps: unknown[]
  readonly invalid: unknown[]
  readonly discoveries: RecallDiscovery[]
  readonly filed: { ref: string; action: string }[]
}

interface CliRun {
  readonly status: number | null
  readonly stdout: string
  readonly stderr: string
}
/** The real script as a child process (async, so it overlaps the in-process cases); the process group dies with the test. */
const spawnCli = (t: TestContext, args: readonly string[]): Promise<CliRun> =>
  new Promise((done, fail) => {
    const { child } = spawnDisposable(t, process.execPath, [CLI, '--registry-only', ...args], {
      cwd: REPO,
      env: BASE_ENV,
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    if (child.stdout === null || child.stderr === null) throw new Error('cli: stdio not piped')
    let stdout = ''
    let stderr = ''
    child.stdout.setEncoding('utf8').on('data', (d: string) => (stdout += d))
    child.stderr.setEncoding('utf8').on('data', (d: string) => (stderr += d))
    child.on('error', fail)
    child.on('close', status => done({ status, stdout, stderr }))
  })

/**
 * Two seam-pool lanes run side by side. Each `main` owns one seam pool, and a seam pool points the process-global
 * `KOVO_STATE_DIR` / `KOVO_DATA_DIR` at its own scratch store until it is disposed, so runs within a lane take turns:
 * the main-thread lane reuses this file's module graph and warm JIT; the worker lane is ONE warm worker thread with
 * its own `process.env` (seeded from `BASE_ENV`), so it never races the main thread.
 */
const lane = () => {
  let tail: Promise<void> = Promise.resolve()
  return async <T>(run: () => Promise<T>): Promise<T> => {
    const prev = tail
    let release = (): void => {}
    tail = new Promise(r => (release = r))
    await prev
    try {
      return await run()
    } finally {
      release()
    }
  }
}
const mainLane = lane()
const workerLane = lane()
const worker = new ModuleWorkerPool<FuzzerMainRequest, FuzzerMainResult>(
  pathToFileURL(join(REPO, 'tests', 'helpers', 'recall-fuzzer-main.ts')).href,
  'runFuzzerMain',
  BASE_ENV,
)
after(() => worker.close())
/** `main` in-process; usage errors exit 2 before any seam pool, so only seam-pool runs need `mainLane`. */
const runMain = async (
  argv: readonly string[],
  env: Record<string, string> = {},
): Promise<CliRun> => {
  let stdout = ''
  let stderr = ''
  const status = await fuzzerMain(argv, {
    stdout: chunk => (stdout += chunk),
    stderr: chunk => (stderr += chunk),
    env: { ...BASE_ENV, ...env },
  })
  return { status, stdout, stderr }
}
/** The CLI over the registry-only seed source, on the main-thread lane. */
const cli = (args: readonly string[]): Promise<CliRun> =>
  mainLane(() => runMain(['--registry-only', ...args]))
/** The CLI over the registry-only seed source, on the worker lane. */
const cliInWorker = (
  t: TestContext,
  args: readonly string[],
  env: Record<string, string> = {},
): Promise<CliRun> =>
  workerLane(() =>
    worker.run({ argv: ['--registry-only', ...args], env: { ...BASE_ENV, ...env } }, t.signal),
  )
const json = (stdout: string): CliReport => JSON.parse(stdout) as CliReport
const cellKey = (c: MutantCell) => JSON.stringify([c.seed, c.mutation, c.mode, c.verdict, c.fired])

const assertUniqueDiscoveries = (report: CliReport): void => {
  const keys = report.discoveries.map(d => JSON.stringify([d.mutation, d.rejectCode, d.hop]))
  assert.equal(new Set(keys).size, keys.length)
}

describe('c103-recall-killer-fuzzer CLI', { concurrency: true }, () => {
  test('every registered single mutator keeps the clean twin rejected (exit 0, 0 FP, >= 26 mutators)', async () => {
    const r = await cli(['--json', '--scenario', jsonRead])
    assert.equal(r.status, 0, r.stderr)
    const report = json(r.stdout)
    assert.ok(RECALL_KILLER_MUTATORS.length >= 26)
    assert.equal(report.mutators, RECALL_KILLER_MUTATORS.length)
    assert.deepEqual(
      report.mutations,
      RECALL_KILLER_MUTATORS.map(m => m.id),
    )
    assert.deepEqual(report.seeds, [jsonRead])
    assert.deepEqual(report.cleanTwinFps, [])
    assert.deepEqual(report.invalid, [])
    assert.ok(report.appliedCount > 0)
    assertUniqueDiscoveries(report)
    for (const d of report.discoveries)
      assert.match(r.stderr, new RegExp(`RECALL_KILLER .*"mutation":"${d.mutation}"`))
    assert.match(
      r.stderr,
      /c103-recall-killer-fuzzer: OK seeds=1 mutators=\d+ cells=\d+ applied=\d+ discoveries=\d+ unscored=\d+ fp=0 elapsedMs=\d+/,
    )
  })

  test('--pairwise --sample --seed --workers 2 is deterministic and equals the unsharded run', async t => {
    const args = ['--json', '--scenario', jsonRead, '--pairwise', '--pairs-only']
    const sampled = ['--sample', '20', '--seed', '42']
    const [sharded, whole] = await Promise.all([
      spawnCli(t, [...args, ...sampled, '--workers', '2']),
      cliInWorker(t, [...args, ...sampled, '--workers', '1']),
    ])
    assert.equal(sharded.status, 0, sharded.stderr)
    const a = json(sharded.stdout)
    assert.equal(a.workers, 2)
    assert.equal(a.mutations.length, 20)
    for (const m of a.mutations) assert.equal(m.split('+').length, 2, m)
    assert.equal(new Set(a.mutations).size, 20)
    assert.deepEqual(a.cleanTwinFps, [])
    assertUniqueDiscoveries(a)
    assert.equal(whole.status, 0, whole.stderr)
    const b = json(whole.stdout)
    assert.deepEqual(b.mutations, a.mutations)
    assert.deepEqual(b.cells.map(cellKey), a.cells.map(cellKey))
    assert.deepEqual(b.discoveries, a.discoveries)
  })

  test('--file-backlog upserts one deduplicated P0 recall row per (mutation, rejectCode, hop)', async t => {
    // Any open discovery drives the filing path; repoint this when the kernel closes the class.
    const mutator = 'http200_error_envelope_with_trace_id'
    const state = mkdtempSync(join(scratch, 'state-'))
    const env = { KOVO_STATE_DIR: state }
    const args = ['--json', '--file-backlog', '--mutator', mutator, '--scenario', jsonWrite]
    const first = await cliInWorker(t, args, env)
    assert.equal(first.status, 0, first.stderr)
    const report = json(first.stdout)
    assert.ok(report.discoveries.length > 0, 'expected a recall-killer discovery')
    assertUniqueDiscoveries(report)
    const rows = readBacklog(join(state, 'coord-backlog.jsonl'))
    assert.equal(rows.length, report.discoveries.length)
    for (const row of rows) {
      assert.equal(row.track, 'recall')
      assert.equal(row.priority, 'p0')
      assert.ok((row.ref ?? '').startsWith(`c103-recall-killer:${mutator}:`), row.ref ?? '')
      assert.match(row.ref ?? '', /:(kernel|host)$/)
    }
    const second = await cliInWorker(t, args, env)
    assert.equal(second.status, 0, second.stderr)
    assert.equal(readBacklog(join(state, 'coord-backlog.jsonl')).length, rows.length)
    for (const f of json(second.stdout).filed) assert.equal(f.action, 'deduped')
  })

  test('a real per-cell timeout fails closed with exit 2', async t => {
    const r = await cliInWorker(t, [
      '--scenario',
      jsonRead,
      '--mutator',
      'short_int_and_query_pk',
      '--cell-timeout-ms',
      '1',
    ])
    assert.equal(r.status, 2, r.stderr)
    assert.match(r.stderr, /cell_timeout:1ms/)
  })

  test('usage errors exit 2', async () => {
    const usage = [
      ['--mutator', 'nope'],
      ['--scenario', 'ffffffffffffffff'],
      ['--bogus'],
      ['--sample', '3'],
      ['--pairs-only'],
      ['--pairwise', '--kway', '3'],
      ['--kway', '999'],
      ['--pairwise', '--mutator', 'short_int_and_query_pk'],
      ['--workers', '0'],
    ]
    const codes = await Promise.all(usage.map(async args => (await runMain(args)).status))
    assert.deepEqual(
      codes,
      usage.map(() => 2),
    )
  })
})
