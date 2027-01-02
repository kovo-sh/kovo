/**
 * CLI suite for `scripts/c103-recall-killer-fuzzer.mts` (expanded seed pool + base/extended mutator registry, real seam
 * pool -> broker -> prove host -> untouched kernel). Cases call the exported `main(argv, io)` in-process, one at a
 * time: they share one module load and one warm JIT, and no case's time limit pays for another's cells
 * (each run's seam pool holds the process-global `KOVO_STATE_DIR` / `KOVO_DATA_DIR`, so two could not overlap anyway).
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
import { fileURLToPath } from 'node:url'

import { main as fuzzerMain } from '../scripts/c103-recall-killer-fuzzer.mts'
import { readBacklog } from '../scripts/lib/coord-backlog.mts'
import { spawnDisposable } from './helpers/disposable.ts'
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
/** The anonymous read confirms outright, so an envelope that hides its refused control is still a discovery. */
const confirmedRead = seeds.find(s => s.scenario.status.kind === 'active')!.stem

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
/** The real script as a child process (async, so it overlaps an in-process run); the process group dies with the test. */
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

/** `main` in-process, its output captured. */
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
/** The CLI over the registry-only seed source, in-process. */
const cli = (args: readonly string[], env: Record<string, string> = {}): Promise<CliRun> =>
  runMain(['--registry-only', ...args], env)
const json = (stdout: string): CliReport => JSON.parse(stdout) as CliReport
const cellKey = (c: MutantCell) => JSON.stringify([c.seed, c.mutation, c.mode, c.verdict, c.fired])

const assertUniqueDiscoveries = (report: CliReport): void => {
  const keys = report.discoveries.map(d => JSON.stringify([d.mutation, d.rejectCode, d.hop]))
  assert.equal(new Set(keys).size, keys.length)
}

describe('c103-recall-killer-fuzzer CLI', () => {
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

  test('--file-backlog upserts one deduplicated P0 recall row per (mutation, rejectCode, hop)', async () => {
    // Any open discovery drives the filing path; repoint this when the kernel closes the class.
    const mutator = 'http200_error_envelope_with_trace_id'
    const state = mkdtempSync(join(scratch, 'state-'))
    const env = { KOVO_STATE_DIR: state }
    const args = ['--json', '--file-backlog', '--mutator', mutator, '--scenario', confirmedRead]
    const first = await cli(args, env)
    assert.equal(first.status, 0, first.stderr)
    const report = json(first.stdout)
    assert.ok(report.discoveries.length > 0, 'expected a recall-killer discovery')
    assertUniqueDiscoveries(report)
    const rows = readBacklog(join(state, 'coord-backlog.jsonl'))
    assert.equal(rows.length, report.discoveries.length)
    for (const row of rows) {
      assert.equal(row.track, 'recall')
      assert.equal(row.priority, 'p0')
      assert.equal(row.defect, 'missed_finding')
      assert.ok((row.ref ?? '').startsWith(`c103-recall-killer:${mutator}:`), row.ref ?? '')
      assert.match(row.ref ?? '', /:(kernel|host)$/)
    }
    const second = await cli(args, env)
    assert.equal(second.status, 0, second.stderr)
    assert.equal(readBacklog(join(state, 'coord-backlog.jsonl')).length, rows.length)
    for (const f of json(second.stdout).filed) assert.equal(f.action, 'deduped')
  })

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
      cli([...args, ...sampled, '--workers', '1']),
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

  // Last: the timed-out cells are abandoned, not cancelled, so no other in-process run follows them.
  test('a real per-cell timeout fails closed with exit 2', async () => {
    const r = await cli([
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
})
