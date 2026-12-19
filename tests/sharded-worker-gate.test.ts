/**
 * K-node sharded fast gate primitives (`scripts/lib/remote-sharded-gate.mjs` + `worker-gate.sh --shard`), hermetic,
 * < 5s (the merge-batch transport is `remote-sharded-gate.mts`, covered by merge-batch-sharded-gate.test.ts):
 *  1. the real fast-test inventory splits into a K-way (2, 3, 4) exact disjoint cover (union == all, no overlap);
 *  2. shard aggregation fails closed (any shard exit/verdict/marker/count/stale failure, missing shard);
 *  3. worker-gate `--shard` validation (the retired `--sharded-nodes` runner is rejected) and headless gate-node
 *     fast-test scaling (`--print-parallelism`).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, describe, test } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { spawnDisposable } from '../src/server/runtime/disposable-handles.ts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
type Fn = (...args: any[]) => any
interface ShardedGateModule {
  aggregateGateShards: Fn
  parseGateShardOutput: Fn
  planGateShards: Fn
  verifyExactCover: Fn
}
const { aggregateGateShards, parseGateShardOutput, planGateShards, verifyExactCover } =
  (await import(
    pathToFileURL(join(REPO_ROOT, 'scripts/lib/remote-sharded-gate.mjs')).href
  )) as ShardedGateModule
const WORKER_GATE_SH = join(REPO_ROOT, 'scripts/worker-gate.sh')

/**
 * planGateShards runs one real `run-fast-tests.sh --check-only` inventory per spec, serially (1/1 + every k/N).
 * The K = 2, 3, 4 plans need 10 distinct inventories (1/1 is shared), so they are captured once, in parallel, with
 * the same command / cwd / env the planner would use and replayed through its `exec` seam; a call outside the
 * prefetched set still runs the real script synchronously (same capture shape as the planner's own runCapture).
 */
type Captured = { code: number; stdout: string; stderr: string }
type ExecOpts = { cwd: string; env: NodeJS.ProcessEnv }
const execKey = (cmd: string, args: readonly string[], cwd: string) =>
  JSON.stringify([cmd, args, cwd])
const inventoryArgs = (spec: string) => [
  'scripts/run-fast-tests.sh',
  '--check-only',
  '--json',
  '--shard',
  spec,
  '--quarantine',
  'tests/QUARANTINE.json',
]
/** Prefetch children are process-group disposables torn down by the file's root `after` hook. */
const SUITE_TEARDOWN = { defer: (fn: () => unknown) => after(() => fn()) }
function captureAsync(
  cmd: string,
  args: readonly string[],
  { cwd, env }: ExecOpts,
): Promise<Captured> {
  return new Promise(done => {
    const { child } = spawnDisposable(SUITE_TEARDOWN, cmd, args, {
      cwd,
      env,
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    const out: Buffer[] = []
    const err: Buffer[] = []
    child.stdout!.on('data', (b: Buffer) => out.push(b))
    child.stderr!.on('data', (b: Buffer) => err.push(b))
    const finish = (code: number) =>
      done({
        code,
        stdout: Buffer.concat(out).toString('utf8'),
        stderr: Buffer.concat(err).toString('utf8'),
      })
    child.on('error', e => {
      err.push(Buffer.from(String(e)))
      finish(1)
    })
    child.on('close', status => finish(typeof status === 'number' ? status : 1))
  })
}
function captureSync(cmd: string, args: readonly string[], { cwd, env }: ExecOpts): Captured {
  const r = spawnSync(cmd, args, { cwd, env, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 })
  return {
    code: typeof r.status === 'number' ? r.status : 1,
    stdout: r.stdout ?? '',
    stderr: r.stderr ?? '',
  }
}
const INVENTORY_SPECS = [
  '1/1',
  ...[2, 3, 4].flatMap(n => Array.from({ length: n }, (_, i) => `${i + 1}/${n}`)),
]
const PREFETCHED = new Map(
  await Promise.all(
    INVENTORY_SPECS.map(
      async spec =>
        [
          execKey('bash', inventoryArgs(spec), REPO_ROOT),
          await captureAsync('bash', inventoryArgs(spec), { cwd: REPO_ROOT, env: process.env }),
        ] as const,
    ),
  ),
)
const prefetchedExec = (cmd: string, args: string[], opts: ExecOpts): Captured =>
  (opts.env === process.env && PREFETCHED.get(execKey(cmd, args, opts.cwd))) ||
  captureSync(cmd, args, opts)

/** Synthetic worker-gate shard output (same lines worker-gate.sh / run-fast-tests.sh print). */
function gateOutput(
  spec: string,
  files: number,
  opts: { verdict?: string; failed?: number; stale?: number } = {},
) {
  const failed = opts.failed ?? 0
  const lines = [
    `worker-gate shard: ${spec} (static/tsc/unwired run only on shard 1)`,
    `Fast-test summary (9.1s): ${files - failed}/${files} files passed, ${failed} failed ` +
      `(100/100 cases passed, ${failed} unlisted fail, 2 quarantined fail, 0 skipped)`,
  ]
  if (opts.stale)
    lines.push(`Stale quarantine entries (${opts.stale} — remove from tests/QUARANTINE.json):`)
  lines.push('', `worker-gate: ${opts.verdict ?? 'PASS'} (12s)`)
  return lines.join('\n')
}

describe('sharded worker gate: partition + fail-closed aggregation', () => {
  test('real fast-test inventory: 2-way shards are an exact disjoint cover of every file', () => {
    const plan = planGateShards({ root: REPO_ROOT, total: 2, exec: prefetchedExec })
    assert.equal(plan.ok, true, plan.reason)
    assert.equal(plan.shards.length, 2)
    const [a, b] = plan.shards
    const all = new Set(plan.all)
    assert.ok(all.size > 100, `inventory too small: ${all.size}`)
    assert.deepEqual(new Set([...a, ...b]), all, 'union == all')
    assert.equal(a.filter((f: string) => b.includes(f)).length, 0, 'intersection == empty')
    assert.ok(Math.abs(a.length - b.length) <= 1, `balanced counts ${a.length}/${b.length}`)
    assert.equal(plan.cover.ok, true)
  })

  test('real fast-test inventory: K = 3 and K = 4 shards are exact disjoint balanced covers', () => {
    for (const total of [3, 4]) {
      const plan = planGateShards({ root: REPO_ROOT, total, exec: prefetchedExec })
      assert.equal(plan.ok, true, plan.reason)
      assert.equal(plan.shards.length, total)
      assert.equal(plan.cover.ok, true, `K=${total} cover`)
      const flat = plan.shards.flat()
      assert.equal(flat.length, plan.all.length, `K=${total}: every file in exactly one shard`)
      assert.deepEqual(new Set(flat), new Set(plan.all))
      const sizes = plan.shards.map((l: string[]) => l.length)
      assert.ok(Math.max(...sizes) - Math.min(...sizes) <= 1, `K=${total} balanced ${sizes}`)
    }
  })

  test('verifyExactCover reports missing, duplicated and extraneous files', () => {
    assert.equal(verifyExactCover(['a', 'b', 'c'], [['a'], ['b', 'c']]).ok, true)
    const bad = verifyExactCover(
      ['a', 'b', 'c'],
      [
        ['a', 'b'],
        ['b', 'x'],
      ],
    )
    assert.equal(bad.ok, false)
    assert.deepEqual(bad.missing, ['c'])
    assert.deepEqual(bad.duplicated, ['b'])
    assert.deepEqual(bad.extraneous, ['x'])
  })

  test('aggregation passes only when every shard passes with its exact planned file count', () => {
    const expected = { '1/2': 10, '2/2': 9 }
    const ok = (out1: string, out2: string, codes = [0, 0]) =>
      aggregateGateShards(
        [
          { shard: '1/2', node: 'local', exitCode: codes[0], output: out1 },
          { shard: '2/2', node: 'kovo-worker-1', exitCode: codes[1], output: out2 },
        ],
        { expected },
      )
    const pass = ok(gateOutput('1/2', 10), gateOutput('2/2', 9))
    assert.equal(pass.ok, true, pass.errors.join('; '))
    assert.equal(pass.totals.files, 19)
    assert.equal(pass.totals.quarantinedFail, 4)

    const failing: Array<[string, ReturnType<typeof ok>]> = [
      ['shard exit', ok(gateOutput('1/2', 10), gateOutput('2/2', 9), [0, 1])],
      ['verdict FAIL', ok(gateOutput('1/2', 10), gateOutput('2/2', 9, { verdict: 'FAIL' }))],
      ['verdict missing', ok(gateOutput('1/2', 10), 'worker-gate shard: 2/2\n')],
      ['file count drift', ok(gateOutput('1/2', 10), gateOutput('2/2', 8))],
      ['wrong shard marker', ok(gateOutput('1/2', 10), gateOutput('1/2', 9))],
      ['failed files', ok(gateOutput('1/2', 10, { failed: 1 }), gateOutput('2/2', 9))],
      ['stale quarantine', ok(gateOutput('1/2', 10), gateOutput('2/2', 9, { stale: 1 }))],
    ]
    for (const [label, agg] of failing) assert.equal(agg.ok, false, `${label} must fail closed`)

    const missing = aggregateGateShards(
      [{ shard: '1/2', node: 'local', exitCode: 0, output: gateOutput('1/2', 10) }],
      {
        expected,
      },
    )
    assert.equal(missing.ok, false)
    assert.ok(missing.errors.some((e: string) => e.includes('2/2')))
  })

  test('prebuild-split shard output (two summaries) sums file counts', () => {
    const two = `${gateOutput('2/2', 4).replace(/\nworker-gate: PASS.*$/, '')}\n${gateOutput('2/2', 5)}`
    const p = parseGateShardOutput(two)
    assert.equal(p.summaries, 2)
    assert.equal(p.fast.files, 9)
    assert.equal(p.verdict, 'PASS')
    assert.equal(p.shard, '2/2')
  })
})

describe('worker-gate.sh shard flags and headless scaling', () => {
  const gate = (args: string[], env: Record<string, string> = {}) => {
    const base: NodeJS.ProcessEnv = { ...process.env, ...env }
    for (const k of ['KOVO_FAST_TEST_JOBS', 'CI', 'KOVO_POOL_REMOTE', 'KOVO_POOL_JOB_KIND'])
      if (!(k in env)) delete base[k]
    return spawnSync('bash', [WORKER_GATE_SH, ...args], {
      cwd: REPO_ROOT,
      env: base,
      encoding: 'utf8',
    })
  }

  test('--shard rejects malformed specs and incompatible modes', () => {
    for (const args of [
      ['--shard', '3/2'],
      ['--shard', '00/2'],
      ['--shard-role', 'tests'],
      ['--shard', 'x'],
      ['--shard', '1/2', '--preflight'],
    ]) {
      const r = gate(args)
      assert.equal(r.status, 2, `${args.join(' ')}: ${r.stderr}`)
      assert.match(r.stderr, /--shard needs/)
    }
    const retired = gate(['--sharded-nodes'])
    assert.equal(
      retired.status,
      2,
      'the retired 2-node runner flag fails loudly, never runs a gate',
    )
    assert.match(retired.stderr, /unknown option: --sharded-nodes/)
  })

  test('--shard-files-from reads the list from a file through the --shard-files grammar, fail-closed', t => {
    const dir = mkdtempSync(join(tmpdir(), 'shard-files-from-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const list = (name: string, body: string) => {
      writeFileSync(join(dir, name), body)
      return join(dir, name)
    }
    const cases: [string[], RegExp][] = [
      [['--shard', '1/1', '--shard-files-from', join(dir, 'missing.txt')], /needs a readable file/],
      [['--shard', '1/1', '--shard-files-from', list('empty.txt', '\n')], /lists no tests/],
      [
        ['--shard', '1/1', '--shard-files-from', list('bad.txt', 'tests/a b.ts\n')],
        /--shard-files needs/,
      ],
      [
        ['--shard-files-from', list('noshard.txt', 'tests/a.test.ts\n')],
        /--shard-files needs --shard/,
      ],
      [
        [
          '--shard',
          '1/1',
          '--shard-files',
          'tests/a.test.ts',
          '--shard-files-from',
          join(dir, 'noshard.txt'),
        ],
        /and no --shard-files/,
      ],
    ]
    for (const [args, why] of cases) {
      const r = gate(args)
      assert.equal(r.status, 2, `${args.join(' ')}: ${r.stderr}`)
      assert.match(r.stderr, why)
    }
    // A long list parses into the shard's head: shard 2/2 refuses the build consumer it carries last (no prebuild).
    const paths = Array.from({ length: 200 }, (_, i) => `tests/listed-${i}.test.ts`)
    const long = list('long.txt', `${[...paths, 'tests/ui/listed-last.test.ts'].join('\n')}\n`)
    const head = gate(['--shard', '2/2', '--shard-files-from', long], {
      KOVO_GATE_SKIP_PREBUILD: '1',
    })
    assert.equal(head.status, 2, head.stderr)
    assert.match(
      head.stderr,
      /build consumer tests\/ui\/listed-last\.test\.ts is in shard 2\/2's head/,
    )
  })

  test('gate jobs leased on a headless pool node scale fast suites to min(24, cpus - (max(4, cpus/4) + 2))', () => {
    const plan = (cpus: number, kind: string, mem = 128000) =>
      JSON.parse(
        gate(['--print-parallelism'], {
          KOVO_GATE_CPUS: String(cpus),
          KOVO_GATE_MEM_MB: String(mem),
          KOVO_POOL_REMOTE: '1',
          KOVO_POOL_JOB_KIND: kind,
        }).stdout,
      )
    assert.equal(plan(32, 'worker-gate').fastTestJobs, 22)
    assert.equal(plan(32, 'worker-gate').fastTestJobsSource, 'headless-pool-node')
    assert.equal(plan(16, 'merge-gate').fastTestJobs, 10)
    assert.equal(plan(32, 'worker-gate', 12000).fastTestJobs, 7, 'still <= 1 job per 1.5 GiB')
    assert.equal(plan(32, 'coding-worker').fastTestJobsSource, 'run-fast-tests-default')
  })
})
