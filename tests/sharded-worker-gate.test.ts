/**
 * K-node sharded fast gate primitives (`scripts/lib/remote-sharded-gate.mjs` + `worker-gate.sh --shard`), hermetic,
 * < 5s (the merge-batch transport is `remote-sharded-gate.mts`, covered by merge-batch-sharded-gate.test.ts):
 *  1. the real fast-test inventory splits into a K-way (2, 3, 4) exact disjoint cover (union == all, no overlap);
 *  2. shard aggregation fails closed (any shard exit/verdict/marker/count/stale failure, missing shard);
 *  3. worker-gate `--shard` validation (the retired `--sharded-nodes` runner is rejected) and headless gate-node
 *     fast-test scaling (`--print-parallelism`);
 *  4. the warm `.kovo/tsc.tsbuildinfo` reuse rule (`tsc_should_seed`), executed from worker-gate.sh itself.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, utimesSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'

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
    const plan = planGateShards({ root: REPO_ROOT, total: 2 })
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
      const plan = planGateShards({ root: REPO_ROOT, total })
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

describe('worker-gate.sh shard flags, headless scaling, warm tsc reuse', () => {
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
      ['--shard', '0/2'],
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

  test('warm local buildinfo stamped on HEAD history is kept; stale or unstamped follows the seed', t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-tsc-warm-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const git = (...args: string[]) =>
      execFileSync('git', args, { cwd: dir, encoding: 'utf8' }).trim()
    git('init', '-q', '-b', 'main')
    git('config', 'user.email', 'gate@example.invalid')
    git('config', 'user.name', 'Gate')
    const commit = (msg: string) => {
      writeFileSync(join(dir, `${msg}.txt`), msg)
      git('add', '.')
      git('commit', '-q', '-m', msg)
      return git('rev-parse', 'HEAD')
    }
    const a = commit('a')
    git('checkout', '-q', '-b', 'side')
    const side = commit('side')
    git('checkout', '-q', 'main')
    const b = commit('b')

    const src = readFileSync(WORKER_GATE_SH, 'utf8')
    const fn = (name: string) => {
      const start = src.indexOf(`\n${name}() {\n`)
      assert.ok(start >= 0, `${name} defined in worker-gate.sh`)
      return src.slice(start + 1, src.indexOf('\n}\n', start) + 2)
    }
    const defs = ['tsc_buildinfo_valid', 'tsc_local_warm', 'tsc_should_seed'].map(fn).join('\n')
    mkdirSync(join(dir, '.kovo'))
    const local = join(dir, '.kovo/tsc.tsbuildinfo')
    const seed = join(dir, 'seed.tsbuildinfo')
    const valid = JSON.stringify({ version: '5.9.3', fileNames: ['../src/x.ts'] })
    const decide = (o: {
      localStamp?: string
      seedStamp?: string
      localBody?: string
      seedNewer?: boolean
    }) => {
      writeFileSync(local, o.localBody ?? valid)
      writeFileSync(seed, valid)
      rmSync(`${local}.sha`, { force: true })
      rmSync(`${seed}.sha`, { force: true })
      if (o.localStamp) writeFileSync(`${local}.sha`, `${o.localStamp}\n`)
      if (o.seedStamp) writeFileSync(`${seed}.sha`, `${o.seedStamp}\n`)
      const when = new Date(Date.now() + (o.seedNewer === false ? -60_000 : 60_000))
      utimesSync(seed, when, when)
      const script =
        `${defs}\nTSC_LOCAL_BUILDINFO=${JSON.stringify(local)}\nTSC_CACHE_FILE=${JSON.stringify(seed)}\n` +
        'if tsc_should_seed; then echo SEED; else echo KEEP; fi\n'
      return execFileSync('bash', ['-c', script], { cwd: dir, encoding: 'utf8' }).trim()
    }
    assert.equal(
      decide({ localStamp: b, seedStamp: a }),
      'KEEP',
      'warm local on HEAD history beats older seed',
    )
    assert.equal(decide({ localStamp: b, seedStamp: b }), 'KEEP')
    assert.equal(
      decide({ localStamp: side, seedStamp: a }),
      'SEED',
      'local stamp not an ancestor of HEAD',
    )
    assert.equal(
      decide({ localStamp: a, seedStamp: b }),
      'SEED',
      'seed is newer history than local',
    )
    assert.equal(decide({ seedStamp: a }), 'SEED', 'unstamped local keeps the mtime rule')
    assert.equal(decide({ seedNewer: false }), 'KEEP', 'older seed never reseeds')
    assert.equal(
      decide({ localStamp: b, seedStamp: a, localBody: '{}' }),
      'SEED',
      'invalid local buildinfo',
    )
  })
})
